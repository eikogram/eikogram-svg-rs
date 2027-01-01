//! Decode and validate SVG/SVGZ text before a caller hands it to a renderer.
//!
//! Ported and adapted from Photocraft `craft-libs/crates/svg/src/preflight.rs`
//! (MIT OR Apache-2.0; EffectCraft contributors). This boundary has no
//! dependency on an SVG renderer. It decodes the file's text encoding and
//! bounded gzip container, then checks entity expansion, attribute work, XML
//! structure, node count and nesting depth before [`crate::decode`] builds the
//! model. Upstream used roxmltree; eikogram-svg parses with its quick-xml
//! decoder and enforces the node budget while building the model.

use std::borrow::Cow;

use crate::decode::{decode_with_node_limit, DecodeLimitError};
use crate::dom::Document;
use crate::guard::{self, EntityAllowance};
use crate::svgz;

/// Limits for decoding and validating one SVG document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of source text, also the largest unpacked SVGZ.
    pub bytes: usize,
    /// Deepest XML element nesting (the root alone is 1).
    pub depth: usize,
    /// Total bytes entities may expand to.
    pub entity_bytes: usize,
    /// Refuse a doctype entity containing markup.
    pub refuse_entity_markup: bool,
    /// Attributes on one element.
    pub attributes: usize,
    /// Sum of squared attribute counts across the document.
    pub attribute_work: usize,
    /// Maximum XML nodes after entity expansion.
    pub xml_nodes: u32,
    /// Accept a document type declaration; `false` refuses any `<!DOCTYPE`.
    pub allow_dtd: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            bytes: 64 << 20,
            depth: 256,
            entity_bytes: guard::MAX_ENTITY_EXPANSION,
            refuse_entity_markup: false,
            attributes: guard::MAX_ATTRIBUTES,
            attribute_work: guard::MAX_ATTRIBUTE_WORK,
            xml_nodes: 4_000_000,
            allow_dtd: true,
        }
    }
}

/// Why an SVG's text or XML could not be read within [`Limits`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The bytes are too large, corrupt SVGZ, nested SVGZ, or invalid text encoding.
    Text(svgz::Error),
    /// Entity references expand past the configured limit, or are too many for the entities declared.
    Entities,
    /// A doctype entity contains markup and is refused by the caller's policy.
    EntityMarkup,
    /// XML element nesting exceeds the configured limit.
    TooDeep(usize),
    /// Attribute count or total attribute work exceeds the configured limit.
    TooWide(usize),
    /// The XML is malformed or exceeds the node limit.
    Xml(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Text(error) => error.fmt(f),
            Error::Entities => f.write_str(
                "the SVG's entities expand to too much text or are referred to too often",
            ),
            Error::EntityMarkup => f.write_str(
                "the SVG's document type declares an entity holding markup, which isn't supported",
            ),
            Error::TooDeep(depth) => {
                write!(f, "the SVG's elements are nested more than {depth} levels deep")
            }
            Error::TooWide(attributes) => write!(
                f,
                "an element of the SVG has more than {attributes} attributes, or its elements have too many in all"
            ),
            Error::Xml(detail) => write!(f, "invalid SVG XML: {detail}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<svgz::Error> for Error {
    fn from(error: svgz::Error) -> Self {
        Error::Text(error)
    }
}

/// Decodes SVG or SVGZ text and checks the XML against `limits`.
///
/// # Errors
///
/// Returns [`Error`] when the text cannot be decoded or breaks a limit.
pub fn text<'a>(bytes: &'a [u8], limits: &Limits) -> Result<Cow<'a, str>, Error> {
    let text = svgz::text(bytes, limits.bytes)?;
    parse_text(&text, limits)?;
    Ok(text)
}

/// Parses already-decoded SVG text and checks it against `limits`.
///
/// # Errors
///
/// Returns [`Error`] when the text breaks a pre-parse limit or is not
/// well-formed XML with a root element.
pub fn parse_text(svg: &str, limits: &Limits) -> Result<Document, Error> {
    parse_text_with_depth(svg, limits).map(|(xml, _, _)| xml)
}

/// [`parse_text`], with the source nesting: the deepest element nesting (markup entities count
/// ten times) and the deepest stack of open elements (a self-closing leaf opens none).
///
/// # Errors
///
/// Returns [`Error`] when the text breaks a pre-parse limit or is not
/// well-formed XML with a root element.
pub fn parse_text_with_depth(
    svg: &str,
    limits: &Limits,
) -> Result<(Document, usize, usize), Error> {
    let mut allowance = Allowance::new(limits);
    parse_text_within(svg, limits, &mut allowance).map_err(|refusal| match refusal {
        Refusal::Own(error) | Refusal::Shared(error) => error,
    })
}

/// What reading one or more documents may still cost. The SVG documents embedded in a drawing
/// share one, so that many small ones can't do together what one file may not.
#[derive(Debug)]
pub(crate) struct Allowance {
    entities: EntityAllowance,
    attribute_work: usize,
    xml_nodes: u32,
}

impl Allowance {
    /// As much as one document may cost under `limits`.
    pub(crate) fn new(limits: &Limits) -> Self {
        Allowance {
            entities: EntityAllowance::new(limits.entity_bytes),
            attribute_work: limits.attribute_work,
            xml_nodes: limits.xml_nodes,
        }
    }
}

/// Why [`parse_text_within`] did not read a document.
#[derive(Debug)]
pub(crate) enum Refusal<E> {
    /// It is over a limit on its own, or malformed.
    Own(E),
    /// The documents before it left too little of the allowance. On its own it is within the limits
    /// checked so far, except perhaps those on nodes: reading stops at what is left of them.
    Shared(E),
}

/// Whether the text has a `<!DOCTYPE ...>` token outside comments, CDATA sections and processing
/// instructions, with tags skipped as quoted attribute values. Case-insensitive, as quick-xml
/// accepts `<!doctype>`.
fn has_doctype(svg: &str) -> bool {
    let b = svg.as_bytes();
    let mut i = 0usize;
    while let Some(at) = b
        .get(i..)
        .and_then(|rest| rest.iter().position(|c| *c == b'<'))
        .map(|at| i + at)
    {
        let rest = b.get(at..).unwrap_or_default();
        i = if rest.starts_with(b"<!--") {
            guard::past(b, at + 4, b"-->")
        } else if rest.starts_with(b"<![CDATA[") {
            guard::past(b, at + 9, b"]]>")
        } else if rest.starts_with(b"<?") {
            guard::past(b, at + 2, b"?>")
        } else if rest.len() >= 9 && rest[..9].eq_ignore_ascii_case(b"<!DOCTYPE") {
            return true;
        } else if rest.starts_with(b"<!") {
            guard::declaration_end(b, at)
        } else if rest.starts_with(b"</") {
            guard::past(b, at + 2, b">")
        } else {
            // A start tag: to its `>` outside quotes.
            let mut quote = None;
            let mut j = at + 1;
            while let Some(&c) = b.get(j) {
                match quote {
                    Some(q) if c == q => quote = None,
                    Some(_) => {}
                    None if c == b'"' || c == b'\'' => quote = Some(c),
                    None if c == b'>' => {
                        j += 1;
                        break;
                    }
                    None => {}
                }
                j += 1;
            }
            j
        };
        if i <= at {
            i = at + 1;
        }
    }
    false
}

/// [`parse_text_with_depth`], with what the reader does also taken from `left`, which other
/// documents may share.
pub(crate) fn parse_text_within(
    svg: &str,
    limits: &Limits,
    left: &mut Allowance,
) -> Result<(Document, usize, usize), Refusal<Error>> {
    if svg.len() > limits.bytes {
        return Err(Refusal::Own(Error::Text(svgz::Error::TooLarge(
            limits.bytes,
        ))));
    }
    if limits.refuse_entity_markup && guard::entity_holds_markup(svg) {
        return Err(Refusal::Own(Error::EntityMarkup));
    }
    let Some(cost) = EntityAllowance::new(limits.entity_bytes).cost(svg) else {
        return Err(Refusal::Own(Error::Entities));
    };
    let Some(attribute_work) =
        guard::document_attribute_work(svg, limits.attributes, limits.attribute_work)
    else {
        return Err(Refusal::Own(Error::TooWide(limits.attributes)));
    };
    let prescan = guard::prescan(svg, limits.depth);
    if prescan.too_deep {
        return Err(Refusal::Own(Error::TooDeep(limits.depth)));
    }
    // Only now: a document refused above has had nothing expanded, and a
    // document type the reader refuses is refused before any node is read.
    if !limits.allow_dtd && has_doctype(svg) {
        return Err(Refusal::Own(Error::Xml(
            "a document type declaration is not allowed (DTD detected)".to_string(),
        )));
    }
    let Some(attribute_work_left) = left.attribute_work.checked_sub(attribute_work) else {
        return Err(Refusal::Shared(Error::TooWide(limits.attributes)));
    };
    if limits.allow_dtd && !left.entities.spend(cost) {
        return Err(Refusal::Shared(Error::Entities));
    }
    let nodes_limit = limits.xml_nodes.min(left.xml_nodes);
    let (xml, nodes) = match decode_with_node_limit(svg, nodes_limit) {
        Ok(pair) => pair,
        Err(DecodeLimitError::NodesLimit) => {
            let refused = Error::Xml(format!(
                "the XML document holds more than {nodes_limit} nodes"
            ));
            return Err(if nodes_limit < limits.xml_nodes {
                Refusal::Shared(refused)
            } else {
                Refusal::Own(refused)
            });
        }
        Err(DecodeLimitError::Xml(error)) => {
            return Err(Refusal::Own(Error::Xml(error.to_string())));
        }
    };
    left.attribute_work = attribute_work_left;
    left.xml_nodes -= nodes.min(nodes_limit);
    Ok((xml, prescan.depth, prescan.open_depth))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsed_tree_reports_source_nesting_depth() -> Result<(), Error> {
        let limits = Limits {
            depth: 4,
            ..Default::default()
        };
        let (document, depth, open_depth) =
            parse_text_with_depth("<svg><g><path/></g></svg>", &limits)?;
        assert!(document
            .root
            .as_ref()
            .is_some_and(|root| root.local_name() == "svg"));
        // Every element is a level (svg, g, path); a self-closing leaf opens none (svg, g).
        assert_eq!(depth, 3);
        assert_eq!(open_depth, 2);
        let simple = parse_text("<svg/>", &limits)?;
        assert!(simple
            .root
            .as_ref()
            .is_some_and(|root| root.local_name() == "svg"));
        Ok(())
    }

    #[test]
    fn source_depth_and_xml_errors_keep_their_specific_kind() {
        let shallow = Limits {
            depth: 1,
            ..Default::default()
        };
        assert!(matches!(
            parse_text_with_depth("<svg><g></g></svg>", &shallow),
            Err(Error::TooDeep(1))
        ));

        let normal = Limits::default();
        assert!(matches!(
            parse_text_with_depth("<svg><g></svg>", &normal),
            Err(Error::Xml(_))
        ));
    }

    #[test]
    fn a_document_type_is_refused_only_when_the_limits_say_so() {
        let svg = r#"<!DOCTYPE svg [<!ENTITY a "x">]><svg/>"#;
        assert!(parse_text(svg, &Limits::default()).is_ok());
        assert!(matches!(
            parse_text(
                svg,
                &Limits {
                    allow_dtd: false,
                    ..Default::default()
                }
            ),
            Err(Error::Xml(_))
        ));
        // A DOCTYPE-looking string in a comment, CDATA or attribute is not a declaration.
        let hidden =
            r#"<!-- <!DOCTYPE x> --><svg data-x="<!DOCTYPE y>"><![CDATA[<!DOCTYPE z>]]></svg>"#;
        assert!(parse_text(
            hidden,
            &Limits {
                allow_dtd: false,
                ..Default::default()
            }
        )
        .is_ok());
    }

    #[test]
    fn hostile_documents_hit_each_limit_before_parsing() {
        // Entity expansion bomb.
        let entity = "<!DOCTYPE svg [<!ENTITY a \"xxxxxxxxxx\">]><svg id=\"&a;&a;&a;&a;&a;\"/>";
        assert!(matches!(
            parse_text(
                entity,
                &Limits {
                    entity_bytes: 8,
                    ..Default::default()
                }
            ),
            Err(Error::Entities)
        ));
        assert!(matches!(
            parse_text(
                "<!DOCTYPE svg [<!ENTITY a \"<g/>\">]><svg>&a;</svg>",
                &Limits {
                    refuse_entity_markup: true,
                    ..Default::default()
                }
            ),
            Err(Error::EntityMarkup)
        ));
        // Deep nesting.
        let deep = format!("<svg>{}{}</svg>", "<g>".repeat(600), "</g>".repeat(600));
        assert_eq!(
            parse_text(
                &deep,
                &Limits {
                    depth: 256,
                    ..Default::default()
                }
            ),
            Err(Error::TooDeep(256))
        );
        // Wide elements and total attribute work.
        let wide = format!("<svg{} />", " a=\"1\"".repeat(5000));
        assert!(matches!(
            parse_text(
                &wide,
                &Limits {
                    attributes: 4096,
                    ..Default::default()
                }
            ),
            Err(Error::TooWide(4096))
        ));
        // Node budget, enforced while building the model.
        let many = format!("<svg>{}</svg>", "<g/>".repeat(100));
        assert!(matches!(
            parse_text(
                &many,
                &Limits {
                    xml_nodes: 50,
                    ..Default::default()
                }
            ),
            Err(Error::Xml(_))
        ));
        // Source byte limit.
        assert!(matches!(
            parse_text(
                "<svg/>",
                &Limits {
                    bytes: 5,
                    ..Default::default()
                }
            ),
            Err(Error::Text(svgz::Error::TooLarge(5)))
        ));
    }

    #[test]
    fn text_decodes_svgz_and_refuses_a_gzip_bomb() {
        let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\"><title>caf\u{e9}</title></svg>";
        let gz = crate::svgz::compress(svg.as_bytes());
        assert_eq!(text(&gz, &Limits::default()).as_deref(), Ok(svg));
        let bomb = crate::svgz::compress(&vec![b' '; 16 << 20]);
        assert!(matches!(
            text(
                &bomb,
                &Limits {
                    bytes: 1 << 20,
                    ..Default::default()
                }
            ),
            Err(Error::Text(svgz::Error::TooLarge(_)))
        ));
    }
}
