//! # conform — the SVG 2 secure-static conformance lens
//!
//! The conformance lens for SVG (claricle/claricle#172 / #214) runs the
//! opt-in SVG 2 secure-static profile over an SVG document and renders the
//! findings as a diagnostics-v1 [`Report`] from [`eikogram::diagnostics`],
//! the same model the Ruby `eikogram-svg` gem returns through its lens-core
//! adapter.
//!
//! The lens is a read-only view over the document: it accepts SVG bytes (or
//! input text) and never modifies the document.
//!
//! ## Profile
//!
//! The lens defines one profile, `svg_2_secure_static` (argument alias
//! `svg-secure-static`). It mirrors
//! `config/profiles/svg_2_secure_static.yml` in `eikogram-svg-ruby`:
//!
//! * `ProcessingFeaturesRequirement` (`svg2.secure_static.processing`) with
//!   three categories, each reported under its own requirement id and the
//!   SVG 2 CR secure-static-mode citation:
//!   - `svg2.secure_static.script` — the `script` element and the listed
//!     script event-handler attributes (`onabort`, `onerror`, `onload`,
//!     `onresize`, `onscroll`, `onunload`, `onzoom`);
//!   - `svg2.secure_static.animation` — the animation elements (`animate`,
//!     `animateColor`, `animateMotion`, `animateTransform`, `set`, `mpath`,
//!     `discard`), their timing attributes (`begin`, `end`, `dur`, `min`,
//!     `max`, `restart`, `repeatCount`, `repeatDur`, `calcMode`, `keyTimes`,
//!     `keySplines`, `onbegin`, `onend`, `onrepeat`), and CSS/SVG names
//!     matching `animation` / `animation-*` or `transition` /
//!     `transition-*` (vendor-prefixed CSS properties included);
//!   - `svg2.secure_static.interaction` — the `cursor` element and `cursor`
//!     attribute, the listed interaction event attributes, and every other
//!     `on*` event-handler attribute. An attribute is reported by the first
//!     category that lists it, so the named script and animation handlers
//!     keep their own ids.
//!
//!   The processing requirement also inspects CSS declarations in `style`
//!   attributes and `<style>` element content (CSS 2 core tokenization, so
//!   escaped names such as `\61nimation-name` are decoded and `@keyframes`
//!   is rejected as animation).
//! * `ExternalReferencesRequirement`
//!   (`svg2.secure_static.external_reference`) — permits same-document
//!   fragments (`#id`) and self-contained `image/png`, `image/jpeg` and
//!   `image/svg+xml` data URLs (nesting depth at most 3), and rejects
//!   references to another document, a local file, the network or a URN
//!   from `href`/`xlink:href`, `style` attributes, `<style>` content,
//!   presentation attributes (`fill`, `stroke`, `filter`, `clip-path`,
//!   `mask`, `marker-start`, `marker-mid`, `marker-end`, `cursor`),
//!   `<?xml-stylesheet?>` processing instructions and nested SVG data URLs.
//!
//! Diagnostic messages, requirement ids, severities (`error`), kinds
//! (derived from the Ruby lens-core adapter's violation-type rules),
//! citations and context follow the Ruby implementation; determinism is by
//! construction (document pre-order, source order, `BTreeMap` context).
//!
//! ## Document gates
//!
//! Before either requirement runs, the crate's existing gates run:
//!
//! * the input policy (`crate::input_policy`) refuses a `DOCTYPE` internal
//!   subset before parsing, so no entity declaration is processed. That
//!   refusal is reported as an error diagnostic under the external-reference
//!   requirement (the nested SVG data-URL rule treats the same construct as
//!   "declares external entities"), and the document is not parsed further;
//! * input that cannot be decoded as XML (malformed XML, no root element,
//!   invalid UTF-8, a NUL byte) returns [`Error::Decode`], as the other
//!   format lenses do; a document element that is neither `svg` nor in the
//!   SVG namespace is refused the same way (Ruby's `Document.from_content`
//!   raises a parse error for it).
//!
//! ```ignore
//! let report = eikogram_svg::conform::validate(svg_bytes, "svg_2_secure_static")?;
//! assert_eq!(report.profile.id, "svg_2_secure_static");
//! for diagnostic in report.diagnostics() {
//!     println!("{} {}: {}", diagnostic.severity, diagnostic.requirement_id, diagnostic.message);
//! }
//! ```

mod css;
mod reference;

use std::fmt;

use eikogram::diagnostics::{Citation, Diagnostic, Producer, Profile, Report, Severity};
use serde_json::Value;

use crate::dom::Element;
use reference::Finding;

/// The producer name reported by this lens.
pub const PRODUCER_NAME: &str = "eikogram-svg";

/// The profile identifier written in the report and accepted by [`validate`].
pub const PROFILE_ID: &str = "svg_2_secure_static";

/// The alternate argument spelling accepted by [`validate`].
pub const PROFILE_ALIAS: &str = "svg-secure-static";

/// The SVG 2 Candidate Recommendation the profile rests on.
pub const SPECIFICATION_URI: &str = "https://www.w3.org/TR/2026/CR-SVG2-20261006/";

/// The human label of the cited specification.
pub const SPECIFICATION_LABEL: &str =
    "Scalable Vector Graphics (SVG) 2, Candidate Recommendation 6 October 2026";

/// The secure static mode citation shared by every requirement.
pub const SECURE_STATIC_CITATION_URI: &str =
    "https://www.w3.org/TR/2026/CR-SVG2-20261006/conform.html#secure-static-mode";

/// The label the external-reference requirement carries on its citation.
pub const SECURE_STATIC_CITATION_LABEL: &str = "SVG 2 CR, secure static mode";

/// The processing requirement id (the two categories below, plus interaction,
/// are reported under their own ids).
pub const REQUIREMENT_PROCESSING_ID: &str = "svg2.secure_static.processing";

/// The script category id.
pub const REQUIREMENT_SCRIPT_ID: &str = "svg2.secure_static.script";

/// The animation category id.
pub const REQUIREMENT_ANIMATION_ID: &str = "svg2.secure_static.animation";

/// The interaction category id.
pub const REQUIREMENT_INTERACTION_ID: &str = "svg2.secure_static.interaction";

/// The external-reference requirement id.
pub const REQUIREMENT_EXTERNAL_REFERENCE_ID: &str = "svg2.secure_static.external_reference";

/// The maximum data-URL nesting depth of the profile (`max_data_uri_depth: 3`).
pub const MAX_DATA_URI_DEPTH: usize = 3;

/// Why the lens could not produce a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The bytes could not be decoded as an SVG/XML document (malformed
    /// XML, no root element, invalid UTF-8, or a NUL byte).
    Decode(String),
    /// The named profile is not defined by this lens.
    UnknownProfile { name: String },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Decode(detail) => write!(f, "cannot decode SVG input: {detail}"),
            Error::UnknownProfile { name } => write!(
                f,
                "unknown profile `{name}` for svg: known profiles: {}",
                known_profiles().join(", ")
            ),
        }
    }
}

impl std::error::Error for Error {}

/// The profile names [`validate`] accepts, in table order.
#[must_use]
pub fn known_profiles() -> Vec<&'static str> {
    vec![PROFILE_ID, PROFILE_ALIAS]
}

/// The profile's specification citation(s).
#[must_use]
pub fn profile_citations() -> Vec<Citation> {
    vec![Citation::new(SPECIFICATION_URI).with_label(SPECIFICATION_LABEL)]
}

/// The citation the external-reference requirement attaches to its
/// diagnostics (the requirement carries both a URI and a label).
#[must_use]
pub fn external_reference_citations() -> Vec<Citation> {
    vec![Citation::new(SECURE_STATIC_CITATION_URI).with_label(SECURE_STATIC_CITATION_LABEL)]
}

/// The citation the processing categories attach to their diagnostics (the
/// category citation carries no label).
#[must_use]
pub fn processing_citations(category: &str) -> Vec<Citation> {
    CATEGORIES
        .iter()
        .find(|candidate| candidate.name == category)
        .map(|category| vec![Citation::new(category.citation)])
        .unwrap_or_default()
}

fn resolve_profile(profile: &str) -> Result<(), Error> {
    match profile {
        PROFILE_ID | PROFILE_ALIAS => Ok(()),
        name => Err(Error::UnknownProfile {
            name: name.to_string(),
        }),
    }
}

/// Validates SVG `input` bytes against `profile`.
///
/// `profile` is `svg_2_secure_static` or its alias `svg-secure-static`.
///
/// # Errors
///
/// Returns [`Error::Decode`] when `input` is not valid UTF-8 or is not a
/// well-formed XML document, and [`Error::UnknownProfile`] for a profile the
/// lens does not define.
pub fn validate(input: &[u8], profile: &str) -> Result<Report, Error> {
    resolve_profile(profile)?;
    let text = std::str::from_utf8(input)
        .map_err(|error| Error::Decode(format!("input is not valid UTF-8: {error}")))?;
    validate_str(text, profile)
}

/// Validates SVG `input` text against `profile`, as [`validate`] does.
///
/// # Errors
///
/// Returns [`Error::Decode`] when `input` is not a well-formed XML document
/// (or contains a NUL byte), and [`Error::UnknownProfile`] for a profile the
/// lens does not define.
pub fn validate_str(input: &str, profile: &str) -> Result<Report, Error> {
    resolve_profile(profile)?;
    if input.contains('\0') {
        return Err(Error::Decode("SVG input contains a NUL byte".to_string()));
    }
    if crate::input_policy::forbidden(input.as_bytes()) {
        // Refuse before parsing: an internal subset can declare entities.
        let diagnostic = doctype_diagnostic(input);
        return Ok(build_report(vec![diagnostic]));
    }
    let document =
        crate::decode::decode(input).map_err(|error| Error::Decode(error.to_string()))?;
    let root = document
        .root
        .as_ref()
        .ok_or_else(|| Error::Decode("invalid XML: no root element".to_string()))?;
    let root_is_svg = root.local_name() == "svg"
        || root.namespace_uri.as_deref() == Some(crate::namespace::SVG_NAMESPACE_URI);
    if !root_is_svg {
        return Err(Error::Decode(format!(
            "Root element must be 'svg', found '{}'",
            root.local_name()
        )));
    }
    Ok(validate_document(&document, input))
}

fn build_report(diagnostics: Vec<Diagnostic>) -> Report {
    Report::new(
        Producer::new(PRODUCER_NAME, env!("CARGO_PKG_VERSION")),
        Profile::new(PROFILE_ID, profile_citations()),
        diagnostics,
    )
}

fn validate_document(document: &crate::dom::Document, source: &str) -> Report {
    let mut diagnostics = Vec::new();

    // Profile order, DOM validation: ProcessingFeaturesRequirement first
    // (source pass is a no-op; element pre-order), then
    // ExternalReferencesRequirement: source pass (xml-stylesheet PIs) before
    // its element pre-order pass.
    let elements = elements_in_order(document);
    for element in &elements {
        processing_element(element, &mut diagnostics);
    }
    for finding in reference::source_findings(source) {
        diagnostics.push(external_diagnostic(&finding, None));
    }
    for element in &elements {
        external_element(element, &mut diagnostics);
    }
    build_report(diagnostics)
}

/// Every element in document pre-order, iteratively so deeply nested input
/// cannot exhaust the call stack.
pub(crate) fn elements_in_order(document: &crate::dom::Document) -> Vec<&Element> {
    let mut ordered = Vec::new();
    if let Some(root) = &document.root {
        let mut stack = vec![root];
        while let Some(element) = stack.pop() {
            ordered.push(element);
            for child in element.children.iter().rev() {
                if let crate::dom::Node::Element(child) = child {
                    stack.push(child);
                }
            }
        }
    }
    ordered
}

// ---------------------------------------------------------------------------
// Processing features
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Pattern {
    /// `\Aanimation(-.+)?\z`
    Animation,
    /// `\Atransition(-.+)?\z`
    Transition,
    /// `\Aon.+\z`
    On,
}

impl Pattern {
    fn matches(self, name: &str) -> bool {
        match self {
            Pattern::Animation => prefix_property(name, "animation"),
            Pattern::Transition => prefix_property(name, "transition"),
            // Ruby `.` does not match a newline; XML names cannot carry one
            // and CSS names reach here decoded, so exclude it as well.
            Pattern::On => name
                .strip_prefix("on")
                .is_some_and(|rest| !rest.is_empty() && !rest.contains('\n')),
        }
    }
}

fn prefix_property(name: &str, base: &str) -> bool {
    if name == base {
        return true;
    }
    name.strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|rest| !rest.is_empty() && !rest.contains('\n'))
}

struct Category {
    name: &'static str,
    id: &'static str,
    citation: &'static str,
    elements: &'static [&'static str],
    attributes: &'static [&'static str],
    patterns: &'static [Pattern],
}

impl Category {
    fn rejects_element(&self, name: &str) -> bool {
        self.elements.contains(&name)
    }

    fn rejects_attribute(&self, name: &str) -> bool {
        self.attributes.contains(&name) || self.matches_pattern(name)
    }

    fn matches_pattern(&self, name: &str) -> bool {
        self.patterns.iter().any(|pattern| pattern.matches(name))
    }

    /// CSS property names are checked against the attribute patterns only;
    /// the listed attribute names are SVG attributes, not CSS properties.
    /// Vendor prefixes (`-webkit-...`) are ignored.
    fn rejects_css_property(&self, property: &str) -> bool {
        let lowered = property.to_lowercase();
        let normalized = css::strip_vendor_prefix(&lowered);
        self.matches_pattern(normalized)
    }

    fn rejects_keyframes(&self) -> bool {
        self.rejects_css_property("animation-name")
    }
}

const CATEGORIES: [Category; 3] = [
    Category {
        name: "script",
        id: REQUIREMENT_SCRIPT_ID,
        citation: SECURE_STATIC_CITATION_URI,
        elements: &["script"],
        attributes: &[
            "onabort", "onerror", "onload", "onresize", "onscroll", "onunload", "onzoom",
        ],
        patterns: &[],
    },
    Category {
        name: "animation",
        id: REQUIREMENT_ANIMATION_ID,
        citation: SECURE_STATIC_CITATION_URI,
        elements: &[
            "animate",
            "animateColor",
            "animateMotion",
            "animateTransform",
            "set",
            "mpath",
            "discard",
        ],
        attributes: &[
            "begin",
            "end",
            "dur",
            "min",
            "max",
            "restart",
            "repeatCount",
            "repeatDur",
            "calcMode",
            "keyTimes",
            "keySplines",
            "onbegin",
            "onend",
            "onrepeat",
        ],
        patterns: &[Pattern::Animation, Pattern::Transition],
    },
    Category {
        name: "interaction",
        id: REQUIREMENT_INTERACTION_ID,
        citation: SECURE_STATIC_CITATION_URI,
        elements: &["cursor"],
        attributes: &[
            "onactivate",
            "onauxclick",
            "onblur",
            "onclick",
            "ondblclick",
            "onfocus",
            "onfocusin",
            "onfocusout",
            "onkeydown",
            "onkeypress",
            "onkeyup",
            "onmousedown",
            "onmouseenter",
            "onmouseleave",
            "onmousemove",
            "onmouseout",
            "onmouseover",
            "onmouseup",
            "onwheel",
            "ontouchstart",
            "ontouchend",
            "ontouchmove",
            "ontouchcancel",
            "cursor",
        ],
        patterns: &[Pattern::On],
    },
];

fn processing_element(element: &Element, out: &mut Vec<Diagnostic>) {
    let element_name = element.local_name();
    let attrs = reference::local_attrs(element);
    let mut reported: Vec<&str> = Vec::new();
    for category in &CATEGORIES {
        if category.rejects_element(element_name) {
            let message = format!(
                "{} feature: element '{}' is not allowed in static processing",
                category.name, element_name
            );
            out.push(processing_diagnostic(category, message, element, None));
        }
        for &(attr_name, _) in &attrs {
            if reported.contains(&attr_name) {
                continue;
            }
            if category.rejects_attribute(attr_name) {
                reported.push(attr_name);
                let message = format!(
                    "{} feature: attribute '{}' is not allowed in static processing",
                    category.name, attr_name
                );
                out.push(processing_diagnostic(
                    category,
                    message,
                    element,
                    Some(attr_name),
                ));
            }
        }
    }
    if let Some((_, style)) = attrs.iter().find(|(name, _)| *name == "style") {
        check_css_declarations(style, element, out);
    }
    if element_name == "style" {
        let text = reference::text_content(element);
        check_css_declarations(&text, element, out);
    }
}

fn check_css_declarations(css_text: &str, element: &Element, out: &mut Vec<Diagnostic>) {
    if css_text.is_empty() {
        return;
    }
    for feature in css::declarations(css_text) {
        for category in &CATEGORIES {
            let rejected = if feature.keyframes {
                category.rejects_keyframes()
            } else {
                category.rejects_css_property(&feature.name)
            };
            if !rejected {
                continue;
            }
            let message = format!(
                "{} feature: {} is not allowed in static processing",
                category.name,
                feature.description()
            );
            out.push(processing_diagnostic(category, message, element, None));
        }
    }
}

fn processing_diagnostic(
    category: &Category,
    message: String,
    element: &Element,
    attribute: Option<&str>,
) -> Diagnostic {
    let citations = [Citation::new(category.citation)];
    let mut context: Vec<(&str, Value)> = vec![
        ("element", element.name.clone().into()),
        ("category", category.name.into()),
        ("citation", category.citation.into()),
        (
            "data",
            serde_json::json!({
                "category": category.name,
                "citation": category.citation,
            }),
        ),
    ];
    if let Some(attribute) = attribute {
        context.push(("attribute", attribute.into()));
    }
    build_diagnostic(category.id, message, &citations, context)
}

// ---------------------------------------------------------------------------
// External references
// ---------------------------------------------------------------------------

fn external_element(element: &Element, out: &mut Vec<Diagnostic>) {
    let attrs = reference::local_attrs(element);
    for finding in reference::attribute_findings(&attrs, 0, &[]) {
        out.push(external_diagnostic(&finding, Some(&element.name)));
    }
    if element.local_name() == "style" {
        let text = reference::text_content(element);
        for finding in reference::css_findings(&text, 0, &[], "style", false) {
            out.push(external_diagnostic(&finding, Some(&element.name)));
        }
    }
}

fn external_diagnostic(finding: &Finding, element: Option<&str>) -> Diagnostic {
    let citations = external_reference_citations();
    let message = format!(
        "External reference not allowed in {}: '{}' ({})",
        finding.attr,
        reference::truncate(&finding.value),
        finding.reason
    );
    let mut context: Vec<(&str, Value)> = vec![
        ("attribute", finding.attr.clone().into()),
        ("href", reference::truncate(&finding.value).into()),
        ("reference_type", finding.reference_type.into()),
        ("reason", finding.reason.clone().into()),
        ("citation", SECURE_STATIC_CITATION_URI.into()),
        (
            "data",
            serde_json::json!({
                "citation": SECURE_STATIC_CITATION_URI,
                "attribute": finding.attr,
                "reference_type": finding.reference_type,
                "reason": finding.reason,
            }),
        ),
    ];
    if let Some(element) = element {
        context.insert(0, ("element", element.into()));
    }
    build_diagnostic(
        REQUIREMENT_EXTERNAL_REFERENCE_ID,
        message,
        &citations,
        context,
    )
}

fn doctype_diagnostic(input: &str) -> Diagnostic {
    let snippet = forbidden_doctype_snippet(input);
    let reason = "XML DOCTYPE internal subsets are forbidden";
    let finding = Finding {
        attr: "doctype".to_string(),
        value: snippet,
        reference_type: "DoctypeDeclaration",
        reason: reason.to_string(),
    };
    external_diagnostic(&finding, None)
}

/// The `<!DOCTYPE ...` token up to its internal-subset `[` or closing `>`,
/// with NUL bytes stripped the way the input policy scans.
fn forbidden_doctype_snippet(input: &str) -> String {
    let filtered: Vec<u8> = input.bytes().filter(|byte| *byte != 0).collect();
    let needle = b"<!DOCTYPE";
    let Some(start) = filtered
        .windows(needle.len())
        .position(|window| window == needle)
    else {
        return "<!DOCTYPE".to_string();
    };
    let tail = &filtered[start + needle.len()..];
    let end = tail
        .iter()
        .position(|byte| *byte == b'[' || *byte == b'>')
        .map(|offset| start + needle.len() + offset)
        .unwrap_or(filtered.len());
    String::from_utf8_lossy(&filtered[start..end])
        .trim_end()
        .to_string()
}

// ---------------------------------------------------------------------------
// Diagnostics: violation-type derivation, remediation and context
// ---------------------------------------------------------------------------

/// The Ruby `ValidationIssue#detect_violation_type` outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Violation {
    Structural,
    Color,
    Font,
    Content,
    Reference,
    Namespace,
    Viewbox,
    Style,
    Unknown,
}

impl Violation {
    fn name(self) -> &'static str {
        match self {
            Violation::Structural => "structural_violation",
            Violation::Color => "color_violation",
            Violation::Font => "font_violation",
            Violation::Content => "content_violation",
            Violation::Reference => "reference_violation",
            Violation::Namespace => "namespace_violation",
            Violation::Viewbox => "viewbox_violation",
            Violation::Style => "style_violation",
            Violation::Unknown => "unknown_violation",
        }
    }

    /// The wire `kind`: the violation type, else the adapter's fallback
    /// (`validation` for errors).
    fn kind(self) -> &'static str {
        if self == Violation::Unknown {
            "validation"
        } else {
            self.name()
        }
    }

    fn remediable(self) -> bool {
        self != Violation::Structural
    }

    fn remediation_type(self) -> &'static str {
        match self {
            Violation::Color | Violation::Font => "convert",
            Violation::Content | Violation::Reference | Violation::Namespace => "remove",
            Violation::Viewbox => "add",
            Violation::Style => "promote",
            Violation::Structural | Violation::Unknown => "unknown",
        }
    }

    fn remediation_confidence(self) -> &'static str {
        match self {
            Violation::Color | Violation::Font | Violation::Style => "automatic",
            Violation::Viewbox | Violation::Namespace => "safe_structural",
            Violation::Content | Violation::Reference => "safe_removal",
            Violation::Structural | Violation::Unknown => "manual_review",
        }
    }

    fn suggested_action(self) -> &'static str {
        match self {
            Violation::Color => "Convert color to allowed equivalent using CssColor",
            Violation::Font => "Map font family to generic equivalent",
            Violation::Content => "Remove forbidden element or attribute",
            Violation::Reference => "Remove broken reference or containing element",
            Violation::Namespace => {
                "Fix namespace declarations and remove invalid elements/attributes"
            }
            Violation::Viewbox => "Add missing viewBox attribute",
            Violation::Style => "Promote style properties to attributes",
            Violation::Structural => "Manual fix required - document structure issue",
            Violation::Unknown => "Apply available remediation",
        }
    }

    fn affects_content(self) -> bool {
        matches!(self, Violation::Content | Violation::Reference)
    }
}

fn has_id_segment(requirement_id: &str) -> bool {
    // Ruby: /(^|_)id($|_)/
    requirement_id == "id"
        || requirement_id.starts_with("id_")
        || requirement_id.ends_with("_id")
        || requirement_id.contains("_id_")
}

fn detect_violation(requirement_id: &str, message: &str) -> Violation {
    let req = requirement_id.to_lowercase();
    let msg = message.to_lowercase();
    if msg.contains("root element must be")
        || msg.contains("malformed")
        || msg.contains("invalid document")
        || msg.contains("required element missing")
        || msg.contains("invalid hierarchy")
    {
        return Violation::Structural;
    }
    if req.contains("color") {
        Violation::Color
    } else if req.contains("font") {
        Violation::Font
    } else if req.contains("forbidden") || req.contains("content") {
        Violation::Content
    } else if req.contains("reference") || has_id_segment(&req) {
        Violation::Reference
    } else if req.contains("namespace") {
        Violation::Namespace
    } else if req.contains("viewbox") {
        Violation::Viewbox
    } else if req.contains("style") {
        Violation::Style
    } else if msg.contains("color") {
        Violation::Color
    } else if msg.contains("font") {
        Violation::Font
    } else if msg.contains("forbidden") {
        Violation::Content
    } else if msg.contains("reference") || msg.contains("href") {
        Violation::Reference
    } else if msg.contains("namespace") {
        Violation::Namespace
    } else if msg.contains("viewbox") {
        Violation::Viewbox
    } else if msg.contains("style") {
        Violation::Style
    } else {
        Violation::Unknown
    }
}

fn build_diagnostic(
    requirement_id: &str,
    message: String,
    citations: &[Citation],
    context: Vec<(&str, Value)>,
) -> Diagnostic {
    let violation = detect_violation(requirement_id, &message);
    let mut diagnostic =
        Diagnostic::new(Severity::Error, violation.kind(), requirement_id, message)
            .with_citations(citations)
            .with_remediation(violation.suggested_action());
    for (key, value) in context {
        diagnostic = diagnostic.with_context(key, value);
    }
    diagnostic
        .with_context("fixable", false)
        .with_context("remediable", violation.remediable())
        .with_context("remediation_type", violation.remediation_type())
        .with_context("remediation_confidence", violation.remediation_confidence())
        .with_context("affects_content", violation.affects_content())
}
