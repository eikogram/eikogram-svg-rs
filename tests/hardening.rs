//! End-to-end hostile-input and adoption tests over eikogram-svg's public
//! hardening and fidelity modules (Photocraft craft-svg adoption).

use std::collections::HashMap;

use eikogram_svg::affine::{Affine, Point};
use eikogram_svg::color::{parse_color, parse_rgba_compat, Color};
use eikogram_svg::doc_style::{self, Style};
use eikogram_svg::embedded_image::{self, ImageKind, RasterFormat, Usage, ValidatedImageResolver};
use eikogram_svg::preflight::{self, Error as PreflightError};
use eikogram_svg::simple_css::{self, MatchBudget, StyleSheet};
use eikogram_svg::svgz;
use eikogram_svg::transform_compat::{css_transform_to_svg, parse_transform};
use eikogram_svg::{sniff, Document};

const SVG_NS: &str = "http://www.w3.org/2000/svg";
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";

fn png_header(width: u32, height: u32) -> Vec<u8> {
    let mut data = b"\x89PNG\r\n\x1a\n".to_vec();
    data.extend(13u32.to_be_bytes());
    data.extend(b"IHDR");
    data.extend(width.to_be_bytes());
    data.extend(height.to_be_bytes());
    data.extend([8, 2, 0, 0, 0]);
    data.extend([0, 0, 0, 0]);
    data
}

fn data_url(mime: &str, bytes: &[u8]) -> String {
    format!(
        "data:{mime};base64,{}",
        eikogram_svg::datauri::strict_encode64(bytes)
    )
}

fn percent_url(mime: &str, bytes: &[u8]) -> String {
    let mut url = format!("data:{mime},");
    for byte in bytes {
        url.push_str(&format!("%{byte:02X}"));
    }
    url
}

#[test]
fn sniffing_separates_svg_svgz_and_other_bytes() {
    assert!(sniff::is_svg(b"<?xml version=\"1.0\"?><!-- c --><svg/>"));
    assert!(!sniff::is_svg(b"<!DOCTYPE html><html><svg/></html>"));
    assert!(!sniff::is_svg(b"<!-- mentions <svg/> -->"));
    assert!(!sniff::is_svg(b"\x89PNG\r\n\x1a\n"));
    let z = svgz::compress(b"<svg/>");
    assert!(sniff::is_svgz(&z));
    assert!(!sniff::is_svg(&z), "SVGZ is not plain SVG");
}

#[test]
fn svgz_is_one_bounded_gzip_layer_with_encoding_detection() {
    let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\"><title>caf\u{e9}</title></svg>";
    let z = svgz::compress(svg.as_bytes());
    assert_eq!(svgz::text(&z, 1 << 20).as_deref(), Ok(svg));

    // A gzip bomb never unpacks past the limit.
    let bomb = svgz::compress(&vec![b' '; 8 << 20]);
    assert!(matches!(
        svgz::text(&bomb, 1 << 20),
        Err(svgz::Error::TooLarge(_))
    ));

    // A second gzip layer is refused.
    let nested = svgz::compress(&z);
    assert!(matches!(
        svgz::text(&nested, 1 << 20),
        Err(svgz::Error::Nested(_))
    ));

    // UTF-16 with BOM and declared ISO-8859-1 decode; undeclared Latin-1 is refused.
    let utf16: Vec<u8> = [0xff, 0xfe]
        .into_iter()
        .chain(svg.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    assert_eq!(svgz::decode(&utf16).as_deref(), Ok(svg));
    let latin1 = b"<?xml version='1.0' encoding=\"ISO-8859-1\"?><svg><title>caf\xe9</title></svg>";
    assert_eq!(
        svgz::decode(latin1).as_deref(),
        Ok("<?xml version='1.0' encoding=\"ISO-8859-1\"?><svg><title>caf\u{e9}</title></svg>")
    );
    assert_eq!(svgz::decode(b"<svg>\xe9</svg>"), Err(svgz::Error::Encoding));
}

#[test]
fn preflight_refuses_hostile_documents_before_building_the_model() {
    let limits = preflight::Limits::default();
    assert!(preflight::parse_text("<svg/>", &limits).is_ok());

    // Entity expansion bomb.
    let entity = "<!DOCTYPE svg [<!ENTITY a \"xxxxxxxxxx\">]><svg id=\"&a;&a;&a;&a;&a;\"/>";
    assert!(matches!(
        preflight::parse_text(
            entity,
            &preflight::Limits {
                entity_bytes: 8,
                ..limits
            }
        ),
        Err(PreflightError::Entities)
    ));

    // Entity holding markup under the strict policy.
    let markup = "<!DOCTYPE svg [<!ENTITY a \"<g/>\">]><svg>&a;</svg>";
    assert!(matches!(
        preflight::parse_text(
            markup,
            &preflight::Limits {
                refuse_entity_markup: true,
                ..limits
            }
        ),
        Err(PreflightError::EntityMarkup)
    ));

    // Nesting depth bomb.
    let deep = format!("<svg>{}{}</svg>", "<g>".repeat(2000), "</g>".repeat(2000));
    assert_eq!(
        preflight::parse_text(
            &deep,
            &preflight::Limits {
                depth: 64,
                ..limits
            }
        ),
        Err(PreflightError::TooDeep(64))
    );

    // Attribute bomb.
    let wide = format!("<svg{} />", " a=\"1\"".repeat(5000));
    assert!(matches!(
        preflight::parse_text(
            &wide,
            &preflight::Limits {
                attributes: 32,
                ..limits
            }
        ),
        Err(PreflightError::TooWide(32))
    ));

    // Node budget.
    let many = format!("<svg>{}</svg>", "<g/>".repeat(500));
    assert!(matches!(
        preflight::parse_text(
            &many,
            &preflight::Limits {
                xml_nodes: 100,
                ..limits
            }
        ),
        Err(PreflightError::Xml(_))
    ));

    // DTD policy.
    let dtd = "<!DOCTYPE svg [<!ENTITY a \"x\">]><svg/>";
    assert!(preflight::parse_text(dtd, &limits).is_ok());
    assert!(matches!(
        preflight::parse_text(
            dtd,
            &preflight::Limits {
                allow_dtd: false,
                ..limits
            }
        ),
        Err(PreflightError::Xml(_))
    ));

    // SVGZ passes through the same boundary, and a bomb is refused there.
    let good = svgz::compress(b"<svg/>");
    assert_eq!(preflight::text(&good, &limits).as_deref(), Ok("<svg/>"));
    let bomb = svgz::compress(&vec![b' '; 4 << 20]);
    assert!(matches!(
        preflight::text(
            &bomb,
            &preflight::Limits {
                bytes: 1 << 20,
                ..limits
            }
        ),
        Err(PreflightError::Text(svgz::Error::TooLarge(_)))
    ));
}

#[test]
fn css_subset_cascades_presentation_stylesheet_and_inline_with_a_budget() {
    let xml = format!(
        r#"<svg xmlns="{SVG_NS}"><rect id="r" class="a b" fill="black" stroke-width="12pt" style="stroke-width:5px; fill:blue"/></svg>"#
    );
    let document = Document::parse(&xml).expect("document parses");
    let rect = document
        .elements()
        .find(|e| e.local_name() == "rect")
        .expect("rect");

    let mut sheet = StyleSheet::default();
    simple_css::parse(
        ".a { fill: green; stroke: red; } #r { stroke-width: 2em; } rect.b { fill: yellow; }",
        &mut sheet,
    )
    .expect("stylesheet parses");
    sheet.index();
    assert_eq!(sheet.rule_count(), 3);

    let mut budget = MatchBudget::default();
    let mut declared = HashMap::new();
    sheet.apply(
        rect.local_name(),
        rect.attribute("id"),
        rect.attribute("class").unwrap_or_default(),
        &mut declared,
        |cost| budget.charge(cost),
    );
    assert_eq!(declared.get("fill").map(String::as_str), Some("yellow"));
    assert_eq!(declared.get("stroke").map(String::as_str), Some("red"));

    let mut st = Style::default();
    let (opacity, display) = doc_style::cascade(rect, &sheet, &mut st, 200.0, 100.0, |cost| {
        budget.charge(cost)
    });
    assert_eq!((opacity, display), (1.0, true));
    // Inline style wins over both the stylesheet and the presentation attribute.
    assert_eq!(st.stroke_width, 5.0);
    assert_eq!(
        st.fill,
        Some(doc_style::PaintRef::Color([0.0, 0.0, 1.0, 1.0]))
    );

    // A budget that refuses the first charge applies nothing.
    let mut refused = HashMap::new();
    sheet.apply("rect", Some("r"), "a b", &mut refused, |_| false);
    assert!(refused.is_empty());

    // Inline declarations still follow the compatibility grammar.
    let inline: Vec<_> = simple_css::declarations("Fill: red !important; stroke: none").collect();
    assert_eq!(
        inline,
        vec![
            ("fill".to_string(), "red".to_string()),
            ("stroke".to_string(), "none".to_string())
        ]
    );
    assert_eq!(
        simple_css::quote_css_string("a\"b<c", '"'),
        "\"a\\\"b\\3c c\""
    );
}

#[test]
fn percentage_units_viewbox_and_transform_recovery_match_the_compat_contract() {
    assert_eq!(
        doc_style::length("50%", 'x', 16.0, 200.0, 100.0),
        Some(100.0)
    );
    assert_eq!(
        doc_style::length("50%", 'y', 16.0, 200.0, 100.0),
        Some(50.0)
    );
    assert_eq!(
        doc_style::length("12pt", 'x', 16.0, 200.0, 100.0),
        Some(16.0)
    );
    assert_eq!(
        doc_style::length("2em", 'x', 16.0, 200.0, 100.0),
        Some(32.0)
    );
    assert_eq!(
        doc_style::length("12FURLONG", 'x', 20.0, 200.0, 100.0),
        Some(12.0)
    );
    assert_eq!(doc_style::length_strict("12PT", 100.0), None);
    assert_eq!(doc_style::parse_opacity("150%"), Some(1.0));
    assert_eq!(
        doc_style::parse_font_size("larger", 20.0, 100.0),
        Some(24.0)
    );
    assert_eq!(
        doc_style::parse_dash_array("4 2", 100.0),
        Some(vec![4.0, 2.0])
    );
    assert_eq!(
        doc_style::symbol_percent_basis("r", 30.0, 40.0),
        Some(((30.0 * 30.0 + 40.0 * 40.0) / 2.0_f64).sqrt())
    );

    let vb = doc_style::parse_viewbox("10 20 100 50").expect("viewBox");
    assert_eq!(vb, ([10.0, 20.0], 100.0, 50.0));
    let m = doc_style::viewbox_transform_with(vb, 200.0, 200.0, "defer xMaxYMid meet");
    assert_eq!(m * Point::new(10.0, 20.0), Point::new(0.0, 50.0));
    assert_eq!(doc_style::parse_viewbox("0 0 -1 1"), None);

    // Permissive transform recovery keeps the accepted prefix.
    assert_eq!(
        parse_transform("translate(3,4) unknown(1) scale(2)").as_coeffs(),
        (Affine::translate(3.0, 4.0) * Affine::scale(2.0)).as_coeffs()
    );
    assert_eq!(
        parse_transform("matrix(1 2 3 4 5 6 7)"),
        Affine::IDENTITY,
        "too many arguments drops the operation"
    );
    assert_eq!(
        parse_transform("translate(3 4oops)"),
        Affine::translate(3.0, 4.0)
    );
    assert_eq!(
        css_transform_to_svg("translateX(5px) rotate(0.25turn)").as_deref(),
        Some("translate(5 0) rotate(90)")
    );

    assert_eq!(parse_color("#abc"), Ok(Color::new(0xaa, 0xbb, 0xcc)));
    assert!(parse_color("transparent").is_err());
    assert_eq!(parse_rgba_compat("transparent"), Some([0.0; 4]));
    assert_eq!(
        parse_rgba_compat("#00ff0080").map(|c| c[3]),
        Some(128.0 / 255.0)
    );
}

#[test]
fn validated_resolver_rejects_external_references_and_bounds_embedded_images() {
    let raster = data_url("image/png", &png_header(2, 2));
    let child =
        format!("<svg xmlns='{SVG_NS}' width='1' height='1'><rect width='1' height='1'/></svg>");
    let child_url = percent_url("image/svg+xml", child.as_bytes());
    let doc = format!(
        "<svg xmlns='{SVG_NS}' xmlns:xlink='{XLINK_NS}' width='4' height='4'>\
         <rect width='4' height='4'/>\
         <image width='2' height='2' href='{raster}'/>\
         <image width='2' height='2' href='https://example.com/never.png'/>\
         <image width='2' height='2' xlink:href='file:///never.png'/>\
         <feImage xlink:href='{child_url}'/>\
         <image href='data:application/octet-stream;base64,AA=='/>\
         </svg>"
    );
    let resolver = ValidatedImageResolver::new(embedded_image::Limits::default());
    let parsed = resolver
        .resolve_document(&doc)
        .expect("outer document valid");
    assert_eq!(parsed.root.as_ref().unwrap().local_name(), "svg");
    let usage = resolver.usage();
    assert_eq!(usage.raster_pixels, 4);
    assert_eq!(usage.embedded_svg_count, 1);
    assert_eq!(usage.embedded_svg_bytes, child.len());
    assert_eq!(usage.external_references, 2);
    assert_eq!(usage.invalid_raster_images, 0);
    assert_eq!(usage.invalid_svg_images, 0);

    // Direct href resolution surfaces the refusals explicitly.
    assert!(matches!(
        resolver.resolve_href("relative.png").unwrap_err(),
        embedded_image::Error::ExternalReference(_)
    ));
    assert_eq!(resolver.resolve_href("").unwrap(), None);

    // Pixel budget: one 4x4 image is over a 8-pixel budget.
    let tiny = ValidatedImageResolver::new(embedded_image::Limits {
        embedded_raster_pixels: 8,
        ..Default::default()
    });
    assert!(matches!(
        tiny.resolve_href(&data_url("image/png", &png_header(4, 4))),
        Err(embedded_image::Error::RasterLimit)
    ));
    assert_eq!(tiny.usage().raster_pixels, 0);

    // Embedded SVGZ is admitted, nested gzip is not.
    let gz = svgz::compress(child.as_bytes());
    assert!(matches!(
        tiny.resolve_href(&data_url("image/svg+xml", &gz)),
        Ok(Some(ImageKind::Svg { .. }))
    ));
    let nested = svgz::compress(&gz);
    assert!(matches!(
        tiny.resolve_href(&data_url("image/svg+xml", &nested)),
        Err(embedded_image::Error::InvalidSvg(_))
    ));
    assert!(matches!(
        tiny.resolve_href(&data_url("image/png", &png_header(1, 1))),
        Ok(Some(ImageKind::Raster {
            format: RasterFormat::Png,
            width: 1,
            height: 1,
            ..
        }))
    ));
}

#[test]
fn resolver_depth_and_work_budgets_are_cumulative() {
    let inner = format!("<svg xmlns='{SVG_NS}' width='1' height='1'/>");
    let outer_svg = format!(
        "<svg xmlns='{SVG_NS}' width='1' height='1'><image href='{}'/></svg>",
        data_url("image/svg+xml", inner.as_bytes())
    );
    let href = data_url("image/svg+xml", outer_svg.as_bytes());

    let depth_one = ValidatedImageResolver::new(embedded_image::Limits {
        embedded_depth: 1,
        ..Default::default()
    });
    assert!(matches!(
        depth_one.resolve_href(&href),
        Ok(Some(ImageKind::Svg { .. }))
    ));
    let usage = depth_one.usage();
    assert_eq!(usage.embedded_svg_count, 1);
    assert_eq!(usage.svg_limit_images, 1);
    assert_eq!(usage.svg_resource_limit_images, 1);

    let starved = ValidatedImageResolver::new(embedded_image::Limits {
        work: href.len() - 1,
        ..Default::default()
    });
    assert_eq!(
        starved.resolve_href(&href),
        Err(embedded_image::Error::WorkLimit)
    );
    assert_eq!(starved.usage().svg_limit_images, 1);

    // A fresh resolver's usage is the zero value.
    assert_eq!(
        ValidatedImageResolver::new(embedded_image::Limits::default()).usage(),
        Usage::default()
    );
}
