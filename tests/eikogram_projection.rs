//! The eikogram projection contract on the SVG format model: the
//! `ToDrawing` / `FromDrawing` trait impls and their `LossReport` errors.

use eikogram::{FromDrawing, ToDrawing};
use eikogram_svg::eikogram::{drawing_to_svg, SvgSource};
use eikogram_svg::{Document, Profile};

const SOURCE: &str = concat!(
    "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\">",
    "<rect x=\"1\" y=\"1\" width=\"4\" height=\"4\" fill=\"#ff0000\"/>",
    "</svg>"
);

#[test]
fn projections_round_trip_through_the_traits() {
    let drawing = SvgSource::new(SOURCE)
        .to_drawing()
        .expect("SVG source projects into a drawing");
    let document = Document::from_drawing(&drawing).expect("drawing projects into the SVG model");
    let svg = eikogram_svg::serialize(&document, Profile::EmfsvgSvgBuilder);
    assert!(svg.contains("<rect"), "{svg}");
    assert_eq!(drawing_to_svg(&drawing), svg);
}

#[test]
fn projection_errors_are_loss_reports() {
    let loss = SvgSource::new("<svg><unclosed")
        .to_drawing()
        .expect_err("malformed SVG does not project");
    assert!(!loss.is_faithful());
    assert_eq!(loss.entries().len(), 1);
    assert_eq!(loss.entries()[0].code, "svg-ingest");
}

#[test]
fn inline_style_text_properties_reach_the_drawing() {
    use eikogram::{DrawBody, Item, TextAnchor};
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100\" height=\"100\">",
        "<text x=\"50\" y=\"20\" style=\"font-family:Arial;font-size:20;font-weight:bold;",
        "font-style:italic;text-anchor:middle;fill:#fff;\">Hi</text></svg>"
    );
    let drawing = SvgSource::new(source)
        .to_drawing()
        .expect("styled text projects");
    let text = drawing
        .items
        .iter()
        .find_map(|item| match item {
            Item::Draw(draw) => match &draw.body {
                DrawBody::Text(run) => Some(run),
                _ => None,
            },
            _ => None,
        })
        .expect("text run");
    assert_eq!(text.face.as_deref(), Some("Arial"));
    assert_eq!(text.anchor, TextAnchor::Middle);
    assert_eq!(text.weight, 700);
    assert!(text.italic);
    assert_eq!(text.content, "Hi");
    assert_eq!(text.color, eikogram::Color::new(255, 255, 255));
}
