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

#[test]
fn tspan_children_flatten_to_positioned_inheriting_text_runs() {
    use eikogram::{DrawBody, Item, TextAnchor};
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100\" height=\"100\">",
        "<text transform=\"translate(-.19 11.29)\" style=\"font-size:14px;\">",
        "<tspan x=\"0\" y=\"0\" style=\"font-family: Georgia, Georgia;\">(</tspan>",
        "<tspan x=\"5.25\" y=\"0\" style=\"font-family: Georgia-Italic, Georgia; ",
        "font-style: italic;\">i</tspan></text></svg>"
    );
    let drawing = SvgSource::new(source)
        .to_drawing()
        .expect("tspan text projects");
    let runs: Vec<_> = drawing
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Draw(draw) => match &draw.body {
                DrawBody::Text(run) => Some(run),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].content, "(");
    assert_eq!(runs[1].content, "i");
    assert_eq!(runs[0].face.as_deref(), Some("Georgia, Georgia"));
    assert_eq!(runs[1].face.as_deref(), Some("Georgia-Italic, Georgia"));
    assert!(!runs[0].italic);
    assert!(runs[1].italic);
    assert_eq!(runs[0].anchor, TextAnchor::Start);
    let scale = drawing.canvas.scale as f64;
    assert_eq!(runs[0].x, 0.0);
    assert!((runs[1].x / scale - 5.25).abs() < 1e-9);
    assert!((runs[0].font_height / scale - 14.0).abs() < 1e-9);
}
