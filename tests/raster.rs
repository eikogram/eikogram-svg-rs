//! End-to-end SVG rasterization test: SVG source -> eikogram::Drawing ->
//! eikogram::raster::rasterize -> eikopixel::Surface.

use eikogram::raster::{rasterize, RasterOptions};
use eikogram::ToDrawing;
use eikogram_svg::eikogram::SvgSource;
use eikopixel::Surface;

fn pixel(surface: &Surface, x: u32, y: u32) -> [u8; 4] {
    let pixels = surface.rgba8_pixels().expect("RGBA-8 surface");
    let index = y as usize * surface.stride + x as usize * 4;
    [
        pixels[index],
        pixels[index + 1],
        pixels[index + 2],
        pixels[index + 3],
    ]
}

const SOURCE: &str = concat!(
    "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\">",
    "<rect x=\"1\" y=\"1\" width=\"4\" height=\"4\" fill=\"#ff0000\"/>",
    "<circle cx=\"7\" cy=\"7\" r=\"2\" fill=\"#0000ff\"/>",
    "<line x1=\"1\" y1=\"9\" x2=\"9\" y2=\"9\" stroke=\"#00ff00\" stroke-width=\"2\"/>",
    "</svg>"
);

#[test]
fn svg_source_rasterizes_to_known_pixels() {
    let drawing = SvgSource::new(SOURCE)
        .to_drawing()
        .expect("SVG source projects into a drawing");
    let surface = rasterize(&drawing, &RasterOptions::new(1.0)).expect("faithful raster");
    assert_eq!((surface.width, surface.height), (10, 10));
    assert_eq!(pixel(&surface, 2, 2), [255, 0, 0, 255]);
    assert_eq!(pixel(&surface, 4, 4), [255, 0, 0, 255]);
    assert_eq!(pixel(&surface, 7, 7), [0, 0, 255, 255]);
    assert_eq!(pixel(&surface, 5, 9), [0, 255, 0, 255]);
    assert_eq!(pixel(&surface, 0, 0), [0, 0, 0, 0]);
    assert_eq!(pixel(&surface, 4, 7), [0, 0, 0, 0]);
}

#[test]
fn svg_decimal_coordinates_use_the_fixed_scale() {
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\">",
        "<rect x=\"1.5\" y=\"1\" width=\"3\" height=\"1\" fill=\"#ff0000\"/>",
        "</svg>"
    );
    let drawing = SvgSource::new(source)
        .to_drawing()
        .expect("SVG source projects into a drawing");
    assert_eq!(drawing.canvas.scale, 10_000);
    let surface = rasterize(&drawing, &RasterOptions::new(1.0)).expect("faithful raster");
    // [1.5, 4.5) x [1, 2): pixel x=2 is fully covered, x=1 and x=4 are half.
    assert_eq!(pixel(&surface, 2, 1), [255, 0, 0, 255]);
    assert_eq!(pixel(&surface, 3, 1), [255, 0, 0, 255]);
    let left = pixel(&surface, 1, 1);
    assert_eq!(left[0], 255);
    assert!(left[3] > 0 && left[3] < 255, "half-covered edge: {left:?}");
    let right = pixel(&surface, 4, 1);
    assert_eq!(right[0], 255);
    assert!(
        right[3] > 0 && right[3] < 255,
        "half-covered edge: {right:?}"
    );
    assert_eq!(pixel(&surface, 0, 1), [0, 0, 0, 0]);
    assert_eq!(pixel(&surface, 5, 1), [0, 0, 0, 0]);
}

#[test]
fn svg_group_transform_translates_content() {
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\">",
        "<g transform=\"translate(1,0)\">",
        "<g transform=\"translate(2,3)\">",
        "<rect x=\"0\" y=\"0\" width=\"2\" height=\"2\" fill=\"#00ff00\"/>",
        "</g></g></svg>"
    );
    let drawing = SvgSource::new(source)
        .to_drawing()
        .expect("SVG source projects into a drawing");
    let surface = rasterize(&drawing, &RasterOptions::new(1.0)).expect("faithful raster");
    // The outer group is the preamble anchor (tx = 1); the inner group adds
    // (2, 3): the rect spans [3, 5) x [3, 5).
    assert_eq!(pixel(&surface, 3, 3), [0, 255, 0, 255]);
    assert_eq!(pixel(&surface, 4, 4), [0, 255, 0, 255]);
    assert_eq!(pixel(&surface, 0, 0), [0, 0, 0, 0]);
    assert_eq!(pixel(&surface, 2, 3), [0, 0, 0, 0]);
}

#[test]
fn svg_clip_path_clips_through_the_clip_bracket() {
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\">",
        "<defs><clipPath id=\"c\"><rect x=\"2\" y=\"2\" width=\"4\" height=\"4\"/></clipPath></defs>",
        "<rect x=\"0\" y=\"0\" width=\"10\" height=\"10\" fill=\"#ff0000\" clip-path=\"url(#c)\"/>",
        "</svg>"
    );
    let drawing = SvgSource::new(source)
        .to_drawing()
        .expect("SVG source projects into a drawing");
    let surface = rasterize(&drawing, &RasterOptions::new(1.0)).expect("faithful raster");
    assert_eq!(pixel(&surface, 3, 3), [255, 0, 0, 255]);
    assert_eq!(pixel(&surface, 1, 3), [0, 0, 0, 0]);
    assert_eq!(pixel(&surface, 6, 3), [0, 0, 0, 0]);
}

#[test]
fn svg_text_is_reported_as_a_loss() {
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\">",
        "<text x=\"1\" y=\"5\" font-size=\"4\">Hi</text>",
        "</svg>"
    );
    let drawing = SvgSource::new(source)
        .to_drawing()
        .expect("SVG source projects into a drawing");
    let report = rasterize(&drawing, &RasterOptions::new(1.0)).expect_err("text is a loss");
    assert_eq!(report.entries()[0].code, "text");
}

#[cfg(feature = "gradients")]
#[test]
fn svg_fill_opacity_rasterizes_translucently() {
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\">",
        "<rect x=\"0\" y=\"0\" width=\"10\" height=\"10\" fill=\"#ff0000\" fill-opacity=\"0.5\"/>",
        "</svg>"
    );
    let drawing = SvgSource::new(source).to_drawing().expect("projects");
    let surface = rasterize(&drawing, &RasterOptions::new(1.0)).expect("faithful raster");
    let [r, g, b, a] = pixel(&surface, 5, 5);
    assert_eq!((r, g, b), (255, 0, 0));
    assert!((a as i32 - 128).abs() <= 2, "half-opaque fill: {a}");
}

#[cfg(feature = "gradients")]
#[test]
fn svg_gradient_fill_is_reported_as_a_loss() {
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\">",
        "<defs><linearGradient id=\"g\"><stop offset=\"0\" stop-color=\"#ff0000\"/>",
        "<stop offset=\"1\" stop-color=\"#0000ff\"/></linearGradient></defs>",
        "<rect x=\"0\" y=\"0\" width=\"10\" height=\"10\" fill=\"url(#g)\"/>",
        "</svg>"
    );
    let drawing = SvgSource::new(source).to_drawing().expect("projects");
    let report = rasterize(&drawing, &RasterOptions::new(1.0)).expect_err("gradients are loud");
    assert_eq!(report.entries()[0].code, "gradient-fill");
}

#[test]
fn svg_three_digit_hex_colour_expands_by_repetition() {
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\">",
        "<rect x=\"0\" y=\"0\" width=\"10\" height=\"10\" style=\"fill:#fff;\"/>",
        "</svg>"
    );
    let drawing = SvgSource::new(source)
        .to_drawing()
        .expect("SVG source projects into a drawing");
    let surface = rasterize(&drawing, &RasterOptions::new(1.0)).expect("faithful raster");
    assert_eq!(pixel(&surface, 5, 5), [255, 255, 255, 255]);
}

#[test]
fn svg_smooth_cubic_oval_is_closed_and_potato_free() {
    // Minimal repro from t1p: implicit repeated S/s commands must reflect
    // the previous cubic control point and stay attached to the contour.
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"130\" height=\"110\">",
        "<path d=\"M50 50c0,27.42,13.09,44.95,33.84,44.95s33.59-17.54,33.59-44.46",
        "-13.09-45.2-33.84-45.2-33.59,17.54-33.59,44.71Z\" fill=\"#000000\"/>",
        "</svg>"
    );
    let drawing = SvgSource::new(source)
        .to_drawing()
        .expect("SVG source projects into a drawing");
    let surface = rasterize(&drawing, &RasterOptions::new(1.0)).expect("faithful raster");
    // The oval spans roughly x 50..117.4, y 5.3..95; its centre and four
    // quadrants are filled, and the surrounding corners stay transparent.
    assert_eq!(pixel(&surface, 84, 50), [0, 0, 0, 255]);
    assert_eq!(pixel(&surface, 84, 25), [0, 0, 0, 255]);
    assert_eq!(pixel(&surface, 84, 75), [0, 0, 0, 255]);
    assert_eq!(pixel(&surface, 65, 50), [0, 0, 0, 255]);
    assert_eq!(pixel(&surface, 103, 50), [0, 0, 0, 255]);
    assert_eq!(pixel(&surface, 10, 10), [0, 0, 0, 0]);
    assert_eq!(pixel(&surface, 84, 0), [0, 0, 0, 0]);
}

#[test]
fn svg_viewbox_scales_root_physical_dimensions() {
    // Minimal repro from t1p: 100mm at 96 dpi is ~377.95px; the 667-unit
    // viewBox must scale the teal background and white bar into it.
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100mm\" height=\"100mm\" ",
        "viewBox=\"0 0 667 667\">",
        "<rect width=\"667\" height=\"667\" fill=\"#01a9aa\"/>",
        "<path d=\"M183.55,413.03h-51.13v-164.75h51.13v164.75Z\" fill=\"#ffffff\"/>",
        "</svg>"
    );
    let drawing = SvgSource::new(source)
        .to_drawing()
        .expect("SVG source projects into a drawing");
    assert!((drawing.canvas.width - 100.0 * 96.0 / 25.4).abs() < 1e-3);
    assert!((drawing.canvas.height - 100.0 * 96.0 / 25.4).abs() < 1e-3);
    let surface = rasterize(&drawing, &RasterOptions::new(1.0)).expect("faithful raster");
    assert_eq!(surface.width, 378);
    assert_eq!(surface.height, 378);
    // Scaled white bar spans x ~75..104, y ~141..234.
    assert_eq!(pixel(&surface, 90, 187), [255, 255, 255, 255]);
    // Background covers the whole viewport, including the far corner.
    assert_eq!(pixel(&surface, 5, 5), [1, 169, 170, 255]);
    assert_eq!(pixel(&surface, 370, 370), [1, 169, 170, 255]);
}

#[test]
fn svg_viewbox_centres_with_default_preserve_aspect_ratio() {
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"200\" height=\"100\" ",
        "viewBox=\"0 0 10 10\">",
        "<rect x=\"0\" y=\"0\" width=\"10\" height=\"10\" fill=\"#ff0000\"/>",
        "</svg>"
    );
    let drawing = SvgSource::new(source)
        .to_drawing()
        .expect("SVG source projects into a drawing");
    let surface = rasterize(&drawing, &RasterOptions::new(1.0)).expect("faithful raster");
    assert_eq!((surface.width, surface.height), (200, 100));
    assert_eq!(pixel(&surface, 10, 50), [0, 0, 0, 0]);
    assert_eq!(pixel(&surface, 100, 50), [255, 0, 0, 255]);
    assert_eq!(pixel(&surface, 190, 50), [0, 0, 0, 0]);
}

#[test]
#[ignore = "performance budget gate; run explicitly with --ignored or in CI"]
fn rasterize_many_shapes_within_budget() {
    let budget_ms = std::env::var("EIKOGRAM_SVG_RASTER_BUDGET_MS")
        .ok()
        .and_then(|value| value.parse::<u128>().ok())
        .unwrap_or(10_000);
    let mut source = String::from(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"800\" height=\"800\" viewBox=\"0 0 800 800\">",
    );
    for index in 0..400 {
        let x = (index % 20) * 40;
        let y = (index / 20) * 40;
        let colour = index % 3;
        let fill = match colour {
            0 => "#ff0000",
            1 => "#00ff00",
            _ => "#0000ff",
        };
        source.push_str(&format!(
            "<rect x=\"{x}\" y=\"{y}\" width=\"30\" height=\"30\" fill=\"{fill}\"/>"
        ));
        source.push_str(&format!(
            "<circle cx=\"{}\" cy=\"{}\" r=\"12\" fill=\"{fill}\"/>",
            x + 15,
            y + 15
        ));
    }
    source.push_str("</svg>");
    let drawing = SvgSource::new(source)
        .to_drawing()
        .expect("SVG source projects into a drawing");
    let start = std::time::Instant::now();
    let surface = rasterize(&drawing, &RasterOptions::new(1.0)).expect("faithful raster");
    let elapsed_ms = start.elapsed().as_millis();
    assert_eq!((surface.width, surface.height), (800, 800));
    println!("raster 800 shapes: {elapsed_ms} ms");
    assert!(
        elapsed_ms <= budget_ms,
        "SVG rasterization took {elapsed_ms} ms, over the {budget_ms} ms budget; \
         set EIKOGRAM_SVG_RASTER_BUDGET_MS to override"
    );
}

#[test]
fn svg_evenodd_fill_rule_leaves_holes_unfilled() {
    let source = concat!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100\" height=\"100\">",
        "<path d=\"M10 10 H90 V90 H10 Z M30 30 H70 V70 H30 Z\" ",
        "style=\"fill:#000000;fill-rule:evenodd\"/>",
        "</svg>"
    );
    let drawing = SvgSource::new(source)
        .to_drawing()
        .expect("even-odd path projects");
    let surface = rasterize(&drawing, &RasterOptions::new(1.0)).expect("faithful raster");
    assert_eq!(pixel(&surface, 20, 20), [0, 0, 0, 255]);
    assert_eq!(pixel(&surface, 50, 50), [0, 0, 0, 0]);
}
