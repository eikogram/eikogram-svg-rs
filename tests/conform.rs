//! The SVG 2 secure-static conformance lens: diagnostics-v1 reports over the
//! SVG 2 CR secure-static profile (`svg_2_secure_static`).
//!
//! The inputs mirror the Ruby `eikogram-svg` profile fixtures and specs
//! (`config/profiles/svg_2_secure_static.yml`,
//! `spec/fixtures/conform/profiles/svg_2_secure_static/`).

use eikogram::diagnostics::{Citation, Diagnostic, Report, Severity};
use eikogram_svg::conform::{self, Error};

const NS: &str = r#"xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink""#;
const SPEC_URI: &str = "https://www.w3.org/TR/2026/CR-SVG2-20261006/";
const SPEC_LABEL: &str =
    "Scalable Vector Graphics (SVG) 2, Candidate Recommendation 6 October 2026";
const CITATION_URI: &str =
    "https://www.w3.org/TR/2026/CR-SVG2-20261006/conform.html#secure-static-mode";
const CITATION_LABEL: &str = "SVG 2 CR, secure static mode";
const SCRIPT_ID: &str = "svg2.secure_static.script";
const ANIMATION_ID: &str = "svg2.secure_static.animation";
const INTERACTION_ID: &str = "svg2.secure_static.interaction";
const EXTERNAL_ID: &str = "svg2.secure_static.external_reference";

fn svg(body: &str) -> String {
    format!(r#"<svg {NS} viewBox="0 0 1 1">{body}</svg>"#)
}

fn validate(xml: &str) -> Report {
    let report =
        conform::validate(xml.as_bytes(), conform::PROFILE_ID).expect("a diagnostics report");
    report.validate().expect("schema-valid diagnostics report");
    report
}

fn require_ids(report: &Report) -> Vec<&str> {
    report
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.requirement_id.as_str())
        .collect()
}

fn only_diagnostic(xml: &str) -> Diagnostic {
    let report = validate(xml);
    assert!(!report.is_valid(), "{xml}");
    assert_eq!(
        report.diagnostics().len(),
        1,
        "{xml}: {:?}",
        report.diagnostics()
    );
    report.diagnostics()[0].clone()
}

fn context_str<'a>(diagnostic: &'a Diagnostic, key: &str) -> Option<&'a str> {
    diagnostic.context.get(key).and_then(|value| value.as_str())
}

fn processing_citation() -> Citation {
    Citation::new(CITATION_URI)
}

fn external_reference_citation() -> Citation {
    Citation::new(CITATION_URI).with_label(CITATION_LABEL)
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).copied().map_or(0, u32::from);
        let third = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (first << 16) | (second << 8) | third;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn data_url(media_type: &str, payload: &[u8]) -> String {
    format!("data:{media_type};base64,{}", base64_encode(payload))
}

fn image_with_href(href: &str) -> String {
    svg(&format!(r#"<image width="1" height="1" href="{href}"/>"#))
}

// ---------------------------------------------------------------------------
// Clean document and report shape
// ---------------------------------------------------------------------------

#[test]
fn clean_svg_passes() {
    let xml = svg(
        r##"<defs><linearGradient id="g"/><rect id="r" width="1" height="1"/></defs><use href="#r"/><use xlink:href="#r"/><rect width="1" height="1" fill="url(#g)" style="stroke:url(#g)"/><style>rect { fill: red } a:hover { fill: blue }</style>"##,
    );
    let report = validate(&xml);
    assert!(report.is_valid());
    assert_eq!(report.summary().errors, 0);
    assert_eq!(report.summary().warnings, 0);
    assert_eq!(report.summary().infos, 0);
    assert!(report.diagnostics().is_empty());
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.producer.name, "eikogram-svg");
    assert_eq!(report.producer.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(report.profile.id, "svg_2_secure_static");
    assert_eq!(
        report.profile.citations,
        vec![Citation::new(SPEC_URI).with_label(SPEC_LABEL)]
    );

    let json = report.to_json();
    assert!(json.ends_with('\n'));
    let parsed = Report::from_json(&json).expect("round-trip of canonical JSON");
    assert_eq!(parsed, report);

    let alias = conform::validate_str(&xml, "svg-secure-static").expect("alias accepted");
    assert_eq!(alias.profile.id, "svg_2_secure_static");
    assert!(alias.is_valid());
}

#[test]
fn svg_namespace_root_is_accepted() {
    let report = conform::validate_str(
        r#"<foo xmlns="http://www.w3.org/2000/svg"><script>x()</script></foo>"#,
        conform::PROFILE_ID,
    )
    .expect("namespace-svg root");
    assert_eq!(require_ids(&report), vec![SCRIPT_ID]);
}

// ---------------------------------------------------------------------------
// Processing features: script
// ---------------------------------------------------------------------------

#[test]
fn script_element_is_a_script_violation() {
    let report = validate(&svg("<script>alert(1)</script>"));
    assert_eq!(require_ids(&report), vec![SCRIPT_ID]);
    assert!(!report.is_valid());
    assert_eq!(report.summary().errors, 1);
    let diagnostic = &report.diagnostics()[0];
    assert_eq!(diagnostic.severity, Severity::Error);
    assert_eq!(diagnostic.code, "validation");
    assert_eq!(diagnostic.requirement_id, SCRIPT_ID);
    assert_eq!(
        diagnostic.message,
        "script feature: element 'script' is not allowed in static processing"
    );
    assert_eq!(diagnostic.citations, vec![processing_citation()]);
    assert_eq!(
        diagnostic.remediation.as_deref(),
        Some("Apply available remediation")
    );
    assert_eq!(context_str(diagnostic, "element"), Some("script"));
    assert_eq!(context_str(diagnostic, "category"), Some("script"));
    assert_eq!(context_str(diagnostic, "citation"), Some(CITATION_URI));
    assert_eq!(
        diagnostic.context.get("fixable").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        diagnostic
            .context
            .get("remediable")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(context_str(diagnostic, "remediation_type"), Some("unknown"));
    assert_eq!(
        context_str(diagnostic, "remediation_confidence"),
        Some("manual_review")
    );
    assert_eq!(
        diagnostic
            .context
            .get("affects_content")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    let data = diagnostic
        .context
        .get("data")
        .and_then(|value| value.as_object())
        .expect("data object");
    assert_eq!(
        data.get("category").and_then(|v| v.as_str()),
        Some("script")
    );
    assert_eq!(
        data.get("citation").and_then(|v| v.as_str()),
        Some(CITATION_URI)
    );
}

#[test]
fn every_script_event_handler_attribute_is_a_script_violation() {
    for attribute in [
        "onabort", "onerror", "onload", "onresize", "onscroll", "onunload", "onzoom",
    ] {
        let xml = svg(&format!(
            r#"<rect {attribute}="x()" width="1" height="1"/>"#
        ));
        let diagnostic = only_diagnostic(&xml);
        assert_eq!(diagnostic.requirement_id, SCRIPT_ID, "{attribute}");
        assert_eq!(
            diagnostic.message,
            format!("script feature: attribute '{attribute}' is not allowed in static processing")
        );
        assert_eq!(context_str(&diagnostic, "element"), Some("rect"));
        assert_eq!(context_str(&diagnostic, "attribute"), Some(attribute));
    }
}

// ---------------------------------------------------------------------------
// Processing features: animation
// ---------------------------------------------------------------------------

#[test]
fn animation_elements_are_animation_violations() {
    for element in [
        "animate",
        "animateColor",
        "animateMotion",
        "animateTransform",
        "set",
        "mpath",
        "discard",
    ] {
        let xml = svg(&format!("<rect><{element}/></rect>"));
        let diagnostic = only_diagnostic(&xml);
        assert_eq!(diagnostic.requirement_id, ANIMATION_ID, "{element}");
        assert_eq!(
            diagnostic.message,
            format!("animation feature: element '{element}' is not allowed in static processing")
        );
        assert_eq!(context_str(&diagnostic, "element"), Some(element));
    }
}

#[test]
fn every_animation_timing_attribute_is_an_animation_violation() {
    for attribute in [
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
    ] {
        let xml = svg(&format!(r#"<rect {attribute}="1"/>"#));
        let diagnostic = only_diagnostic(&xml);
        assert_eq!(diagnostic.requirement_id, ANIMATION_ID, "{attribute}");
        assert_eq!(
            diagnostic.message,
            format!(
                "animation feature: attribute '{attribute}' is not allowed in static processing"
            )
        );
    }
}

#[test]
fn animation_element_reports_element_then_attributes_in_order() {
    let xml = svg(r#"<animate attributeName="x" begin="0s" dur="1s"/>"#);
    let report = validate(&xml);
    assert_eq!(
        require_ids(&report),
        vec![ANIMATION_ID, ANIMATION_ID, ANIMATION_ID]
    );
    let messages: Vec<&str> = report
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.message.as_str())
        .collect();
    assert_eq!(
        messages,
        vec![
            "animation feature: element 'animate' is not allowed in static processing",
            "animation feature: attribute 'begin' is not allowed in static processing",
            "animation feature: attribute 'dur' is not allowed in static processing",
        ]
    );
}

#[test]
fn animation_and_transition_attribute_patterns_are_animation_violations() {
    for attribute in [
        "animation",
        "animation-name",
        "animation-duration",
        "animation-fill-mode",
        "transition",
        "transition-duration",
        "transition-property",
    ] {
        let xml = svg(&format!(r#"<rect {attribute}="x"/>"#));
        let diagnostic = only_diagnostic(&xml);
        assert_eq!(diagnostic.requirement_id, ANIMATION_ID, "{attribute}");
        assert_eq!(
            diagnostic.message,
            format!(
                "animation feature: attribute '{attribute}' is not allowed in static processing"
            )
        );
    }
    for attribute in [
        "animation-",
        "animationx",
        "myanimation",
        "transition_",
        "transitional",
        "style",
        "fill",
    ] {
        let report = validate(&svg(&format!(r#"<rect {attribute}="x"/>"#)));
        assert!(report.is_valid(), "{attribute}: {:?}", report.diagnostics());
    }
}

#[test]
fn css_processing_features_are_reported_as_animation() {
    let cases: [(&str, &str, &str); 8] = [
        (
            r#"<rect style="animation: pulse 1s infinite"/>"#,
            "rect",
            "animation feature: CSS property 'animation' is not allowed in static processing",
        ),
        (
            r#"<rect style="fill:red;-webkit-transition: all 1s"/>"#,
            "rect",
            "animation feature: CSS property '-webkit-transition' is not allowed in static processing",
        ),
        (
            r#"<rect style="\61nimation-name: pulse"/>"#,
            "rect",
            "animation feature: CSS property 'animation-name' is not allowed in static processing",
        ),
        (
            "<style>rect { animation: pulse 1s }</style>",
            "style",
            "animation feature: CSS property 'animation' is not allowed in static processing",
        ),
        (
            "<style>@keyframes pulse { from { opacity: 0 } }</style>",
            "style",
            "animation feature: CSS rule '@keyframes' is not allowed in static processing",
        ),
        (
            "<style>@-webkit-keyframes pulse { from { opacity: 0 } }</style>",
            "style",
            "animation feature: CSS rule '@-webkit-keyframes' is not allowed in static processing",
        ),
        (
            "<style>@media print { a { transition: all 1s } }</style>",
            "style",
            "animation feature: CSS property 'transition' is not allowed in static processing",
        ),
        (
            r#"<rect style="ANIMATION: x"/>"#,
            "rect",
            "animation feature: CSS property 'ANIMATION' is not allowed in static processing",
        ),
    ];
    for (body, element, expected) in cases {
        let diagnostic = only_diagnostic(&svg(body));
        assert_eq!(diagnostic.requirement_id, ANIMATION_ID, "{body}");
        assert_eq!(diagnostic.message, expected, "{body}");
        assert_eq!(diagnostic.citations, vec![processing_citation()], "{body}");
        assert_eq!(context_str(&diagnostic, "element"), Some(element), "{body}");
        assert_eq!(context_str(&diagnostic, "category"), Some("animation"));
    }
    for body in [
        r#"<style>rect { fill: red } a:hover { fill: blue }</style><rect style="fill: red"/>"#,
        r#"<style>.animation { fill: red }</style><rect style="font-family: animation"/>"#,
    ] {
        let report = validate(&svg(body));
        assert!(report.is_valid(), "{body}: {:?}", report.diagnostics());
    }
}

// ---------------------------------------------------------------------------
// Processing features: interaction
// ---------------------------------------------------------------------------

#[test]
fn cursor_element_and_attribute_are_interaction_violations() {
    let element = only_diagnostic(&svg(r#"<cursor id="c"/>"#));
    assert_eq!(element.requirement_id, INTERACTION_ID);
    assert_eq!(
        element.message,
        "interaction feature: element 'cursor' is not allowed in static processing"
    );
    assert_eq!(context_str(&element, "element"), Some("cursor"));

    let attribute = only_diagnostic(&svg(r#"<rect cursor="pointer"/>"#));
    assert_eq!(attribute.requirement_id, INTERACTION_ID);
    assert_eq!(
        attribute.message,
        "interaction feature: attribute 'cursor' is not allowed in static processing"
    );
    assert_eq!(context_str(&attribute, "attribute"), Some("cursor"));
}

#[test]
fn every_interaction_event_attribute_is_an_interaction_violation() {
    for attribute in [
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
    ] {
        let xml = svg(&format!(r#"<rect {attribute}="x()"/>"#));
        let diagnostic = only_diagnostic(&xml);
        assert_eq!(diagnostic.requirement_id, INTERACTION_ID, "{attribute}");
        assert_eq!(
            diagnostic.message,
            format!(
                "interaction feature: attribute '{attribute}' is not allowed in static processing"
            )
        );
    }
}

#[test]
fn generic_on_handlers_are_interaction_violations() {
    for attribute in [
        "onpointerdown",
        "ondragstart",
        "onpointermove",
        "oncompositionstart",
    ] {
        let xml = svg(&format!(r#"<rect {attribute}="x()"/>"#));
        let diagnostic = only_diagnostic(&xml);
        assert_eq!(diagnostic.requirement_id, INTERACTION_ID, "{attribute}");
        assert_eq!(
            diagnostic.message,
            format!(
                "interaction feature: attribute '{attribute}' is not allowed in static processing"
            )
        );
    }
    // The Ruby violation-type heuristic sees "style" in `onstyle`'s message.
    let onstyle = only_diagnostic(&svg(r#"<rect onstyle="x()"/>"#));
    assert_eq!(onstyle.requirement_id, INTERACTION_ID);
    assert_eq!(onstyle.code, "style_violation");
    assert_eq!(
        onstyle.remediation.as_deref(),
        Some("Promote style properties to attributes")
    );
    // `on` alone and a non-`on` name are accepted.
    assert!(validate(&svg(r#"<rect on="x"/>"#)).is_valid());
}

#[test]
fn handlers_use_the_first_category_that_lists_them() {
    let xml = svg(
        r#"<rect onload="x()" onerror="x()" onclick="y()" onpointerdown="z()" ondragstart="w()" onbegin="a()" onend="b()" onrepeat="c()" onfocus="f()"/>"#,
    );
    let report = validate(&xml);
    assert_eq!(
        require_ids(&report),
        vec![
            SCRIPT_ID,
            SCRIPT_ID,
            ANIMATION_ID,
            ANIMATION_ID,
            ANIMATION_ID,
            INTERACTION_ID,
            INTERACTION_ID,
            INTERACTION_ID,
            INTERACTION_ID,
        ]
    );
    let messages: Vec<&str> = report
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.message.as_str())
        .collect();
    assert_eq!(
        messages,
        vec![
            "script feature: attribute 'onload' is not allowed in static processing",
            "script feature: attribute 'onerror' is not allowed in static processing",
            "animation feature: attribute 'onbegin' is not allowed in static processing",
            "animation feature: attribute 'onend' is not allowed in static processing",
            "animation feature: attribute 'onrepeat' is not allowed in static processing",
            "interaction feature: attribute 'onclick' is not allowed in static processing",
            "interaction feature: attribute 'onpointerdown' is not allowed in static processing",
            "interaction feature: attribute 'ondragstart' is not allowed in static processing",
            "interaction feature: attribute 'onfocus' is not allowed in static processing",
        ]
    );
}

#[test]
fn prefixed_names_use_their_local_part() {
    let element = only_diagnostic(&svg(
        r#"<s:script xmlns:s="http://www.w3.org/2000/svg">x()</s:script>"#,
    ));
    assert_eq!(element.requirement_id, SCRIPT_ID);
    assert_eq!(
        element.message,
        "script feature: element 'script' is not allowed in static processing"
    );

    let attribute = only_diagnostic(&svg(r#"<rect xmlns:foo="urn:x" foo:onload="x()"/>"#));
    assert_eq!(attribute.requirement_id, SCRIPT_ID);
    assert_eq!(
        attribute.message,
        "script feature: attribute 'onload' is not allowed in static processing"
    );
}

// ---------------------------------------------------------------------------
// External references
// ---------------------------------------------------------------------------

struct ReferenceCase {
    body: &'static str,
    attr: &'static str,
    value: &'static str,
    reference_type: &'static str,
    reason: &'static str,
    element: Option<&'static str>,
}

#[test]
fn external_references_are_rejected() {
    let cases = [
        ReferenceCase {
            body: r#"<image href="http://example.com/a.png"/>"#,
            attr: "href",
            value: "http://example.com/a.png",
            reference_type: "ExternalUrlReference",
            reason: "network resource is not allowed",
            element: Some("image"),
        },
        ReferenceCase {
            body: r#"<image href="https://example.com/a.png"/>"#,
            attr: "href",
            value: "https://example.com/a.png",
            reference_type: "ExternalUrlReference",
            reason: "network resource is not allowed",
            element: Some("image"),
        },
        ReferenceCase {
            body: r#"<image xlink:href="https://e.test/a.png"/>"#,
            attr: "href",
            value: "https://e.test/a.png",
            reference_type: "ExternalUrlReference",
            reason: "network resource is not allowed",
            element: Some("image"),
        },
        ReferenceCase {
            body: r#"<a href="https://e.test/">x</a>"#,
            attr: "href",
            value: "https://e.test/",
            reference_type: "ExternalUrlReference",
            reason: "network resource is not allowed",
            element: Some("a"),
        },
        ReferenceCase {
            body: r#"<image href="//example.com/a.png"/>"#,
            attr: "href",
            value: "//example.com/a.png",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("image"),
        },
        ReferenceCase {
            body: r#"<image href="images/a.png"/>"#,
            attr: "href",
            value: "images/a.png",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("image"),
        },
        ReferenceCase {
            body: r#"<use href="file:///etc/passwd#id"/>"#,
            attr: "href",
            value: "file:///etc/passwd#id",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("use"),
        },
        ReferenceCase {
            body: r#"<use href="other.svg#id"/>"#,
            attr: "href",
            value: "other.svg#id",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("use"),
        },
        ReferenceCase {
            body: r#"<image href="urn:example:a"/>"#,
            attr: "href",
            value: "urn:example:a",
            reference_type: "UrnReference",
            reason: "URN requires an external resource",
            element: Some("image"),
        },
        ReferenceCase {
            body: r#"<a href="javascript:x()">x</a>"#,
            attr: "href",
            value: "javascript:x()",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("a"),
        },
        ReferenceCase {
            body: r#"<rect fill="url(other.svg#g)"/>"#,
            attr: "fill url()",
            value: "other.svg#g",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("rect"),
        },
        ReferenceCase {
            body: r#"<rect style="fill:url(&quot;x.svg#g&quot;)"/>"#,
            attr: "style url()",
            value: "x.svg#g",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("rect"),
        },
        ReferenceCase {
            body: r#"<style>@import "a.css";</style>"#,
            attr: "style @import",
            value: "a.css",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("style"),
        },
        ReferenceCase {
            body: r#"<style>@import url(a.css);</style>"#,
            attr: "style @import",
            value: "a.css",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("style"),
        },
        ReferenceCase {
            body: r#"<style>a{fill:url(a.svg#x)}</style>"#,
            attr: "style url()",
            value: "a.svg#x",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("style"),
        },
        ReferenceCase {
            body: r#"<rect style="fill:u\72l(https://e.test/x.png)"/>"#,
            attr: "style url()",
            value: "https://e.test/x.png",
            reference_type: "ExternalUrlReference",
            reason: "network resource is not allowed",
            element: Some("rect"),
        },
        ReferenceCase {
            body: r#"<rect style="fill:\55RL(https://e.test/x.png)"/>"#,
            attr: "style url()",
            value: "https://e.test/x.png",
            reference_type: "ExternalUrlReference",
            reason: "network resource is not allowed",
            element: Some("rect"),
        },
        ReferenceCase {
            body: r#"<rect fill="u\72l(https://e.test/x.png)"/>"#,
            attr: "fill url()",
            value: "https://e.test/x.png",
            reference_type: "ExternalUrlReference",
            reason: "network resource is not allowed",
            element: Some("rect"),
        },
        ReferenceCase {
            body: r#"<rect style="fill:u\72l('https://e.test/x.png')"/>"#,
            attr: "style url()",
            value: "https://e.test/x.png",
            reference_type: "ExternalUrlReference",
            reason: "network resource is not allowed",
            element: Some("rect"),
        },
        ReferenceCase {
            body: r#"<rect style="fill:url(\68ttps://e.test/x.png)"/>"#,
            attr: "style url()",
            value: "https://e.test/x.png",
            reference_type: "ExternalUrlReference",
            reason: "network resource is not allowed",
            element: Some("rect"),
        },
        ReferenceCase {
            body: r#"<style>@\69mport "a.css";</style>"#,
            attr: "style @import",
            value: "a.css",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("style"),
        },
        ReferenceCase {
            body: r#"<style>@imp\6frt url(a.css);</style>"#,
            attr: "style @import",
            value: "a.css",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("style"),
        },
        ReferenceCase {
            body: r#"<style>@\69mport u\72l(a.css);</style>"#,
            attr: "style @import",
            value: "a.css",
            reference_type: "RelativePathReference",
            reason: "reference requires another document or local file",
            element: Some("style"),
        },
    ];
    for case in cases {
        let diagnostic = only_diagnostic(&svg(case.body));
        assert_eq!(diagnostic.requirement_id, EXTERNAL_ID, "{}", case.body);
        assert_eq!(diagnostic.code, "reference_violation", "{}", case.body);
        assert_eq!(diagnostic.severity, Severity::Error, "{}", case.body);
        assert_eq!(
            diagnostic.message,
            format!(
                "External reference not allowed in {}: '{}' ({})",
                case.attr, case.value, case.reason
            ),
            "{}",
            case.body
        );
        assert_eq!(
            diagnostic.citations,
            vec![external_reference_citation()],
            "{}",
            case.body
        );
        assert_eq!(
            diagnostic.remediation.as_deref(),
            Some("Remove broken reference or containing element"),
            "{}",
            case.body
        );
        assert_eq!(
            context_str(&diagnostic, "element"),
            case.element,
            "{}",
            case.body
        );
        assert_eq!(
            context_str(&diagnostic, "attribute"),
            Some(case.attr),
            "{}",
            case.body
        );
        assert_eq!(
            context_str(&diagnostic, "href"),
            Some(case.value),
            "{}",
            case.body
        );
        assert_eq!(
            context_str(&diagnostic, "reference_type"),
            Some(case.reference_type),
            "{}",
            case.body
        );
        assert_eq!(
            context_str(&diagnostic, "reason"),
            Some(case.reason),
            "{}",
            case.body
        );
        assert_eq!(
            context_str(&diagnostic, "citation"),
            Some(CITATION_URI),
            "{}",
            case.body
        );
        assert_eq!(
            diagnostic
                .context
                .get("affects_content")
                .and_then(|v| v.as_bool()),
            Some(true),
            "{}",
            case.body
        );
        assert_eq!(
            context_str(&diagnostic, "remediation_type"),
            Some("remove"),
            "{}",
            case.body
        );
        assert_eq!(
            context_str(&diagnostic, "remediation_confidence"),
            Some("safe_removal"),
            "{}",
            case.body
        );
        let data = diagnostic
            .context
            .get("data")
            .and_then(|value| value.as_object())
            .expect("data object");
        assert_eq!(
            data.get("citation").and_then(|v| v.as_str()),
            Some(CITATION_URI)
        );
        assert_eq!(
            data.get("attribute").and_then(|v| v.as_str()),
            Some(case.attr)
        );
        assert_eq!(
            data.get("reference_type").and_then(|v| v.as_str()),
            Some(case.reference_type)
        );
        assert_eq!(
            data.get("reason").and_then(|v| v.as_str()),
            Some(case.reason)
        );
    }
}

#[test]
fn same_document_and_embedded_text_references_are_allowed() {
    for body in [
        r##"<use href="#a"/>"##,
        r##"<use xlink:href="#a"/>"##,
        r#"<rect fill="url(#g)"/>"#,
        r#"<rect style="stroke:url(#g)"/>"#,
        r#"<rect style="fill:u\72l(#g)"/>"#,
        r#"<style>/* url(a.svg) */ a{fill:red}</style>"#,
        r#"<style>a{content:"url(a.svg)"}</style>"#,
        r#"<image href=""/>"#,
    ] {
        let report = validate(&svg(body));
        assert!(report.is_valid(), "{body}: {:?}", report.diagnostics());
    }
}

#[test]
fn external_references_in_xml_stylesheet_pis_are_rejected() {
    let xml = format!(r#"<?xml-stylesheet type="text/css" href="other.css"?><svg {NS}/>"#);
    let diagnostic = only_diagnostic(&xml);
    assert_eq!(diagnostic.requirement_id, EXTERNAL_ID);
    assert_eq!(diagnostic.code, "reference_violation");
    assert_eq!(
        diagnostic.message,
        "External reference not allowed in href: 'other.css' (reference requires another document or local file)"
    );
    assert_eq!(diagnostic.citations, vec![external_reference_citation()]);
    assert_eq!(context_str(&diagnostic, "element"), None);
    assert_eq!(context_str(&diagnostic, "attribute"), Some("href"));
    assert_eq!(context_str(&diagnostic, "href"), Some("other.css"));

    let single = format!(r#"<?xml-stylesheet href='a.css'?><svg {NS}/>"#);
    assert_eq!(
        only_diagnostic(&single).message,
        "External reference not allowed in href: 'a.css' (reference requires another document or local file)"
    );

    let fragment = format!(r##"<?xml-stylesheet href="#style"?><svg {NS}/>"##);
    assert!(validate(&fragment).is_valid());
}

#[test]
fn long_reference_values_are_truncated_in_messages_and_context() {
    let long = format!("https://e.test/{}", "a".repeat(80));
    let xml = svg(&format!(r#"<image href="{long}"/>"#));
    let diagnostic = only_diagnostic(&xml);
    let truncated = format!("{}...", &long[..57]);
    assert_eq!(
        diagnostic.message,
        format!(
            "External reference not allowed in href: '{truncated}' (network resource is not allowed)"
        )
    );
    assert_eq!(context_str(&diagnostic, "href"), Some(truncated.as_str()));
}

// ---------------------------------------------------------------------------
// Data URLs
// ---------------------------------------------------------------------------

const PNG_BASE64: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC";
const PNG_PERCENT: &str = "data:image/png,%89%50%4E%47%0D%0A%1A%0A%00%00%00%0D%49%48%44%52%00%00%00%01%00%00%00%01%08%02%00%00%00%90%77%53%DE%00%00%00%0C%49%44%41%54%78%9C%63%F8%CF%C0%00%00%03%01%01%00%C9%FE%92%EF%00%00%00%00%49%45%4E%44%AE%42%60%82";
const JPEG_BASE64: &str = "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2Q==";
const JPEG_PERCENT: &str =
    "data:image/jpeg,%FF%D8%FF%E0%00%10%4A%46%49%46%00%01%01%00%00%01%00%01%00%00%FF%D9";
const SVG_BASE64: &str = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxIDEiPjxyZWN0IHdpZHRoPSIxIiBoZWlnaHQ9IjEiLz48L3N2Zz4=";
const SVG_PERCENT: &str = "data:image/svg+xml;charset=utf-8,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 1 1%22%3E%3Crect width=%221%22 height=%221%22/%3E%3C/svg%3E";

#[test]
fn self_contained_image_data_urls_are_allowed() {
    for data in [
        PNG_BASE64,
        PNG_PERCENT,
        JPEG_BASE64,
        JPEG_PERCENT,
        SVG_BASE64,
        SVG_PERCENT,
    ] {
        let report = validate(&image_with_href(data));
        assert!(report.is_valid(), "{data}: {:?}", report.diagnostics());
    }
}

#[test]
fn invalid_data_urls_are_rejected() {
    let cases: [(&str, &str); 9] = [
        (
            "data:image/png;base64,bm90IGEgcG5n",
            "invalid image/png payload: not a PNG file",
        ),
        (
            "data:image/png;base64,",
            "invalid image/png payload: empty payload",
        ),
        (
            "data:image/png;base64,%%%not-base64",
            "malformed base64 payload",
        ),
        ("data:image/png;base64,%GZ", "malformed base64 payload"),
        ("data:image/png,%GZ", "malformed percent-encoding"),
        (
            "data:text/html;base64,PHA+eDwvcD4=",
            "unsupported data URL media type 'text/html'",
        ),
        (
            "DATA:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC",
            "unsupported data URL media type 'text/plain'",
        ),
        (
            "data:image/png;base64,iVBORw0KGgo=",
            "invalid image/png payload: PNG is missing IEND",
        ),
        (
            "data:image/jpeg;base64,bm90IGEganBlZw==",
            "invalid image/jpeg payload: not a JPEG file",
        ),
    ];
    for (data, expected_reason) in cases {
        let diagnostic = only_diagnostic(&image_with_href(data));
        assert_eq!(diagnostic.requirement_id, EXTERNAL_ID, "{data}");
        assert_eq!(
            context_str(&diagnostic, "reference_type"),
            Some("DataUriReference"),
            "{data}"
        );
        assert_eq!(
            context_str(&diagnostic, "reason"),
            Some(expected_reason),
            "{data}"
        );
        assert!(
            diagnostic
                .message
                .ends_with(&format!("({expected_reason})")),
            "{data}: {}",
            diagnostic.message
        );
    }
}

#[test]
fn nested_svg_data_url_content_is_checked() {
    let case = |inner: &str| {
        only_diagnostic(&image_with_href(&data_url(
            "image/svg+xml",
            inner.as_bytes(),
        )))
    };
    assert_eq!(
        context_str(&case("<svg><g></svg>"), "reason"),
        Some("SVG data URL is not well-formed XML")
    );
    assert_eq!(
        context_str(&case("<html/>"), "reason"),
        Some("SVG data URL is not well-formed XML")
    );
    assert_eq!(
        context_str(
            &case(r#"<foo xmlns="http://www.w3.org/2000/svg"/>"#),
            "reason"
        ),
        Some("SVG data URL does not contain an svg document")
    );
    assert_eq!(
        context_str(
            &case(r#"<!DOCTYPE svg SYSTEM "http://e.test/x.dtd"><svg/>"#),
            "reason"
        ),
        Some("SVG data URL declares external entities")
    );
    assert_eq!(
        context_str(
            &case(
                r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="http://e.test/a"/></svg>"#
            ),
            "reason"
        ),
        Some("nested href 'http://e.test/a': network resource is not allowed")
    );
    assert_eq!(
        context_str(
            &case(
                r#"<svg xmlns="http://www.w3.org/2000/svg"><rect fill="url(other.svg#g)"/></svg>"#
            ),
            "reason"
        ),
        Some("nested fill url() 'other.svg#g': reference requires another document or local file")
    );
    // The secure-static processing rules do not descend into embedded SVG;
    // this requirement checks references only.
    assert!(validate(&image_with_href(&data_url(
        "image/svg+xml",
        b"<svg><script>alert(1)</script></svg>"
    )))
    .is_valid());
}

#[test]
fn nested_svg_data_url_depth_is_limited() {
    let plain = r#"<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>"#;
    let nested = |wraps: usize| {
        let mut current = plain.to_string();
        for _ in 0..wraps {
            current = format!(
                r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="{}"/></svg>"#,
                data_url("image/svg+xml", current.as_bytes())
            );
        }
        image_with_href(&data_url("image/svg+xml", current.as_bytes()))
    };
    // Three data-URL levels (the outer URL plus two nested) pass; four fail.
    assert!(validate(&nested(2)).is_valid());
    let diagnostic = only_diagnostic(&nested(3));
    assert_eq!(diagnostic.requirement_id, EXTERNAL_ID);
    assert_eq!(
        context_str(&diagnostic, "reference_type"),
        Some("DataUriReference")
    );
    assert!(
        context_str(&diagnostic, "reason")
            .is_some_and(|reason| reason.contains("SVG data URL nesting exceeds 3")),
        "{:?}",
        diagnostic.context
    );
}

// ---------------------------------------------------------------------------
// Document gates: DOCTYPE, malformed input, unknown profile
// ---------------------------------------------------------------------------

#[test]
fn doctype_internal_subsets_are_reported_as_external_reference() {
    let xml = format!(r#"<!DOCTYPE svg [<!ENTITY a "b">]><svg {NS}/>"#);
    let report = validate(&xml);
    assert!(!report.is_valid());
    assert_eq!(require_ids(&report), vec![EXTERNAL_ID]);
    let diagnostic = &report.diagnostics()[0];
    assert_eq!(diagnostic.code, "reference_violation");
    assert_eq!(
        diagnostic.message,
        "External reference not allowed in doctype: '<!DOCTYPE svg' (XML DOCTYPE internal subsets are forbidden)"
    );
    assert_eq!(diagnostic.citations, vec![external_reference_citation()]);
    assert_eq!(
        context_str(diagnostic, "reason"),
        Some("XML DOCTYPE internal subsets are forbidden")
    );
    assert_eq!(context_str(diagnostic, "href"), Some("<!DOCTYPE svg"));
    assert_eq!(context_str(diagnostic, "attribute"), Some("doctype"));
    assert_eq!(
        context_str(diagnostic, "reference_type"),
        Some("DoctypeDeclaration")
    );
    assert_eq!(context_str(diagnostic, "element"), None);

    let empty = format!(r#"<!DOCTYPE svg[]><svg {NS}/>"#);
    assert_eq!(only_diagnostic(&empty).requirement_id, EXTERNAL_ID);

    // A subset-less external DTD identifier declares no entities and passes.
    let external = format!(
        r#"<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd"><svg {NS}/>"#
    );
    assert!(validate(&external).is_valid());

    // The same text inside a comment is not markup.
    let commented = format!(r#"<!-- <!DOCTYPE svg [<!ENTITY a "b">]> --><svg {NS}/>"#);
    assert!(validate(&commented).is_valid());
}

#[test]
fn malformed_and_non_svg_input_is_a_decode_error() {
    let cases: [(&[u8], &str); 6] = [
        (b"<svg><g></svg>", "invalid XML"),
        (b"", "no root element"),
        (b"not xml at all", "invalid XML"),
        (b"<svg>\xFF</svg>", "UTF-8"),
        (b"<svg>\0</svg>", "NUL byte"),
        (b"<html><script/></html>", "Root element must be 'svg'"),
    ];
    for (input, expected) in cases {
        let error = conform::validate(input, conform::PROFILE_ID)
            .expect_err("decode error for invalid input");
        match &error {
            Error::Decode(detail) => assert!(
                detail.contains(expected),
                "{detail:?} does not contain {expected:?}"
            ),
            other => panic!("expected Decode, got {other:?}"),
        }
    }
}

#[test]
fn unknown_profile_is_rejected() {
    let error = conform::validate(b"<svg/>", "svg_1_1_full_static")
        .expect_err("unknown profile must be rejected");
    assert_eq!(
        error,
        Error::UnknownProfile {
            name: "svg_1_1_full_static".to_string()
        }
    );
    assert!(error
        .to_string()
        .contains("unknown profile `svg_1_1_full_static`"));

    // Profile resolution happens before decoding.
    let error = conform::validate(b"garbage", "nope").expect_err("unknown profile");
    assert_eq!(
        error,
        Error::UnknownProfile {
            name: "nope".to_string()
        }
    );
    assert_eq!(
        conform::known_profiles(),
        vec!["svg_2_secure_static", "svg-secure-static"]
    );
}

// ---------------------------------------------------------------------------
// Determinism, order and malformed-input robustness
// ---------------------------------------------------------------------------

#[test]
fn diagnostics_are_deterministic_and_in_document_order() {
    let xml = format!(
        r##"<?xml-stylesheet href="pre.css"?><svg {NS} viewBox="0 0 1 1"><script>alert(1)</script><rect onload="x()" onclick="y()" style="animation: pulse 1s"/><animate begin="0s" dur="1s"/><image href="http://e.test/a.png"/><use href="#ok"/><rect fill="url(other.svg#g)"/><rect style="fill:u\72l(https://e.test/x.png)"/></svg>"##
    );
    let first = validate(&xml);
    let second = validate(&xml);
    assert_eq!(first, second);
    assert_eq!(first.to_json(), second.to_json());
    assert_eq!(
        Report::from_json(&first.to_json()).expect("canonical JSON round-trip"),
        first
    );
    let observed: Vec<(&str, &str)> = first
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.requirement_id.as_str(), diagnostic.code.as_str()))
        .collect();
    assert_eq!(
        observed,
        vec![
            (SCRIPT_ID, "validation"),
            (SCRIPT_ID, "validation"),
            (INTERACTION_ID, "validation"),
            (ANIMATION_ID, "validation"),
            (ANIMATION_ID, "validation"),
            (ANIMATION_ID, "validation"),
            (ANIMATION_ID, "validation"),
            (EXTERNAL_ID, "reference_violation"),
            (EXTERNAL_ID, "reference_violation"),
            (EXTERNAL_ID, "reference_violation"),
            (EXTERNAL_ID, "reference_violation"),
        ]
    );
    assert_eq!(first.summary().errors, 11);
}

#[test]
fn malformed_inputs_never_panic() {
    let inputs = [
        "<svg",
        "<svg>",
        "<svg><style>/*",
        "<svg><style>@import",
        r#"<svg><rect style="fill:url("/>"#,
        r#"<svg><image href="data:image/svg+xml;base64,AAAA"/></svg>"#,
        r#"<svg><image href="data:"/></svg>"#,
        r#"<svg><image href="data:,"/></svg>"#,
        r#"<svg><image href="data:image/svg+xml;base64,%%%%"/></svg>"#,
        r#"<svg><image href="data:image/png,%FF"/></svg>"#,
        r#"<svg><style>@keyframes</style><rect style="animation:;transition-"/>"#,
    ];
    for input in inputs {
        if let Ok(report) = conform::validate(input.as_bytes(), conform::PROFILE_ID) {
            report.validate().expect("schema-valid report");
        }
    }
}
