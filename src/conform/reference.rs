//! External-reference rules of the SVG 2 secure-static profile.
//!
//! Port of `lib/eikogram/svg/conform/requirements/external_references_requirement.rb`
//! and its support code (`reference_classifier.rb`, `base_reference.rb`,
//! `css_references.rb`): same-document fragments and self-contained image
//! data URLs pass; references to another document, a local file, the
//! network or a URN are rejected, as are data URLs whose media type is not
//! `image/png`, `image/jpeg` or `image/svg+xml`, whose payload is malformed
//! or structurally invalid, or whose nested SVG content references anything
//! external (up to a nesting depth of 3).

use crate::conform::css;
use crate::conform::MAX_DATA_URI_DEPTH;
use crate::decode;
use crate::dom::{Element, Node};

const ALLOWED_DATA_TYPES: [&str; 3] = ["image/png", "image/jpeg", "image/svg+xml"];

const URL_ATTRIBUTES: [&str; 9] = [
    "fill",
    "stroke",
    "filter",
    "clip-path",
    "mask",
    "marker-start",
    "marker-mid",
    "marker-end",
    "cursor",
];

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1A\n";

/// One rejected (or nested) reference finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    /// The attribute label Ruby reports (`href`, `style url()`, `fill url()`,
    /// `xml-stylesheet` uses `href`).
    pub(crate) attr: String,
    pub(crate) value: String,
    pub(crate) reference_type: &'static str,
    pub(crate) reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReferenceKind {
    InternalFragment,
    DataUri,
    Urn,
    ExternalUrl,
    RelativePath,
}

impl ReferenceKind {
    fn type_name(self) -> &'static str {
        match self {
            ReferenceKind::InternalFragment => "InternalFragmentReference",
            ReferenceKind::DataUri => "DataUriReference",
            ReferenceKind::Urn => "UrnReference",
            ReferenceKind::ExternalUrl => "ExternalUrlReference",
            ReferenceKind::RelativePath => "RelativePathReference",
        }
    }

    /// Mirrors `ReferenceClassifier.determine_type` (prefix checks on the
    /// whole value; the Ruby `^` line anchor quirk is not reproduced).
    fn classify(value: &str) -> Option<Self> {
        if value.is_empty() {
            return None;
        }
        if value.starts_with('#') {
            Some(ReferenceKind::InternalFragment)
        } else if starts_with_ci(value, "data:") {
            Some(ReferenceKind::DataUri)
        } else if starts_with_ci(value, "urn:") {
            Some(ReferenceKind::Urn)
        } else if starts_with_ci(value, "http://") || starts_with_ci(value, "https://") {
            Some(ReferenceKind::ExternalUrl)
        } else {
            // `^[./]` and the conservative default both become relative.
            Some(ReferenceKind::RelativePath)
        }
    }
}

fn starts_with_ci(value: &str, prefix: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Ruby `CssReferences.truncate`: more than 60 characters keeps 57 plus "...".
pub(crate) fn truncate(value: &str) -> String {
    if value.chars().count() > 60 {
        let mut kept: String = value.chars().take(57).collect();
        kept.push_str("...");
        kept
    } else {
        value.to_string()
    }
}

fn local_name(name: &str) -> &str {
    match name.rsplit_once(':') {
        Some((_, local)) => local,
        None => name,
    }
}

/// Findings of an element's attributes, in attribute order.
pub(crate) fn attribute_findings(
    attrs: &[(&str, &str)],
    depth: usize,
    seen: &[u64],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for &(name, value) in attrs {
        let local = local_name(name);
        if local == "href" {
            if let Some(finding) = reference_finding(value, local, depth, seen) {
                findings.push(finding);
            }
        } else if local == "style" {
            findings.extend(css_findings(value, depth, seen, name, false));
        } else if URL_ATTRIBUTES.contains(&local) {
            findings.extend(css_findings(value, depth, seen, name, true));
        }
    }
    findings
}

/// Findings of a CSS declaration list or style sheet, in reference order.
pub(crate) fn css_findings(
    css_text: &str,
    depth: usize,
    seen: &[u64],
    attribute_name: &str,
    urls_only: bool,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for reference in css::extract(css_text) {
        if urls_only && reference.import {
            continue;
        }
        let label = if reference.import {
            format!("{attribute_name} @import")
        } else {
            format!("{attribute_name} url()")
        };
        let value = css::ruby_strip(&reference.url);
        if let Some(finding) = reference_finding(value, &label, depth, seen) {
            findings.push(finding);
        }
    }
    findings
}

/// Findings of `<?xml-stylesheet ...?>` processing instructions in the raw
/// source text (`ExternalReferencesRequirement#source_findings`).
pub(crate) fn source_findings(source: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut cursor = 0usize;
    while let Some(relative) = find_ci(&source[cursor..], "<?xml-stylesheet") {
        let keyword_end = cursor + relative + "<?xml-stylesheet".len();
        let Some(whitespace) = source[keyword_end..].chars().next() else {
            break;
        };
        if !is_ruby_whitespace(whitespace) {
            cursor = keyword_end;
            continue;
        }
        let body_start = keyword_end + whitespace.len_utf8();
        let Some(close) = source[body_start..].find("?>") else {
            cursor = keyword_end;
            continue;
        };
        let body_end = body_start + close;
        let body = &source[body_start..body_end];
        if let Some(href) = find_href(body) {
            if !href.is_empty() {
                if let Some(finding) = reference_finding(href, "href", 0, &[]) {
                    findings.push(finding);
                }
            }
        }
        cursor = body_end + 2;
    }
    findings
}

fn is_ruby_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '\u{b}' | '\u{c}')
}

fn find_ci(haystack: &str, needle: &str) -> Option<usize> {
    let hay = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() {
        return Some(0);
    }
    if hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
}

fn is_ascii_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Finds the `href` pseudo-attribute of an XML PI body the way the Ruby
/// `body[/\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')/, 1]` does (ASCII word
/// boundary before `href`, optional whitespace around `=`, quoted value).
fn find_href(body: &str) -> Option<&str> {
    let bytes = body.as_bytes();
    let mut index = 0usize;
    while index + 4 <= bytes.len() {
        if &bytes[index..index + 4] != b"href" {
            index += 1;
            continue;
        }
        let boundary_before =
            index == 0 || !body[..index].chars().next_back().is_some_and(is_ascii_word);
        if !boundary_before {
            index += 1;
            continue;
        }
        let mut cursor = index + 4;
        while bytes.get(cursor).is_some_and(|b| is_ruby_ws_byte(*b)) {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'=') {
            index += 1;
            continue;
        }
        cursor += 1;
        while bytes.get(cursor).is_some_and(|b| is_ruby_ws_byte(*b)) {
            cursor += 1;
        }
        let Some(&quote) = bytes.get(cursor) else {
            index += 1;
            continue;
        };
        if quote != b'"' && quote != b'\'' {
            index += 1;
            continue;
        }
        let inner_start = cursor + 1;
        let Some(close_relative) = bytes[inner_start..].iter().position(|b| *b == quote) else {
            index += 1;
            continue;
        };
        let inner_end = inner_start + close_relative;
        return Some(&body[inner_start..inner_end]);
    }
    None
}

fn is_ruby_ws_byte(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C)
}

fn reference_finding(
    value: &str,
    attribute_name: &str,
    depth: usize,
    seen: &[u64],
) -> Option<Finding> {
    let kind = ReferenceKind::classify(value)?;
    let reason = rejection_reason(kind, value, depth, seen)?;
    Some(Finding {
        attr: attribute_name.to_string(),
        value: value.to_string(),
        reference_type: kind.type_name(),
        reason,
    })
}

fn rejection_reason(
    kind: ReferenceKind,
    value: &str,
    depth: usize,
    seen: &[u64],
) -> Option<String> {
    match kind {
        ReferenceKind::InternalFragment => None,
        ReferenceKind::DataUri => data_uri_reason(value, depth, seen),
        ReferenceKind::Urn => Some("URN requires an external resource".to_string()),
        ReferenceKind::ExternalUrl => Some("network resource is not allowed".to_string()),
        ReferenceKind::RelativePath => {
            Some("reference requires another document or local file".to_string())
        }
    }
}

/// `^data:([^;,]+)` — deliberately case-sensitive on `data:`, as in Ruby.
fn data_media_type(value: &str) -> Option<&str> {
    let rest = value.strip_prefix("data:")?;
    let end = rest.find([';', ',']).unwrap_or(rest.len());
    if end == 0 {
        None
    } else {
        Some(&rest[..end])
    }
}

fn data_uri_reason(value: &str, depth: usize, seen: &[u64]) -> Option<String> {
    let media_type = data_media_type(value);
    let normalized = css::ruby_strip(media_type.unwrap_or("text/plain")).to_lowercase();
    if !ALLOWED_DATA_TYPES.contains(&normalized.as_str()) {
        return Some(format!("unsupported data URL media type '{normalized}'"));
    }
    let payload = match decode_data_uri(value) {
        Ok(payload) => payload,
        Err(error) => return Some(error),
    };
    if normalized == "image/svg+xml" {
        return svg_data_reason(&payload, depth, seen);
    }
    let error = if payload.is_empty() {
        Some("empty payload".to_string())
    } else {
        match normalized.as_str() {
            "image/png" => png_error(&payload),
            "image/jpeg" => jpeg_error(&payload),
            _ => None,
        }
    };
    error.map(|error| format!("invalid {normalized} payload: {error}"))
}

fn decode_data_uri(value: &str) -> Result<Vec<u8>, String> {
    if !starts_with_ci(value, "data:") {
        return Err("missing ',' separator".to_string());
    }
    // The prefix is ASCII, so slicing past it is always a char boundary.
    let after = &value[5..];
    let Some(comma) = after.find(',') else {
        return Err("missing ',' separator".to_string());
    };
    let head = &after[..comma];
    let body = &after[comma + 1..];
    let base64 = head
        .split(';')
        .any(|part| css::ruby_strip(part).eq_ignore_ascii_case("base64"));
    if base64 {
        let unescaped =
            percent_unescape(body).map_err(|()| "malformed base64 payload".to_string())?;
        // Ruby's `.delete("\s")` deletes the space character only.
        let cleaned: Vec<u8> = unescaped.into_iter().filter(|byte| *byte != b' ').collect();
        strict_base64_decode(&cleaned).map_err(|()| "malformed base64 payload".to_string())
    } else {
        percent_unescape(body).map_err(|()| "malformed percent-encoding".to_string())
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_unescape(text: &str) -> Result<Vec<u8>, ()> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(());
            }
            let high = hex_value(bytes[index + 1]).ok_or(())?;
            let low = hex_value(bytes[index + 2]).ok_or(())?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    Ok(out)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Ruby `Base64.strict_decode64`: padded, canonical, no whitespace.
fn strict_base64_decode(data: &[u8]) -> Result<Vec<u8>, ()> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if !data.len().is_multiple_of(4) {
        return Err(());
    }
    let mut padding = 0usize;
    let mut data_len = data.len();
    while data_len > 0 && data[data_len - 1] == b'=' {
        padding += 1;
        data_len -= 1;
        if padding > 2 {
            return Err(());
        }
    }
    if data[..data_len].contains(&b'=') {
        return Err(());
    }
    let mut out = Vec::with_capacity(data_len / 4 * 3 + 2);
    let mut index = 0usize;
    while index + 4 <= data_len {
        let a = base64_value(data[index]).ok_or(())?;
        let b = base64_value(data[index + 1]).ok_or(())?;
        let c = base64_value(data[index + 2]).ok_or(())?;
        let d = base64_value(data[index + 3]).ok_or(())?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        index += 4;
    }
    match data_len - index {
        0 => {}
        2 => {
            let a = base64_value(data[index]).ok_or(())?;
            let b = base64_value(data[index + 1]).ok_or(())?;
            if b & 0x0F != 0 {
                return Err(());
            }
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = base64_value(data[index]).ok_or(())?;
            let b = base64_value(data[index + 1]).ok_or(())?;
            let c = base64_value(data[index + 2]).ok_or(())?;
            if c & 0x03 != 0 {
                return Err(());
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return Err(()),
    }
    Ok(out)
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 == 1 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Structural PNG check (`DataUriReference#png_error`).
fn png_error(bytes: &[u8]) -> Option<String> {
    if !bytes.starts_with(PNG_SIGNATURE) {
        return Some("not a PNG file".to_string());
    }
    let mut offset = PNG_SIGNATURE.len();
    let mut first = true;
    while offset + 12 <= bytes.len() {
        let length = u32::from_be_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]) as usize;
        let kind = &bytes[offset + 4..offset + 8];
        if first && kind != b"IHDR" {
            return Some("PNG must start with IHDR".to_string());
        }
        let Some(end) = offset
            .checked_add(12)
            .and_then(|start| start.checked_add(length))
        else {
            return Some("truncated PNG chunk".to_string());
        };
        if end > bytes.len() {
            return Some("truncated PNG chunk".to_string());
        }
        let data = &bytes[offset + 4..offset + 8 + length];
        let stored = u32::from_be_bytes([
            bytes[offset + 8 + length],
            bytes[offset + 9 + length],
            bytes[offset + 10 + length],
            bytes[offset + 11 + length],
        ]);
        if crc32(data) != stored {
            return Some("PNG chunk checksum mismatch".to_string());
        }
        if kind == b"IEND" {
            return None;
        }
        first = false;
        offset = end;
    }
    Some("PNG is missing IEND".to_string())
}

/// Structural JPEG check (`DataUriReference#jpeg_error`).
fn jpeg_error(bytes: &[u8]) -> Option<String> {
    if !bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("not a JPEG file".to_string());
    }
    let mut offset = 2usize;
    while offset < bytes.len() {
        if bytes[offset] != 0xFF {
            return Some("malformed JPEG marker".to_string());
        }
        while bytes.get(offset + 1) == Some(&0xFF) {
            offset += 1;
        }
        let Some(&marker) = bytes.get(offset + 1) else {
            return Some("truncated JPEG".to_string());
        };
        if marker == 0xD9 {
            return if offset + 2 == bytes.len() {
                None
            } else {
                Some("data after JPEG end marker".to_string())
            };
        }
        match jpeg_next_offset(bytes, offset + 2, marker) {
            Ok(next) => offset = next,
            Err(reason) => return Some(reason),
        }
    }
    Some("truncated JPEG".to_string())
}

fn jpeg_next_offset(bytes: &[u8], offset: usize, marker: u8) -> Result<usize, String> {
    if marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
        return Ok(offset);
    }
    if offset + 2 > bytes.len() {
        return Err("truncated JPEG segment".to_string());
    }
    let length = usize::from(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]));
    if length < 2 {
        return Err("invalid JPEG segment length".to_string());
    }
    let Some(end) = offset.checked_add(length) else {
        return Err("truncated JPEG segment".to_string());
    };
    if end > bytes.len() {
        return Err("truncated JPEG segment".to_string());
    }
    if marker == 0xDA {
        jpeg_skip_scan(bytes, end)
    } else {
        Ok(end)
    }
}

fn jpeg_skip_scan(bytes: &[u8], mut offset: usize) -> Result<usize, String> {
    while offset < bytes.len() {
        if bytes[offset] == 0xFF {
            match bytes.get(offset + 1).copied() {
                None => {}
                Some(following) if following == 0 || (0xD0..=0xD7).contains(&following) => {
                    // Ruby: `offset += 1 if following` — 0 is truthy in Ruby.
                    offset += 1;
                }
                Some(_) => return Ok(offset),
            }
        }
        offset += 1;
    }
    Err("truncated JPEG".to_string())
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

fn has_external_doctype(text: &str) -> bool {
    if find_ci(text, "<!entity").is_some() {
        return true;
    }
    let mut cursor = 0usize;
    while let Some(relative) = find_ci(&text[cursor..], "<!doctype") {
        let keyword_end = cursor + relative + "<!doctype".len();
        let rest = &text[keyword_end..];
        let segment_end = rest
            .char_indices()
            .find(|(_, c)| *c == '>' || *c == '[')
            .map(|(offset, _)| offset)
            .unwrap_or(rest.len());
        let segment = &rest[..segment_end];
        if contains_external_id(text, keyword_end, segment) {
            return true;
        }
        cursor = keyword_end + segment_end;
        if cursor >= text.len() {
            break;
        }
        cursor += 1;
    }
    false
}

fn contains_external_id(text: &str, segment_start: usize, segment: &str) -> bool {
    for keyword in ["system", "public"] {
        let mut search = 0usize;
        while let Some(relative) = find_ci(&segment[search..], keyword) {
            let position = search + relative;
            let absolute = segment_start + position;
            let previous = text[..absolute].chars().next_back();
            let next = text[absolute + keyword.len()..].chars().next();
            let boundary_before = !previous.is_some_and(is_ascii_word);
            let boundary_after = !next.is_some_and(is_ascii_word);
            if boundary_before && boundary_after {
                return true;
            }
            search = position + 1;
        }
    }
    false
}

fn svg_data_reason(payload: &[u8], depth: usize, seen: &[u64]) -> Option<String> {
    if depth >= MAX_DATA_URI_DEPTH {
        return Some(format!("SVG data URL nesting exceeds {MAX_DATA_URI_DEPTH}"));
    }
    let digest = fnv1a(payload);
    if seen.contains(&digest) {
        return Some("SVG data URL contains a reference cycle".to_string());
    }
    let text = match std::str::from_utf8(payload) {
        Ok(text) => text,
        Err(_) => return Some("SVG data URL is not valid UTF-8".to_string()),
    };
    if has_external_doctype(text) {
        return Some("SVG data URL declares external entities".to_string());
    }
    let mut nested_seen = seen.to_vec();
    nested_seen.push(digest);
    match nested_findings(text, depth + 1, &nested_seen) {
        Nested::Reason(reason) => Some(reason),
        Nested::Findings(findings) => findings.first().map(|first| {
            format!(
                "nested {} '{}': {}",
                first.attr,
                truncate(&first.value),
                first.reason
            )
        }),
    }
}

enum Nested {
    Reason(String),
    Findings(Vec<Finding>),
}

fn nested_findings(text: &str, depth: usize, seen: &[u64]) -> Nested {
    if text.contains('\0') {
        return Nested::Reason("SVG data URL is not well-formed XML".to_string());
    }
    let document = match decode::decode(text) {
        Ok(document) => document,
        Err(_) => return Nested::Reason("SVG data URL is not well-formed XML".to_string()),
    };
    let Some(root) = &document.root else {
        return Nested::Reason("SVG data URL is not well-formed XML".to_string());
    };
    // Document.from_content accepts an `svg` local name or the SVG namespace
    // and raises for any other root; nested_findings then insists on the
    // `svg` local name.
    let root_is_svg_name = root.local_name() == "svg";
    let root_is_svg_namespace =
        root.namespace_uri.as_deref() == Some(crate::namespace::SVG_NAMESPACE_URI);
    if !root_is_svg_name && !root_is_svg_namespace {
        return Nested::Reason("SVG data URL is not well-formed XML".to_string());
    }
    if !root_is_svg_name {
        return Nested::Reason("SVG data URL does not contain an svg document".to_string());
    }
    let mut findings = source_findings(text);
    for element in crate::conform::elements_in_order(&document) {
        let attrs = local_attrs(element);
        findings.extend(attribute_findings(&attrs, depth, seen));
        if element.local_name() == "style" {
            let content = text_content(element);
            findings.extend(css_findings(&content, depth, seen, "style", false));
        }
    }
    Nested::Findings(findings)
}

/// The element's attributes as the local-name map the Ruby DOM validation
/// builds (Moxml/leptris `Attribute#name` is the local part).
pub(crate) fn local_attrs(element: &Element) -> Vec<(&str, &str)> {
    element
        .attributes
        .iter()
        .map(|attribute| (attribute.local_name(), attribute.value.as_str()))
        .collect()
}

/// The descendant text content of an element (text and CDATA nodes), as
/// Moxml's `Element#text` / SAX `text_content` return.
pub(crate) fn text_content(element: &Element) -> String {
    let mut out = String::new();
    let mut stack: Vec<&Node> = element.children.iter().rev().collect();
    while let Some(node) = stack.pop() {
        match node {
            Node::Text(text) => out.push_str(&text.0),
            Node::CData(data) => out.push_str(data),
            Node::Element(child) => stack.extend(child.children.iter().rev()),
            _ => {}
        }
    }
    out
}
