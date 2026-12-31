//! The CSS 2 core tokenizer subset the secure-static lens needs.
//!
//! Port of `lib/eikogram/svg/conform/validation/css2_core_grammar.rb`'s
//! tokenizer and of `css_references.rb`'s `extract` / `declarations`
//! helpers. Only the token shapes those helpers inspect are modelled: the
//! tokenizer follows the Ruby token order (whitespace, comment, CDO/CDC,
//! includes/dashmatch, string, hash, at-keyword, `url(...)`, unicode-range,
//! function, dimension, percentage, number, ident) so that identifier
//! escapes, `url(...)` tokens, strings and comments behave the same way.
//!
//! Comments are dropped (as in the Ruby tokenizer); CSS escapes are decoded
//! with the Ruby `CssReferences` escape rules.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Whitespace,
    AtKeyword,
    String,
    Uri,
    Function,
    Ident,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    pub(crate) kind: Kind,
    /// The raw matched source text (escapes undecoded).
    pub(crate) raw: String,
}

/// One `url()` / `@import` reference found in CSS, in source order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reference {
    pub(crate) url: String,
    pub(crate) import: bool,
}

/// One declared CSS property, or a `@keyframes` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Feature {
    pub(crate) name: String,
    pub(crate) keyframes: bool,
}

impl Feature {
    /// The Ruby `CssReferences::Feature#description`.
    pub(crate) fn description(&self) -> String {
        if self.keyframes {
            format!("CSS rule '@{}'", self.name)
        } else {
            format!("CSS property '{}'", self.name)
        }
    }
}

fn is_css_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '\u{c}')
}

fn is_newline(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{c}')
}

fn is_non_ascii(c: char) -> bool {
    u32::from(c) > 0x7F
}

fn is_nmstart_char(c: char) -> bool {
    c == '_' || c.is_ascii_alphabetic() || is_non_ascii(c)
}

fn is_nmchar_char(c: char) -> bool {
    c == '_' || c == '-' || c.is_ascii_alphanumeric() || is_non_ascii(c)
}

fn is_ruby_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '\u{b}' | '\u{c}')
}

/// Ruby `String#strip`: leading/trailing NUL and ASCII whitespace.
pub(crate) fn ruby_strip(value: &str) -> &str {
    value.trim_matches(|c: char| c == '\0' || is_ruby_whitespace(c))
}

/// Matches one CSS escape (`ESCAPE` in the Ruby grammar) at `pos`, where
/// `chars[pos]` is the backslash.
fn match_escape(chars: &[char], pos: usize) -> Option<usize> {
    if chars.get(pos) != Some(&'\\') {
        return None;
    }
    let mut index = pos + 1;
    let first = *chars.get(index)?;
    if first.is_ascii_hexdigit() {
        let mut count = 0usize;
        while count < 6 && chars.get(index).is_some_and(|c| c.is_ascii_hexdigit()) {
            index += 1;
            count += 1;
        }
        if chars.get(index) == Some(&'\r') && chars.get(index + 1) == Some(&'\n') {
            index += 2;
        } else if chars
            .get(index)
            .is_some_and(|c| matches!(c, ' ' | '\n' | '\r' | '\t' | '\u{c}'))
        {
            index += 1;
        }
        Some(index)
    } else if is_newline(first) {
        None
    } else {
        Some(index + 1)
    }
}

fn match_nmstart(chars: &[char], pos: usize) -> Option<usize> {
    let c = *chars.get(pos)?;
    if is_nmstart_char(c) {
        Some(pos + 1)
    } else if c == '\\' {
        match_escape(chars, pos)
    } else {
        None
    }
}

fn match_ident_src(chars: &[char], pos: usize) -> Option<usize> {
    let mut index = if chars.get(pos) == Some(&'-') {
        pos + 1
    } else {
        pos
    };
    index = match_nmstart(chars, index)?;
    while let Some(&c) = chars.get(index) {
        if is_nmchar_char(c) {
            index += 1;
        } else if c == '\\' {
            match match_escape(chars, index) {
                Some(next) => index = next,
                None => break,
            }
        } else {
            break;
        }
    }
    Some(index)
}

fn match_nmchars_plus(chars: &[char], pos: usize) -> Option<usize> {
    let mut index = pos;
    let mut consumed = false;
    while let Some(&c) = chars.get(index) {
        if is_nmchar_char(c) {
            index += 1;
            consumed = true;
        } else if c == '\\' {
            match match_escape(chars, index) {
                Some(next) => {
                    index = next;
                    consumed = true;
                }
                None => break,
            }
        } else {
            break;
        }
    }
    consumed.then_some(index)
}

/// Scans a string body from `pos` (the opening quote). Returns the end
/// index after the closing quote when the string is terminated.
fn match_string(chars: &[char], pos: usize) -> Option<usize> {
    let quote = *chars.get(pos)?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let mut index = pos + 1;
    loop {
        let &c = chars.get(index)?;
        if c == '\\' {
            if chars.get(index + 1) == Some(&'\r') && chars.get(index + 2) == Some(&'\n') {
                index += 3;
                continue;
            }
            if chars.get(index + 1).is_some_and(|c| is_newline(*c)) {
                index += 2;
                continue;
            }
            if let Some(next) = match_escape(chars, index) {
                index = next;
                continue;
            }
            return None;
        }
        if c == quote {
            return Some(index + 1);
        }
        if is_newline(c) {
            return None;
        }
        index += 1;
    }
}

/// The `bad_string` token: an unterminated string.
fn match_bad_string(chars: &[char], pos: usize) -> usize {
    let quote = chars[pos];
    let mut index = pos + 1;
    while let Some(&c) = chars.get(index) {
        if c == '\\' {
            if chars.get(index + 1) == Some(&'\r') && chars.get(index + 2) == Some(&'\n') {
                index += 3;
                continue;
            }
            if chars.get(index + 1).is_some_and(|c| is_newline(*c)) {
                index += 2;
                continue;
            }
            match match_escape(chars, index) {
                Some(next) => {
                    index = next;
                    continue;
                }
                None => break,
            }
        }
        if c == quote || is_newline(c) {
            break;
        }
        index += 1;
    }
    index
}

fn starts_with_ci(chars: &[char], pos: usize, pattern: &str) -> bool {
    pattern.chars().enumerate().all(|(offset, expected)| {
        chars
            .get(pos + offset)
            .is_some_and(|c| c.eq_ignore_ascii_case(&expected))
    })
}

/// The `uri` token: `url( [ws] (string | unquoted) [ws] )`.
fn match_uri(chars: &[char], pos: usize) -> Option<usize> {
    if !starts_with_ci(chars, pos, "url(") {
        return None;
    }
    let mut index = pos + 4;
    while chars.get(index).is_some_and(|c| is_css_whitespace(*c)) {
        index += 1;
    }
    if matches!(chars.get(index), Some('"') | Some('\'')) {
        if let Some(end) = match_string(chars, index) {
            let mut after = end;
            while chars.get(after).is_some_and(|c| is_css_whitespace(*c)) {
                after += 1;
            }
            if chars.get(after) == Some(&')') {
                return Some(after + 1);
            }
        }
        return None;
    }
    // Unquoted body. The Ruby class `[!#$%&*-~]` is the `&`..=`~` range
    // plus `! # $ %`.
    let body_start = index;
    let mut boundaries = vec![body_start];
    while let Some(&c) = chars.get(index) {
        let allowed =
            matches!(c, '!' | '#' | '$' | '%') || ('&'..='~').contains(&c) || is_non_ascii(c);
        if allowed {
            index += 1;
            boundaries.push(index);
        } else {
            break;
        }
    }
    for &boundary in boundaries.iter().rev() {
        let mut after = boundary;
        while chars.get(after).is_some_and(|c| is_css_whitespace(*c)) {
            after += 1;
        }
        if chars.get(after) == Some(&')') {
            return Some(after + 1);
        }
    }
    None
}

fn match_unicode_range(chars: &[char], pos: usize) -> Option<usize> {
    let first = *chars.get(pos)?;
    if !first.eq_ignore_ascii_case(&'u') || chars.get(pos + 1) != Some(&'+') {
        return None;
    }
    let mut index = pos + 2;
    let mut count = 0usize;
    while count < 6
        && chars
            .get(index)
            .is_some_and(|c| c.is_ascii_hexdigit() || *c == '?')
    {
        index += 1;
        count += 1;
    }
    if count == 0 {
        return None;
    }
    if chars.get(index) == Some(&'-') && chars.get(index + 1).is_some_and(|c| c.is_ascii_hexdigit())
    {
        index += 1;
        let mut hex_count = 0usize;
        while hex_count < 6 && chars.get(index).is_some_and(|c| c.is_ascii_hexdigit()) {
            index += 1;
            hex_count += 1;
        }
    }
    Some(index)
}

fn digits_end(chars: &[char], mut index: usize) -> usize {
    while chars.get(index).is_some_and(|c| c.is_ascii_digit()) {
        index += 1;
    }
    index
}

/// `NUM_SRC IDENT_SRC`.
fn match_dimension(chars: &[char], pos: usize) -> Option<usize> {
    let integer_end = digits_end(chars, pos);
    if integer_end > pos {
        if let Some(end) = match_ident_src(chars, integer_end) {
            return Some(end);
        }
    }
    if let Some(decimal_end) = decimal_number_end(chars, pos) {
        return match_ident_src(chars, decimal_end);
    }
    None
}

/// `NUM_SRC %`.
fn match_percentage(chars: &[char], pos: usize) -> Option<usize> {
    let integer_end = digits_end(chars, pos);
    if integer_end > pos && chars.get(integer_end) == Some(&'%') {
        return Some(integer_end + 1);
    }
    let decimal_end = decimal_number_end(chars, pos)?;
    (chars.get(decimal_end) == Some(&'%')).then_some(decimal_end + 1)
}

/// The `[0-9]*\.[0-9]+` alternative.
fn decimal_number_end(chars: &[char], pos: usize) -> Option<usize> {
    let mut index = digits_end(chars, pos);
    if chars.get(index) != Some(&'.') || !chars.get(index + 1).is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    index += 1;
    Some(digits_end(chars, index))
}

/// `NUM_SRC` as a standalone number token: the first alternative `[0-9]+`
/// wins when present, else `[0-9]*\.[0-9]+`.
fn match_number(chars: &[char], pos: usize) -> Option<usize> {
    let integer_end = digits_end(chars, pos);
    if integer_end > pos {
        return Some(integer_end);
    }
    decimal_number_end(chars, pos)
}

struct Scanner {
    chars: Vec<char>,
    pos: usize,
}

impl Scanner {
    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn raw(&self, start: usize, end: usize) -> String {
        self.chars[start..end].iter().collect()
    }

    fn push(&mut self, tokens: &mut Vec<Token>, kind: Kind, end: usize) {
        let raw = self.raw(self.pos, end);
        tokens.push(Token { kind, raw });
        self.pos = end;
    }

    fn push_other(&mut self, tokens: &mut Vec<Token>, end: usize) {
        self.push(tokens, Kind::Other, end);
    }
}

/// Tokenizes CSS following the Ruby `Css2CoreGrammar.tokenize` rules.
pub(crate) fn tokenize(css: &str) -> Vec<Token> {
    let mut scanner = Scanner {
        chars: css.chars().collect(),
        pos: 0,
    };
    let mut tokens = Vec::new();
    while scanner.pos < scanner.chars.len() {
        let c = scanner.chars[scanner.pos];
        let start = scanner.pos;

        // Whitespace (one token per run).
        if is_css_whitespace(c) {
            let mut end = start;
            while scanner
                .chars
                .get(end)
                .is_some_and(|c| is_css_whitespace(*c))
            {
                end += 1;
            }
            scanner.push(&mut tokens, Kind::Whitespace, end);
            continue;
        }

        // Comment (dropped), or an unterminated comment as bad_comment.
        if c == '/' && scanner.peek(1) == Some('*') {
            let mut end = start + 2;
            let mut closed = false;
            while end + 1 < scanner.chars.len() {
                if scanner.chars[end] == '*' && scanner.chars[end + 1] == '/' {
                    end += 2;
                    closed = true;
                    break;
                }
                end += 1;
            }
            if closed {
                scanner.pos = end;
            } else {
                scanner.push_other(&mut tokens, scanner.chars.len());
            }
            continue;
        }

        // CDO, CDC, includes, dashmatch.
        if starts_with_ci(&scanner.chars, start, "<!--") {
            scanner.push_other(&mut tokens, start + 4);
            continue;
        }
        if starts_with_ci(&scanner.chars, start, "-->") {
            scanner.push_other(&mut tokens, start + 3);
            continue;
        }
        if (starts_with_ci(&scanner.chars, start, "~="))
            || (starts_with_ci(&scanner.chars, start, "|="))
        {
            scanner.push_other(&mut tokens, start + 2);
            continue;
        }

        // String / bad string.
        if c == '"' || c == '\'' {
            if let Some(end) = match_string(&scanner.chars, start) {
                scanner.push(&mut tokens, Kind::String, end);
            } else {
                let end = match_bad_string(&scanner.chars, start);
                scanner.push_other(&mut tokens, end);
            }
            continue;
        }

        // Hash.
        if c == '#' {
            if let Some(end) = match_nmchars_plus(&scanner.chars, start + 1) {
                scanner.push_other(&mut tokens, end);
                continue;
            }
        }

        // At-keyword.
        if c == '@' {
            if let Some(end) = match_ident_src(&scanner.chars, start + 1) {
                scanner.push(&mut tokens, Kind::AtKeyword, end);
                continue;
            }
        }

        // uri.
        if let Some(end) = match_uri(&scanner.chars, start) {
            scanner.push(&mut tokens, Kind::Uri, end);
            continue;
        }

        // Unicode range.
        if let Some(end) = match_unicode_range(&scanner.chars, start) {
            scanner.push_other(&mut tokens, end);
            continue;
        }

        // Function / ident.
        if let Some(end) = match_ident_src(&scanner.chars, start) {
            if scanner.chars.get(end) == Some(&'(') {
                scanner.push(&mut tokens, Kind::Function, end + 1);
                continue;
            }
            scanner.push(&mut tokens, Kind::Ident, end);
            continue;
        }

        // Dimension / percentage / number.
        if let Some(end) = match_dimension(&scanner.chars, start) {
            scanner.push_other(&mut tokens, end);
            continue;
        }
        if let Some(end) = match_percentage(&scanner.chars, start) {
            scanner.push_other(&mut tokens, end);
            continue;
        }
        if let Some(end) = match_number(&scanner.chars, start) {
            scanner.push_other(&mut tokens, end);
            continue;
        }

        // Punctuation and delim.
        scanner.push_other(&mut tokens, start + 1);
    }
    tokens
}

/// Decodes CSS escapes with the Ruby `CssReferences.decode` rules.
pub(crate) fn decode_css(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    // Line continuations are dropped before escape decoding.
    let mut stripped: Vec<char> = Vec::with_capacity(chars.len());
    let mut index = 0usize;
    while index < chars.len() {
        if chars[index] == '\\' {
            if chars.get(index + 1) == Some(&'\r') && chars.get(index + 2) == Some(&'\n') {
                index += 3;
                continue;
            }
            if chars.get(index + 1).is_some_and(|c| is_newline(*c)) {
                index += 2;
                continue;
            }
        }
        stripped.push(chars[index]);
        index += 1;
    }

    let mut out = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < stripped.len() {
        let c = stripped[index];
        if c != '\\' {
            out.push(c);
            index += 1;
            continue;
        }
        let Some(&next) = stripped.get(index + 1) else {
            out.push('\\');
            index += 1;
            continue;
        };
        if next.is_ascii_hexdigit() {
            let mut cursor = index + 1;
            let mut value: u32 = 0;
            let mut count = 0usize;
            while count < 6 && stripped.get(cursor).is_some_and(|c| c.is_ascii_hexdigit()) {
                value = value * 16
                    + stripped[cursor]
                        .to_digit(16)
                        .expect("an ASCII hex digit converts to base 16");
                cursor += 1;
                count += 1;
            }
            if stripped.get(cursor) == Some(&'\r') && stripped.get(cursor + 1) == Some(&'\n') {
                cursor += 2;
            } else if stripped
                .get(cursor)
                .is_some_and(|c| matches!(c, ' ' | '\n' | '\r' | '\t' | '\u{c}'))
            {
                cursor += 1;
            }
            out.push(css_codepoint(value));
            index = cursor;
        } else if is_newline(next) {
            out.push('\\');
            index += 1;
        } else {
            out.push(next);
            index += 2;
        }
    }
    out
}

fn css_codepoint(value: u32) -> char {
    if value == 0 || value > 0x10FFFF || (0xD800..=0xDFFF).contains(&value) {
        '\u{FFFD}'
    } else {
        char::from_u32(value).unwrap_or('\u{FFFD}')
    }
}

fn unquote(raw: &str) -> String {
    let mut chars = raw.chars();
    let Some(quote) = chars.next() else {
        return String::new();
    };
    let inner: String = chars.collect();
    let inner = inner.strip_suffix(quote).unwrap_or(&inner);
    decode_css(inner)
}

fn uri_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut rest = if bytes.len() >= 4 && bytes[..4].eq_ignore_ascii_case(b"url(") {
        &raw[4..]
    } else {
        raw
    };
    rest = rest.strip_suffix(')').unwrap_or(rest);
    let trimmed = ruby_strip(rest);
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        unquote(trimmed)
    } else {
        decode_css(trimmed)
    }
}

/// Collects the URL of a `url(` function token (the escaped spelling) up to
/// its closing parenthesis, mirroring `CssReferences.function_url`.
fn function_url(tokens: &[Token], mut index: usize) -> (String, usize) {
    while tokens
        .get(index)
        .is_some_and(|token| token.kind == Kind::Whitespace)
    {
        index += 1;
    }
    if let Some(token) = tokens.get(index) {
        if token.kind == Kind::String {
            return (unquote(&token.raw), index);
        }
    }
    let mut parts = String::new();
    while let Some(token) = tokens.get(index) {
        if token.raw == ")" {
            break;
        }
        if token.kind != Kind::Whitespace {
            parts.push_str(&token.raw);
        }
        index += 1;
    }
    (decode_css(&parts), index)
}

/// Extracts `url()` and `@import` references in source order
/// (`CssReferences.extract`).
pub(crate) fn extract(css: &str) -> Vec<Reference> {
    let tokens = tokenize(css);
    let mut references = Vec::new();
    let mut import_pending = false;
    let mut index = 0usize;
    while index < tokens.len() {
        let token = &tokens[index];
        match token.kind {
            Kind::Whitespace => {}
            Kind::AtKeyword => {
                import_pending = decode_css(&token.raw).eq_ignore_ascii_case("@import");
            }
            Kind::String => {
                if import_pending {
                    references.push(Reference {
                        url: unquote(&token.raw),
                        import: true,
                    });
                }
                import_pending = false;
            }
            Kind::Uri => {
                references.push(Reference {
                    url: uri_value(&token.raw),
                    import: import_pending,
                });
                import_pending = false;
            }
            Kind::Function => {
                let name = decode_css(token.raw.strip_suffix('(').unwrap_or(&token.raw));
                if name.eq_ignore_ascii_case("url") {
                    let (url, last) = function_url(&tokens, index + 1);
                    references.push(Reference {
                        url,
                        import: import_pending,
                    });
                    index = last;
                }
                import_pending = false;
            }
            _ => import_pending = false,
        }
        index += 1;
    }
    references.retain(|reference| !reference.url.is_empty());
    references
}

fn keyframes_name(raw: &str) -> Option<String> {
    let decoded = decode_css(raw);
    let name = decoded.strip_prefix('@')?;
    let lowered = name.to_lowercase();
    let normalized = strip_vendor_prefix(&lowered);
    if normalized == "keyframes" {
        Some(name.to_string())
    } else {
        None
    }
}

/// Mirrors the Ruby `/\A-[a-z]+-/` vendor-prefix strip.
pub(crate) fn strip_vendor_prefix(name: &str) -> &str {
    if let Some(rest) = name.strip_prefix('-') {
        let letters = rest
            .bytes()
            .take_while(|byte| byte.is_ascii_lowercase())
            .count();
        if letters > 0 && rest.as_bytes().get(letters) == Some(&b'-') {
            return &rest[letters + 1..];
        }
    }
    name
}

fn property_at(tokens: &[Token], index: usize) -> bool {
    if tokens.get(index).map(|token| token.kind) != Some(Kind::Ident) {
        return false;
    }
    if tokens.get(index + 1).map(|token| token.raw.as_str()) != Some(":") {
        return false;
    }
    index == 0 || matches!(tokens[index - 1].raw.as_str(), "{" | ";")
}

/// Declared CSS properties and `@keyframes` rules in token order
/// (`CssReferences.declarations`).
pub(crate) fn declarations(css: &str) -> Vec<Feature> {
    let tokens: Vec<Token> = tokenize(css)
        .into_iter()
        .filter(|token| token.kind != Kind::Whitespace)
        .collect();
    let mut features = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        if token.kind == Kind::AtKeyword {
            if let Some(name) = keyframes_name(&token.raw) {
                features.push(Feature {
                    name,
                    keyframes: true,
                });
            }
        } else if property_at(&tokens, index) {
            features.push(Feature {
                name: decode_css(&token.raw),
                keyframes: false,
            });
        }
    }
    features
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_escapes_and_line_continuations() {
        assert_eq!(decode_css(r"\61nimation-name"), "animation-name");
        assert_eq!(decode_css(r"u\72l(x)"), "url(x)");
        assert_eq!(decode_css("a\\\nb"), "ab");
        assert_eq!(decode_css(r"\0"), "\u{FFFD}");
    }

    #[test]
    fn extracts_url_and_import_references() {
        let refs = extract(r#"@import "a.css"; a{fill:url(b.svg#x)}"#);
        assert_eq!(
            refs,
            vec![
                Reference {
                    url: "a.css".to_string(),
                    import: true
                },
                Reference {
                    url: "b.svg#x".to_string(),
                    import: false
                }
            ]
        );
    }

    #[test]
    fn ignores_url_text_in_comments_and_strings() {
        assert!(extract(r#"/* url(a.svg) */ a{content:"url(a.svg)"}"#).is_empty());
    }

    #[test]
    fn handles_escaped_url_functions() {
        let refs = extract(r"a{fill:u\72l(https://e.test/x.png)}");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].url, "https://e.test/x.png");
    }

    #[test]
    fn extracts_declarations_and_keyframes() {
        let features = declarations(r"rect { animation: pulse 1s; fill: red } @keyframes pulse {}");
        assert_eq!(
            features,
            vec![
                Feature {
                    name: "animation".to_string(),
                    keyframes: false
                },
                Feature {
                    name: "fill".to_string(),
                    keyframes: false
                },
                Feature {
                    name: "keyframes".to_string(),
                    keyframes: true
                }
            ]
        );
    }
}
