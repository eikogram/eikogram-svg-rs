//! Permissive SVG number-list scanning for the compatibility helpers.
//!
//! Ported from Photocraft `craft-libs/crates/svg/src/prefix_path.rs`
//! (`numbers_bounded` and its `Lex` number tokenizer, originally EffectCraft
//! `pathdata.rs` by Brandon Thomas, with FredApps' finite-coordinate
//! safeguards), scoped to the number lists `transform_compat` and `doc_style`
//! consume.

/// The most values any one call keeps.
const MAX_NUMBER_VALUES: usize = 100_000;

struct Lex<'a> {
    b: &'a [u8],
    i: usize,
}

impl Lex<'_> {
    fn skip_sep(&mut self) {
        while self.i < self.b.len()
            && (self.b[self.i].is_ascii_whitespace() || self.b[self.i] == b',')
        {
            self.i += 1;
        }
    }

    fn at_number(&mut self) -> bool {
        self.skip_sep();
        self.b
            .get(self.i)
            .is_some_and(|c| c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.'))
    }

    fn number(&mut self) -> Option<f64> {
        self.skip_sep();
        let start = self.i;
        let b = self.b;
        let mut i = self.i;
        if i < b.len() && matches!(b[i], b'-' | b'+') {
            i += 1;
        }
        let mut digits = false;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            digits = true;
        }
        if i < b.len() && b[i] == b'.' {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
                digits = true;
            }
        }
        if !digits {
            return None;
        }
        if i < b.len() && matches!(b[i], b'e' | b'E') {
            let mut j = i + 1;
            if j < b.len() && matches!(b[j], b'-' | b'+') {
                j += 1;
            }
            if j < b.len() && b[j].is_ascii_digit() {
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                i = j;
            }
        }
        self.i = i;
        let number = std::str::from_utf8(&b[start..i])
            .ok()?
            .parse::<f64>()
            .ok()?;
        number.is_finite().then_some(number)
    }
}

/// Parses a finite numeric prefix, retaining at most `min(max_values, MAX_NUMBER_VALUES)`.
///
/// The flag reports a possible next number after the cap, not a malformed
/// suffix. Malformed non-numeric suffixes stop the scan and keep the prefix;
/// the caller decides whether trailing garbage is acceptable.
pub(crate) fn numbers_bounded(s: &str, max_values: usize) -> (Vec<f64>, bool) {
    let max_values = max_values.min(MAX_NUMBER_VALUES);
    let mut lex = Lex {
        b: s.as_bytes(),
        i: 0,
    };
    let mut values = Vec::new();
    while lex.at_number() {
        if values.len() >= max_values {
            return (values, true);
        }
        match lex.number() {
            Some(x) => values.push(x),
            None => break,
        }
    }
    (values, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_svg_number_lists() {
        assert_eq!(
            numbers_bounded("0 0,100 50", 8).0,
            vec![0.0, 0.0, 100.0, 50.0]
        );
        assert_eq!(numbers_bounded("-1-2.5.5", 8).0, vec![-1.0, -2.5, 0.5]);
        assert_eq!(numbers_bounded("1e2,2E-1", 8).0, vec![100.0, 0.2]);
    }

    #[test]
    fn stops_at_the_cap_and_reports_it() {
        let (values, exceeded) = numbers_bounded("1 2 3 4", 3);
        assert_eq!(values, vec![1.0, 2.0, 3.0]);
        assert!(exceeded);
    }

    #[test]
    fn rejects_non_finite_and_non_numeric_prefixes() {
        assert_eq!(numbers_bounded("nan", 4), (vec![], false));
        assert_eq!(numbers_bounded("", 4), (vec![], false));
        assert_eq!(numbers_bounded("1e999", 4), (vec![], false));
        assert_eq!(numbers_bounded("12px 3", 4).0, vec![12.0]);
        assert_eq!(numbers_bounded("3 4oops", 4).0, vec![3.0, 4.0]);
    }
}
