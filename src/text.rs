//! The one place that makes text safe to print: nothing leaves as a control or invisible character.

use std::fmt::Write as _;

/// A lower case copy that is overwritten when it is dropped: names and values are pieces of what must not stay in memory.
pub fn lower(text: &str) -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new(text.to_ascii_lowercase())
}

pub fn clean(text: &str, limit: usize) -> String {
    let mut out = String::new();
    for (count, character) in text.chars().enumerate() {
        if count >= limit {
            out.push_str("...");
            break;
        }
        match character {
            ' '..='~' => out.push(character),
            _ => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(character));
            }
        }
    }
    out
}

/// A name such as a cookie name or a claim name, shortened and cleaned.
pub fn name(text: &str) -> String {
    clean(text, 40)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_controls_and_invisible_characters() {
        assert_eq!(clean("a\u{1b}[31m\nb", 40), "a\\u{1b}[31m\\u{a}b");
        assert_eq!(clean("a\u{202e}b\u{200b}", 40), "a\\u{202e}b\\u{200b}");
        assert_eq!(clean("na\u{ef}ve", 40), "na\\u{ef}ve");
    }

    #[test]
    fn cuts_long_text() {
        assert_eq!(clean("abcdef", 3), "abc...");
        assert_eq!(clean("abc", 3), "abc");
    }
}
