//! A value of which nothing is known but its shape: how much room it has for randomness, and what looks like a pattern.

use crate::b64::{self, Alphabet};
use crate::model::{Candidate, Confidence, Finding, Protection};

const WEAK_BITS: f64 = 64.0;
const USUAL_BITS: f64 = 128.0;

pub struct Analysis {
    pub length: usize,
    pub alphabet: &'static str,
    pub alphabet_size: u32,
    pub max_bits: f64,
    pub uuid_version: Option<u8>,
}

impl Analysis {
    pub fn describe(&self) -> String {
        if let Some(version) = self.uuid_version {
            return format!("the shape of a version {version} UUID");
        }
        format!(
            "{} characters of {} (at most {} bits, if every character were random)",
            self.length,
            self.alphabet,
            self.max_bits.floor()
        )
    }

    pub fn looks_random_id(&self) -> bool {
        self.max_bits >= USUAL_BITS && self.alphabet_size >= 16
    }
}

pub fn analyze(value: &str) -> Analysis {
    let length = value.chars().count();
    if let Some(version) = uuid_version(value) {
        let bits = match version {
            0 => 0.0,
            4 => 122.0,
            7 => 74.0,
            1 | 2 => 14.0,
            _ => 48.0,
        };
        return Analysis {
            length,
            alphabet: "a UUID",
            alphabet_size: 16,
            max_bits: bits,
            uuid_version: Some(version),
        };
    }
    let bytes = value.as_bytes();
    let digits = bytes.iter().all(u8::is_ascii_digit);
    let lower_hex = bytes
        .iter()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte));
    let upper_hex = bytes
        .iter()
        .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(byte));
    let lower = bytes.iter().all(u8::is_ascii_lowercase);
    let lower_digits = bytes
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    let alphanumeric = bytes.iter().all(u8::is_ascii_alphanumeric);
    let url_safe = bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b'_');
    let standard = bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'+' | b'/' | b'='));
    let (alphabet, size) = if length == 0 {
        ("nothing", 1)
    } else if digits {
        ("digits", 10)
    } else if lower_hex || upper_hex {
        ("hexadecimal", 16)
    } else if lower {
        ("lowercase letters", 26)
    } else if lower_digits {
        ("lowercase letters and digits", 36)
    } else if alphanumeric {
        ("letters and digits", 62)
    } else if url_safe || standard {
        ("base64 characters", 64)
    } else {
        ("printable characters", 94)
    };
    Analysis {
        length,
        alphabet,
        alphabet_size: size,
        max_bits: f64::from(u32::try_from(length).unwrap_or(u32::MAX)) * f64::from(size).log2(),
        uuid_version: None,
    }
}

fn uuid_version(value: &str) -> Option<u8> {
    let bytes = value.as_bytes();
    if bytes.len() != 36 || ![8, 13, 18, 23].iter().all(|index| bytes[*index] == b'-') {
        return None;
    }
    let hex_only = bytes
        .iter()
        .enumerate()
        .all(|(index, byte)| [8, 13, 18, 23].contains(&index) || byte.is_ascii_hexdigit());
    if !hex_only {
        return None;
    }
    let version = char::from(bytes[14]).to_digit(16)?;
    u8::try_from(version).ok()
}

fn repeats(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    if bytes.len() < 8 {
        return None;
    }
    for block in 1..=bytes.len() / 3 {
        if bytes.len().is_multiple_of(block)
            && bytes.chunks(block).all(|chunk| chunk == &bytes[..block])
        {
            return Some(if block == 1 {
                "one character repeated".to_owned()
            } else {
                format!("a block of {block} characters repeated")
            });
        }
    }
    None
}

fn counting(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 8
        && bytes
            .windows(2)
            .all(|pair| pair[1] == pair[0].wrapping_add(1))
}

pub fn findings(analysis: &Analysis, value: &str) -> Vec<Finding> {
    let mut found = Vec::new();
    if let Some(version) = analysis.uuid_version {
        let digits: Vec<u8> = value.bytes().filter(|byte| *byte != b'-').collect();
        if version == 0 || digits.iter().all(|digit| *digit == digits[0]) {
            found.push(Finding::weak(
                "SP-ID-UUID-NIL",
                "the UUID is all zeros or one digit repeated: it holds no randomness",
            ));
        } else if version <= 2 {
            found.push(Finding::weak("SP-ID-UUID-TIME", format!("a version {version} UUID is made of the time and the machine, which an attacker can narrow down")));
        } else if version == 7 {
            found.push(Finding::note("SP-ID-UUID-V7", "a version 7 UUID starts with the time: about 74 bits are random, less than the 122 of version 4"));
        } else if version != 4 {
            found.push(Finding::note(
                "SP-ID-UUID-VERSION",
                format!("a version {version} UUID is not meant to be a secret"),
            ));
        }
        return found;
    }
    let mut counts = [0usize; 256];
    for byte in value.bytes() {
        counts[usize::from(byte)] += 1;
    }
    let dominant = counts.iter().copied().max().unwrap_or(0);
    if value.len() >= 12 && dominant * 10 >= value.len() * 7 && repeats(value).is_none() {
        found.push(Finding::weak(
            "SP-ID-PATTERN",
            "most of the value is one character, so it holds little randomness",
        ));
    } else if let Some(pattern) = repeats(value) {
        found.push(Finding::weak(
            "SP-ID-PATTERN",
            format!("the value is {pattern}, so it holds little randomness"),
        ));
    } else if counting(value) {
        found.push(Finding::weak(
            "SP-ID-PATTERN",
            "every character follows the one before it, so the value holds no randomness",
        ));
    }
    if analysis.max_bits < WEAK_BITS {
        found.push(Finding::weak(
            "SP-ID-SHORT",
            format!("too short to be a session identifier: at most {} bits even if every character is random, and an identifier needs at least 64", analysis.max_bits.floor()),
        ));
    } else if analysis.max_bits < USUAL_BITS {
        found.push(Finding::note(
            "SP-ID-MODEST",
            format!(
                "at most {} bits even if every character is random: 128 bits is the usual target",
                analysis.max_bits.floor()
            ),
        ));
    }
    if (9..=11).contains(&value.len())
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value
            .parse::<i64>()
            .is_ok_and(super::itsdangerous::plausible)
    {
        found.push(Finding::weak("SP-ID-TIME", "the digits are a Unix time from the last years: an identifier made of the time can be guessed"));
    }
    found
}

/// What the value turns into when it is base64: its size and its kind, and nothing of its content.
fn decoded_hint(value: &str) -> Option<String> {
    if value.len() < 12 {
        return None;
    }
    let bytes = b64::decode(value, Alphabet::Either)?;
    if bytes.len() < 8 {
        return None;
    }
    let kind = if bytes.starts_with(&[0x1f, 0x8b]) {
        "compressed data (gzip)"
    } else if bytes[0] == 0x78 && matches!(bytes[1], 0x01 | 0x5e | 0x9c | 0xda) {
        "compressed data (zlib)"
    } else if bytes.iter().all(|byte| (0x20..0x7f).contains(byte)) {
        "readable text"
    } else {
        "binary data"
    };
    Some(format!("as base64 it is {} bytes of {kind}", bytes.len()))
}

pub fn candidate(value: &str) -> Candidate {
    let analysis = analyze(value);
    let mut candidate = Candidate::new(
        "unknown",
        "Unknown format",
        Confidence::Guess,
        Protection::Unknown,
    )
    .summary("no known format matches: nothing about the content can be said");
    candidate.fact(format!("the value has {}", analysis.describe()));
    if let Some(hint) = decoded_hint(value) {
        candidate.fact(hint);
    }
    candidate.fact("a single value cannot show whether it is random: only that it is too small, or has a pattern");
    candidate.findings = findings(&analysis, value);
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(value: &str) -> Vec<&'static str> {
        findings(&analyze(value), value)
            .iter()
            .map(|finding| finding.id)
            .collect()
    }

    #[test]
    fn counts_bits_from_the_alphabet() {
        assert_eq!(analyze("0123456789").max_bits.floor(), 33.0);
        assert_eq!(analyze("0123456789abcdef0123456789abcdef").max_bits, 128.0);
        assert_eq!(
            analyze("aB3-aB3-aB3-aB3-aB3-aB3").alphabet,
            "base64 characters"
        );
    }

    #[test]
    fn short_values_and_patterns_are_weak() {
        assert_eq!(ids("12345"), ["SP-ID-SHORT"]);
        assert_eq!(
            ids("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ["SP-ID-PATTERN"]
        );
        assert!(ids("abcdefghijklmnopqrstuvwxyz").contains(&"SP-ID-PATTERN"));
        assert!(ids("abcabcabcabcabcabcabcabcabc").contains(&"SP-ID-PATTERN"));
        assert!(ids("1798474827").contains(&"SP-ID-TIME"));
    }

    #[test]
    fn a_long_random_looking_value_has_no_finding() {
        assert_eq!(ids("kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsG").len(), 0);
        assert_eq!(ids("kF3x9Qm2LpA8vR7t"), ["SP-ID-MODEST"]);
    }

    #[test]
    fn tells_uuid_versions_apart() {
        assert_eq!(
            ids("123e4567-e89b-42d3-a456-426614174000"),
            Vec::<&str>::new()
        );
        assert_eq!(
            ids("123e4567-e89b-12d3-a456-426614174000"),
            ["SP-ID-UUID-TIME"]
        );
        assert_eq!(
            ids("123e4567-e89b-22d3-a456-426614174000"),
            ["SP-ID-UUID-TIME"]
        );
        assert_eq!(
            ids("123e4567-e89b-72d3-a456-426614174000"),
            ["SP-ID-UUID-V7"]
        );
    }
}
