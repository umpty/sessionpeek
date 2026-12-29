//! Text that anybody can read and change: key and value pairs, or words, plain or in base64 or hex.

use super::Subject;
use crate::b64::{self, Alphabet};
use crate::content::{self, Rendered};
use crate::model::{Candidate, Confidence, Field, Finding, Protection};

fn printable(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    text.bytes()
        .all(|byte| (0x20..0x7f).contains(&byte))
        .then_some(text)
}

fn has_word(text: &str) -> bool {
    text.as_bytes()
        .windows(3)
        .any(|window| window.iter().all(u8::is_ascii_alphabetic))
}

fn pairs(text: &str) -> Vec<(&str, &str)> {
    text.split([';', '&', ',', '|'])
        .filter_map(|part| part.trim().split_once('='))
        .filter(|(name, _)| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        })
        .collect()
}

const SIGNATURE_NAMES: &[&str] = &[
    "sig",
    "signature",
    "mac",
    "hmac",
    "hash",
    "digest",
    "checksum",
    "sign",
    "signed",
    "hsh",
];
const SIGNATURE_LENGTHS: &[usize] = &[32, 40, 48, 56, 64, 96, 128];
const SIGNATURE_BASE64_LENGTHS: &[usize] = &[22, 24, 27, 28, 32, 43, 44, 64, 86, 88];

/// Whether a part of a text has the length of a hash or the name of a signature: such a text may be signed.
pub(super) fn looks_signed(text: &str) -> bool {
    text.split([':', ';', '&', ',', '|', ' ', '\n'])
        .any(|part| {
            let (name, content) = part.split_once('=').unwrap_or(("", part));
            let content = content.trim();
            SIGNATURE_NAMES
                .iter()
                .any(|known| known.eq_ignore_ascii_case(name.trim()))
                || (SIGNATURE_LENGTHS.contains(&content.len())
                    && content.bytes().all(|byte| byte.is_ascii_hexdigit()))
                || (SIGNATURE_BASE64_LENGTHS.contains(&content.trim_end_matches(['=', '~']).len())
                    && content.len() >= 22
                    && content.bytes().any(|byte| byte.is_ascii_digit())
                    && content.bytes().any(|byte| byte.is_ascii_uppercase())
                    && content.bytes().any(|byte| byte.is_ascii_lowercase())
                    && content
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"+/-_=~".contains(&byte)))
        })
}

pub(super) fn detect(subject: &Subject) -> Vec<Candidate> {
    let value = subject.value;
    let hex_bytes = (value.len() >= 16
        && value.len().is_multiple_of(2)
        && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
    .then(|| b64::hex_decode(value))
    .flatten();
    let base64_bytes = (value.len() >= 12)
        .then(|| b64::decode(value, Alphabet::Either))
        .flatten();
    let decoded = hex_bytes
        .as_ref()
        .and_then(|bytes| printable(bytes.as_slice()))
        .map(|text| (text, "hex"))
        .or_else(|| {
            base64_bytes
                .as_ref()
                .and_then(|bytes| printable(bytes.as_slice()))
                .map(|text| (text, "base64"))
        });
    let (text, how) = match decoded {
        Some(found) => found,
        None if value.len() >= 8
            && value.bytes().all(|byte| (0x20..0x7f).contains(&byte))
            && pairs(value).len() >= 2 =>
        {
            (value, "plain")
        }
        None => return Vec::new(),
    };
    if text.len() < 8
        || !has_word(text)
        || text.starts_with(['{', '['])
        || text.starts_with("O:")
        || text.starts_with("a:")
    {
        return Vec::new();
    }
    let reveal = subject.context.reveal;
    let title = match how {
        "plain" => "Readable text".to_owned(),
        other => format!("Readable text in {other}"),
    };
    let mut candidate = Candidate::new(
        "readable-text",
        title,
        Confidence::Likely,
        Protection::Plain,
    )
    .summary("readable by anybody, and no signature recognised in it");
    let signed = looks_signed(text);
    if signed {
        "readable by anybody; a part of it looks like a signature, so it may be signed"
            .clone_into(&mut candidate.summary);
    }
    let mut rendered = Rendered::default();
    let list = pairs(text);
    if list.len() >= 2 {
        for (number, (name, content)) in list.iter().take(12).enumerate() {
            let shown = content::string(&mut rendered, name, content, reveal);
            candidate.fields.push(Field {
                name: if how == "plain" && !reveal {
                    format!("field {}", number + 1)
                } else {
                    content::safe_key(name)
                },
                shown,
            });
        }
        candidate.personal = rendered.personal;
        super::readable_personal(&mut candidate);
    } else {
        candidate.fact(format!("{} characters of text", text.len()));
    }
    if signed {
        candidate.fact("the signature, if it is one, cannot be checked here");
    } else {
        candidate.find(Finding::weak(
            "SP-UNSIGNED-READABLE",
            "the value is plain text and no signature was recognised in it: if nothing outside it signs it, whoever has it can read it and change what it says",
        ));
    }
    vec![candidate]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Context;

    fn found(value: &str) -> usize {
        detect(&Subject {
            value,
            name: None,
            scheme: None,
            context: Context {
                now: 0,
                reveal: true,
            },
        })
        .len()
    }

    #[test]
    fn reads_pairs_in_the_three_dresses() {
        assert_eq!(found("user=alice;role=admin;exp=1799"), 1);
        assert_eq!(found("dXNlcj1hbGljZTtyb2xlPWFkbWluO2V4cD0xNzk5"), 1);
        assert_eq!(found("757365723d616c6963653b726f6c653d61646d696e"), 1);
    }

    #[test]
    fn does_not_take_an_id_for_text() {
        assert_eq!(found("kF3x9Qm2LpA8vR7tYw1ZcB5n"), 0);
        assert_eq!(found("0123456789abcdef0123456789abcdef"), 0);
    }
}
