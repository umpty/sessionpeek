//! Encrypted values of Laravel: base64 of a JSON envelope with `iv`, `value`, `mac` and `tag`.

use super::{Parsed, Subject, parse_json};
use crate::b64::{self, Alphabet};
use crate::model::{Candidate, Confidence, Protection};

pub(super) fn detect(subject: &Subject) -> Option<Candidate> {
    let bytes = b64::decode(subject.value, Alphabet::Standard)?;
    if bytes.first() != Some(&b'{') {
        return None;
    }
    let Parsed::Json(envelope) = parse_json(&bytes) else {
        return None;
    };
    let iv = b64::decode(envelope.get("iv")?.text()?, Alphabet::Standard)?;
    let value = b64::decode(envelope.get("value")?.text()?, Alphabet::Standard)?;
    let mac = envelope.get("mac")?.text()?;
    let tag = envelope.get("tag").and_then(|tag| tag.text()).unwrap_or("");
    let authenticated = match iv.len() {
        12 => !tag.is_empty(),
        16 => mac.len() == 64 && b64::hex_decode(mac).is_some(),
        _ => false,
    };
    if !authenticated || value.is_empty() {
        return None;
    }
    let cipher = if iv.len() == 12 {
        "AES-GCM"
    } else {
        "AES-CBC with a signature"
    };
    let mut candidate = Candidate::new(
        "laravel",
        "Laravel encrypted value",
        Confidence::Certain,
        Protection::Encrypted,
    )
    .summary("encrypted: only the holder of the application key can read it");
    candidate.fact(format!("{cipher}, {} bytes of content", value.len()));
    candidate.fact("what is inside (a session id, or data), and when it ends, cannot be seen");
    Some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Context;

    #[test]
    fn needs_the_whole_envelope() {
        let value = "eyJhIjoxfQ==";
        assert!(
            detect(&Subject {
                value,
                name: None,
                scheme: None,
                context: Context {
                    now: 0,
                    reveal: true
                }
            })
            .is_none()
        );
    }
}
