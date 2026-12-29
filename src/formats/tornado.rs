//! The signed values of Tornado, `create_signed_value`: fields with their lengths in front, separated by bars.

use zeroize::Zeroizing;

use super::{Parsed, Subject, attach, parse_json};
use crate::b64::{self, Alphabet};
use crate::content;
use crate::model::{Candidate, Confidence, Mac, Protection, Scheme, Verifier};
use crate::time;

fn field(part: &str) -> Option<&str> {
    let (length, content) = part.split_once(':')?;
    let length: usize = length.parse().ok()?;
    (length == content.len()).then_some(content)
}

fn version_one(subject: &Subject) -> Option<Candidate> {
    let parts: Vec<&str> = subject.value.split('|').collect();
    let [data, stamp, digest] = parts.as_slice() else {
        return None;
    };
    if data.is_empty()
        || !stamp.bytes().all(|byte| byte.is_ascii_digit())
        || stamp.len() != 10
        || digest.len() != 40
        || b64::hex_decode(digest).is_none()
        || b64::decode(data, Alphabet::Standard).is_none()
    {
        return None;
    }
    let mut candidate = Candidate::new(
        "tornado",
        "Tornado signed value (the old form)",
        Confidence::Likely,
        Protection::Signed,
    )
    .summary("signed, NOT encrypted: anybody who has it can read this");
    candidate.issued = stamp.parse().ok();
    candidate.fact("signature HMAC-SHA1 over the name of the cookie, the value and the time");
    Some(candidate)
}

pub(super) fn detect(subject: &Subject) -> Option<Candidate> {
    let value = subject.value;
    let parts: Vec<&str> = value.split('|').collect();
    if parts.len() == 3 {
        return version_one(subject);
    }
    let [version, key, stamp, name, data, digest] = parts.as_slice() else {
        return None;
    };
    if *version != "2" || *key != "1:0" || digest.len() != 64 {
        return None;
    }
    let signature = b64::hex_decode(digest)?;
    let issued: i64 = field(stamp)?.parse().ok()?;
    let name = field(name)?;
    let data = field(data)?;
    let bytes = b64::decode(data, Alphabet::Standard)?;
    let mut candidate = Candidate::new(
        "tornado",
        "Tornado signed value",
        Confidence::Certain,
        Protection::Signed,
    )
    .summary("signed, NOT encrypted: anybody who has it can read this");
    candidate.issued = Some(issued);
    candidate.fact(format!("made {}", time::format_utc(issued)));
    candidate.fact(format!(
        "cookie name {}",
        content::label(name, subject.context.reveal)
    ));
    candidate.fact("signature HMAC-SHA256; Tornado refuses it after 31 days unless the application sets another age");
    if let Parsed::Json(json) = parse_json(&bytes) {
        attach(&mut candidate, &json, subject.context.reveal);
    } else {
        let text = std::str::from_utf8(&bytes).unwrap_or("");
        candidate.fact(format!(
            "the content is {}",
            content::masked_text(text, subject.context.reveal)
        ));
    }
    let end = value.rfind('|')? + 1;
    candidate.verifier = Some(Verifier {
        scheme: Scheme::Express,
        mac: Mac::Sha256,
        message: Zeroizing::new(value.as_bytes()[..end].to_vec()),
        signature,
        name: None,
    });
    Some(candidate)
}
