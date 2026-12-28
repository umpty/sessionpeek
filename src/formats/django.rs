//! The values of `django.core.signing`: `value:time:signature`, also the session cookie that holds its data.

use zeroize::Zeroizing;

use super::itsdangerous::plausible;
use super::{Inflated, Parsed, Subject, attach, inflate, parse_json, too_deep_fact};
use crate::b64::{self, Alphabet};
use crate::content::{self, Rendered};
use crate::model::{Candidate, Confidence, Finding, Mac, Protection, Scheme, Verifier};
use crate::time;

pub(super) fn detect(subject: &Subject) -> Option<Candidate> {
    let value = subject.value;
    let (before_signature, signature_text) = value.rsplit_once(':')?;
    let signature =
        b64::decode(signature_text, Alphabet::Url).filter(|_| b64::is_url_safe(signature_text))?;
    let mac = match signature.len() {
        20 => Mac::Sha1,
        32 => Mac::Sha256,
        _ => return None,
    };
    let timed = before_signature.rsplit_once(':').and_then(|(body, text)| {
        let moment = i64::try_from(b64::decode_base62(text)?)
            .ok()
            .filter(|moment| plausible(*moment))?;
        Some((body, moment))
    });
    let (body, stamp) = match timed {
        Some((body, moment)) => (body, Some(moment)),
        None => (before_signature, None),
    };
    if body.is_empty() {
        return None;
    }
    let (compressed, encoded) = body
        .strip_prefix('.')
        .map_or((false, body), |rest| (true, rest));
    let decoded = b64::is_url_safe(encoded)
        .then(|| b64::decode(encoded, Alphabet::Url))
        .flatten();
    let bytes = match (&decoded, compressed) {
        (Some(bytes), true) => match inflate(bytes) {
            Inflated::Bytes(out) => Some(out),
            _ => None,
        },
        (Some(bytes), false) => Some(Zeroizing::new(bytes.to_vec())),
        (None, _) => None,
    };
    let parsed = bytes.as_ref().map(|bytes| parse_json(bytes));
    let json_ok = matches!(parsed, Some(Parsed::Json(_)));

    let (title, confidence) = match (stamp.is_some(), json_ok) {
        (true, true) => (
            "Django signed value (signing.dumps, or a signed_cookies session)",
            Confidence::Certain,
        ),
        (true, false) => (
            "Django signed value (signed cookie or TimestampSigner)",
            Confidence::Guess,
        ),
        (false, true) => ("Django signed value without a time", Confidence::Likely),
        (false, false) => return None,
    };
    let mut candidate = Candidate::new("django", title, confidence, Protection::Signed)
        .summary("signed, NOT encrypted: anybody who has it can read this");
    candidate.fact(format!(
        "signature HMAC-{}",
        if mac == Mac::Sha1 { "SHA1" } else { "SHA256" }
    ));
    if mac == Mac::Sha1 {
        candidate.find(Finding::note(
            "SP-DJANGO-SHA1",
            "signed with SHA1, the default of Django before 3.1; newer versions sign with SHA256",
        ));
    }
    if let Some(parsed) = &parsed {
        too_deep_fact(&mut candidate, parsed);
    }
    match parsed {
        Some(Parsed::Json(json)) => attach(&mut candidate, &json),
        _ if decoded.is_none() => {
            let mut rendered = Rendered::default();
            let shown = content::string(&mut rendered, "value", body);
            candidate.fact(format!("the signed text is {shown}"));
            candidate.personal = rendered.personal;
            super::readable_personal(&mut candidate);
        }
        _ => candidate
            .fact("the signed value is not JSON, so it was not read (pickle in old versions?)"),
    }
    if let Some(moment) = stamp {
        candidate.issued = Some(moment);
        candidate.fact(format!("made {}", time::format_utc(moment)));
        candidate.fact("how long Django accepts it is set by the application (max_age); a session in a cookie uses SESSION_COOKIE_AGE, 14 days by default");
    } else {
        candidate.fact("no time inside: the signature never ends by itself");
    }
    candidate.verifier = Some(Verifier {
        scheme: Scheme::Django,
        mac,
        message: Zeroizing::new(before_signature.as_bytes().to_vec()),
        signature: signature.to_vec(),
    });
    Some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Context;

    fn analyze(value: &str) -> Option<Candidate> {
        detect(&Subject {
            value,
            name: None,
            scheme: None,
            context: Context { now: 1_798_474_827 },
        })
    }

    #[test]
    fn a_colon_text_is_not_django_without_a_signature_shape() {
        assert!(analyze("a:b:c").is_none());
        assert!(analyze("http://example.com:8080/x").is_none());
    }

    #[test]
    fn a_signature_shape_with_a_plain_text_is_a_guess() {
        let candidate =
            analyze("dark-1:1xiDSV:0pB8mYh1Qm3bK0pI0m2b7mQ0r8Xg8k1m9Qv2c6RZ7sA").unwrap();
        assert_eq!(candidate.confidence, Confidence::Guess);
    }
}
