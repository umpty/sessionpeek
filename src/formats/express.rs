//! The signed values of Express, `cookie-signature`: `s:value.signature`, with a session id or JSON inside.

use zeroize::Zeroizing;

use super::{Parsed, Subject, attach_literal, opaque, parse_json, too_deep_fact};
use crate::b64::{self, Alphabet};
use crate::content;
use crate::model::{Candidate, Confidence, Mac, Protection, Scheme, Verifier};

pub(super) fn detect(subject: &Subject) -> Option<Candidate> {
    let rest = subject.value.strip_prefix("s:")?;
    let (inner, signature_text) = rest.rsplit_once('.')?;
    if inner.is_empty()
        || signature_text.len() != 43
        || !signature_text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
    {
        return None;
    }
    let signature = b64::decode(signature_text, Alphabet::Standard)?;
    let named = subject.name == Some("connect.sid");
    let mut candidate = Candidate::new(
        "express",
        "Express signed cookie (cookie-signature)",
        Confidence::Likely,
        Protection::Signed,
    );
    candidate.fact("signature HMAC-SHA256");
    if let Some(json_text) = inner.strip_prefix("j:") {
        let parsed = parse_json(json_text.as_bytes());
        too_deep_fact(&mut candidate, &parsed);
        candidate.summary = "signed, NOT encrypted: anybody who has it can read this".into();
        if let Parsed::Json(json) = &parsed {
            attach_literal(&mut candidate, json, subject.context.reveal);
        } else {
            candidate.fact("the value after j: is not JSON");
        }
    } else {
        let analysis = opaque::analyze(inner);
        if opaque::is_express_id(inner) && !opaque::holds_something_readable(inner) {
            if named {
                candidate.title = "Express session id (express-session)".into();
            }
            candidate.protection = Protection::IdOnly;
            candidate.summary = "signed id: the session data is kept on the server, and the id itself holds nothing of it".into();
            candidate.fact(format!("the id has {}", analysis.describe()));
            candidate
                .findings
                .extend(opaque::findings(&analysis, inner));
        } else {
            "signed, NOT encrypted: anybody who has it can read this"
                .clone_into(&mut candidate.summary);
            let shown = content::masked_text(inner, subject.context.reveal);
            candidate.fact(format!("the signed text is {shown}"));
        }
    }
    candidate.verifier = Some(Verifier {
        scheme: Scheme::Express,
        mac: Mac::Sha256,
        message: Zeroizing::new(inner.as_bytes().to_vec()),
        signature,
        name: subject.name.map(str::to_owned),
    });
    candidate.fact("no time inside: the server decides how long it is valid");
    Some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Context;

    fn analyze(value: &str, name: Option<&str>) -> Option<Candidate> {
        detect(&Subject {
            value,
            name,
            scheme: None,
            context: Context {
                now: 0,
                reveal: true,
            },
        })
    }

    const SIGNATURE: &str = "WVfQLISmYCc4CiG8PJfyZYiV2C/EaIwbb6aZ1c3rGZw";

    #[test]
    fn reads_a_signed_session_id() {
        let candidate = analyze(
            &format!("s:7RFsMGK-yzbB-nwtKfoGurCcA8EI4w2w.{SIGNATURE}"),
            Some("connect.sid"),
        )
        .unwrap();
        assert_eq!(candidate.protection, Protection::IdOnly);
        assert_eq!(candidate.fields.len(), 0);
    }

    #[test]
    fn reads_signed_json() {
        let candidate = analyze(
            &format!("s:j:{{\"theme\":\"dark\",\"n\":3}}.{SIGNATURE}"),
            None,
        )
        .unwrap();
        assert_eq!(candidate.protection, Protection::Signed);
        assert_eq!(candidate.fields[0].shown, "dark");
    }

    #[test]
    fn needs_the_whole_shape() {
        assert!(analyze("s:abc.short", None).is_none());
        assert!(analyze(&format!("x:abc.{SIGNATURE}"), None).is_none());
    }
}
