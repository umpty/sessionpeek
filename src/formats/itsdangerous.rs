//! The values of itsdangerous, which is what the session cookie of Flask is: `payload.time.signature`.

use zeroize::Zeroizing;

use super::{Inflated, Parsed, Subject, attach, inflate, parse_json, too_deep_fact};
use crate::b64::{self, Alphabet};
use crate::model::{Candidate, Confidence, Finding, Mac, Protection, Scheme, Verifier};
use crate::time;

/// itsdangerous before 1.1 counted seconds from this moment instead of from 1970.
const OLD_EPOCH: i64 = 1_293_840_000;
const FLASK_DEFAULT_LIFETIME: i64 = 31 * 86_400;

pub(super) fn plausible(time: i64) -> bool {
    (1_104_537_600..4_102_444_800).contains(&time)
}

fn digest(length: usize) -> Option<(&'static str, Option<Mac>)> {
    match length {
        16 => Some(("MD5", None)),
        20 => Some(("HMAC-SHA1", Some(Mac::Sha1))),
        28 => Some(("HMAC-SHA224", None)),
        32 => Some(("HMAC-SHA256", Some(Mac::Sha256))),
        48 => Some(("HMAC-SHA384", None)),
        64 => Some(("HMAC-SHA512", None)),
        _ => None,
    }
}

fn time_facts(candidate: &mut Candidate, stamp: (i64, bool), object: bool, now: i64) {
    let (moment, from_2011) = stamp;
    candidate.issued = Some(moment);
    let until = moment + FLASK_DEFAULT_LIFETIME;
    candidate.expires = object.then_some(until);
    candidate.fact(format!("made {}", time::format_utc(moment)));
    if object {
        candidate.fact(format!(
            "if this is a Flask session: Flask accepts it for 31 days by default, here until {} ({}); Starlette and FastAPI sessions use 14 days; the application can set another time",
            time::format_utc(until),
            time::relative(now, until)
        ));
    } else {
        candidate.fact("how long it is accepted is set by the application");
    }
    if from_2011 {
        candidate.fact("its time counts from 2011, as itsdangerous before 1.1 did: a guess from the size of the number");
        candidate.find(Finding::note("SP-ITSDANGEROUS-OLD", "written by an itsdangerous older than 1.1: the library and the framework have had fixes since"));
    }
}

pub(super) fn detect(subject: &Subject) -> Option<Candidate> {
    let value = subject.value;
    let (compressed, rest) = value
        .strip_prefix('.')
        .map_or((false, value), |rest| (true, rest));
    let parts: Vec<&str> = rest.split('.').collect();
    let first_ok = if compressed {
        b64::is_url_safe(parts[0])
    } else {
        parts[0].len() >= 2 && b64::decode(parts[0], Alphabet::Either).is_some()
    };
    if !(2..=3).contains(&parts.len())
        || !first_ok
        || parts[1..].iter().any(|part| !b64::is_url_safe(part))
    {
        return None;
    }
    let signature = b64::decode(parts[parts.len() - 1], Alphabet::Url)?;
    let (algorithm, mac) = digest(signature.len())?;
    let payload = b64::decode(parts[0], Alphabet::Either)?;
    let stamp = if parts.len() == 3 {
        let raw = i64::try_from(b64::big_endian(&b64::decode(parts[1], Alphabet::Url)?)?).ok()?;
        let counted_from_2011 = raw < OLD_EPOCH;
        let moment = if counted_from_2011 {
            raw + OLD_EPOCH
        } else {
            raw
        };
        plausible(moment).then_some((moment, counted_from_2011))?
    } else {
        (0, false)
    };

    let body: Zeroizing<Vec<u8>> = if compressed {
        match inflate(&payload) {
            Inflated::Bytes(bytes) => bytes,
            Inflated::TooLarge | Inflated::Broken => Zeroizing::new(Vec::new()),
        }
    } else {
        payload
    };
    let parsed = parse_json(&body);
    let json_ok = matches!(parsed, Parsed::Json(_));
    let confidence = match (json_ok, parts.len()) {
        (true, 3) => Confidence::Certain,
        (true, _) => Confidence::Likely,
        (false, _) => Confidence::Guess,
    };
    let timed = parts.len() == 3;
    let object = matches!(&parsed, Parsed::Json(json) if json.is_object());
    let mut candidate = Candidate::new(
        "itsdangerous",
        "itsdangerous signed value",
        confidence,
        Protection::Signed,
    )
    .summary("signed, NOT encrypted: anybody who has it can read this");
    candidate.fact(format!("signature {algorithm}"));
    if compressed {
        candidate.fact("the payload is compressed with zlib");
        if body.is_empty() {
            candidate.fact("the compressed payload is damaged or expands beyond what is read here, so it was not read");
        }
    }
    too_deep_fact(&mut candidate, &parsed);
    match &parsed {
        Parsed::Json(json) => attach(&mut candidate, json, subject.context.reveal),
        Parsed::NotJson if !body.is_empty() => candidate.fact(
            "the payload is not JSON (another serializer such as pickle?), so it was not read",
        ),
        _ => {}
    }
    if timed {
        time_facts(&mut candidate, stamp, object, subject.context.now);
    } else {
        candidate.fact("no time inside: the signature never ends by itself");
    }
    if let Some(mac) = mac {
        let cut = rest.rfind('.').unwrap_or(0);
        let message_end = value.len() - rest.len() + cut;
        candidate.verifier = Some(Verifier {
            scheme: Scheme::Itsdangerous,
            mac,
            message: Zeroizing::new(value.as_bytes()[..message_end].to_vec()),
            signature,
            name: subject.name.map(str::to_owned),
        });
    }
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
            context: Context {
                now: 1_798_474_827,
                reveal: true,
            },
        })
    }

    #[test]
    fn reads_a_flask_cookie() {
        let candidate = analyze("eyJ1c2VyX2lkIjo0NzExLCJlbWFpbCI6ImFsaWNlQGV4YW1wbGUuY29tIiwicm9sZSI6ImFkbWluIn0.azKJOA.i5fbZSLRHYOkA4nGM99tg7ps5Lk").unwrap();
        assert_eq!(candidate.confidence, Confidence::Certain);
        assert_eq!(candidate.issued, Some(1_798_474_040));
        let shown: Vec<_> = candidate
            .fields
            .iter()
            .map(|field| (field.name.as_str(), field.shown.as_str()))
            .collect();
        assert_eq!(
            shown,
            [
                ("user_id", "4711"),
                ("email", "a***@example.com"),
                ("role", "admin")
            ]
        );
        assert_eq!(candidate.personal, ["email"]);
    }

    #[test]
    fn a_time_that_is_not_a_time_is_not_flask() {
        assert!(analyze("eyJhIjoxfQ.______8.i5fbZSLRHYOkA4nGM99tg7ps5Lk").is_none());
    }

    #[test]
    fn a_wrong_signature_length_is_not_flask() {
        assert!(analyze("eyJhIjoxfQ.azKJOA.i5fbZSLRHYOkA4nGM99t").is_none());
    }
}
