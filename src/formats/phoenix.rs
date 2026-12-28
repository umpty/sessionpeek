//! Values of Plug.Crypto, which Phoenix uses for sessions and tokens: `SFMyNTY.payload.signature`, and the encrypted `XCP.` form.

use super::etf;
use super::{Subject, attach};
use crate::b64::{self, Alphabet};
use crate::json::Json;
use crate::model::{Candidate, Confidence, Protection};
use crate::time;

pub(super) fn detect(subject: &Subject) -> Option<Candidate> {
    let value = subject.value;
    if let Some(rest) = value.strip_prefix("XCP.") {
        let bytes = b64::decode(rest, Alphabet::Url).filter(|_| b64::is_url_safe(rest))?;
        if bytes.len() < 28 {
            return None;
        }
        let mut candidate = Candidate::new(
            "phoenix-encrypted",
            "Plug.Crypto encrypted value (Phoenix session or token)",
            Confidence::Likely,
            Protection::Encrypted,
        )
        .summary("encrypted: only the holder of secret_key_base can read it");
        candidate.fact(format!("{} bytes of content", bytes.len()));
        candidate.fact("what is inside, and when it ends, cannot be seen");
        return Some(candidate);
    }
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 3 || parts[0] != "SFMyNTY" {
        return None;
    }
    let signature =
        b64::decode(parts[2], Alphabet::Url).filter(|signature| signature.len() == 32)?;
    let payload = b64::decode(parts[1], Alphabet::Url).filter(|_| b64::is_url_safe(parts[1]))?;
    drop(signature);
    let mut candidate = Candidate::new(
        "phoenix-signed",
        "Plug.Crypto signed value (Phoenix session or token)",
        Confidence::Likely,
        Protection::Signed,
    )
    .summary("signed, NOT encrypted: anybody who has it can read this");
    candidate.fact("signature HMAC-SHA256");
    match etf::decode(&payload) {
        Ok(term) => {
            candidate.confidence = Confidence::Certain;
            token_shape(&mut candidate, &term, subject.context);
        }
        Err(_) => candidate
            .fact("the content is not Erlang data that this tool reads, so it was not read"),
    }
    Some(candidate)
}

fn token_shape(candidate: &mut Candidate, term: &Json, context: crate::model::Context) {
    let now = context.now;
    if let Json::Array(items) = term
        && items.len() == 3
        && let (Some(signed_at), Some(max_age)) = (items[1].number(), items[2].number())
        && signed_at > 1e12
        && signed_at < 1e14
    {
        attach(candidate, &items[0], context.reveal);
        let Some(moment) = time::whole_seconds(signed_at / 1000.0) else {
            return;
        };
        candidate.issued = Some(moment);
        candidate.fact(format!("made {}", time::format_utc(moment)));
        let seconds = time::whole_seconds(max_age).unwrap_or(0);
        let until = moment.saturating_add(seconds);
        candidate.expires = Some(until);
        candidate.fact(format!(
            "the signer wrote a maximum age of {}, so it ends {} ({})",
            time::format_duration(seconds),
            time::format_utc(until),
            time::relative(now, until)
        ));
        return;
    }
    attach(candidate, term, context.reveal);
    candidate.fact("no time inside: it ends when the cookie does, or when the server says");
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
    fn reads_a_signed_session() {
        let candidate = analyze("SFMyNTY.g3QAAAADbQAAAAVlbWFpbG0AAAARdXNlcjBAZXhhbXBsZS5jb21tAAAABHJvbGVtAAAABHVzZXJtAAAAB3VzZXJfaWRiAAAD6A.i--iUJ99EnidQCikR7r7gSOKZ9OEXYac_chse1tlD3c").unwrap();
        assert_eq!(candidate.confidence, Confidence::Certain);
        assert_eq!(candidate.fields[0].shown, "u***@example.com");
    }

    #[test]
    fn reads_a_token_with_its_times() {
        let candidate = analyze("SFMyNTY.g2gDdAAAAAJ3B3VzZXJfaWRiAAAD6HcFZW1haWxtAAAAEXVzZXIwQGV4YW1wbGUuY29tbgYAgU12vaIBYgABUYA.WbFt3tKTm3Gub2bnOxSsle0BHLtYT9dbyI0KSmp-Gac").unwrap();
        assert!(candidate.issued.is_some());
        assert!(
            candidate
                .facts
                .iter()
                .any(|fact| fact.contains("maximum age of 24 h")),
            "{:?}",
            candidate.facts
        );
    }
}
