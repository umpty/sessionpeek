//! The cookies of Rails: signed ones `data--digest`, encrypted ones with AES-GCM `data--iv--tag`, and the older AES-CBC form.

use super::{Parsed, Subject, attach, parse_json, too_deep_fact};
use crate::b64::{self, Alphabet};
use crate::content;
use crate::json::Json;
use crate::model::{Candidate, Confidence, Finding, Protection};
use crate::time;

pub(super) fn detect(subject: &Subject) -> Option<Candidate> {
    let parts: Vec<&str> = subject.value.split("--").collect();
    if parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    match parts.len() {
        2 => two_parts(&parts, subject),
        3 => gcm(&parts),
        _ => None,
    }
}

fn gcm(parts: &[&str]) -> Option<Candidate> {
    let data = b64::decode(parts[0], Alphabet::Standard)?;
    let iv = b64::decode(parts[1], Alphabet::Standard)?;
    let tag = b64::decode(parts[2], Alphabet::Standard)?;
    if iv.len() != 12 || tag.len() != 16 || data.is_empty() {
        return None;
    }
    let mut candidate = Candidate::new(
        "rails-encrypted",
        "Rails encrypted cookie (AES-GCM)",
        Confidence::Certain,
        Protection::Encrypted,
    )
    .summary("encrypted: only the holder of secret_key_base can read it");
    candidate.fact(format!(
        "{} bytes of content, a 12 byte iv and a 16 byte tag",
        data.len()
    ));
    candidate.fact("what is inside, and when it ends, cannot be seen");
    Some(candidate)
}

fn two_parts(parts: &[&str], subject: &Subject) -> Option<Candidate> {
    let digest = parts[1];
    let algorithm = match digest.len() {
        40 => "SHA1",
        64 => "SHA256",
        128 => "SHA512",
        _ => return None,
    };
    b64::hex_decode(digest)?;
    let data = b64::decode(parts[0], Alphabet::Either)?;
    if let Some(inner) = std::str::from_utf8(&data)
        .ok()
        .filter(|text| text.contains("--"))
    {
        let pieces: Vec<&str> = inner.split("--").collect();
        if pieces.len() == 2
            && b64::decode(pieces[0], Alphabet::Standard).is_some()
            && b64::decode(pieces[1], Alphabet::Standard).is_some_and(|iv| iv.len() == 16)
        {
            let mut candidate = Candidate::new(
                "rails-encrypted",
                "Rails encrypted cookie (AES-CBC, signed)",
                Confidence::Certain,
                Protection::Encrypted,
            )
            .summary("encrypted: only the holder of secret_key_base can read it");
            candidate.fact(format!("signed with {algorithm}"));
            candidate.find(Finding::note(
                "SP-RAILS-CBC",
                "the older form of Rails, AES-CBC with a separate signature: Rails 5.2 and newer use AES-GCM",
            ));
            return Some(candidate);
        }
    }
    if data.len() > 2 && data[0] == 4 && data[1] == 8 {
        let mut candidate = Candidate::new(
            "rails-marshal",
            "Rails signed cookie with a Ruby object",
            Confidence::Likely,
            Protection::Signed,
        )
        .summary("signed, NOT encrypted: anybody who has it can read this");
        candidate.fact(format!("signed with {algorithm}"));
        candidate.find(Finding::note(
            "SP-RAILS-MARSHAL",
            "the content is Ruby Marshal data: whoever learns the secret can make the server load objects of their choice, which runs code. Rails has used JSON since 4.1",
        ));
        return Some(candidate);
    }
    let parsed = parse_json(&data);
    let Parsed::Json(json) = &parsed else {
        return None;
    };
    let mut candidate = Candidate::new(
        "rails-signed",
        "Rails signed cookie",
        Confidence::Certain,
        Protection::Signed,
    )
    .summary("signed, NOT encrypted: anybody who has it can read this");
    candidate.fact(format!("signed with {algorithm}"));
    too_deep_fact(&mut candidate, &parsed);
    if let Some(envelope) = json.get("_rails") {
        envelope_content(&mut candidate, envelope, subject.context);
    } else {
        candidate.confidence = Confidence::Likely;
        attach(&mut candidate, json, subject.context.reveal);
    }
    Some(candidate)
}

fn envelope_content(candidate: &mut Candidate, envelope: &Json, context: crate::model::Context) {
    let now = context.now;
    if let Some(message) = envelope
        .get("message")
        .and_then(Json::text)
        .and_then(|text| b64::decode(text, Alphabet::Either))
    {
        match parse_json(&message) {
            Parsed::Json(json) => attach(candidate, &json, context.reveal),
            _ => candidate.fact("the message inside is not JSON, so it was not read"),
        }
    }
    if let Some(purpose) = envelope.get("pur").and_then(Json::text) {
        candidate.fact(format!(
            "made for {}: Rails refuses it under any other name",
            content::label(purpose, context.reveal)
        ));
    }
    match envelope.get("exp").and_then(Json::text) {
        Some(expiry) => {
            let seconds = expiry.split(['.', 'Z']).next().unwrap_or("");
            match time::parse_instant(seconds) {
                Some(moment) => {
                    candidate.expires = Some(moment);
                    candidate.fact(format!(
                        "valid until {} ({})",
                        time::format_utc(moment),
                        time::relative(now, moment)
                    ));
                }
                None => candidate.fact("it has an end time that could not be read"),
            }
        }
        None => candidate
            .fact("no end time inside: Rails accepts it for as long as the secret stays the same"),
    }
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
    fn reads_the_envelope_of_a_signed_cookie() {
        let value = "eyJfcmFpbHMiOnsibWVzc2FnZSI6ImV5SjBhR1Z0WlNJNkltUmhjbXNpTENKdUlqb3dmUT09IiwiZXhwIjoiMjAyNi0xMi0yOFQxNzoyMTo1My42NDFaIiwicHVyIjoiY29va2llLnByZWZzIn19--b54b1ea47f9c763e397730c871af7fccd18bcbe1";
        let candidate = analyze(value).unwrap();
        assert_eq!(candidate.format, "rails-signed");
        assert_eq!(candidate.fields[0].shown, "dark");
        assert!(
            candidate
                .facts
                .iter()
                .any(|fact| fact.contains("cookie.prefs"))
        );
        assert!(
            candidate
                .facts
                .iter()
                .any(|fact| fact.starts_with("valid until 2026-12-28 17:21 UTC"))
        );
    }

    #[test]
    fn two_dashes_inside_text_are_not_rails() {
        assert!(analyze("a--b").is_none());
        assert!(analyze("one--two--three").is_none());
    }
}
