//! Shapes that name no framework: base64 of JSON, plain JSON, a signature cookie, and HTTP Basic credentials.

use super::{Parsed, Subject, attach, attach_literal, parse_json, too_deep_fact};
use crate::b64::{self, Alphabet};
use crate::content::{self, Rendered};
use crate::json::Json;
use crate::model::{Candidate, Confidence, Finding, Protection};

pub(super) fn detect(subject: &Subject) -> Vec<Candidate> {
    let value = subject.value;
    let mut found = Vec::new();
    if value.starts_with('{') {
        let parsed = parse_json(value.as_bytes());
        if let Parsed::Json(json) = &parsed {
            let mut candidate =
                Candidate::new("json", "JSON text", Confidence::Likely, Protection::Plain)
                    .summary("plain, and no signature recognised in it: anybody can read it");
            attach_literal(&mut candidate, json, subject.context.reveal);
            unsigned(&mut candidate, json, "plain JSON");
            found.push(candidate);
        }
        return found;
    }
    if let Some(rest) = value.strip_prefix("j:")
        && rest.starts_with(['{', '['])
        && let Parsed::Json(json) = parse_json(rest.as_bytes())
    {
        let mut candidate = Candidate::new(
            "json",
            "JSON with j: in front (as Express writes an object)",
            Confidence::Likely,
            Protection::Plain,
        )
        .summary("plain, and no signature recognised in it: anybody can read it");
        attach_literal(&mut candidate, &json, subject.context.reveal);
        unsigned(&mut candidate, &json, "JSON with j: in front");
        return vec![candidate];
    }
    if value.len() >= 8
        && value.len().is_multiple_of(2)
        && let Some(bytes) = b64::hex_decode(value)
        && matches!(bytes.first(), Some(b'{' | b'['))
        && let Parsed::Json(json) = parse_json(&bytes)
    {
        let mut candidate =
            Candidate::new("json", "Hex of JSON", Confidence::Likely, Protection::Plain)
                .summary("plain, and no signature recognised in it: anybody can read it");
        attach(&mut candidate, &json, subject.context.reveal);
        unsigned(&mut candidate, &json, "hex of JSON");
        return vec![candidate];
    }
    if let Some(bytes) = b64::decode(value, Alphabet::Either)
        && matches!(bytes.first(), Some(b'{' | b'['))
    {
        let parsed = parse_json(&bytes);
        if let Parsed::Json(json) = &parsed {
            let mut candidate = Candidate::new(
                "base64-json",
                "Base64 of JSON",
                Confidence::Likely,
                Protection::Plain,
            )
            .summary("readable by anybody, and no signature recognised in it");
            attach(&mut candidate, json, subject.context.reveal);
            signature_field(&mut candidate, json);
            candidate.fact("a framework such as cookie-session keeps the signature in a second cookie, named like this one with .sig added");
            found.push(candidate);
        } else if matches!(parsed, Parsed::TooDeep | Parsed::TooLarge) {
            let mut candidate = Candidate::new(
                "base64-json",
                "Base64 of JSON",
                Confidence::Guess,
                Protection::Plain,
            );
            too_deep_fact(&mut candidate, &parsed);
            found.push(candidate);
        }
    }
    if let Some(name) = subject.name
        && name.len() > 4
        && name.is_char_boundary(name.len() - 4)
        && name[name.len() - 4..].eq_ignore_ascii_case(".sig")
        && value.len() == 27
        && b64::is_url_safe(value)
    {
        let mut candidate = Candidate::new("keygrip", "Signature cookie (keygrip, as cookie-session writes it)", Confidence::Likely, Protection::Signed)
            .summary("a signature of the cookie with the same name without .sig: it holds no data of its own");
        candidate.fact("HMAC-SHA1 of the other cookie, 20 bytes");
        found.push(candidate);
    }
    found
}

fn signature_field(candidate: &mut Candidate, json: &Json) -> bool {
    let signed = [
        "sig",
        "signature",
        "mac",
        "hmac",
        "hash",
        "digest",
        "checksum",
    ]
    .iter()
    .any(|name| json.get(name).is_some());
    if signed {
        candidate.fact("a field of it is named like a signature, which cannot be checked here");
    }
    signed
}

fn unsigned(candidate: &mut Candidate, json: &Json, what: &str) {
    if signature_field(candidate, json) {
        return;
    }
    candidate.find(Finding::weak(
        "SP-UNSIGNED-READABLE",
        format!(
            "the value is {what} and no signature was recognised in it: if nothing outside it signs it, whoever has it can read it and change what it says"
        ),
    ));
}

pub(super) fn basic(subject: &Subject) -> Vec<Candidate> {
    let Some(bytes) = b64::decode(subject.value, Alphabet::Standard) else {
        return Vec::new();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    let Some((user, password)) = text.split_once(':') else {
        return Vec::new();
    };
    let mut rendered = Rendered::default();
    let shown = content::string(&mut rendered, "username", user, subject.context.reveal);
    let mut candidate = Candidate::new("basic", "HTTP Basic credentials", Confidence::Certain, Protection::Plain)
        .summary("not protected: the user name and the password in base64, which anybody who sees the header can undo");
    candidate.fact(format!("user name {shown}"));
    candidate.fact(format!(
        "a password of {} characters, which is never shown",
        password.chars().count()
    ));
    candidate.personal = rendered.personal;
    candidate.find(Finding::weak(
        "SP-BASIC",
        "the password is sent with every request and is readable by anybody who sees the header: over plain HTTP that is anybody on the network, in a log it is anybody with the log",
    ));
    vec![candidate]
}
