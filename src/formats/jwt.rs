//! JSON Web Tokens (RFC 7519, 7515) and encrypted ones (RFC 7516), judged by RFC 8725.

use zeroize::Zeroizing;

use super::{Parsed, Subject, attach, parse_json, too_deep_fact};
use crate::b64::{self, Alphabet};
use crate::content;
use crate::json::Json;
use crate::model::{Candidate, Confidence, Finding, Mac, Protection, Scheme, Verifier};
use crate::time::{self, MAX_TIME};

const DAY: i64 = 86_400;

pub(super) fn detect(subject: &Subject) -> Option<Candidate> {
    let parts: Vec<&str> = subject.value.split('.').collect();
    if parts.len() != 3 && parts.len() != 5 {
        return None;
    }
    let header_bytes = b64::decode(parts[0], Alphabet::Either)?;
    let Parsed::Json(header) = parse_json(&header_bytes) else {
        return None;
    };
    if !header.is_object() {
        return None;
    }
    if parts.len() == 5 {
        return encrypted(&header, &parts, subject.context.reveal);
    }
    let algorithm = header.get("alg").and_then(Json::text);
    if header.get("alg").is_none() && header.get("typ").and_then(Json::text) != Some("JWT") {
        return None;
    }
    let signature = b64::decode(parts[2], Alphabet::Either);
    if parts[0].contains(['+', '/', '=']) || parts[1].contains(['+', '/', '=']) {
        return signed(subject, &header, algorithm, &parts, signature, true);
    }
    signed(subject, &header, algorithm, &parts, signature, false)
}

fn signed(
    subject: &Subject,
    header: &Json,
    algorithm: Option<&str>,
    parts: &[&str],
    signature: Option<Zeroizing<Vec<u8>>>,
    standard_alphabet: bool,
) -> Option<Candidate> {
    let context = subject.context;
    let shown_algorithm = content::algorithm(algorithm.unwrap_or("none"), context.reveal);
    let unsigned = algorithm.is_none_or(|name| name.eq_ignore_ascii_case("none"))
        || signature.as_ref().is_some_and(|bytes| bytes.is_empty());
    let mut candidate = if unsigned {
        Candidate::new(
            "jwt",
            "JWT without a signature",
            Confidence::Certain,
            Protection::Plain,
        )
        .summary(
            "NOT signed and NOT encrypted: anybody can read it, and anybody can make one like it",
        )
    } else {
        Candidate::new("jwt", "JWT", Confidence::Certain, Protection::Signed).summary(format!(
            "signed ({shown_algorithm}), NOT encrypted: anybody who has it can read this"
        ))
    };
    let payload_bytes = b64::decode(parts[1], Alphabet::Either)?;
    let parsed = parse_json(&payload_bytes);
    too_deep_fact(&mut candidate, &parsed);
    let mut claims = None;
    if let Parsed::Json(json) = parsed {
        if json.is_object() {
            claims = Some(json);
        } else {
            candidate.fact("the payload is JSON but not an object, so it holds no claims");
        }
    } else if !matches!(parsed, Parsed::TooDeep | Parsed::TooLarge) {
        candidate.title = "JWS (signed data, not claims)".into();
        candidate.fact("the payload is not JSON: it is signed data of another kind");
    }

    header_facts(&mut candidate, header, context.reveal);
    algorithm_findings(
        &mut candidate,
        algorithm,
        context.reveal,
        signature.as_ref().map(|bytes| bytes.len()),
    );
    if standard_alphabet {
        candidate.find(Finding::note("SP-JWT-ENCODING", "uses + / or = characters: JWT is base64url without padding, and some libraries refuse this"));
    }

    let mut repeated = header.repeated_names();
    if let Some(claims) = &claims {
        repeated.extend(claims.repeated_names());
    }
    if !repeated.is_empty() {
        let names: Vec<String> = repeated
            .iter()
            .map(|name| content::safe_key(name))
            .collect();
        candidate.find(Finding::weak(
            "SP-JWT-DUP",
            format!(
                "the name {} occurs twice in one object: programs disagree about which one counts",
                names.join(", ")
            ),
        ));
    }

    if let Some(claims) = &claims {
        attach(&mut candidate, claims, context.reveal);
        candidate
            .fields
            .retain(|field| !matches!(field.name.as_str(), "exp" | "nbf" | "iat"));
        times(&mut candidate, claims, context.now);
        let missing: Vec<&str> = ["iss", "aud"]
            .into_iter()
            .filter(|name| claims.get(name).is_none())
            .collect();
        if !missing.is_empty() {
            candidate.find(Finding::note(
                "SP-JWT-NO-ISS-AUD",
                format!("no {} claim: a server cannot check where the token comes from or who it is for (RFC 8725, sections 3.8 and 3.9)", missing.join(" and ")),
            ));
        }
    }

    if let (Some(signature), Some(mac)) = (signature, algorithm.and_then(mac_for))
        && !signature.is_empty()
    {
        candidate.verifier = Some(Verifier {
            scheme: Scheme::Jwt,
            mac,
            message: Zeroizing::new(format!("{}.{}", parts[0], parts[1]).into_bytes()),
            signature,
            name: subject.name.map(str::to_owned),
        });
    }
    Some(candidate)
}

fn mac_for(algorithm: &str) -> Option<Mac> {
    match algorithm {
        "HS256" => Some(Mac::Sha256),
        "HS384" => Some(Mac::Sha384),
        "HS512" => Some(Mac::Sha512),
        _ => None,
    }
}

fn header_facts(candidate: &mut Candidate, header: &Json, reveal: bool) {
    if header.get("typ").is_none() {
        candidate.find(Finding::note("SP-JWT-NO-TYP", "no typ in the header: a token of another kind from the same issuer cannot be told apart (RFC 8725, section 3.11)"));
    }
    if let Some(kid) = header.get("kid").and_then(Json::text) {
        candidate.fact(format!("key id {}", content::label(kid, reveal)));
        if kid.contains(['/', '\\', '\'', '"', ';', '%', '`', '$']) || kid.contains("..") {
            candidate.find(Finding::note(
                "SP-JWT-KID",
                "the key id holds characters used in file paths or queries: a server that looks the key up with it must not build a path or query from it",
            ));
        }
    }
    for name in ["jku", "x5u"] {
        if header.get(name).is_some() {
            candidate.find(Finding::note(
                "SP-JWT-KEYREF",
                format!("the header names an address for the key ({name}): a server that fetches it takes keys that the sender chose"),
            ));
        }
    }
    for name in ["jwk", "x5c"] {
        if header.get(name).is_some() {
            candidate.find(Finding::note(
                "SP-JWT-KEYREF",
                format!("the header carries its own key ({name}): a server must not use it to check the token itself"),
            ));
        }
    }
    if header.get("crit").is_some() {
        candidate.find(Finding::note("SP-JWT-CRIT", "the header has crit: a server that does not know every name in it must refuse the token"));
    }
}

fn algorithm_findings(
    candidate: &mut Candidate,
    algorithm: Option<&str>,
    reveal: bool,
    signature_length: Option<usize>,
) {
    let Some(algorithm) = algorithm else {
        candidate.find(Finding::weak("SP-JWT-NO-ALG", "the header names no algorithm (it is missing or null): there is nothing to say how the token is signed, and a server that guesses may accept it unsigned"));
        return;
    };
    let shown = content::algorithm(algorithm, reveal);
    if algorithm.eq_ignore_ascii_case("none") {
        candidate.find(Finding::weak(
            "SP-JWT-NONE",
            format!("the algorithm is {shown}: there is no signature, and a server that accepts it accepts any claims from anybody"),
        ));
        return;
    }
    if signature_length == Some(0) {
        candidate.find(Finding::weak(
            "SP-JWT-NO-SIG",
            format!("the signature is empty although the algorithm is {shown}"),
        ));
    } else if signature_length.is_none() {
        candidate.find(Finding::weak(
            "SP-JWT-NO-SIG",
            "the signature is not valid base64url",
        ));
    }
    if algorithm.starts_with("HS") {
        candidate.find(Finding::note(
            "SP-JWT-SHARED-SECRET",
            format!("{shown} uses one shared secret to sign and to check: whoever can check a token can make one, and a weak secret can be guessed from a single token"),
        ));
    }
    let expected = match algorithm {
        "HS256" => 32,
        "HS384" => 48,
        "HS512" => 64,
        _ => 0,
    };
    if expected > 0
        && let Some(length) = signature_length.filter(|length| *length > 0 && *length != expected)
    {
        candidate.find(Finding::note(
            "SP-JWT-SIG-SHORT",
            format!("the signature is {length} bytes and {shown} makes {expected}: the token may be cut, or the signature is not one"),
        ));
    }
    let known = [
        "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256",
        "ES384", "ES512", "ES256K", "EdDSA", "Ed25519", "Ed448",
    ];
    if !known.contains(&algorithm) {
        candidate.find(Finding::note(
            "SP-JWT-ALG-UNKNOWN",
            format!("the algorithm {shown} is not one of the registered ones"),
        ));
    }
}

fn times(candidate: &mut Candidate, claims: &Json, now: i64) {
    let issued = claims.get("iat").and_then(Json::number);
    let not_before = claims.get("nbf").and_then(Json::number);
    match claims.get("exp") {
        None => candidate.find(Finding::note(
            "SP-JWT-NO-EXP",
            "no exp claim: the token does not end unless the server limits it itself",
        )),
        Some(value) => match value.number() {
            None => candidate.find(Finding::weak(
                "SP-JWT-EXP-TYPE",
                "exp is not a number, so a server may refuse it or ignore it",
            )),
            Some(expiry) => expiry_facts(candidate, expiry, issued, now),
        },
    }
    if let Some(moment) = issued.and_then(time::whole_seconds) {
        candidate.issued = Some(moment);
        candidate.fact(format!("issued {}", time::format_utc(moment)));
    }
    if let Some(moment) = not_before
        .and_then(time::whole_seconds)
        .filter(|moment| *moment > now)
    {
        candidate.fact(format!(
            "not valid before {} ({})",
            time::format_utc(moment),
            time::relative(now, moment)
        ));
    }
}

fn expiry_facts(candidate: &mut Candidate, expiry: f64, issued: Option<f64>, now: i64) {
    let Some(moment) = time::whole_seconds(expiry).filter(|moment| *moment <= MAX_TIME) else {
        let guess = if time::whole_seconds(expiry / 1000.0).is_some_and(|moment| moment <= MAX_TIME)
        {
            " It looks like milliseconds were written where seconds are meant."
        } else {
            ""
        };
        candidate.fact("valid until after the year 9999");
        candidate.find(Finding::weak(
            "SP-JWT-EXP-MS",
            format!("exp is read as seconds and lies after the year 9999, so the token never ends.{guess}"),
        ));
        return;
    };
    candidate.expires = Some(moment);
    if moment < now {
        candidate.fact(format!(
            "expired {} ({})",
            time::format_utc(moment),
            time::relative(now, moment)
        ));
    } else {
        candidate.fact(format!(
            "valid until {} ({})",
            time::format_utc(moment),
            time::relative(now, moment)
        ));
    }
    let lifetime = issued
        .and_then(time::whole_seconds)
        .map_or(moment.saturating_sub(now), |value| {
            moment.saturating_sub(value)
        });
    if lifetime > 365 * DAY {
        candidate.find(Finding::note(
            "SP-JWT-LONG",
            format!(
                "the token lives for {}: a stolen one works as long",
                time::format_duration(lifetime)
            ),
        ));
    } else if lifetime > DAY {
        candidate.find(Finding::note("SP-JWT-LONG", format!("the token lives for {}: a stolen one works as long, and it cannot be taken back without a list on the server", time::format_duration(lifetime))));
    }
}

fn encrypted(header: &Json, parts: &[&str], reveal: bool) -> Option<Candidate> {
    let encryption = header.get("enc")?.text()?;
    let mut candidate = Candidate::new("jwe", "JWE", Confidence::Certain, Protection::Encrypted)
        .summary("encrypted: only the header can be read");
    if parts[1..]
        .iter()
        .any(|part| !part.is_empty() && b64::decode(part, Alphabet::Either).is_none())
    {
        candidate.confidence = Confidence::Likely;
        candidate.fact("a part is not valid base64url");
    }
    candidate.fact(format!(
        "content encrypted with {}",
        content::algorithm(encryption, reveal)
    ));
    if let Some(algorithm) = header.get("alg").and_then(Json::text) {
        candidate.fact(format!(
            "key wrapped with {}",
            content::algorithm(algorithm, reveal)
        ));
        if algorithm == "RSA1_5" {
            candidate.find(Finding::note("SP-JWE-RSA1_5", "RSA1_5 is open to guessing attacks on the padding: use RSA-OAEP (RFC 8725, section 3.3)"));
        }
    }
    if let Some(kid) = header.get("kid").and_then(Json::text) {
        candidate.fact(format!("key id {}", content::label(kid, reveal)));
    }
    candidate.fact("the content, and whether the server checks who sent it, cannot be seen");
    Some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Context;

    const NOW: i64 = 1_798_474_827;

    fn token(header: &str, payload: &str, signature: &str) -> String {
        let encode = |text: &str| {
            const ALPHABET: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let bytes = text.as_bytes();
            let mut out = String::new();
            for chunk in bytes.chunks(3) {
                let block = chunk.iter().enumerate().fold(0u32, |total, (index, byte)| {
                    total | u32::from(*byte) << (16 - 8 * index)
                });
                for index in 0..=chunk.len() {
                    out.push(char::from(
                        ALPHABET[(block >> (18 - 6 * index) & 63) as usize],
                    ));
                }
            }
            out
        };
        format!("{}.{}.{signature}", encode(header), encode(payload))
    }

    fn analyze(value: &str) -> Candidate {
        detect(&Subject {
            value,
            name: None,
            scheme: None,
            context: Context {
                now: NOW,
                reveal: true,
            },
        })
        .unwrap()
    }

    #[test]
    fn reads_claims_and_times() {
        let value = token(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"sub":"alice@example.com","exp":1798478427,"iat":1798474827,"iss":"https://x.example","aud":"api"}"#,
            "c2ln",
        );
        let candidate = analyze(&value);
        assert_eq!(candidate.title, "JWT");
        assert_eq!(candidate.fields[0].shown, "a***@example.com");
        assert!(
            candidate
                .facts
                .iter()
                .any(|fact| fact == "valid until 2026-12-28 17:20 UTC (in 60 min)"),
            "{:?}",
            candidate.facts
        );
        let ids: Vec<_> = candidate
            .findings
            .iter()
            .map(|finding| finding.id)
            .collect();
        assert_eq!(
            ids,
            [
                "SP-JWT-SHARED-SECRET",
                "SP-JWT-SIG-SHORT",
                "SP-READABLE-PERSONAL"
            ]
        );
    }

    #[test]
    fn milliseconds_make_a_token_that_never_ends() {
        let value = token(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"exp":1798478427000,"iss":"a","aud":"b"}"#,
            "c2ln",
        );
        let candidate = analyze(&value);
        let finding = candidate
            .findings
            .iter()
            .find(|finding| finding.id == "SP-JWT-EXP-MS")
            .unwrap();
        assert!(finding.text.contains("milliseconds"));
    }

    #[test]
    fn none_is_weak_in_any_spelling() {
        for algorithm in ["none", "None", "nOnE"] {
            let value = token(
                &format!(r#"{{"alg":"{algorithm}","typ":"JWT"}}"#),
                r#"{"exp":1798478427,"iss":"a","aud":"b"}"#,
                "",
            );
            assert!(
                analyze(&value)
                    .findings
                    .iter()
                    .any(|finding| finding.id == "SP-JWT-NONE"),
                "{algorithm}"
            );
        }
    }

    #[test]
    fn repeated_names_are_weak() {
        let value = token(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"sub":"a","sub":"admin","exp":1798478427,"iss":"a","aud":"b"}"#,
            "c2ln",
        );
        assert!(
            analyze(&value)
                .findings
                .iter()
                .any(|finding| finding.id == "SP-JWT-DUP" && finding.text.contains("sub"))
        );
    }

    #[test]
    fn a_header_without_alg_is_not_a_jwt() {
        assert!(
            detect(&Subject {
                value: &token(r#"{"a":1}"#, "{}", "c2ln"),
                name: None,
                scheme: None,
                context: Context {
                    now: NOW,
                    reveal: true
                }
            })
            .is_none()
        );
    }

    #[test]
    fn five_parts_are_encrypted() {
        let header = token(r#"{"alg":"A256KW","enc":"A128CBC-HS256"}"#, "x", "y");
        let value = format!("{}.a.b.c.d", header.split('.').next().unwrap());
        let candidate = analyze(&value);
        assert_eq!(candidate.format, "jwe");
        assert_eq!(candidate.protection, Protection::Encrypted);
    }
}
