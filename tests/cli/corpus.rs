//! Values made by the real frameworks, with keys of our own, and what the program says about each.
//! The truth is what the framework wrote down when it made the value.

use std::collections::BTreeSet;
use std::fs;

use serde_json::Value;
use sessionpeek::analyze::ItemReport;
use sessionpeek::model::{Candidate, Confidence, Protection, Severity};

use crate::common::reports;

fn rows(file: &str) -> Vec<Value> {
    let path = format!("{}/tests/fixtures/{file}.jsonl", env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn text(row: &Value, key: &str) -> String {
    row[key].as_str().unwrap().to_owned()
}

/// The candidates that the program stands behind.
fn standing(report: &ItemReport) -> Vec<&Candidate> {
    report
        .candidates
        .iter()
        .filter(|candidate| candidate.confidence >= Confidence::Likely)
        .collect()
}

fn only(report: &ItemReport) -> &Candidate {
    let standing = standing(report);
    assert_eq!(
        standing.len(),
        1,
        "{:?}",
        report
            .candidates
            .iter()
            .map(|c| (c.format, c.confidence))
            .collect::<Vec<_>>()
    );
    standing[0]
}

fn one(value: &str) -> ItemReport {
    let mut all = reports(value, false);
    assert_eq!(all.len(), 1, "{value}");
    all.remove(0)
}

fn mask_email(email: &str) -> String {
    let (local, domain) = email.split_once('@').unwrap();
    format!("{}***@{domain}", &local[..1])
}

/// What the program shows for a leaf of the payload, worked out again here from the original.
fn expected(value: &Value, key: &str) -> Option<String> {
    match value {
        Value::Number(number) => Some(number.to_string()),
        Value::String(string) if string.contains('@') => Some(mask_email(string)),
        Value::String(string) if key == "role" || key == "theme" => Some(string.clone()),
        _ => None,
    }
}

fn check_payload(candidate: &Candidate, payload: &Value) {
    let names: BTreeSet<String> = candidate
        .fields
        .iter()
        .map(|field| field.name.split('.').next().unwrap().to_owned())
        .collect();
    let wanted: BTreeSet<String> = payload.as_object().unwrap().keys().cloned().collect();
    assert_eq!(names, wanted);
    for (key, value) in payload.as_object().unwrap() {
        if let Some(want) = expected(value, key) {
            let field = candidate
                .fields
                .iter()
                .find(|field| &field.name == key)
                .unwrap();
            assert_eq!(field.shown, want, "{key}");
        }
    }
}

fn near(candidate: &Candidate, moment: i64, slack: i64) {
    let issued = candidate.issued.unwrap();
    assert!(
        (issued - moment).abs() <= slack,
        "{issued} against {moment}"
    );
}

#[test]
fn flask_cookies_are_read_as_the_framework_wrote_them() {
    let rows = rows("flask");
    assert_eq!(rows.len(), 100);
    let mut compressed = 0;
    for row in &rows {
        let report = one(&text(row, "value"));
        let candidate = only(&report);
        assert_eq!(
            (candidate.format, candidate.confidence, candidate.protection),
            ("itsdangerous", Confidence::Certain, Protection::Signed)
        );
        assert_eq!(candidate.issued, row["issued"].as_i64());
        check_payload(candidate, &row["payload"]);
        assert_eq!(candidate.personal, ["email"]);
        compressed += usize::from(row["compressed"].as_bool().unwrap());
    }
    assert!(compressed >= 5, "the corpus must hold compressed cookies");
}

#[test]
fn flask_cookies_of_itsdangerous_before_1_1_count_from_2011() {
    for row in rows("flask-old") {
        let report = one(&text(&row, "value"));
        let candidate = only(&report);
        assert_eq!(candidate.format, "itsdangerous");
        assert_eq!(candidate.issued, row["issued"].as_i64());
        assert!(
            candidate
                .facts
                .iter()
                .any(|fact| fact.contains("counts from 2011"))
        );
    }
}

#[test]
fn django_values_are_read_as_the_framework_wrote_them() {
    for row in rows("django") {
        let report = one(&text(&row, "value"));
        let candidate = only(&report);
        assert_eq!(
            (candidate.format, candidate.confidence),
            ("django", Confidence::Certain),
            "{}",
            row["value"]
        );
        near(candidate, row["issued_near"].as_i64().unwrap(), 3600);
        check_payload(candidate, &row["payload"]);
    }
}

#[test]
fn django_signed_cookies_with_plain_text_are_a_guess() {
    for row in rows("django-plain") {
        let report = one(&text(&row, "value"));
        let candidate = &report.candidates[0];
        assert_eq!(
            (candidate.format, candidate.confidence),
            ("django", Confidence::Guess)
        );
        let plain = text(&row, "text");
        let masked = format!("{}*** ({} characters)", &plain[..1], plain.len());
        assert!(
            candidate.facts.iter().any(|fact| fact.contains(&masked)),
            "{:?}",
            candidate.facts
        );
        assert!(!candidate.facts.iter().any(|fact| fact.contains(&plain)));
    }
}

#[test]
fn jwt_values_are_read_as_the_library_wrote_them() {
    let mut none = 0;
    for row in rows("jwt") {
        if row["note"].as_str() == Some("duplicate names") {
            continue;
        }
        let report = one(&text(&row, "value"));
        let candidate = only(&report);
        assert_eq!(
            (candidate.format, candidate.confidence),
            ("jwt", Confidence::Certain)
        );
        let algorithm = text(&row, "alg");
        if algorithm == "none" {
            assert!(
                candidate.summary.contains("NOT signed"),
                "{}",
                candidate.summary
            );
        } else {
            assert!(
                candidate.summary.contains(&format!("({algorithm})")),
                "{}",
                candidate.summary
            );
        }
        let claims = row["payload"].as_object().unwrap();
        let shown: BTreeSet<&str> = candidate
            .fields
            .iter()
            .map(|field| field.name.as_str())
            .collect();
        let wanted: BTreeSet<&str> = claims
            .keys()
            .map(String::as_str)
            .filter(|key| !matches!(*key, "exp" | "iat" | "nbf"))
            .collect();
        assert_eq!(shown, wanted);
        let ids: Vec<&str> = report.findings().iter().map(|finding| finding.id).collect();
        if algorithm == "none" {
            none += 1;
            assert!(ids.contains(&"SP-JWT-NONE"));
        } else {
            assert!(!ids.contains(&"SP-JWT-NONE"));
        }
        if let Some(issued) = claims.get("iat").and_then(Value::as_i64) {
            assert_eq!(candidate.issued, Some(issued));
        }
        if row["note"].as_str() == Some("exp in milliseconds") {
            assert!(ids.contains(&"SP-JWT-EXP-MS"));
        } else if let Some(expiry) = claims.get("exp").and_then(Value::as_i64) {
            assert_eq!(candidate.expires, Some(expiry));
            assert!(!ids.contains(&"SP-JWT-EXP-MS"));
        }
    }
    assert_eq!(none, 5);
}

#[test]
fn a_name_twice_in_a_token_is_weak() {
    let row = rows("jwt")
        .into_iter()
        .find(|row| row["note"].as_str() == Some("duplicate names"))
        .unwrap();
    let report = one(&text(&row, "value"));
    let ids: Vec<&str> = report.findings().iter().map(|finding| finding.id).collect();
    assert!(ids.contains(&"SP-JWT-DUP"), "{ids:?}");
    let text = report
        .findings()
        .into_iter()
        .find(|finding| finding.id == "SP-JWT-DUP")
        .unwrap()
        .text
        .clone();
    assert!(text.contains("alg") && text.contains("sub"), "{text}");
}

#[test]
fn encrypted_tokens_show_only_their_header() {
    for row in rows("jwe") {
        let report = one(&text(&row, "value"));
        let candidate = only(&report);
        assert_eq!(
            (candidate.format, candidate.protection),
            ("jwe", Protection::Encrypted)
        );
        assert!(
            candidate
                .facts
                .iter()
                .any(|fact| fact.contains(row["header"]["enc"].as_str().unwrap()))
        );
        assert_eq!(candidate.fields.len(), 0);
    }
}

#[test]
fn pickle_and_java_are_named_and_weak_and_never_loaded() {
    let pickles = rows("pickle");
    assert_eq!(pickles.len(), 48);
    for row in pickles {
        let report = one(&text(&row, "value"));
        let candidate = only(&report);
        assert_eq!(candidate.format, "pickle", "protocol {}", row["protocol"]);
        assert!(
            report
                .findings()
                .iter()
                .any(|finding| finding.id == "SP-PICKLE" && finding.severity == Severity::Weak)
        );
    }
    for row in rows("java") {
        let report = one(&text(&row, "value"));
        assert_eq!(only(&report).format, "java");
        assert!(report.findings().iter().any(
            |finding| finding.id == "SP-JAVA-SERIALIZED" && finding.severity == Severity::Weak
        ));
    }
}

#[test]
fn express_session_cookies_are_signed_ids() {
    for row in rows("express-session") {
        let report = one(&text(&row, "value"));
        let candidate = only(&report);
        assert_eq!(
            (candidate.format, candidate.confidence, candidate.protection),
            ("express", Confidence::Likely, Protection::IdOnly)
        );
        assert!(candidate.title.contains("express-session"));
        assert_eq!(candidate.fields.len(), 0);
        assert!(report.url_decoded >= 1);
        let ids: Vec<&str> = report.findings().iter().map(|finding| finding.id).collect();
        assert_eq!(
            ids.contains(&"SP-COOKIE-HTTPONLY"),
            !text(&row, "value").contains("HttpOnly")
        );
    }
}

#[test]
fn cookie_session_cookies_are_readable_json_with_a_signature_cookie() {
    let mut data = 0;
    let mut signatures = 0;
    for row in rows("cookie-session") {
        let report = one(&text(&row, "value"));
        let candidate = only(&report);
        if text(&row, "value").starts_with("session.sig=") {
            signatures += 1;
            assert_eq!(candidate.format, "keygrip");
        } else {
            data += 1;
            assert_eq!(candidate.format, "base64-json");
            assert_eq!(candidate.protection, Protection::Plain);
            check_payload(candidate, &row["payload"]);
        }
    }
    assert_eq!((data, signatures), (40, 40));
}

#[test]
fn cookie_parser_values_are_signed_text_or_json() {
    for row in rows("cookie-parser") {
        let report = one(&text(&row, "value"));
        let candidate = only(&report);
        assert_eq!(candidate.format, "express");
        let json = text(&row, "value").starts_with("prefs=");
        assert_eq!(candidate.protection, Protection::Signed);
        if json {
            assert_eq!(
                candidate
                    .fields
                    .iter()
                    .map(|field| field.name.as_str())
                    .collect::<Vec<_>>(),
                ["theme", "n"]
            );
        }
    }
}

#[test]
fn rails_cookies_are_signed_with_a_readable_envelope_or_encrypted() {
    for file in ["rails", "rails-legacy"] {
        let mut kinds = BTreeSet::new();
        for row in rows(file) {
            let report = one(&text(&row, "value"));
            let candidate = only(&report);
            let name = text(&row, "name");
            kinds.insert((name.clone(), candidate.format));
            if name == "prefs" {
                assert_eq!(
                    (candidate.format, candidate.protection),
                    ("rails-signed", Protection::Signed)
                );
                assert_eq!(
                    candidate
                        .fields
                        .iter()
                        .map(|field| field.name.as_str())
                        .collect::<Vec<_>>(),
                    ["theme", "n"]
                );
                assert!(
                    candidate
                        .facts
                        .iter()
                        .any(|fact| fact.contains("cookie.prefs"))
                );
                assert!(candidate.expires.is_some());
            } else {
                assert_eq!(
                    (candidate.format, candidate.protection),
                    ("rails-encrypted", Protection::Encrypted)
                );
                assert_eq!(candidate.fields.len(), 0);
                assert_eq!(
                    report
                        .findings()
                        .iter()
                        .any(|finding| finding.id == "SP-RAILS-CBC"),
                    file == "rails-legacy"
                );
            }
        }
        assert_eq!(kinds.len(), 3, "{kinds:?}");
    }
}

#[test]
fn laravel_values_are_encrypted_envelopes() {
    for row in rows("laravel") {
        let report = one(&text(&row, "value"));
        let candidate = only(&report);
        assert_eq!(
            (candidate.format, candidate.protection),
            ("laravel", Protection::Encrypted),
            "{}",
            row["name"]
        );
        let gcm = text(&row, "cipher").ends_with("gcm");
        assert_eq!(candidate.facts[0].starts_with("AES-GCM"), gcm);
    }
}

#[test]
fn aspnet_values_are_encrypted_with_a_key_id() {
    for row in rows("aspnet") {
        let report = one(&text(&row, "value"));
        let candidate = only(&report);
        assert_eq!(
            (candidate.format, candidate.protection),
            ("aspnet", Protection::Encrypted)
        );
        assert!(candidate.facts[0].starts_with("key id "));
        assert_eq!(candidate.facts[0].len(), "key id ".len() + 36);
    }
}

#[test]
fn phoenix_sessions_and_tokens_are_read_or_called_encrypted() {
    for row in rows("phoenix") {
        let report = one(&text(&row, "value"));
        let candidate = only(&report);
        if text(&row, "format") == "phoenix-signed" {
            assert_eq!(
                (candidate.format, candidate.confidence),
                ("phoenix-signed", Confidence::Certain)
            );
            let names: BTreeSet<&str> = candidate
                .fields
                .iter()
                .map(|field| field.name.as_str())
                .collect();
            assert_eq!(names, BTreeSet::from(["email", "role", "user_id"]));
            let email = text(&row, "email");
            assert_eq!(
                candidate
                    .fields
                    .iter()
                    .find(|field| field.name == "email")
                    .unwrap()
                    .shown,
                mask_email(&email)
            );
        } else {
            assert_eq!(
                (candidate.format, candidate.protection),
                ("phoenix-encrypted", Protection::Encrypted)
            );
        }
    }
    for row in rows("phoenix-token") {
        let report = one(&text(&row, "value"));
        let candidate = only(&report);
        if text(&row, "format") == "phoenix-token" {
            assert_eq!(candidate.format, "phoenix-signed");
            assert!(candidate.issued.is_some() && candidate.expires.is_some());
            assert_eq!(
                candidate.expires.unwrap() - candidate.issued.unwrap(),
                86_400
            );
        } else {
            assert_eq!(candidate.format, "phoenix-encrypted");
        }
    }
}

#[test]
fn known_secrets_are_found_exactly_where_the_list_has_them() {
    let cases = [
        ("flask", "secret"),
        ("django", "secret"),
        ("jwt", "secret"),
        ("express-session", "keyboard cat"),
    ];
    for (file, listed) in cases {
        let (mut found, mut missed) = (0, 0);
        for row in rows(file) {
            let Some(secret) = row["secret"].as_str() else {
                continue;
            };
            let report = reports(&text(&row, "value"), true).remove(0);
            let known = report
                .known_secrets
                .as_ref()
                .expect("a signature that can be tried");
            let hit = known.hit.as_ref();
            if secret == listed {
                let hit =
                    hit.unwrap_or_else(|| panic!("{file}: a secret of the list was not found"));
                assert_eq!(hit.length, secret.chars().count());
                assert!(!hit.shown.contains(&secret[1..]) || secret.len() == 1);
                found += 1;
            } else {
                assert!(
                    hit.is_none(),
                    "{file}: a secret that is not in the list was found"
                );
                missed += 1;
            }
        }
        assert!(
            found >= 3 && missed >= 3,
            "{file}: {found} found, {missed} not"
        );
    }
}

#[test]
fn a_found_secret_is_a_weak_point_and_is_never_printed_whole() {
    let row = rows("flask")
        .into_iter()
        .find(|row| row["secret"] == "secret")
        .unwrap();
    let report = reports(&text(&row, "value"), true).remove(0);
    let finding = report
        .findings()
        .into_iter()
        .find(|finding| finding.id == "SP-SECRET-KNOWN")
        .unwrap();
    assert_eq!(finding.severity, Severity::Weak);
    assert!(
        finding.text.contains("s***** (6 characters)"),
        "{}",
        finding.text
    );
    assert!(!finding.text.contains("secret ("), "{}", finding.text);
}
