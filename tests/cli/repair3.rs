//! Faults found by the third independent review, each as a test that failed before the repair.

use serde_json::Value;

use crate::common::{b64url, jwt, run};

const ID: &str = "kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsGq8XpR3";
const HARD: &str = "Path=/; Secure; HttpOnly; SameSite=Lax";
const CLAIMS: &str = r#"{"sub":"u","exp":4102444800,"iss":"a","aud":"b","typ":"x"}"#;

fn token() -> String {
    jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        CLAIMS,
        &b64url(&[7u8; 32]),
    )
}

fn json(input: &str) -> (Option<i32>, Value) {
    let result = run(&["--json"], input);
    let value = serde_json::from_str(result.stdout.lines().next().unwrap()).unwrap();
    (result.code, value)
}

// A1: the session cookie of PHP and the names that the README gives are sessions.

#[test]
fn the_session_names_of_the_frameworks_and_of_the_readme_make_a_value_without_flags_weak() {
    for name in [
        "PHPSESSID",
        "__Secure-PHPSESSID",
        "CGISESSID",
        "JSESSIONID",
        "ASP.NET_SessionId",
        "sessionid",
        "connect.sid",
        "session",
        "sid",
        "token",
    ] {
        for value in [ID, "4711", "user=alice&role=admin"] {
            let result = run(&[], &format!("Set-Cookie: {name}={value}; Path=/"));
            assert_eq!(result.code, Some(1), "{name} {value}\n{}", result.stdout);
        }
    }
}

#[test]
fn names_that_are_only_found_by_splitting_them_in_camel_case() {
    for name in ["userToken", "mySid", "appSecret", "myLogin"] {
        let result = run(&[], &format!("Set-Cookie: {name}=abc; Path=/"));
        assert_eq!(result.code, Some(1), "{name}\n{}", result.stdout);
    }
}

// A1, the better form: the cookie line and the value are judged apart.

#[test]
fn the_line_is_judged_also_when_the_value_is_only_an_id() {
    for name in ["PHPSESSID", "JSESSIONID", "sessionid", "connect.sid"] {
        let weak = run(&[], &format!("Set-Cookie: {name}={ID}; Path=/"));
        assert_eq!(weak.code, Some(1), "{}", weak.stdout);
        assert!(
            weak.stdout.contains("cookie line: 2 weak points"),
            "{}",
            weak.stdout
        );
        assert!(
            weak.stdout
                .contains("value: only an id, nothing to read in it"),
            "{}",
            weak.stdout
        );
        let fine = run(&[], &format!("Set-Cookie: {name}={ID}; {HARD}"));
        assert_eq!(fine.code, Some(0), "{name}\n{}", fine.stdout);
        assert!(
            fine.stdout.contains("cookie line: in order"),
            "{}",
            fine.stdout
        );
        assert!(fine.stdout.contains("0 weak points"), "{}", fine.stdout);
    }
}

#[test]
fn every_combination_of_line_and_value_has_its_exit_code() {
    let readable = "user=alice&role=admin&sig=9f2b6c0d4e8a1537c9d0e2f4a6b8c0d1e3f5a7b9c1d3e5f708192a3b4c5d6e7f";
    let rows: [(String, i32, &str, &str); 9] = [
        (
            format!("Set-Cookie: s={}; Path=/", token()),
            1,
            "cookie line: 2 weak points",
            "value: judged",
        ),
        (
            format!("Set-Cookie: PHPSESSID={ID}; Path=/"),
            1,
            "cookie line: 2 weak points",
            "value: only an id",
        ),
        (
            format!("Set-Cookie: PHPSESSID=x={readable}; Path=/"),
            1,
            "cookie line: 2 weak points",
            "value: not judged",
        ),
        (
            format!("Set-Cookie: s={}; {HARD}", token()),
            0,
            "cookie line: in order",
            "value: judged",
        ),
        (
            format!("Set-Cookie: PHPSESSID={ID}; {HARD}"),
            0,
            "cookie line: in order",
            "value: only an id",
        ),
        (
            format!("Set-Cookie: PHPSESSID={readable}; {HARD}"),
            4,
            "cookie line: in order",
            "value: not judged",
        ),
        (token(), 0, "cookie line: not given", "value: judged"),
        (
            ID.to_owned(),
            4,
            "cookie line: not given",
            "value: only an id",
        ),
        (
            readable.to_owned(),
            4,
            "cookie line: not given",
            "value: not judged",
        ),
    ];
    for (input, code, line, value) in rows {
        let result = run(&[], &input);
        assert_eq!(result.code, Some(code), "{input}\n{}", result.stdout);
        assert!(result.stdout.contains(line), "{input}\n{}", result.stdout);
        assert!(result.stdout.contains(value), "{input}\n{}", result.stdout);
        if code == 4 {
            assert!(
                !result.stdout.contains("0 weak points"),
                "{}",
                result.stdout
            );
        }
    }
}

#[test]
fn the_json_has_a_field_for_the_line_and_one_for_the_value() {
    let (code, value) = json(&format!("Set-Cookie: PHPSESSID={ID}; {HARD}"));
    assert_eq!(code, Some(0));
    assert_eq!(value["line"]["weak"], 0);
    assert_eq!(value["value"], "id_only");
    let (_, value) = json(&format!("Set-Cookie: PHPSESSID={ID}; Path=/"));
    assert_eq!(value["line"]["weak"], 2);
    let (_, value) = json("user=alice&role=admin&token=x");
    assert_eq!(
        (value["line"].is_null(), value["value"].as_str()),
        (true, Some("not_judged"))
    );
    let (_, value) = json(&token());
    assert_eq!(value["value"], "judged");
}

#[test]
fn a_blob_that_may_hold_anything_is_not_called_only_an_id() {
    let blob = b64url(&[0x5au8; 90]);
    let blob = blob.replace('W', "Q");
    let result = run(&[], &format!("Set-Cookie: s={blob}; {HARD}"));
    assert_eq!(result.code, Some(4), "{}", result.stdout);
    assert!(
        result.stdout.contains("value: not judged"),
        "{}",
        result.stdout
    );
}

// The four checks that no test noticed.

fn fixture(file: &str) -> String {
    let path = format!("{}/tests/fixtures/{file}.jsonl", env!("CARGO_MANIFEST_DIR"));
    let line = std::fs::read_to_string(path).unwrap();
    let row: Value = serde_json::from_str(line.lines().next().unwrap()).unwrap();
    row["value"].as_str().unwrap().to_owned()
}

fn certain(value: &str, format: &str) -> bool {
    let (_, json) = json(value);
    let first = &json["candidates"][0];
    first["format"] == format && first["confidence"] == "certain"
}

#[test]
fn a_cut_hash_or_signature_or_a_wrong_length_in_front_of_a_field_is_not_certain() {
    let digest = "9f2b6c0d4e8a1537c9d0e2f4a6b8c0d1e3f5a7b9c1d3e5f708192a3b4c5d6e7f";
    let spring =
        |hash: &str| crate::common::b64std(format!("user0:1799710982142:SHA256:{hash}").as_bytes());
    assert!(certain(&spring(digest), "spring-remember-me"));
    assert!(!certain(&spring(&digest[..62]), "spring-remember-me"));
    assert!(!certain(
        &spring(&format!("{digest}ab")),
        "spring-remember-me"
    ));
    assert!(certain(&fixture("spring"), "spring-remember-me"));
    let tornado = fixture("tornado");
    assert!(certain(&tornado, "tornado"));
    assert!(!certain(&tornado[..tornado.len() - 1], "tornado"));
    assert!(!certain(&tornado[..tornado.len() - 2], "tornado"));
    assert!(!certain(
        &tornado.replacen("7:session", "8:session", 1),
        "tornado"
    ));
    assert!(!certain(&tornado.replacen("10:", "9:", 1), "tornado"));
}
