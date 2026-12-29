//! Faults found by the fourth independent review, each as a test that failed before the repair.

use std::fs;

use serde_json::Value;
use sessionpeek::analyze::{ValueStatus, weak_count};

use crate::common::{b64std, b64url, hex, jwt, reports, run};

const HARD: &str = "Path=/; Secure; HttpOnly; SameSite=Lax";
const SIGNATURE: &str = "WVfQLISmYCc4CiG8PJfyZYiV2C/EaIwbb6aZ1c3rGZw";

fn json(input: &str) -> (Option<i32>, Value, String) {
    let result = run(&["--json"], input);
    let value = serde_json::from_str(result.stdout.lines().next().unwrap()).unwrap();
    (result.code, value, result.stdout)
}

fn rows(file: &str) -> Vec<String> {
    let path = format!("{}/tests/fixtures/{file}.jsonl", env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| {
            let row: Value = serde_json::from_str(line).unwrap();
            row["value"].as_str().unwrap().to_owned()
        })
        .collect()
}

fn base32(bytes: &[u8], alphabet: &[u8; 32]) -> String {
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for byte in bytes {
        buffer = buffer << 8 | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(alphabet[(buffer >> bits & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(alphabet[(buffer << (5 - bits) & 31) as usize]));
    }
    out
}

const STD32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const HEX32: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

fn adler(bytes: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for byte in bytes {
        a = (a + u32::from(*byte)) % 65521;
        b = (b + a) % 65521;
    }
    b << 16 | a
}

fn crc(bytes: &[u8]) -> u32 {
    let mut value = 0xffff_ffffu32;
    for byte in bytes {
        value ^= u32::from(*byte);
        for _ in 0..8 {
            value = if value & 1 == 1 {
                value >> 1 ^ 0xedb8_8320
            } else {
                value >> 1
            };
        }
    }
    !value
}

fn stored(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).unwrap();
    let mut out = vec![1];
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&(!length).to_le_bytes());
    out.extend_from_slice(bytes);
    out
}

fn zlib(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    out.extend(stored(bytes));
    out.extend_from_slice(&adler(bytes).to_be_bytes());
    out
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    out.extend(stored(bytes));
    out.extend_from_slice(&crc(bytes).to_le_bytes());
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_le_bytes());
    out
}

fn contents() -> Vec<Vec<u8>> {
    let mut msgpack = vec![0x82, 0xa4];
    msgpack.extend_from_slice(b"user");
    msgpack.extend_from_slice(&[0xa3]);
    msgpack.extend_from_slice(b"bob");
    msgpack.extend_from_slice(&[0xa4]);
    msgpack.extend_from_slice(b"role");
    msgpack.extend_from_slice(&[0xa5]);
    msgpack.extend_from_slice(b"admin");
    let text = |text: &str| text.as_bytes().to_vec();
    vec![
        msgpack,
        text("user=José;role=admin"),
        text("user=bob\nrole=admin\n"),
        text("4711:1799000000:1"),
        zlib(b"user=alice;role=admin;exp=1799000000"),
        gzip(br#"{"user":"alice","role":"admin"}"#),
        text("user4711roleadminexpires1799000000"),
        text("user=bob;role=ad"),
        text("alice@example.com"),
    ]
}

fn dresses(bytes: &[u8]) -> Vec<String> {
    vec![
        b64std(bytes),
        b64url(bytes),
        hex(bytes),
        hex(bytes).to_uppercase(),
        base32(bytes, STD32),
        base32(bytes, STD32).to_lowercase(),
        base32(bytes, HEX32),
    ]
}

// A1: only an id that was recognised as the id of a known framework, and nothing readable comes out of it.

#[test]
fn readable_content_in_any_dress_is_never_called_only_an_id() {
    let mut count = 0;
    for content in contents() {
        for value in dresses(&content) {
            let line = format!("Set-Cookie: session={value}; {HARD}");
            let (code, parsed, text) = json(&line);
            assert_ne!(parsed["value"], "id_only", "{value}\n{text}");
            assert_ne!(code, Some(0), "{value}\n{text}");
            count += 1;
        }
    }
    assert!(count >= 60, "{count}");
}

fn fit(text: &str, size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for character in text.chars() {
        let mut buffer = [0u8; 4];
        let bytes = character.encode_utf8(&mut buffer).as_bytes();
        if out.len() + bytes.len() > size {
            break;
        }
        out.extend_from_slice(bytes);
    }
    out.resize(size, b'x');
    out
}

/// Readable content of exactly `size` bytes, in every kind of readable that the check knows.
fn readable_of(size: usize) -> Vec<(&'static str, Vec<u8>)> {
    let mut list = vec![
        ("text", fit("user=bob;role=admin;exp=1799", size)),
        (
            "text with an accent",
            fit("user=José;role=admin;exp=1799", size),
        ),
        (
            "text with a line end",
            fit("user=bob\nrole=admin\nexp=1799", size),
        ),
        ("digits", fit("4711:1799000000:1:4711:1799000000", size)),
    ];
    let mut small = vec![0x81, 0xa4];
    small.extend_from_slice(b"user");
    small.push(0xa5);
    small.extend_from_slice(b"admin");
    small.resize(16, b'0');
    let mut msgpack = vec![0x82, 0xa4];
    msgpack.extend_from_slice(b"user");
    msgpack.push(0xa3);
    msgpack.extend_from_slice(b"bob");
    msgpack.push(0xa4);
    msgpack.extend_from_slice(b"role");
    msgpack.push(0xa5);
    msgpack.extend_from_slice(b"admin");
    msgpack.resize(24, b'0');
    let mut long_run = vec![0xff; 8];
    long_run.extend_from_slice(b"administrator");
    long_run.extend_from_slice(&[0xfe; 3]);
    match size {
        16 => {
            list.push(("msgpack", small));
            list.push(("zlib", zlib(b"user1")));
        }
        24 => {
            list.push(("msgpack", msgpack));
            list.push(("a long run of letters", long_run));
            list.push(("gzip", gzip(b"x")));
        }
        _ => {}
    }
    for (name, bytes) in &list {
        assert_eq!(bytes.len(), size, "{name}");
    }
    list
}

#[test]
fn readable_content_with_the_exact_size_of_a_known_id_in_the_dress_of_that_id_is_not_only_an_id() {
    let mut count = 0;
    for (name, content) in readable_of(16) {
        for value in [
            hex(&content),
            hex(&content).to_uppercase(),
            base32(&content, HEX32)[..26].to_owned(),
        ] {
            let (code, parsed, text) = json(&format!("Set-Cookie: session={value}; {HARD}"));
            assert_ne!(parsed["value"], "id_only", "{name} {value}\n{text}");
            assert!(matches!(code, Some(1 | 4)), "{name} {value}");
            count += 1;
        }
    }
    for (name, content) in readable_of(24) {
        let signed = format!("s:{}.{SIGNATURE}", b64url(&content));
        let (code, parsed, text) = json(&format!("Set-Cookie: connect.sid={signed}; {HARD}"));
        assert_ne!(parsed["value"], "id_only", "{name} {signed}\n{text}");
        assert_ne!(code, Some(0), "{name} {signed}");
        count += 1;
    }
    for (name, content) in readable_of(20) {
        let value = base32(&content, STD32).to_lowercase();
        let (code, parsed, text) = json(&format!("Set-Cookie: session={value}; {HARD}"));
        assert_ne!(parsed["value"], "id_only", "{name} {value}\n{text}");
        assert!(matches!(code, Some(1 | 4)), "{name} {value}");
        count += 1;
    }
    assert!(count >= 25, "{count}");
}

#[test]
fn readable_content_with_the_length_of_a_known_id_is_not_called_only_an_id() {
    let sixteen = b"user=bob;role=ad";
    let twenty_four = b"user=bob;role=admin;exp=";
    for value in [
        hex(sixteen),
        base32(sixteen, HEX32)[..26].to_owned(),
        hex(sixteen).to_uppercase(),
    ] {
        let (code, parsed, text) = json(&format!("Set-Cookie: session={value}; {HARD}"));
        assert_ne!(parsed["value"], "id_only", "{value}\n{text}");
        assert!(matches!(code, Some(1 | 4)), "{value}");
    }
    let signed = format!("s:{}.{SIGNATURE}", b64url(twenty_four));
    let (code, parsed, text) = json(&format!("Set-Cookie: connect.sid={signed}; {HARD}"));
    assert_ne!(parsed["value"], "id_only", "{text}");
    assert_ne!(code, Some(0), "{text}");
}

#[test]
fn signed_text_of_express_is_signed_and_readable_and_never_the_reader_of_unsigned_text() {
    for content in [
        "alice.johnson@example.com".to_owned(),
        b64std(br#"{"user":"alice","role":"admin"}"#),
        "user=alice;role=admin;exp=1799".to_owned(),
        "alice:1799000000:1".to_owned(),
    ] {
        let value = format!("s:{content}.{SIGNATURE}").replace(';', "%3B");
        let (code, parsed, text) = json(&format!("Set-Cookie: session={value}; {HARD}"));
        assert_ne!(parsed["value"], "id_only", "{text}");
        assert_eq!(code, Some(4), "{content}\n{text}");
        assert!(!text.contains("Readable text"), "{text}");
        assert!(!text.contains("SP-UNSIGNED-READABLE"), "{text}");
        assert!(text.contains("anybody who has it can read this"), "{text}");
    }
}

#[test]
fn the_ids_that_real_frameworks_make_are_only_an_id() {
    for (file, name) in [
        ("ids-php", "PHPSESSID"),
        ("ids-django", "sessionid"),
        ("ids-tomcat", "JSESSIONID"),
        ("ids-express", "connect.sid"),
    ] {
        let ids = rows(file);
        assert_eq!(ids.len(), 1000, "{file}");
        let mut wrong = Vec::new();
        for id in &ids {
            let found = reports(&format!("Set-Cookie: {name}={id}; {HARD}"), false);
            if found[0].value != ValueStatus::IdOnly
                || weak_count(&found[0]) != 0
                || !found[0].judged
            {
                wrong.push(id.clone());
            }
        }
        assert!(
            wrong.is_empty(),
            "{file}: {} of 1000: {wrong:?}",
            wrong.len()
        );
        for id in ids.iter().take(5) {
            let result = run(&[], &format!("Set-Cookie: {name}={id}; {HARD}"));
            assert_eq!(result.code, Some(0), "{file} {id}\n{}", result.stdout);
            assert!(
                result.stdout.contains(
                    "value: looks like only an id: nothing readable was recognised in it"
                ),
                "{}",
                result.stdout
            );
        }
    }
}

#[test]
fn the_rules_that_decide_only_an_id_each_matter() {
    let django = "626hvga5mhvmgl95gbxk7f50t1be80i9";
    let ask = |value: &str| json(&format!("Set-Cookie: session={value}; {HARD}")).1;
    assert_eq!(ask(django)["value"], "id_only");
    for wrong in [
        &django[..31],
        &format!("{django}a"),
        &django[..25],
        &django[..26].to_uppercase(),
        &format!("{}A", &django[..31]),
        &format!("{}-", &django[..31]),
        &format!("{}_", &django[..31]),
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ] {
        assert_ne!(ask(wrong)["value"], "id_only", "{wrong}");
    }
    assert_eq!(ask("49371C9276C09614CC088A63EB103C8B")["value"], "id_only");
    assert_eq!(
        ask("49371C9276C09614CC088A63EB103C8B.node1")["value"],
        "id_only"
    );
    assert_ne!(ask("49371C9276C09614CC088A63EB103C8B.")["value"], "id_only");
    assert_ne!(ask("49371c9276C09614CC088A63EB103C8B")["value"], "id_only");
    assert_eq!(ask("iq99i0kal0hp2hfpijnmd6c2p9")["value"], "id_only");
    assert_ne!(ask("iq99i0kal0hp2hfpijnmd6c2pw")["value"], "id_only");
}

#[test]
fn a_deleted_cookie_and_a_name_that_is_no_session_never_make_an_id() {
    let django = "626hvga5mhvmgl95gbxk7f50t1be80i9";
    for line in [
        format!("Set-Cookie: session={django}; Max-Age=0; Path=/; Secure; HttpOnly"),
        format!("Set-Cookie: session={django}; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"),
        format!("Set-Cookie: theme={django}; {HARD}"),
        format!("Set-Cookie: foo={django}; {HARD}"),
    ] {
        let (code, parsed, text) = json(&line);
        assert_eq!(parsed["value"], "not_judged", "{line}\n{text}");
        assert_eq!(code, Some(4), "{line}");
        assert_eq!(parsed["line"]["judged"], false, "{line}");
        assert_eq!(parsed["judged"], false, "{line}");
    }
}

#[test]
fn a_line_that_deletes_the_cookie_is_not_judged_whatever_the_value_is() {
    let token = jwt(
        r#"{"alg":"none","typ":"JWT"}"#,
        r#"{"sub":"u","exp":4102444800,"iss":"a","aud":"b"}"#,
        "",
    );
    let result = run(&[], &format!("Set-Cookie: s={token}; Max-Age=0; Path=/"));
    assert_eq!(result.code, Some(4), "{}", result.stdout);
    assert!(
        result.stdout.contains("cookie line: not judged"),
        "{}",
        result.stdout
    );
    assert!(
        result.stdout.contains("value: not judged"),
        "{}",
        result.stdout
    );
    let weak = run(&[], &format!("Set-Cookie: s={token}; Path=/"));
    assert_eq!(weak.code, Some(1), "{}", weak.stdout);
}

#[test]
fn the_table_in_the_readme_has_the_right_words_for_a_deleted_cookie() {
    let readme = fs::read_to_string(format!("{}/README.md", env!("CARGO_MANIFEST_DIR"))).unwrap();
    assert!(
        readme.contains("| any line but one that deletes the cookie | weak points | 1 |"),
        "the row about weak points in the value"
    );
    assert!(readme.contains("| not judged | any | 4 |"));
}
