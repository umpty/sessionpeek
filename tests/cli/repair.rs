//! Faults found by the first independent review, each as a test that failed before the repair.

use std::io::{Read, Write};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use serde_json::Value;

use crate::common::{BINARY, b64std, b64url, jwt, run, run_in};

const NONE_JWT_CLAIMS: &str = r#"{"sub":"u","exp":4102444800,"iss":"a","aud":"b"}"#;

fn none_token() -> String {
    jwt(r#"{"alg":"none","typ":"JWT"}"#, NONE_JWT_CLAIMS, "")
}

fn json(arguments: &[&str], input: &str) -> (Option<i32>, Vec<Value>, String) {
    let mut all = vec!["--json"];
    all.extend_from_slice(arguments);
    let result = run(&all, input);
    let values = result
        .stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (result.code, values, result.stdout)
}

fn finding_ids(value: &Value) -> Vec<String> {
    value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["id"].as_str().unwrap().to_owned())
        .collect()
}

fn first_format(value: &Value) -> &str {
    value["candidates"][0]["format"].as_str().unwrap()
}

// Points 1 to 4: the value never reaches the screen, the shell or its history.

fn paste_in_pieces(pieces: &[(&str, u64)]) -> String {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap().into_string().unwrap();
    let open = || {
        std::fs::File::options()
            .read(true)
            .write(true)
            .open(&name)
            .unwrap()
    };
    let home = tempfile::tempdir().unwrap();
    let mut shell = std::process::Command::new("/bin/sh");
    shell
        .stdin(open())
        .stdout(open())
        .stderr(open())
        .current_dir(home.path())
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .env("TERM", "xterm");
    if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
        shell.env("LLVM_PROFILE_FILE", profile);
    }
    let mut shell = shell.spawn().unwrap();
    let mut terminal = std::fs::File::from(master);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let reader = {
        let (seen, mut terminal) = (Arc::clone(&seen), terminal.try_clone().unwrap());
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(count @ 1..) = terminal.read(&mut chunk) {
                seen.lock().unwrap().extend_from_slice(&chunk[..count]);
            }
        })
    };
    let wait_for = |word: &str| {
        let start = Instant::now();
        while !String::from_utf8_lossy(&seen.lock().unwrap()).contains(word) {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "never saw {word}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    terminal
        .write_all(format!("{BINARY}\n").as_bytes())
        .unwrap();
    wait_for("(nothing is shown): ");
    for (piece, pause) in pieces {
        terminal.write_all(piece.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(*pause));
    }
    std::thread::sleep(Duration::from_millis(1500));
    terminal.write_all(b"echo DONE-$((1+1))\nexit\n").unwrap();
    wait_for("DONE-2");
    shell.wait().unwrap();
    drop(terminal);
    let text = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
    let _ = reader;
    text
}

#[test]
fn a_marked_paste_that_comes_in_pieces_is_read_to_its_end_and_never_reaches_the_shell() {
    let marker = "SECRETzebra9988776655TOKEN";
    let transcript = paste_in_pieces(&[
        ("\x1b[200~HTTP/1.1 200 OK\n", 800),
        (&format!("Set-Cookie: sid={marker}; Path=/\n\x1b[201~"), 0),
    ]);
    assert!(!transcript.contains(marker), "{transcript}");
    assert!(!transcript.contains("not found"), "{transcript}");
    assert!(transcript.contains("cookie sid"), "{transcript}");
}

#[test]
fn a_paste_without_marks_of_several_lines_is_read_to_its_end_and_never_reaches_the_shell() {
    let marker = "SECRETzebra9988776655TOKEN";
    let transcript = paste_in_pieces(&[(
        &format!("HTTP/1.1 200 OK\nSet-Cookie: sid={marker}; Path=/\n"),
        0,
    )]);
    assert!(!transcript.contains(marker), "{transcript}");
    assert!(!transcript.contains("not found"), "{transcript}");
    assert!(transcript.contains("cookie sid"), "{transcript}");
}

#[test]
fn what_is_shown_from_inside_a_value_is_kinds_and_lengths_unless_asked() {
    let flask = "eyJ1c2VyX2lkIjo0NzExLCJlbWFpbCI6ImFsaWNlQGV4YW1wbGUuY29tIiwicm9sZSI6ImFkbWluIn0.azKJOA.i5fbZSLRHYOkA4nGM99tg7ps5Lk";
    let plain = run(&[], flask);
    for word in ["4711", "alice", "admin", "a***"] {
        assert!(!plain.stdout.contains(word), "{word}\n{}", plain.stdout);
    }
    assert!(
        plain.stdout.contains("role text (5 characters)"),
        "{}",
        plain.stdout
    );
    assert!(
        plain.stdout.contains("email email address (17 characters)"),
        "{}",
        plain.stdout
    );
    let asked = run(&["--reveal"], flask);
    assert!(
        asked
            .stdout
            .contains("user_id 4711, email a***@example.com, role admin"),
        "{}",
        asked.stdout
    );
}

#[test]
fn secrets_in_the_content_stay_hidden_also_when_it_is_asked_for() {
    let claims = r#"{"pass":"hunter2-ZEBRA","pw":"Corr3ct!Horse","h":"$2b$12$abcdefghijklmnopqrstuuMDkc8n0Zx1y2w3v4u5t6s7r8q9p0o1n2","dsn":"postgres://app:Pa55ZEBRA@db/app","otp":739154,"pin":8264,"card":4111111111111111,"phone":31612345678,"api_key":998877665544,"kf3zebraTOKEN9911aa22bb33cc44":1,"mail":"alice@example.com","flag":true,"iss":"a","aud":"b","exp":4102444800}"#;
    let token = jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        claims,
        "kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsGq8Xp",
    );
    for arguments in [&["--reveal"][..], &[]] {
        let result = run(arguments, &token);
        for word in [
            "hunter2",
            "Corr3ct",
            "$2b$12",
            "Pa55ZEBRA",
            "739154",
            "8264",
            "4111111111111111",
            "31612345678",
            "998877665544",
            "kf3zebra",
            "alice",
        ] {
            if arguments.is_empty() && word == "alice" {
                continue;
            }
            assert!(
                !result.stdout.contains(word),
                "{word} {arguments:?}\n{}",
                result.stdout
            );
        }
        assert!(result.stdout.contains("true"), "{}", result.stdout);
    }
}

#[test]
fn phone_numbers_are_masked_when_the_content_is_asked_for() {
    let token = jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"contact":"+31612345678","iss":"a","aud":"b","exp":4102444800}"#,
        "kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsGq8Xp",
    );
    let result = run(&["--reveal"], &token);
    assert!(
        result.stdout.contains("contact +*** (12 characters)"),
        "{}",
        result.stdout
    );
    assert!(!result.stdout.contains("31612345678"));
}

#[test]
fn no_part_of_an_unknown_value_is_shown_not_even_its_first_bytes() {
    let result = run(&[], "kF3x9Qm2LpA8vR7tYw1ZcB5n");
    assert!(!result.stdout.contains("starting"), "{}", result.stdout);
    assert!(!result.stdout.contains("5d f1"), "{}", result.stdout);
    assert!(
        result
            .stdout
            .contains("as base64 it is 18 bytes of binary data"),
        "{}",
        result.stdout
    );
}

// Points 5 to 7 and 9: what surrounds a value is taken off and said.

#[test]
fn a_word_in_front_of_a_token_is_taken_off_and_said() {
    let (code, values, text) = json(&[], &format!("Bearer {}", none_token()));
    assert_eq!((code, first_format(&values[0])), (Some(1), "jwt"), "{text}");
    assert!(
        values[0]["taken_off"].to_string().contains("Bearer"),
        "{text}"
    );
    let shown = run(&[], &format!("Bearer {}", none_token()));
    assert!(
        shown
            .stdout
            .contains("the word Bearer in front of the value was taken off"),
        "{}",
        shown.stdout
    );
    let quoted = run(&[], &format!("\"{}\"", none_token()));
    assert!(
        quoted
            .stdout
            .contains("quotes around the value were taken off"),
        "{}",
        quoted.stdout
    );
}

#[test]
fn a_semicolon_line_of_cookies_is_a_cookie_header_not_a_set_cookie_line() {
    let token = none_token();
    for line in [
        format!("session={token}; theme=dark; lang=nl"),
        format!("theme=dark; lang=nl; session={token}"),
    ] {
        let (code, values, text) = json(&[], &line);
        assert_eq!(values.len(), 3, "{text}");
        assert_eq!(code, Some(1), "{text}");
        assert!(
            values.iter().all(|value| value["source"] == "cookie"),
            "{text}"
        );
        assert!(
            values
                .iter()
                .all(|value| !finding_ids(value).contains(&"SP-COOKIE-SECURE".to_owned())),
            "{text}"
        );
    }
}

#[test]
fn lines_of_curl_with_a_marker_in_front_are_read() {
    let input = "* Connected to x\n> GET / HTTP/1.1\n< HTTP/1.1 200 OK\n< Set-Cookie: sid=kF3x9Qm2LpA8vR7tYw1ZcB5n; Path=/; Secure; HttpOnly; SameSite=Lax\n";
    let (code, values, text) = json(&[], input);
    assert_eq!((code, values.len()), (Some(0), 1), "{text}");
    assert_eq!(values[0]["source"], "set-cookie");
    let shown = run(&[], input);
    assert!(
        shown
            .stdout
            .contains("3 other lines in the input are not cookies or tokens"),
        "{}",
        shown.stdout
    );
    assert!(!shown.stdout.contains("too short"));
}

#[test]
fn a_serialized_php_object_with_semicolons_is_not_cut_into_a_cookie() {
    let (code, values, text) = json(
        &[],
        r#"O:4:"User":2:{s:2:"id";i:1;s:4:"role";s:5:"admin";}"#,
    );
    assert_eq!((code, first_format(&values[0])), (Some(1), "php"), "{text}");
    assert_eq!(values[0]["source"], "value");
    assert!(finding_ids(&values[0]).contains(&"SP-PHP-OBJECT".to_owned()));
}

#[test]
fn a_bare_rails_value_with_padding_is_the_same_as_the_one_with_percent_signs() {
    let path = format!("{}/tests/fixtures/rails.jsonl", env!("CARGO_MANIFEST_DIR"));
    let mut checked = 0;
    for line in std::fs::read_to_string(path).unwrap().lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        let raw = row["value"].as_str().unwrap();
        let value = raw.split_once('=').unwrap().1.split(';').next().unwrap();
        let bare = value
            .replace("%3D", "=")
            .replace("%2F", "/")
            .replace("%2B", "+");
        if !bare.contains("==") && !bare.ends_with('=') {
            continue;
        }
        let (_, values, text) = json(&[], &bare);
        assert!(
            matches!(first_format(&values[0]), "rails-encrypted" | "rails-signed"),
            "{text}"
        );
        checked += 1;
    }
    assert!(checked > 10);
}

#[test]
fn a_short_signed_rails_value_with_padding_is_not_cut_at_the_first_equals_sign() {
    let digest = "9c55f0a1b2c3d4e5f60718293a4b5c6d7e8f9012";
    let value = format!("{}--{digest}", b64std(br#"{"t":1}"#));
    assert!(value.contains("=--"), "{value}");
    let (_, values, text) = json(&[], &value);
    assert_eq!(first_format(&values[0]), "rails-signed", "{text}");
}

// Point 7: what is readable and changeable by everybody is said so.

fn weak_and_named(input: &str, format: &str) {
    let (code, values, text) = json(&[], input);
    assert_eq!(code, Some(1), "{input}\n{text}");
    assert_eq!(first_format(&values[0]), format, "{text}");
    assert!(
        !text.contains("nothing about the content can be said"),
        "{text}"
    );
}

#[test]
fn text_that_anybody_can_read_and_change_is_weak_in_every_dress() {
    let text = "user=alice;role=admin;exp=1799";
    weak_and_named(&b64std(text.as_bytes()), "readable-text");
    weak_and_named(&b64url(text.as_bytes()), "readable-text");
    weak_and_named("user=alice&role=admin&exp=1799", "readable-text");
    let hex = crate::common::hex(text.as_bytes());
    weak_and_named(&hex, "readable-text");
    let json_hex = crate::common::hex(br#"{"user":"alice","role":"admin"}"#);
    weak_and_named(&json_hex, "json");
    weak_and_named(r#"j:{"user":"alice","role":"admin"}"#, "json");
}

#[test]
fn serialized_objects_of_php_are_found_inside_base64() {
    let object = r#"O:4:"User":2:{s:2:"id";i:1;s:4:"role";s:5:"admin";}"#;
    weak_and_named(&b64std(object.as_bytes()), "php");
    let array = r#"a:2:{i:0;O:4:"User":0:{}i:1;s:1:"x";}"#;
    weak_and_named(&b64std(array.as_bytes()), "php");
    let (_, values, _) = json(&[], r#"a:1:{s:4:"user";s:5:"alice";}"#);
    assert_eq!(first_format(&values[0]), "php");
}

#[test]
fn a_compressed_java_object_and_a_pickle_of_a_date_are_found() {
    let java = [
        0xac, 0xed, 0x00, 0x05, 0x73, 0x72, 0x00, 0x04, b'U', b's', b'e', b'r',
    ];
    let mut gzip = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    gzip.extend(miniz_oxide::deflate::compress_to_vec(&java, 6));
    gzip.extend([0u8; 8]);
    weak_and_named(&b64std(&gzip), "java");
    let pickle = b"cdatetime\ndatetime\np0\n(S'\\x07\\xea\\x01\\x01'\np1\ntp2\nRp3\n.";
    weak_and_named(&b64std(pickle), "pickle");
}

#[test]
fn ids_that_are_a_counter_or_all_zeros_are_weak() {
    for value in [
        format!("{}4711", "0".repeat(36)),
        "00000000-0000-0000-0000-000000000000".to_owned(),
        "a".repeat(8) + &"b".repeat(40),
    ] {
        let (code, values, text) = json(&[], &value);
        assert_eq!(code, Some(1), "{text}");
        assert!(
            finding_ids(&values[0])
                .iter()
                .any(|id| id.starts_with("SP-ID-")),
            "{text}"
        );
    }
    let (_, values, _) = json(&[], "00000000-0000-0000-0000-000000000000");
    assert!(
        !values[0]["candidates"][0]["facts"]
            .to_string()
            .contains("216 bits")
    );
}

#[test]
fn a_token_without_an_algorithm_or_with_a_null_one_is_weak() {
    for header in [r#"{"typ":"JWT"}"#, r#"{"alg":null,"typ":"JWT"}"#] {
        let token = jwt(header, NONE_JWT_CLAIMS, "");
        let (code, values, text) = json(&[], &token);
        assert_eq!((code, first_format(&values[0])), (Some(1), "jwt"), "{text}");
        assert!(
            finding_ids(&values[0]).contains(&"SP-JWT-NO-ALG".to_owned()),
            "{text}"
        );
    }
}

// Point 8: a name and a protection only when they are true.

#[test]
fn a_token_with_no_signature_is_not_called_signed() {
    for token in [
        none_token(),
        jwt(r#"{"alg":"HS256","typ":"JWT"}"#, NONE_JWT_CLAIMS, ""),
    ] {
        let (_, values, text) = json(&[], &token);
        assert_eq!(values[0]["candidates"][0]["protection"], "plain", "{text}");
        assert!(
            values[0]["candidates"][0]["summary"]
                .as_str()
                .unwrap()
                .contains("NOT signed"),
            "{text}"
        );
        assert!(!text.contains("signed (none)"), "{text}");
    }
}

#[test]
fn an_itsdangerous_value_is_a_flask_session_only_when_it_looks_like_one() {
    let sig = "i5fbZSLRHYOkA4nGM99tg7ps5Lk";
    let object = format!(
        "{}.azKJOA.{sig}",
        b64url(br#"{"user":"alice@example.com"}"#)
    );
    let reset = format!("{}.azKJOA.{sig}", b64url(br#""alice@example.com""#));
    let starlette = format!(
        "{}.azKJOA.{sig}",
        b64std(br#"{"user":"alice@example.com","n":1}"#)
    );
    for (value, flask) in [(&object, true), (&starlette, true), (&reset, false)] {
        let (_, values, text) = json(&[], value);
        let candidate = &values[0]["candidates"][0];
        assert_eq!(candidate["format"], "itsdangerous", "{text}");
        let title = candidate["title"].as_str().unwrap();
        assert!(!title.starts_with("Flask session"), "{title}");
        assert_eq!(text.contains("if this is a Flask session"), flask, "{text}");
    }
    let (_, values, _) = json(&[], &reset);
    assert_eq!(
        values[0]["candidates"][0]["title"],
        "itsdangerous signed value"
    );
}

#[test]
fn signed_text_in_an_express_cookie_is_not_called_an_id_that_says_nothing() {
    let sig = "WVfQLISmYCc4CiG8PJfyZYiV2C/EaIwbb6aZ1c3rGZw";
    let (_, values, text) = json(&[], &format!("s:alice@example.com.{sig}"));
    let candidate = &values[0]["candidates"][0];
    assert_eq!(candidate["protection"], "signed", "{text}");
    assert!(!text.contains("says nothing about the user"), "{text}");
    let (_, values, text) = json(&[], &format!("s:7RFsMGK-yzbB-nwtKfoGurCcA8EI4w2w.{sig}"));
    assert_eq!(values[0]["candidates"][0]["protection"], "id", "{text}");
}

#[test]
fn a_format_that_two_readers_claim_is_only_said_to_look_like_it() {
    let (_, values, text) = json(
        &[],
        &format!(
            "{}.azKJOA.i5fbZSLRHYOkA4nGM99tg7ps5Lk",
            b64url(br#"{"alg":"HS256","a":1}"#)
        ),
    );
    let confidences: Vec<&str> = values[0]["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["confidence"].as_str().unwrap())
        .collect();
    assert!(
        !confidences.contains(&"certain")
            || confidences.iter().filter(|c| **c == "certain").count() == 1,
        "{text}"
    );
    let shown = run(
        &[],
        "s:7RFsMGK-yzbB-nwtKfoGurCcA8EI4w2w.WVfQLISmYCc4CiG8PJfyZYiV2C/EaIwbb6aZ1c3rGZw",
    );
    assert!(
        shown.stdout.starts_with("Looks like Express"),
        "{}",
        shown.stdout
    );
}

// Point 9: the list of known secrets says how it was tried, and a match proves the format.

#[test]
fn a_secret_of_the_list_is_found_under_the_salts_of_the_libraries() {
    let path = format!("{}/tests/fixtures/known.jsonl", env!("CARGO_MANIFEST_DIR"));
    for line in std::fs::read_to_string(path).unwrap().lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        let value = row["value"].as_str().unwrap();
        let input = match row["name"].as_str() {
            Some(name) => format!("{name}={value}"),
            None => value.to_owned(),
        };
        let (code, values, text) = json(&["--known-secrets"], &input);
        let found = values[0]["known_secrets"]["found"].as_bool();
        let kind = row["kind"].as_str().unwrap();
        assert_eq!(
            found,
            Some(row["found"].as_bool().unwrap()),
            "{kind}\n{text}"
        );
        if row["found"] == true {
            assert_eq!(code, Some(1), "{kind}\n{text}");
            assert_eq!(
                values[0]["candidates"][0]["confidence"], "certain",
                "{kind}"
            );
        } else {
            let note = values[0]["known_secrets"]["note"].as_str().unwrap();
            assert!(
                note.contains(
                    "can still be in the list when the application uses a salt of its own"
                ),
                "{kind}"
            );
            let shown = run(&["--known-secrets"], &input);
            assert!(
                shown.stdout.contains(
                    "can still be in the list when the application uses a salt of its own"
                ),
                "{kind}\n{}",
                shown.stdout
            );
        }
    }
}

// Point 10: cookies of consent, preference and language are not weak.

#[test]
fn cookies_that_are_not_sessions_get_no_weak_point() {
    let flags = "Path=/; Secure; SameSite=Lax";
    let consent = r#"{"analytics":true}"#;
    let lines = [
        format!("Set-Cookie: CookieConsent={consent}; {flags}"),
        format!(
            "Set-Cookie: prefs={}; {flags}",
            b64std(br#"{"theme":"dark"}"#)
        ),
        format!(
            "Set-Cookie: theme=s%3Adark.WVfQLISmYCc4CiG8PJfyZYiV2C%2FEaIwbb6aZ1c3rGZw; {flags}"
        ),
        format!("Set-Cookie: uid=s%3A4711.WVfQLISmYCc4CiG8PJfyZYiV2C%2FEaIwbb6aZ1c3rGZw; {flags}"),
        format!("Set-Cookie: sidebar=open; {flags}"),
        format!("Set-Cookie: keyboard=qwerty; {flags}"),
        format!("Set-Cookie: user_lang=nl; {flags}"),
        format!("Set-Cookie: hide_user_banner=1; {flags}"),
        format!("Set-Cookie: reside=eu; {flags}"),
    ];
    for line in lines {
        let result = run(&[], &line);
        assert_eq!(result.code, Some(4), "{line}\n{}", result.stdout);
    }
    let (_, values, text) = json(
        &[],
        "Set-Cookie: __Host-sid=kF3x9Qm2LpA8vR7tYw1ZcB5n; Path=/; Secure; HttpOnly; SameSite=Lax; Domain=",
    );
    assert!(
        !finding_ids(&values[0]).contains(&"SP-COOKIE-PREFIX-BROKEN".to_owned()),
        "{text}"
    );
    let result = run(&[], "Set-Cookie: sessionid=abc; Path=/");
    assert_eq!(result.code, Some(1), "{}", result.stdout);
}

// Point 6 of the review about what is not judged: "0 weak points" only for a format that is known for certain.

#[test]
fn a_value_that_is_not_judged_has_its_own_exit_code_and_does_not_say_zero_weak_points() {
    let result = run(&[], "kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsGq8XpR3");
    assert_eq!(result.code, Some(4), "{}", result.stdout);
    assert!(result.stdout.contains("not judged"), "{}", result.stdout);
    assert!(
        !result.stdout.contains("0 weak points"),
        "{}",
        result.stdout
    );
    let (code, values, _) = json(&[], "kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsGq8XpR3");
    assert_eq!(
        (code, values[0]["judged"].as_bool()),
        (Some(4), Some(false))
    );
}

// Point 11: the five changes that no test noticed.

#[test]
fn an_empty_signature_is_a_weak_point() {
    let token = jwt(r#"{"alg":"HS256","typ":"JWT"}"#, NONE_JWT_CLAIMS, "");
    let (code, values, _) = json(&[], &token);
    assert_eq!(code, Some(1));
    assert!(finding_ids(&values[0]).contains(&"SP-JWT-NO-SIG".to_owned()));
}

#[test]
fn a_missing_exp_is_a_note() {
    let token = jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"sub":"u","iss":"a","aud":"b"}"#,
        "kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsGq8Xp",
    );
    let (_, values, _) = json(&[], &token);
    let note = values[0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["id"] == "SP-JWT-NO-EXP")
        .unwrap();
    assert_eq!(note["severity"], "note");
}

#[test]
fn small_changes_of_the_answer() {
    let result = run(&["--at", "2026-02-31"], "abc");
    assert_eq!(result.code, Some(2));
    let many = (0..40)
        .map(|index| format!("c{index}=x"))
        .collect::<Vec<_>>()
        .join("; ");
    let (_, values, text) = json(&[], &format!("Cookie: {many}"));
    assert_eq!(values.len(), 40, "{text}");
    let token = jwt(
        r#"{"alg":"Ed25519","typ":"JWT"}"#,
        NONE_JWT_CLAIMS,
        "kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsGq8XpR3kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsGq8XpR3",
    );
    let (_, values, _) = json(&[], &token);
    assert!(!finding_ids(&values[0]).contains(&"SP-JWT-ALG-UNKNOWN".to_owned()));
    let short = jwt(r#"{"alg":"HS256","typ":"JWT"}"#, NONE_JWT_CLAIMS, "c2ln");
    let (_, values, _) = json(&[], &short);
    assert!(finding_ids(&values[0]).contains(&"SP-JWT-SIG-SHORT".to_owned()));
    let result = run(&[], "PHPSESSID=kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsGq8Xp");
    assert!(
        result.stdout.contains("the usual id of PHP"),
        "{}",
        result.stdout
    );
    let _ = run_in;
    let _ = Stdio::null();
}
