//! Faults found by the second independent review, each as a test that failed before the repair.

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use serde_json::Value;
use sessionpeek::analyze::analyze;
use sessionpeek::input;
use sessionpeek::model::Context;
use sessionpeek::report;
use sessionpeek::secret::Secret;

use crate::common::{BINARY, NOW, b64std, b64url, hex, jwt, run};

fn rows(file: &str) -> Vec<Value> {
    let path = format!("{}/tests/fixtures/{file}.jsonl", env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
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

fn ids(value: &Value) -> Vec<String> {
    value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["id"].as_str().unwrap().to_owned())
        .collect()
}

const CLAIMS: &str = r#"{"sub":"u","exp":4102444800,"iss":"a","aud":"b","typ":"x"}"#;
const ID: &str = "kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsGq8XpR3";

// A1: "0 weak points" only for a format that was recognised, whatever the name of the cookie is.

const NAMES: &[&str] = &[
    "session",
    "access_token",
    "remember-me",
    "user_session",
    "accessToken",
    "sessionToken",
    "refreshToken",
    "idToken",
    "sessionKey",
    "rememberMe",
    "REMEMBERME",
    ".AspNetCore.Cookies",
    ".AspNetCore.Identity.Application",
    ".ASPXAUTH",
    "wordpress_logged_in_ab12",
    "authorization",
    "SSID",
    "user",
    "account",
    "id",
    "app",
    "theme_session",
    "CookieConsent",
    "lang",
    "_ga",
];

#[test]
fn the_name_of_a_cookie_never_makes_an_unknown_value_fine() {
    let people = b64std(br#"{"user":"alice","role":"admin"}"#);
    for name in NAMES {
        for value in [ID, people.as_str()] {
            let line = format!("Set-Cookie: {name}={value}; Path=/");
            let result = run(&[], &line);
            assert!(
                matches!(result.code, Some(1 | 4)),
                "{line}: {:?}\n{}",
                result.code,
                result.stdout
            );
            assert!(!result.stdout.contains("0 weak points"), "{line}");
        }
    }
}

#[test]
fn a_token_in_a_cookie_with_any_name_keeps_its_weak_points() {
    let token = jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        CLAIMS,
        &b64url(&[7u8; 32]),
    );
    for name in NAMES {
        let (code, values, text) = json(&[], &format!("Set-Cookie: {name}={token}; Path=/"));
        let weak: Vec<&str> = values[0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["severity"] == "weak")
            .map(|finding| finding["id"].as_str().unwrap())
            .collect();
        assert_eq!(code, Some(1), "{name}\n{text}");
        assert_eq!(
            weak,
            ["SP-COOKIE-SECURE", "SP-COOKIE-HTTPONLY"],
            "{name}\n{text}"
        );
    }
}

#[test]
fn only_a_recognised_format_with_every_check_done_is_judged() {
    for value in [ID, "abc", "user=alice;role=admin"] {
        let (code, values, text) = json(&[], value);
        assert_eq!(values[0]["judged"], false, "{value}\n{text}");
        assert!(matches!(code, Some(1 | 4)), "{value}: {code:?}");
    }
    let token = jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        CLAIMS,
        &b64url(&[7u8; 32]),
    );
    let (_, values, text) = json(&[], &token);
    assert_eq!(values[0]["judged"], true, "{text}");
}

#[test]
fn a_cookie_name_in_camel_case_is_read_by_its_words() {
    let line = |name: &str| format!("Set-Cookie: {name}=abc; Path=/");
    for name in ["rememberMe", "sessionToken", "authToken", "loggedIn"] {
        assert_eq!(run(&[], &line(name)).code, Some(1), "{name}");
    }
    for name in ["consentBanner", "themeColour"] {
        assert_eq!(run(&[], &line(name)).code, Some(4), "{name}");
    }
}

#[test]
fn the_word_auth_and_the_word_remember_make_a_short_id_weak() {
    for name in ["auth", "remember"] {
        let result = run(&[], &format!("Set-Cookie: {name}=abc; Path=/"));
        assert_eq!(result.code, Some(1), "{name}\n{}", result.stdout);
    }
    let result = run(&[], "Set-Cookie: theme=abc; Path=/");
    assert_eq!(result.code, Some(4), "{}", result.stdout);
}

// A2: "unsigned" only for a format that is known to carry no signature, in the other cases "no signature recognised".

#[test]
fn a_remember_me_cookie_of_spring_is_named_and_is_not_called_unsigned() {
    for row in rows("spring") {
        let value = row["value"].as_str().unwrap();
        let (code, values, text) = json(&[], value);
        let first = &values[0]["candidates"][0];
        assert_eq!(first["format"], "spring-remember-me", "{text}");
        assert_eq!(first["confidence"], "certain", "{text}");
        assert_eq!(first["protection"], "signed", "{text}");
        assert!(
            !ids(&values[0]).contains(&"SP-UNSIGNED-READABLE".to_owned()),
            "{text}"
        );
        assert!(!text.contains("signs it"), "{text}");
        let md5 = row["algorithm"] == "MD5";
        assert_eq!(code, Some(i32::from(md5)), "{text}");
    }
}

#[test]
fn a_part_that_looks_like_a_signature_stops_the_text_from_being_called_unsigned() {
    let digest = "9f2b6c0d4e8a1537c9d0e2f4a6b8c0d1e3f5a7b9c1d3e5f708192a3b4c5d6e7f";
    let samples = [
        format!("uid=4711&role=admin&exp=1799&sig={digest}"),
        format!("uid=4711;role=admin;mac={digest}"),
        format!("uid=4711&role=admin&check={digest}"),
        format!("alice:1799710982142:SHA256:{digest}"),
    ];
    for sample in samples {
        for value in [sample.clone(), b64std(sample.as_bytes())] {
            let (_, values, text) = json(&[], &value);
            assert!(
                !ids(&values[0]).contains(&"SP-UNSIGNED-READABLE".to_owned()),
                "{text}"
            );
            assert!(!text.contains("nothing in it signs it"), "{text}");
        }
    }
    let (code, _, text) = json(&[], &format!("uid=4711&role=admin&exp=1799&sig={digest}"));
    assert_eq!(code, Some(4), "{text}");
    assert!(text.contains("looks like a signature"), "{text}");
}

#[test]
fn text_without_a_signature_says_that_no_signature_was_recognised() {
    let values = [
        "uid=4711&role=admin&exp=1799".to_owned(),
        b64std(b"uid=4711&role=admin&exp=1799"),
        r#"{"uid":4711,"role":"admin"}"#.to_owned(),
        b64std(br#"{"uid":4711,"role":"admin"}"#),
        format!("j:{}", r#"{"uid":4711,"role":"admin"}"#),
    ];
    for value in values {
        let result = run(&[], &value);
        assert!(
            result.stdout.contains("no signature recognised"),
            "{value}\n{}",
            result.stdout
        );
        assert!(!result.stdout.contains("unsigned"), "{}", result.stdout);
        assert!(
            !result.stdout.contains("nothing in it signs it"),
            "{}",
            result.stdout
        );
    }
}

#[test]
fn the_remember_me_cookie_of_symfony_is_named_in_both_dresses() {
    for row in rows("symfony") {
        let value = row["value"].as_str().unwrap();
        for form in [value.to_owned(), b64std(value.as_bytes())] {
            let (code, values, text) = json(&[], &form);
            let first = &values[0]["candidates"][0];
            assert_eq!(first["format"], "symfony-remember-me", "{text}");
            assert_eq!(first["confidence"], "certain", "{text}");
            assert_eq!(code, Some(0), "{text}");
            assert!(first["expires"].is_number(), "{text}");
        }
    }
}

#[test]
fn a_signed_value_of_tornado_is_named_and_its_secret_is_found_when_it_is_listed() {
    let mut found = 0;
    for row in rows("tornado") {
        let value = row["value"].as_str().unwrap();
        let version = row["version"].as_i64().unwrap();
        let (_, values, text) = json(&["--known-secrets"], value);
        let first = &values[0]["candidates"][0];
        assert_eq!(first["format"], "tornado", "{text}");
        if version == 2 {
            assert_eq!(first["confidence"], "certain", "{text}");
            let listed = row["secret"] == "secret";
            assert_eq!(
                ids(&values[0]).contains(&"SP-SECRET-KNOWN".to_owned()),
                listed,
                "{text}"
            );
            found += usize::from(listed);
        } else {
            assert_eq!(first["confidence"], "likely", "{text}");
        }
    }
    assert_eq!(found, 3);
}

// Frameworks that nothing was built for: the right answer is that the value is not known, said so and not judged.

#[test]
fn values_of_frameworks_that_were_not_built_for_are_not_judged_and_nothing_false_is_said() {
    let mut seen = 0;
    for file in ["holdout-bottle", "holdout-gorilla"] {
        for row in rows(file) {
            let value = row["value"].as_str().unwrap();
            let (code, values, text) = json(&[], value);
            assert_eq!(code, Some(4), "{file}\n{text}");
            assert_eq!(values[0]["candidates"][0]["format"], "unknown", "{text}");
            assert_eq!(values[0]["judged"], false, "{text}");
            assert!(!text.contains("unsigned"), "{text}");
            seen += 1;
        }
    }
    assert_eq!(seen, 40);
}

// A3: whatever is pasted, no part of it reaches the shell, and no part of it is shown.

fn paste_to_shell(pieces: &[(Vec<u8>, u64)]) -> String {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap().into_string().unwrap();
    let open = || {
        fs::File::options()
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
    let mut terminal = fs::File::from(master);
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
                start.elapsed() < Duration::from_secs(30),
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
        terminal.write_all(piece).unwrap();
        std::thread::sleep(Duration::from_millis(*pause));
    }
    std::thread::sleep(Duration::from_millis(1500));
    terminal.write_all(b"echo DONE-$((1+1))\nexit\n").unwrap();
    wait_for("DONE-2");
    shell.wait().unwrap();
    drop(terminal);
    let _ = reader;
    String::from_utf8_lossy(&seen.lock().unwrap()).into_owned()
}

const MARKER: &str = "SECRETzebra9988776655TOKEN";

fn line_of(size: usize) -> Vec<u8> {
    let mut text = Vec::new();
    while text.len() < size {
        text.extend_from_slice(format!("Set-Cookie: sid={MARKER}; Path=/\n").as_bytes());
    }
    text
}

fn clean(transcript: &str) {
    assert!(!transcript.contains(MARKER), "the value was shown");
    assert!(!transcript.contains("not found"), "the shell ran a piece");
    assert!(
        !transcript.contains("syntax error"),
        "the shell ran a piece"
    );
}

#[test]
fn a_marked_paste_larger_than_the_limit_is_thrown_away_to_its_end() {
    let mut paste = b"\x1b[200~".to_vec();
    paste.extend(line_of(300_000));
    paste.extend_from_slice(b"\x1b[201~");
    let transcript = paste_to_shell(&[(paste, 0)]);
    clean(&transcript);
    assert!(transcript.contains("larger than"), "{transcript}");
}

#[test]
fn an_unmarked_paste_larger_than_the_limit_is_thrown_away_to_its_end() {
    let transcript = paste_to_shell(&[(line_of(300_000), 0)]);
    clean(&transcript);
    assert!(transcript.contains("larger than"), "{transcript}");
}

#[test]
fn a_control_d_inside_a_marked_paste_does_not_end_the_reading_before_the_end_mark() {
    let first = format!("\x1b[200~HTTP/1.1 200 OK\x04\nSet-Cookie: a={MARKER}; Path=/\n");
    let second = format!("Set-Cookie: b={MARKER}; Path=/\n$(echo INJECTED-$((3+4)))\n\x1b[201~");
    let transcript = paste_to_shell(&[(first.into_bytes(), 800), (second.into_bytes(), 0)]);
    clean(&transcript);
    assert!(!transcript.contains("INJECTED-7"), "{transcript}");
}

#[test]
fn what_is_left_in_the_queue_after_the_end_mark_is_thrown_away_and_never_reaches_the_shell() {
    let mut paste = format!("\x1b[200~Set-Cookie: sid={MARKER}; Path=/\n\x1b[201~").into_bytes();
    for _ in 0..30 {
        paste.extend_from_slice(b"echo LEFTOVER-$((2+2))\n");
    }
    let transcript = paste_to_shell(&[(paste, 0)]);
    assert!(!transcript.contains(MARKER), "{transcript}");
    assert!(!transcript.contains("LEFTOVER-4"), "{transcript}");
}

// A4: no part of a value is printed without --reveal, and the test looks for every piece of four characters.

fn outputs(text: &str, reveal: bool, known: bool) -> String {
    let parsed = input::parse(&Secret::from_slice(text.as_bytes())).unwrap();
    let reports: Vec<_> = parsed
        .items
        .iter()
        .map(|item| analyze(item, Context { now: NOW, reveal }, known))
        .collect();
    let mut all = report::text(&reports, parsed.ignored_lines);
    all.push_str(&report::json(&reports));
    all
}

fn pieces_of(value: &str) -> Vec<String> {
    let characters: Vec<char> = value.chars().collect();
    characters
        .windows(4)
        .map(|window| window.iter().collect::<String>())
        .filter(|piece| {
            piece.chars().filter(char::is_ascii_alphanumeric).count() >= 3
                && piece
                    .chars()
                    .any(|character| character.is_ascii_alphabetic())
                && piece
                    .chars()
                    .any(|character| character.is_ascii_digit() || character.is_ascii_uppercase())
        })
        .collect()
}

fn not_in_output(value: &str, extra: &[&str]) {
    for known in [false, true] {
        let shown = outputs(value, false, known);
        let mut present = HashSet::new();
        let characters: Vec<char> = shown.chars().collect();
        for window in characters.windows(4) {
            present.insert(window.iter().collect::<String>());
        }
        for piece in pieces_of(value) {
            assert!(
                !present.contains(&piece),
                "the piece {piece} of the value is printed:\n{shown}"
            );
        }
        for marker in extra {
            assert!(!shown.contains(marker), "{marker} is printed:\n{shown}");
        }
    }
}

#[test]
fn names_in_a_bare_list_of_pairs_are_not_printed() {
    not_in_output(
        "kF3x9Qm2LpA8vR7tYw1Z=x1y&hunter2-ZEBRA=yyy&a=b",
        &["kF3x9Qm2LpA8vR7tYw1Z", "hunter2-ZEBRA"],
    );
}

#[test]
fn the_key_id_the_algorithm_and_the_names_of_a_token_are_not_printed_without_reveal() {
    let token = jwt(
        r#"{"alg":"HS256","typ":"JWT","kid":"KIDzebraQUARTZ9981"}"#,
        r#"{"sub":"u","exp":4102444800,"CLAIMwordZEBRA7":1}"#,
        ID,
    );
    not_in_output(&token, &["KIDzebraQUARTZ9981", "CLAIMwordZEBRA7"]);
    let odd = jwt(r#"{"alg":"ALGzebraQUARTZ77","typ":"JWT"}"#, CLAIMS, ID);
    not_in_output(&odd, &["ALGzebraQUARTZ77"]);
    let twice = jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"sub":"u","DUPzebraNAME3":1,"DUPzebraNAME3":2}"#,
        ID,
    );
    not_in_output(&twice, &["DUPzebraNAME3"]);
    let shown = outputs(&token, true, false);
    assert!(shown.contains("KIDzebraQUARTZ9981"), "{shown}");
}

#[test]
fn the_key_id_of_an_encrypted_token_and_the_purpose_of_a_rails_value_are_not_printed() {
    let encrypted = format!(
        "{}.{}.{}.{}.{}",
        b64url(br#"{"alg":"A128KW","enc":"A128GCM","kid":"KIDzebraJWE5521"}"#),
        b64url(&[7u8; 16]),
        b64url(&[8u8; 12]),
        b64url(&[9u8; 24]),
        b64url(&[6u8; 16])
    );
    not_in_output(&encrypted, &["KIDzebraJWE5521"]);
    let envelope = format!(
        r#"{{"_rails":{{"message":"{}","exp":null,"pur":"cookie.PURzebraNAME8"}}}}"#,
        b64std(br#"{"user":"alice"}"#)
    );
    let rails = format!("{}--{}", b64std(envelope.as_bytes()), "ab".repeat(20));
    not_in_output(&rails, &["PURzebraNAME8"]);
}

#[test]
fn the_key_id_of_an_aspnet_value_is_not_printed_without_reveal() {
    for row in rows("aspnet").iter().take(10) {
        let value = row["value"].as_str().unwrap();
        let shown = outputs(value, false, false);
        let guid = regex_free_guid(&shown);
        assert!(!guid, "{shown}");
        let revealed = outputs(value, true, false);
        assert!(regex_free_guid(&revealed), "{revealed}");
    }
}

fn regex_free_guid(text: &str) -> bool {
    text.as_bytes().windows(36).any(|window| {
        window.iter().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
    })
}

#[test]
fn no_piece_of_any_value_of_the_corpus_is_printed_without_reveal() {
    let files = [
        "aspnet",
        "cookie-parser",
        "cookie-session",
        "django-plain",
        "django",
        "express-session",
        "flask-old",
        "flask",
        "java",
        "jwe",
        "jwt",
        "laravel",
        "phoenix-token",
        "phoenix",
        "pickle",
        "rails-legacy",
        "rails",
        "spring",
        "symfony",
        "tornado",
    ];
    let mut count = 0;
    for file in files {
        for row in rows(file) {
            let line = row["value"].as_str().unwrap();
            let shown = outputs(line, false, true);
            let parsed = input::parse(&Secret::from_slice(line.as_bytes())).unwrap();
            let value = parsed.items[0].value.as_text().unwrap().to_owned();
            let mut present = HashSet::new();
            let characters: Vec<char> = shown.chars().collect();
            for window in characters.windows(4) {
                present.insert(window.iter().collect::<String>());
            }
            let found: Vec<String> = pieces_of(&value)
                .into_iter()
                .filter(|piece| present.contains(piece))
                .collect();
            assert!(found.is_empty(), "{file}: {found:?}\n{shown}");
            count += 1;
        }
    }
    assert!(count > 1000, "{count}");
}

// The five changes that no test noticed in the second round.

#[test]
fn long_numbers_stay_hidden_with_reveal() {
    let value = b64std(br#"{"user":"alice","account":987654321098}"#);
    let shown = outputs(&value, true, false);
    assert!(!shown.contains("987654321098"), "{shown}");
}

#[cfg(target_os = "linux")]
#[test]
fn the_program_cannot_be_dumped_or_read_by_another_process_of_the_same_user() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let mine = fs::metadata("/proc/self").unwrap().uid();
    let mut command = crate::common::command(&[], directory.path());
    if mine == 0 {
        command.uid(1000).gid(1000);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let owner = fs::metadata(format!("/proc/{}/environ", child.id()))
        .unwrap()
        .uid();
    drop(child.stdin.take());
    child.wait().unwrap();
    assert_eq!(owner, 0, "the process can still be read by its own user");
}

// What the round of taking checks away showed that no test noticed.

#[test]
fn long_names_and_names_with_digits_and_letters_are_hidden_also_inside_encoded_content() {
    let long = "abcdefghijklmnopqrstuvwxyzabcdefghij";
    let spaced = "a name with words that is longer than forty characters";
    let content = format!(r#"{{"user":"alice","{long}":1,"{spaced}":2,"hunter2Zebra":3,"ok":4}}"#);
    for value in [b64std(content.as_bytes()), b64url(content.as_bytes())] {
        let shown = outputs(&value, false, false);
        for name in [long, spaced, "hunter2Zebra"] {
            assert!(!shown.contains(name), "{name} is printed:\n{shown}");
        }
        assert!(shown.contains("hidden key"), "{shown}");
        assert!(shown.contains("user"), "{shown}");
    }
}

#[test]
fn names_of_encoded_text_that_look_like_a_token_are_hidden_but_plain_names_are_fields() {
    let text = "kF3x9Qm2LpA8vR7tYw1Z=x1y&hunter2-ZEBRA=yyy&a=b";
    for value in [b64std(text.as_bytes()), hex(text.as_bytes())] {
        let shown = outputs(&value, false, false);
        assert!(!shown.contains("kF3x9Qm2LpA8vR7tYw1Z"), "{shown}");
        assert!(!shown.contains("hunter2-ZEBRA"), "{shown}");
        assert!(shown.contains("hidden key"), "{shown}");
    }
}

#[test]
fn the_names_of_text_that_was_pasted_as_it_is_are_not_printed_without_reveal() {
    let values = [
        r#"{"Zq9":1,"Kw4x":2}"#.to_owned(),
        r#"j:{"Zq9":1,"Kw4x":2}"#.to_owned(),
        "Zq9=one&Kw4x=two&a=b".to_owned(),
        format!(
            "s:j:{{\"Zq9\":1,\"Kw4x\":2}}.{}",
            "WVfQLISmYCc4CiG8PJfyZYiV2C/EaIwbb6aZ1c3rGZw"
        ),
    ];
    for value in values {
        let shown = outputs(&value, false, false);
        assert!(!shown.contains("Zq9") && !shown.contains("Kw4x"), "{shown}");
        assert!(shown.contains("field 1"), "{shown}");
        let revealed = outputs(&value, true, false);
        assert!(revealed.contains("Kw4x"), "{revealed}");
    }
}

#[test]
fn a_field_named_like_a_signature_stops_json_from_being_called_unsigned() {
    let digest = "9f2b6c0d4e8a1537c9d0e2f4a6b8c0d1e3f5a7b9c1d3e5f708192a3b4c5d6e7f";
    let text = format!(r#"{{"uid":4711,"role":"admin","sig":"{digest}"}}"#);
    for value in [
        text.clone(),
        format!("j:{text}"),
        hex(text.as_bytes()),
        b64std(text.as_bytes()),
    ] {
        let (code, values, shown) = json(&[], &value);
        assert!(
            !ids(&values[0]).contains(&"SP-UNSIGNED-READABLE".to_owned()),
            "{shown}"
        );
        assert_eq!(code, Some(4), "{shown}");
        assert!(shown.contains("named like a signature"), "{shown}");
    }
}
