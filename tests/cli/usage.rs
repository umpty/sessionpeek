use std::fs;
use std::process::Stdio;

use serde_json::Value;

use crate::common::{BINARY, command, run, run_in};

const FLASK: &str = "eyJ1c2VyX2lkIjo0NzExLCJlbWFpbCI6ImFsaWNlQGV4YW1wbGUuY29tIiwicm9sZSI6ImFkbWluIn0.azKJOA.i5fbZSLRHYOkA4nGM99tg7ps5Lk";
const HARD_COOKIE: &str = "Set-Cookie: __Host-sid=626hvga5mhvmgl95gbxk7f50t1be80i9; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600";
const JWT_HEADER: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const JWT_CLAIMS: &str = "eyJzdWIiOiJ1c2VyNDIiLCJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwiYXVkIjoiYXBpIiwiaWF0IjoxNzk4NDc0ODI3LCJleHAiOjE3OTg0Nzg0Mjd9";
const JWT_SIGNATURE: &str = "kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsGq8Xp";

fn jwt() -> String {
    format!("{JWT_HEADER}.{JWT_CLAIMS}.{JWT_SIGNATURE}")
}

#[test]
fn prints_the_version() {
    let result = run(&["--version"], "");
    assert_eq!(
        result.stdout,
        format!("sessionpeek {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(result.code, Some(0));
}

#[test]
fn help_lists_every_option_and_every_exit_code() {
    let result = run(&["--help"], "");
    assert_eq!(result.code, Some(0));
    for word in [
        "--file",
        "--json",
        "--known-secrets",
        "--at",
        "pbpaste | sessionpeek",
        "  0 ",
        "  1 ",
        "  2 ",
        "  3 ",
        "  101",
        "  130",
        "schema",
        "not_known",
    ] {
        assert!(result.stdout.contains(word), "{word}\n{}", result.stdout);
    }
    assert!(!result.stdout.contains("[VALUE]"), "{}", result.stdout);
}

#[test]
fn help_is_stable() {
    let directory = tempfile::tempdir().unwrap();
    let output = command(&["--help"], directory.path())
        .env("COLUMNS", "80")
        .output()
        .unwrap();
    insta::assert_snapshot!("help", String::from_utf8(output.stdout).unwrap());
}

#[test]
fn prints_completions_and_the_manual_page() {
    for (arguments, expected) in [
        (&["completions", "bash"][..], "--known-secrets"),
        (&["completions", "zsh"], "known-secrets"),
        (&["man"], "sessionpeek"),
    ] {
        let result = run(arguments, "");
        assert_eq!((result.code, result.stderr.as_str()), (Some(0), ""));
        assert!(result.stdout.contains(expected), "{arguments:?}");
    }
}

#[test]
fn a_hardened_cookie_with_a_long_id_is_in_order_and_only_an_id() {
    let result = run(&[], HARD_COOKIE);
    assert_eq!(result.code, Some(0), "{}", result.stdout);
    assert!(
        result.stdout.contains("cookie line: in order"),
        "{}",
        result.stdout
    );
    assert!(
        result.stdout.contains("value: looks like only an id"),
        "{}",
        result.stdout
    );
    assert!(result.stdout.contains("Not known:"));
}

#[test]
fn a_weak_point_gives_exit_code_1() {
    let result = run(&["--json"], &format!("Set-Cookie: session={FLASK}; Path=/"));
    assert_eq!(result.code, Some(1));
    let json: Value = serde_json::from_str(result.stdout.trim()).unwrap();
    assert_eq!(json["weak"], 2);
}

#[test]
fn no_message_says_safe() {
    let token = jwt();
    for text in [
        FLASK,
        HARD_COOKIE,
        token.as_str(),
        "abc",
        "Set-Cookie: a=b",
        "Authorization: Basic dXNlcjpwYXNz",
    ] {
        for arguments in [&[][..], &["--json"], &["--known-secrets"]] {
            let result = run(arguments, text);
            let all = format!("{}{}", result.stdout, result.stderr).to_lowercase();
            assert!(!all.contains("safe"), "{text}: {all}");
            assert!(
                all.contains("not known") || all.contains("not_known"),
                "{all}"
            );
        }
    }
}

#[test]
fn wrong_usage_is_exit_code_2_without_repeating_the_arguments() {
    for arguments in [
        &["--nope"][..],
        &["--at", "yesterday"],
        &["--file"],
        &["--json=1"],
        &["-x"],
        &["completions", "tcsh"],
        &["--jso"],
    ] {
        let result = run(arguments, FLASK);
        assert_eq!(result.code, Some(2), "{arguments:?}\n{}", result.stderr);
        assert_eq!(result.stdout, "");
        assert!(result.stderr.contains("wrong usage"), "{}", result.stderr);
        for argument in arguments
            .iter()
            .filter(|argument| argument.len() > 3 && !argument.starts_with('-'))
        {
            assert!(
                !result.stderr.contains(argument),
                "{argument} in {}",
                result.stderr
            );
        }
    }
}

#[test]
fn nothing_to_read_is_exit_code_3() {
    let big = "a".repeat(262_145);
    for (stdin, expected) in [
        ("", "empty"),
        ("  \n\n", "empty"),
        (big.as_str(), "larger than"),
        ("a\0b", "not text"),
    ] {
        let result = run(&[], stdin);
        assert_eq!((result.code, result.stdout.as_str()), (Some(3), ""));
        assert!(result.stderr.contains(expected), "{}", result.stderr);
    }
    let result = run_in(
        tempfile::tempdir().unwrap().path(),
        &[],
        &[0xff, 0xfe, 0x00],
    );
    assert_eq!(result.code, Some(3));
    let many = "a.b.c\n".repeat(65);
    let result = run(&[], &many);
    assert_eq!(result.code, Some(3));
    assert!(result.stderr.contains("more than 64"));
}

#[test]
fn reads_a_file_and_standard_input_for_a_dash() {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("headers.txt"), format!("HTTP/1.1 200 OK\nServer: x\nSet-Cookie: a={FLASK}; Path=/; Secure; HttpOnly; SameSite=Lax\n")).unwrap();
    let from_file = run_in(directory.path(), &["--file", "headers.txt"], b"");
    assert!(
        from_file.stdout.contains("Flask session"),
        "{}",
        from_file.stdout
    );
    assert!(
        from_file.stdout.contains(
            "2 other lines in the input are not cookies or tokens and were not looked at"
        ),
        "{}",
        from_file.stdout
    );
    let from_dash = run_in(directory.path(), &["--file", "-"], FLASK.as_bytes());
    assert!(from_dash.stdout.contains("Flask session"));
    let missing = run_in(directory.path(), &["--file", "nothing-here"], b"");
    assert_eq!(missing.code, Some(3));
    assert!(
        missing.stderr.contains("cannot read the input"),
        "{}",
        missing.stderr
    );
    assert!(!missing.stderr.contains("nothing-here"));
    let folder = run_in(directory.path(), &["--file", "."], b"");
    assert_eq!(folder.code, Some(3), "{}", folder.stderr);
}

#[test]
fn judges_as_of_the_time_that_is_given() {
    let before = run(&["--at", "2026-12-28T16:00:00Z"], &jwt());
    assert!(
        before
            .stdout
            .contains("valid until 2026-12-28 17:20 UTC (in 80 min)"),
        "{}",
        before.stdout
    );
    let after = run(&["--at", "2026-12-30T00:00:00Z"], &jwt());
    assert!(
        after
            .stdout
            .contains("expired 2026-12-28 17:20 UTC (31 h ago)"),
        "{}",
        after.stdout
    );
    let unix = run(&["--at", "1798474828"], &jwt());
    assert!(unix.stdout.contains("valid until"));
}

#[test]
fn reads_cookie_headers_authorization_headers_and_whole_responses() {
    let result = run(
        &[],
        &format!("Cookie: a=1; sid=kF3x9Qm2LpA8vR7tYw1ZcB5n; session={FLASK}\n"),
    );
    assert_eq!(
        result.stdout.matches("(Cookie header)").count(),
        3,
        "{}",
        result.stdout
    );
    let result = run(&[], &format!("Authorization: Bearer {}\n", jwt()));
    assert!(
        result.stdout.contains("Authorization scheme Bearer")
            && result.stdout.contains("JWT, signed (HS256)"),
        "{}",
        result.stdout
    );
    let result = run(&["--json"], "Set-Cookie: a=1\nSet-Cookie: b=2\n");
    assert_eq!(result.stdout.lines().count(), 2);
}

#[test]
fn basic_credentials_are_weak_and_the_password_is_never_shown() {
    let result = run(&[], "Authorization: Basic YWxpY2U6aHVudGVyMi1wYXNzd29yZA==");
    assert_eq!(result.code, Some(1));
    assert!(
        result.stdout.contains("SP-BASIC")
            && result.stdout.contains("user name text (5 characters)"),
        "{}",
        result.stdout
    );
    for word in ["hunter2", "alice", "YWxpY2U"] {
        assert!(!result.stdout.contains(word), "{word}");
    }
}

#[test]
fn every_documented_json_field_is_there() {
    let result = run(
        &["--json", "--known-secrets"],
        &format!("Set-Cookie: session={FLASK}; Path=/"),
    );
    let json: Value = serde_json::from_str(result.stdout.trim()).unwrap();
    for field in [
        "schema",
        "source",
        "name",
        "scheme",
        "size",
        "url_decoded",
        "candidates",
        "cookie",
        "known_secrets",
        "findings",
        "weak",
        "notes",
        "not_known",
    ] {
        assert!(json.get(field).is_some(), "{field}");
    }
    for field in [
        "format",
        "title",
        "confidence",
        "protection",
        "summary",
        "fields",
        "personal",
        "facts",
        "issued",
        "expires",
        "findings",
    ] {
        assert!(json["candidates"][0].get(field).is_some(), "{field}");
    }
    assert_eq!(json["schema"], 1);
    assert_eq!(json["source"], "set-cookie");
    assert_eq!(json["name"], "session");
    assert_eq!(json["known_secrets"]["found"], false);
    assert!(
        json["cookie"]["status"]
            .as_str()
            .unwrap()
            .starts_with("HttpOnly missing")
    );
}

#[test]
fn the_json_is_ascii_whatever_the_value_holds() {
    let header = "eyJhbGciOiJub25lIiwia2lkIjoiXHUyMDJlXHUwMDFiWzMxbSJ9";
    let claims = "eyJzdWIiOiJcdTIwMmUifQ";
    let result = run(&["--json"], &format!("{header}.{claims}."));
    assert!(result.stdout.is_ascii());
    serde_json::from_str::<Value>(result.stdout.trim()).unwrap();
}

#[test]
fn a_closed_pipe_is_the_end_of_the_output() {
    let directory = tempfile::tempdir().unwrap();
    let mut child = command(&["--json"], directory.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    drop(
        child
            .stdin
            .take()
            .map(|mut pipe| std::io::Write::write_all(&mut pipe, FLASK.as_bytes())),
    );
    let output = child.wait_with_output().unwrap();
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "{:?} {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    let _ = BINARY;
}

#[test]
fn an_unreadable_value_does_not_become_a_format() {
    for text in [
        "hello",
        "a.b.c",
        "x:y:z",
        "s:abc.def",
        "AAAA--BBBB",
        "{\"a\"",
        "CfDJ8",
        "rO0",
        "SFMyNTY.a.b",
    ] {
        let result = run(&["--json"], text);
        let json: Value = serde_json::from_str(result.stdout.trim()).unwrap();
        for candidate in json["candidates"].as_array().unwrap() {
            assert_eq!(candidate["confidence"], "guess", "{text}: {candidate}");
        }
    }
}

#[test]
fn escape_codes_and_invisible_characters_in_a_value_are_written_out() {
    let header = "eyJhbGciOiAiSFMyNTYiLCAia2lkIjogImFcdTAwMWJbMzFtXG5iXHUyMDJlYyJ9";
    let claims = "eyJzdWIiOiAieFx1MDAxYlsySlx1MjAyZSIsICJyb2xlIjogImFcdTAwMWJbMzFtXHUyMDJlIiwgImV4cCI6IDQxMDI0NDQ4MDAsICJpc3MiOiAiYSIsICJhdWQiOiAiYiJ9";
    let result = run(&["--reveal"], &format!("{header}.{claims}.c2ln"));
    assert!(result.stdout.contains("JWT"), "{}", result.stdout);
    for output in [&result.stdout, &result.stderr] {
        assert!(
            output
                .chars()
                .all(|character| character == '\n' || (' '..='~').contains(&character)),
            "{output:?}"
        );
    }
    assert!(result.stdout.contains("\\u{1b}"), "{}", result.stdout);
    assert!(result.stdout.contains("\\u{202e}"), "{}", result.stdout);
}

#[test]
fn a_cookie_that_is_not_known_to_be_a_session_is_not_called_weak() {
    let strong = "kF3x9Qm2LpA8vR7tYw1ZcB5n";
    let header = format!("Cookie: theme=dark; lang=en; _ga=GA1.2.1234.5678; __Host-sid={strong}\n");
    let result = run(&[], &header);
    assert_eq!(result.code, Some(4), "{}", result.stdout);
    assert!(
        result
            .stdout
            .contains("if this is a session cookie: too short"),
        "{}",
        result.stdout
    );
    assert!(!result.stdout.contains("weak SP-"), "{}", result.stdout);
    let result = run(&[], "Set-Cookie: theme=dark; Path=/");
    assert_eq!(result.code, Some(4), "{}", result.stdout);
    assert!(
        result
            .stdout
            .contains("if this is a session cookie: Secure is missing"),
        "{}",
        result.stdout
    );
    let result = run(&[], "Set-Cookie: sessionid=abc; Path=/");
    assert_eq!(result.code, Some(1), "{}", result.stdout);
    let result = run(&[], "abc");
    assert_eq!(result.code, Some(1), "{}", result.stdout);
}

#[test]
fn a_line_that_deletes_a_cookie_has_no_weak_point_and_no_value() {
    for line in [
        "Set-Cookie: sid=; Max-Age=0; Path=/",
        "Set-Cookie: sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/",
        "Set-Cookie: sid=deleted; Max-Age=0",
    ] {
        let result = run(&[], line);
        assert_eq!(result.code, Some(4), "{line}\n{}", result.stdout);
        assert!(
            result.stdout.contains("deletes the cookie"),
            "{}",
            result.stdout
        );
    }
    let result = run(&[], "Set-Cookie: sid=; Path=/");
    assert_eq!(result.code, Some(4), "{}", result.stdout);
    assert!(
        result.stdout.contains("the cookie has no value"),
        "{}",
        result.stdout
    );
}

#[test]
fn the_examples_in_the_readme_are_what_the_program_says() {
    let path = format!("{}/README.md", env!("CARGO_MANIFEST_DIR"));
    let readme = fs::read_to_string(path).unwrap();
    let blocks: Vec<&str> = readme.split("```").skip(1).step_by(2).collect();
    let first = blocks
        .iter()
        .position(|block| block.trim_start().starts_with("Set-Cookie: session="))
        .unwrap();
    let line = blocks[first].trim();
    let answer = run(&["--at", "2026-12-29T09:00:00Z"], line);
    assert_eq!(answer.stdout, blocks[first + 1].trim_start_matches('\n'));
    let second = blocks
        .iter()
        .position(|block| block.starts_with("\n$ echo 'Set-Cookie: __Host-sid="))
        .unwrap();
    let (command, expected) = blocks[second].trim_start().split_once('\n').unwrap();
    let input = command.split('\'').nth(1).unwrap();
    assert_eq!(run(&[], input).stdout, expected);
}

#[test]
fn the_documents_give_the_size_of_the_list_of_known_secrets() {
    let count = sessionpeek::secrets::LIST.len();
    for file in ["README.md", "docs/brief.md"] {
        let text = fs::read_to_string(format!("{}/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        assert!(text.contains(&format!("{count} secrets")), "{file}");
    }
}
