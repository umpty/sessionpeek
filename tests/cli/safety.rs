//! The value is a secret: it is not printed whole, not logged, not written and not sent.

use std::fs;
use std::path::Path;

use crate::common::{Run, command, run, run_in};

const MARKER: &str = "MARKERx9Qz7Lk2Vw8Rt4Yp6Bn3Hc5Js1Df0Gu";
const WINDOW: usize = 12;

fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let hex = |offset: usize| {
            bytes
                .get(index + offset)
                .and_then(|byte| char::from(*byte).to_digit(16))
        };
        if bytes[index] == b'%'
            && let (Some(high), Some(low)) = (hex(1), hex(2))
        {
            out.push(u8::try_from(high * 16 + low).unwrap());
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A piece of the value, `WINDOW` characters long, that shows up in the output.
fn leaked<'a>(value: &'a str, output: &str) -> Option<&'a str> {
    let characters: Vec<(usize, char)> = value.char_indices().collect();
    (0..characters.len().saturating_sub(WINDOW - 1)).find_map(|start| {
        let begin = characters[start].0;
        let end = characters
            .get(start + WINDOW)
            .map_or(value.len(), |(index, _)| *index);
        output
            .contains(&value[begin..end])
            .then(|| &value[begin..end])
    })
}

fn fixture_values() -> Vec<String> {
    let mut values = Vec::new();
    for entry in fs::read_dir(format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"))).unwrap() {
        let path = entry.unwrap().path();
        for line in fs::read_to_string(path).unwrap().lines().step_by(7) {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            values.push(row["value"].as_str().unwrap().to_owned());
        }
    }
    assert!(values.len() > 50);
    values
}

/// What is secret in a line: the value of a cookie, not its name or attributes.
fn secret_part(line: &str) -> &str {
    match line.split_once('=') {
        Some((name, rest))
            if name.len() <= 64
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte)) =>
        {
            rest.split(';').next().unwrap_or(rest)
        }
        _ => line,
    }
}

fn assert_no_leak(line: &str, run: &Run, context: &str) {
    let value = secret_part(line);
    for form in [value.to_owned(), percent_decoded(value)] {
        for (stream, output) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
            assert_eq!(leaked(&form, output), None, "{context}: {stream}\n{output}");
        }
    }
}

#[test]
fn no_output_holds_a_piece_of_the_value_for_any_format() {
    for value in fixture_values() {
        for arguments in [
            &[][..],
            &["--json"],
            &["--known-secrets"],
            &["--known-secrets", "--json"],
        ] {
            assert_no_leak(&value, &run(arguments, &value), &format!("{arguments:?}"));
        }
    }
}

#[test]
fn credentials_inside_a_payload_are_hidden_not_cut() {
    let path = format!("{}/tests/fixtures/flask.jsonl", env!("CARGO_MANIFEST_DIR"));
    let mut checked = 0;
    for line in fs::read_to_string(path).unwrap().lines() {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        let Some(token) = row["payload"]["csrf_token"].as_str() else {
            continue;
        };
        let run = run(&[], row["value"].as_str().unwrap());
        assert_eq!(leaked(token, &run.stdout), None, "{}", run.stdout);
        assert!(
            run.stdout.contains("csrf_token hidden (32 characters)"),
            "{}",
            run.stdout
        );
        checked += 1;
    }
    assert!(checked >= 10);
}

#[test]
fn the_checker_notices_a_leak() {
    assert!(leaked(MARKER, &format!("shown: {MARKER}")).is_some());
    assert!(leaked(MARKER, &format!("shown: {}", &MARKER[..WINDOW - 1])).is_none());
}

#[test]
fn a_value_that_fails_in_every_way_is_never_repeated() {
    let directory = tempfile::tempdir().unwrap();
    let token = format!("eyJhbGciOiJIUzI1NiJ9.{MARKER}.{MARKER}");
    let option = format!("--{MARKER}");
    let missing = format!("/nonexistent/{MARKER}");
    let cases: Vec<(Vec<&str>, Vec<u8>)> = vec![
        (vec![&token], Vec::new()),
        (vec!["--json", &token], Vec::new()),
        (vec![&option], Vec::new()),
        (vec!["--file", &token], Vec::new()),
        (vec!["--file", &missing], Vec::new()),
        (vec!["--at", &token], Vec::new()),
        (vec!["--at"], token.as_bytes().to_vec()),
        (vec!["completions", &token], Vec::new()),
        (vec![], format!("{MARKER}\u{0}{MARKER}").into_bytes()),
        (vec![], [MARKER.as_bytes(), &[0xff, 0xfe]].concat()),
        (vec![], MARKER.repeat(20_000).into_bytes()),
        (
            vec![],
            format!(
                "Set-Cookie: sid={MARKER}; Max-Age=nonsense; Expires={MARKER}; SameSite={MARKER}"
            )
            .into_bytes(),
        ),
        (
            vec![],
            format!("Authorization: Basic {MARKER}").into_bytes(),
        ),
        (
            vec![],
            format!("Authorization: {MARKER} {MARKER}").into_bytes(),
        ),
        (
            vec![],
            format!("Cookie: {MARKER}; sid={MARKER}").into_bytes(),
        ),
    ];
    for (arguments, stdin) in cases {
        let result = run_in(directory.path(), &arguments, &stdin);
        for (stream, output) in [("stdout", &result.stdout), ("stderr", &result.stderr)] {
            assert!(
                !output.contains(&MARKER[..WINDOW]),
                "{arguments:?} {stream}\n{output}"
            );
        }
    }
}

#[test]
fn a_value_as_argument_is_refused_with_an_explanation_and_nothing_is_read() {
    let result = run(&["eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.c2ln"], "");
    assert_eq!(result.code, Some(2));
    assert_eq!(result.stdout, "");
    assert!(
        result.stderr.contains("process list") && result.stderr.contains("shell history"),
        "{}",
        result.stderr
    );
    assert!(result.stderr.contains("pbpaste | sessionpeek"));
    assert!(!result.stderr.contains("eyJ"));
}

#[test]
fn nothing_is_written_to_disk_or_the_environment_in_any_flow() {
    let directory = tempfile::tempdir().unwrap();
    let before = listing(directory.path());
    for value in fixture_values() {
        for arguments in [&[][..], &["--json"], &["--known-secrets"]] {
            run_in(directory.path(), arguments, value.as_bytes());
        }
    }
    for (arguments, stdin) in [
        (&["--file", "nothing-here"][..], &b""[..]),
        (&["--nope"], b""),
        (&[], &[0xff]),
        (&["completions", "bash"], b""),
    ] {
        run_in(directory.path(), arguments, stdin);
    }
    assert_eq!(listing(directory.path()), before);
    assert_eq!(before, Vec::<String>::new());
}

fn listing(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn the_input_file_is_only_read_never_changed_and_never_copied() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cookie.txt");
    let content = "session=eyJ1c2VyX2lkIjo0NzExfQ.azKJOA.i5fbZSLRHYOkA4nGM99tg7ps5Lk; Path=/\n";
    fs::write(&path, content).unwrap();
    let before = fs::metadata(&path).unwrap().modified().unwrap();
    let result = run_in(directory.path(), &["--file", "cookie.txt"], b"");
    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert_eq!(fs::read_to_string(&path).unwrap(), content);
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), before);
    assert_eq!(listing(directory.path()), ["cookie.txt"]);
}

#[test]
fn a_core_dump_cannot_hold_the_value() {
    let directory = tempfile::tempdir().unwrap();
    let mut shell = std::process::Command::new("/bin/sh");
    shell.current_dir(directory.path()).arg("-c").arg(format!(
        "ulimit -c unlimited 2>/dev/null; exec {} --file /dev/null; true",
        crate::common::BINARY
    ));
    let _ = shell.output().unwrap();
    assert_eq!(listing(directory.path()), Vec::<String>::new());
    let _ = command(&[], directory.path());
}

#[test]
fn there_is_no_code_for_a_network_in_the_program_or_its_dependencies() {
    let root = env!("CARGO_MANIFEST_DIR");
    let lock = fs::read_to_string(format!("{root}/Cargo.lock")).unwrap();
    let forbidden = [
        "reqwest",
        "hyper",
        "tokio",
        "mio",
        "socket2",
        "ureq",
        "curl",
        "isahc",
        "surf",
        "attohttpc",
        "native-tls",
        "openssl",
        "rustls",
        "h2",
        "tungstenite",
        "async-std",
        "smol",
        "trust-dns",
        "hickory",
        "tonic",
        "quinn",
        "libp2p",
    ];
    let names: Vec<&str> = lock
        .lines()
        .filter_map(|line| line.strip_prefix("name = \""))
        .map(|rest| rest.trim_end_matches('"'))
        .collect();
    for name in forbidden {
        assert!(!names.contains(&name), "{name} is in Cargo.lock");
    }
    let mut sources = Vec::new();
    collect(Path::new(&format!("{root}/src")), &mut sources);
    assert!(sources.len() > 15);
    for (path, text) in sources {
        for word in [
            "std::net",
            "TcpStream",
            "TcpListener",
            "UdpSocket",
            "UnixStream",
            "UnixListener",
            "ToSocketAddrs",
            "rustix::net",
            "libc::socket",
        ] {
            assert!(!text.contains(word), "{path} uses {word}");
        }
    }
    let manifest = fs::read_to_string(format!("{root}/Cargo.toml")).unwrap();
    assert!(!manifest.contains("\"net\""), "rustix feature net");
}

fn collect(path: &Path, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(path).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push((
                path.display().to_string(),
                fs::read_to_string(&path).unwrap(),
            ));
        }
    }
}

#[test]
fn every_finding_in_the_code_is_in_the_document_with_its_severity() {
    let root = env!("CARGO_MANIFEST_DIR");
    let document = fs::read_to_string(format!("{root}/docs/findings.md")).unwrap();
    let mut sources = Vec::new();
    collect(Path::new(&format!("{root}/src")), &mut sources);
    let mut found = 0;
    for (path, text) in sources {
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for (severity, call) in [("weak", "Finding::weak("), ("note", "Finding::note(")] {
            for part in flat.split(call).skip(1) {
                let id = part
                    .trim_start()
                    .trim_start_matches('"')
                    .split('"')
                    .next()
                    .unwrap();
                if !id.starts_with("SP-") {
                    continue;
                }
                found += 1;
                let row = document
                    .lines()
                    .find(|line| line.starts_with(&format!("| {id} |")))
                    .unwrap_or_else(|| panic!("{id} in {path} is not in docs/findings.md"));
                if !path.ends_with("analyze.rs") {
                    assert!(row.contains(&format!("| {severity} |")), "{id}: {row}");
                }
            }
        }
    }
    assert!(found > 40, "{found}");
}
