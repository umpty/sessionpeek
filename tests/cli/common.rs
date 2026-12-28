use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use sessionpeek::analyze::{ItemReport, analyze};
use sessionpeek::input;
use sessionpeek::model::Context;
use sessionpeek::secret::Secret;

pub(crate) const BINARY: &str = env!("CARGO_BIN_EXE_sessionpeek");
pub(crate) const NOW: i64 = 1_798_474_827;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Run {
    pub(crate) code: Option<i32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

pub(crate) fn command(arguments: &[&str], directory: &Path) -> Command {
    let mut command = Command::new(BINARY);
    command
        .args(arguments)
        .current_dir(directory)
        .env_clear()
        .env("HOME", directory)
        .env("XDG_CONFIG_HOME", directory)
        .env("XDG_DATA_HOME", directory)
        .env("XDG_STATE_HOME", directory)
        .env("XDG_CACHE_HOME", directory)
        .env("TMPDIR", directory)
        .env("PATH", "/usr/bin:/bin");
    if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", profile);
    }
    command
}

pub(crate) fn run_in(directory: &Path, arguments: &[&str], stdin: &[u8]) -> Run {
    let mut child = command(arguments, directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    let input = stdin.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = pipe.write_all(&input);
    });
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

pub(crate) fn run(arguments: &[&str], stdin: &str) -> Run {
    let directory = tempfile::tempdir().unwrap();
    run_in(directory.path(), arguments, stdin.as_bytes())
}

/// Analyses text the way the program does, as of a fixed time.
pub(crate) fn reports(text: &str, known_secrets: bool) -> Vec<ItemReport> {
    let parsed = input::parse(&Secret::from_slice(text.as_bytes())).unwrap();
    parsed
        .items
        .iter()
        .map(|item| {
            analyze(
                item,
                Context {
                    now: NOW,
                    reveal: true,
                },
                known_secrets,
            )
        })
        .collect()
}

pub(crate) fn b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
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
}

pub(crate) fn b64std(bytes: &[u8]) -> String {
    let mut out = b64url(bytes).replace('-', "+").replace('_', "/");
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

pub(crate) fn jwt(header: &str, payload: &str, signature: &str) -> String {
    format!(
        "{}.{}.{signature}",
        b64url(header.as_bytes()),
        b64url(payload.as_bytes())
    )
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}
