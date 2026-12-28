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
        .map(|item| analyze(item, Context { now: NOW }, known_secrets))
        .collect()
}
