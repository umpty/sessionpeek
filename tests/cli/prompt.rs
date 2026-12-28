//! The question on a terminal: nothing that is typed or pasted is shown.

use std::fs::File;
use std::io::{Read, Write};
use std::process::Stdio;

use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};

use crate::common::command;

struct Session {
    shown: String,
    code: Option<i32>,
    stdout: String,
    echo_restored: bool,
}

const QUESTION: &str = "(nothing is shown): ";

fn ask(typed: &[u8]) -> Session {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap().into_string().unwrap();
    let open = || File::options().read(true).write(true).open(&name).unwrap();
    let kept = open();
    let directory = tempfile::tempdir().unwrap();
    let mut child = command(&[], directory.path())
        .stdin(open())
        .stderr(open())
        .stdout(Stdio::piped())
        .env("TERM", "xterm")
        .spawn()
        .unwrap();
    let mut terminal = File::from(master);
    let mut shown = Vec::new();
    while !shown.ends_with(QUESTION.as_bytes()) {
        let mut byte = [0];
        terminal.read_exact(&mut byte).unwrap();
        shown.push(byte[0]);
    }
    terminal.write_all(typed).unwrap();
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let code = child.wait().unwrap().code();
    let echo_restored = tcgetattr(&kept)
        .unwrap()
        .local_modes
        .contains(LocalModes::ECHO);
    drop(kept);
    let mut rest = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(count @ 1..) = terminal.read(&mut chunk) {
        rest.extend_from_slice(&chunk[..count]);
    }
    shown.extend_from_slice(&rest);
    Session {
        shown: String::from_utf8_lossy(&shown).into_owned(),
        code,
        stdout,
        echo_restored,
    }
}

const FLASK: &str = "eyJ1c2VyX2lkIjo0NzExLCJlbWFpbCI6ImFsaWNlQGV4YW1wbGUuY29tIiwicm9sZSI6ImFkbWluIn0.azKJOA.i5fbZSLRHYOkA4nGM99tg7ps5Lk";

#[test]
fn what_is_typed_is_not_shown_and_the_answer_is_given() {
    let session = ask(format!("{FLASK}\n").as_bytes());
    assert_eq!(session.code, Some(0));
    assert!(
        session.stdout.contains("Flask session"),
        "{}",
        session.stdout
    );
    assert!(!session.shown.contains(&FLASK[..12]), "{}", session.shown);
    assert!(!session.shown.contains("4711"));
    assert!(session.echo_restored);
}

#[test]
fn a_long_paste_is_not_cut_at_the_limit_of_a_terminal_line() {
    let long = "a".repeat(5000);
    let session = ask(format!("{long}\n").as_bytes());
    assert!(
        session.stdout.contains("5000 characters"),
        "{}",
        session.stdout
    );
    assert!(!session.shown.contains(&long[..12]));
}

#[test]
fn control_d_ends_the_value_and_backspace_takes_a_character_back() {
    let session = ask(b"abcdefghijklmnopqrstuvwxyz0x\x7f\x04");
    assert!(
        session.stdout.contains("27 characters"),
        "{}",
        session.stdout
    );
    assert!(session.echo_restored);
}

#[test]
fn ctrl_c_cancels_and_leaves_the_terminal_as_it_was() {
    let session = ask(b"abc\x03");
    assert_eq!((session.code, session.stdout.as_str()), (Some(130), ""));
    assert!(session.echo_restored);
}
