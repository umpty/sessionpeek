//! The command line: arguments in, output and exit code out.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::error::ErrorKind;
use clap::{CommandFactory, Parser, Subcommand};

use crate::analyze::{self, ItemReport};
use crate::input::{self, InputError};
use crate::model::Context;
use crate::report;
use crate::secret::Secret;
use crate::time;

const WITH_WEAK_POINTS: u8 = 1;
const WRONG_USAGE: u8 = 2;
const NOT_FINISHED: u8 = 3;
const NOT_JUDGED: u8 = 4;
const CANCELLED: u8 = 130;

const HELP: &str = "\
The value is read from standard input, from a file or from a question that shows
nothing, and never from an argument: arguments show in the process list and in
the shell history. A whole Set-Cookie, Cookie or Authorization line is read too.
Nothing is sent anywhere, and the program has no code to open a connection.

Examples:
  pbpaste | sessionpeek
  sessionpeek --file response-headers.txt --json
  pbpaste | sessionpeek --known-secrets

Exit codes:
  0    no weak point, and every part that was given is judged: the value (a format known for certain, or only an id,
       with a cookie line) and the cookie line, if there is one
  1    at least one weak point, in the cookie line or in the value
  4    no weak point found, but a part was not judged: the value, or the cookie line that was not given
  2    wrong usage, or the value was given as an argument
  3    nothing could be read: empty, too large, not text, unreadable
  101  internal error
  130  cancelled with Ctrl-C at the question

--json writes one object per value on one line:
  schema        1. Fields are added, never renamed or removed within a version
  source        set-cookie, cookie, authorization or value
  name          cookie name, or null
  scheme        scheme of an Authorization line, or null
  size          bytes of name and value as written
  url_decoded   how many times URL encoding was undone: 0, 1 or 2
  taken_off     what surrounded the value and was taken off: a word in front, quotes, a header line
  candidates    format, title, confidence (certain, likely, guess), protection
                (signed, encrypted, plain, id, unknown), summary, fields (name,
                value; personal data cut down, credentials hidden), personal,
                facts, issued and expires (Unix seconds or null), findings
  cookie        status and facts of the Set-Cookie line, or null
  line          the cookie line judged apart: judged (false when it deletes the cookie) and weak (its weak points), or null
  value         the value judged apart: judged, id_only (looks like the id of a known framework, nothing readable in it) or not_judged
  known_secrets tried, found and, when found, shown (masked) and length, or null
  findings      id, severity (weak or note) and text, for what is certain or
                likely: a weak point changes the exit code, a note does not
  weak, notes   the counts of findings
  not_known     what the value cannot show
  judged        false when a part was not judged, so that no weak point does not mean fine";

/// Tells what a session cookie or token is, what others can read in it and what is weak, without sending it anywhere
#[derive(Debug, Parser)]
#[command(name = "sessionpeek", version, after_help = HELP, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Read the value from this file, or from standard input for -
    #[arg(long, value_name = "PATH")]
    file: Option<PathBuf>,
    /// Write one JSON object per value
    #[arg(long)]
    json: bool,
    /// Try a short list of known secrets, for your own application only
    #[arg(long)]
    known_secrets: bool,
    /// Show what is in the value, with personal data cut down, instead of its kinds and lengths
    #[arg(long)]
    reveal: bool,
    /// Judge as of this time: Unix seconds or 2026-12-20T14:02:00Z
    #[arg(long, value_name = "TIME", value_parser = parse_time)]
    at: Option<i64>,
    #[arg(hide = true, value_name = "VALUE", num_args = 0..)]
    values: Vec<OsString>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the completion script for a shell
    Completions { shell: clap_complete::Shell },
    /// Print the manual page
    Man,
}

fn parse_time(text: &str) -> Result<i64, String> {
    time::parse_instant(text).ok_or_else(|| "not a time".to_owned())
}

pub fn main() -> ExitCode {
    prepare();
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let code = run(
        &arguments,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    );
    scrub_stack();
    ExitCode::from(code)
}

/// Overwrites the part of the stack that the analysis used, where the code that hashes leaves pieces of what it was given.
#[inline(never)]
#[expect(
    clippy::large_stack_arrays,
    reason = "the stack is what is overwritten"
)]
pub fn scrub_stack() {
    let mut pad = zeroize::Zeroizing::new([0xa5u8; 96 * 1024]);
    std::hint::black_box(&mut *pad);
}

/// Sets the size of a core dump to nothing, so that a crash cannot leave a copy of the value in a file.
pub fn disable_core_dumps() -> bool {
    let none = rustix::process::Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    let limited = rustix::process::setrlimit(rustix::process::Resource::Core, none).is_ok();
    #[cfg(target_os = "linux")]
    let limited =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
            .is_ok()
            && limited;
    limited
}

/// What a panic says: where it happened, never what it held.
pub fn panic_line(place: Option<(&str, u32)>) -> String {
    let place = place.map_or_else(String::new, |(file, line)| format!(" at {file}:{line}"));
    format!(
        "sessionpeek: internal error{place}. Nothing of the input is printed here. Report it with the steps that led to it, not with the value"
    )
}

fn prepare() {
    disable_core_dumps();
    std::panic::set_hook(Box::new(|info| {
        let place = info
            .location()
            .map(|location| (location.file(), location.line()));
        let _ = writeln!(io::stderr(), "{}", panic_line(place));
    }));
}

fn refuse(error: &clap::Error, err: &mut impl Write) -> u8 {
    let reason = match error.kind() {
        ErrorKind::UnknownArgument => "an option that does not exist",
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => {
            "a value that an option does not accept"
        }
        ErrorKind::MissingRequiredArgument | ErrorKind::InvalidSubcommand => {
            "a missing or unknown command"
        }
        ErrorKind::ArgumentConflict => "options that do not go together",
        _ => "arguments that could not be read",
    };
    let _ = writeln!(
        err,
        "sessionpeek: wrong usage: {reason}. The arguments are not repeated here, because one of them may be the value itself.\nusage: sessionpeek [--file PATH] [--json] [--known-secrets] [--at TIME]\nsee sessionpeek --help"
    );
    WRONG_USAGE
}

fn finish(result: &io::Result<()>, err: &mut impl Write) -> Option<u8> {
    match result {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => {
            let _ = writeln!(
                err,
                "sessionpeek: cannot write the answer: {}",
                io::Error::from(error.kind())
            );
            Some(NOT_FINISHED)
        }
        _ => None,
    }
}

pub fn run(arguments: &[OsString], out: &mut impl Write, err: &mut impl Write) -> u8 {
    let mut full = vec![OsString::from("sessionpeek")];
    full.extend(arguments.iter().cloned());
    let cli = match Cli::try_parse_from(full) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            let _ = write!(out, "{}", error.render());
            return 0;
        }
        Err(error) => return refuse(&error, err),
    };
    match cli.command {
        Some(Command::Completions { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), "sessionpeek", out);
            return 0;
        }
        Some(Command::Man) => {
            let result = clap_mangen::Man::new(Cli::command()).render(out);
            return finish(&result, err).unwrap_or(0);
        }
        None => {}
    }
    if !cli.values.is_empty() {
        let _ = writeln!(
            err,
            "sessionpeek: a value was given as an argument, and nothing was read. Arguments show in the process list and in the shell history, so the value is never taken from them.\nPipe it in: pbpaste | sessionpeek\nOr read it from a file that only you can read: sessionpeek --file PATH\nOr run sessionpeek on a terminal and paste the value at the question"
        );
        return WRONG_USAGE;
    }
    let input = match read_input(cli.file.as_ref()) {
        Ok(input) => input,
        Err(InputError::Cancelled) => return CANCELLED,
        Err(error) => {
            let _ = writeln!(err, "sessionpeek: {error}");
            return NOT_FINISHED;
        }
    };
    let context = Context {
        now: cli.at.unwrap_or_else(now),
        reveal: cli.reveal,
    };
    let parsed = match input::parse(&input) {
        Ok(parsed) => parsed,
        Err(error) => {
            let _ = writeln!(err, "sessionpeek: {error}");
            return NOT_FINISHED;
        }
    };
    let reports: Vec<ItemReport> = parsed
        .items
        .iter()
        .map(|item| analyze::analyze(item, context, cli.known_secrets))
        .collect();
    let written = if cli.json {
        report::json(&reports)
    } else {
        report::text(&reports, parsed.ignored_lines)
    };
    if let Some(code) = finish(
        &out.write_all(written.as_bytes()).and_then(|()| out.flush()),
        err,
    ) {
        return code;
    }
    if reports.iter().any(|report| analyze::weak_count(report) > 0) {
        WITH_WEAK_POINTS
    } else if reports.iter().any(|report| !report.judged) {
        NOT_JUDGED
    } else {
        0
    }
}

fn read_input(file: Option<&PathBuf>) -> Result<Secret, InputError> {
    match file {
        Some(path) if path.as_os_str() == "-" => input::read_stdin(),
        Some(path) => input::read_file(path),
        None if input::stdin_is_terminal() => {
            input::ask("Paste the value, then press Enter (nothing is shown): ")
        }
        None => input::read_stdin(),
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_crash_leaves_no_core_dump() {
        assert!(disable_core_dumps());
        let limit = rustix::process::getrlimit(rustix::process::Resource::Core);
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
    }

    #[test]
    fn a_panic_names_its_place_and_nothing_else() {
        let line = panic_line(Some(("src/x.rs", 7)));
        assert!(line.starts_with("sessionpeek: internal error at src/x.rs:7."));
        assert!(!line.contains("panicked"));
        assert!(panic_line(None).starts_with("sessionpeek: internal error."));
    }
}
