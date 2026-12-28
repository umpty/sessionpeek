//! Measures the budgets of `docs/brief.md` and fails when one is exceeded.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use miniz_oxide::deflate::compress_to_vec_zlib;

const BINARY: &str = env!("CARGO_BIN_EXE_sessionpeek");
const STARTS: usize = 200;
const ROUNDS: usize = 5;
const MAX_START: Duration = Duration::from_millis(50);
const MAX_WORST: Duration = Duration::from_millis(1000);
const MAX_RESIDENT_MIB: u64 = 50;
const FLASK: &str = "eyJ1c2VyX2lkIjo0NzExLCJlbWFpbCI6ImFsaWNlQGV4YW1wbGUuY29tIiwicm9sZSI6ImFkbWluIn0.azKJOA.i5fbZSLRHYOkA4nGM99tg7ps5Lk";

fn main() -> ExitCode {
    match measure() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) | Err(_) => ExitCode::FAILURE,
    }
}

fn b64url(bytes: &[u8]) -> String {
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

fn run(arguments: &[&str], input: &str) -> Duration {
    let start = Instant::now();
    let mut child = Command::new(BINARY)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the program starts");
    let mut pipe = child.stdin.take().expect("a pipe");
    let _ = pipe.write_all(input.as_bytes());
    drop(pipe);
    child.wait().expect("the program ends");
    start.elapsed()
}

fn percentile(times: &mut [Duration], percent: usize) -> Duration {
    times.sort();
    times[times.len() * percent / 100]
}

fn best(arguments: &[&str], input: &str) -> Duration {
    (0..ROUNDS)
        .map(|_| run(arguments, input))
        .min()
        .unwrap_or_default()
}

fn resident_mib(input: &str) -> Option<u64> {
    let (option, label, unit) = if cfg!(target_os = "macos") {
        ("-l", "maximum resident set size", 1024 * 1024)
    } else {
        ("-v", "Maximum resident set size", 1024)
    };
    let mut child = Command::new("/usr/bin/time")
        .arg(option)
        .arg(BINARY)
        .args(["--known-secrets", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut pipe = child.stdin.take()?;
    let _ = pipe.write_all(input.as_bytes());
    drop(pipe);
    let output = child.wait_with_output().ok()?;
    let report = String::from_utf8(output.stderr).ok()?;
    let line = report.lines().find(|line| line.contains(label))?;
    let number = line
        .split_whitespace()
        .find_map(|word| word.parse::<u64>().ok())?;
    Some(number / unit)
}

fn measure() -> io::Result<bool> {
    let mut out = io::stdout().lock();
    let mut starts: Vec<Duration> = (0..STARTS).map(|_| run(&["--version"], "")).collect();
    let (median, start) = (percentile(&mut starts, 50), percentile(&mut starts, 99));
    writeln!(
        out,
        "start of {STARTS}: median {median:?}, 99th percentile {start:?}"
    )?;
    let mut cookies: Vec<Duration> = (0..STARTS)
        .map(|_| run(&["--known-secrets"], FLASK))
        .collect();
    let (median, typical) = (percentile(&mut cookies, 50), percentile(&mut cookies, 99));
    writeln!(
        out,
        "one cookie with --known-secrets, {STARTS} runs: median {median:?}, 99th percentile {typical:?}"
    )?;

    let bomb = format!(
        ".{}.azKJOA.i5fbZSLRHYOkA4nGM99tg7ps5Lk",
        b64url(&compress_to_vec_zlib(&vec![0u8; 100 << 20], 9))
    );
    let deep = b64url("[".repeat(150_000).as_bytes());
    let widest = "a".repeat(262_144);
    let mut worst = Duration::ZERO;
    for (name, input) in [
        ("zlib bomb", &bomb),
        ("json nested 150,000 deep", &deep),
        ("largest input", &widest),
    ] {
        let time = best(&["--known-secrets", "--json"], input);
        writeln!(out, "{name}, best of {ROUNDS}: {time:?}")?;
        worst = worst.max(time);
    }
    let resident = [&bomb, &deep, &widest]
        .iter()
        .filter_map(|input| resident_mib(input))
        .max();
    writeln!(out, "resident memory, worst of the three: {resident:?} MiB")?;

    let within = start < MAX_START
        && typical < MAX_START
        && worst < MAX_WORST
        && resident.is_some_and(|mib| mib < MAX_RESIDENT_MIB);
    writeln!(
        out,
        "{}",
        if within {
            "within budget"
        } else {
            "OVER BUDGET"
        }
    )?;
    Ok(within)
}
