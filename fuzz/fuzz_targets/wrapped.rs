#![no_main]

use libfuzzer_sys::fuzz_target;
use sessionpeek::analyze::analyze;
use sessionpeek::input;
use sessionpeek::model::Context;
use sessionpeek::report;
use sessionpeek::secret::Secret;

fn b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let block = chunk.iter().enumerate().fold(0u32, |total, (index, byte)| total | u32::from(*byte) << (16 - 8 * index));
        for index in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(block >> (18 - 6 * index) & 63) as usize]));
        }
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((kind, rest)) = data.split_first() else { return };
    let cut = rest.len() / 2;
    let (left, right) = rest.split_at(cut);
    let signature = "i5fbZSLRHYOkA4nGM99tg7ps5Lk";
    let long = "A".repeat(43);
    let value = match kind % 9 {
        0 => format!("{}.azKJOA.{signature}", b64url(rest)),
        1 => format!(".{}.azKJOA.{signature}", b64url(rest)),
        2 => format!("{}.{}.{signature}", b64url(left), b64url(right)),
        3 => format!("{}:1xiDSV:{long}", b64url(rest)),
        4 => format!("SFMyNTY.{}.{long}", b64url(rest)),
        5 => format!("{}--{}", b64url(rest), "0123456789abcdef".repeat(2) + "01234567"),
        6 => format!("{}--{}--{}", b64url(left), b64url(&right[..right.len().min(9)]), b64url(&right[right.len().min(9)..])),
        7 => format!("s:{}.{long}", String::from_utf8_lossy(rest)),
        _ => b64url(rest),
    };
    let secret = Secret::from_slice(value.as_bytes());
    if let Ok(parsed) = input::parse(&secret) {
        let reports: Vec<_> = parsed.items.iter().map(|item| analyze(item, Context {
                now: 1_798_474_827,
                reveal: true,
            }, true)).collect();
        let _ = report::text(&reports, 0);
        let _ = report::json(&reports);
    }
});
