//! Values that are nothing: no format may be named for them.

use proptest::prelude::*;
use sessionpeek::input;
use sessionpeek::model::Confidence;
use sessionpeek::secret::Secret;

use crate::common::reports;

fn generator(seed: u64) -> impl FnMut() -> u64 {
    let mut state = seed;
    move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    }
}

fn pick(next: &mut impl FnMut() -> u64, alphabet: &[u8], length: usize) -> String {
    (0..length)
        .map(|_| char::from(alphabet[usize::try_from(next()).unwrap() % alphabet.len()]))
        .collect()
}

const URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const STANDARD: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HEX: &[u8] = b"0123456789abcdef";
const PRINTABLE: &[u8] = b"!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";

#[test]
fn a_thousand_random_values_are_never_given_a_format() {
    let mut next = generator(0x9e37_79b9_7f4a_7c15);
    let mut seen = 0;
    for index in 0..1000 {
        let length = 1 + usize::try_from(next() % 200).unwrap();
        let value = match index % 8 {
            0 => pick(&mut next, URL, length),
            1 => pick(&mut next, STANDARD, length),
            2 => format!(
                "{}.{}.{}",
                pick(&mut next, URL, length),
                pick(&mut next, URL, 6),
                pick(&mut next, URL, 27)
            ),
            3 => format!(
                "{}:{}:{}",
                pick(&mut next, URL, length),
                pick(&mut next, URL, 6),
                pick(&mut next, URL, 43)
            ),
            4 => pick(&mut next, HEX, length),
            5 => pick(&mut next, PRINTABLE, length).replace(['\\', '"', '\''], ""),
            6 => format!(
                "{}--{}--{}",
                pick(&mut next, STANDARD, length),
                pick(&mut next, STANDARD, 16),
                pick(&mut next, STANDARD, 24)
            ),
            _ => format!(
                "{}.{}.{}.{}.{}",
                pick(&mut next, URL, 20),
                pick(&mut next, URL, 20),
                pick(&mut next, URL, 20),
                pick(&mut next, URL, 20),
                pick(&mut next, URL, 20)
            ),
        };
        if value.trim().is_empty() || value.contains(';') {
            continue;
        }
        let Ok(parsed) = input::parse(&Secret::from_slice(value.as_bytes())) else {
            continue;
        };
        seen += 1;
        for report in reports(&value, true) {
            for candidate in &report.candidates {
                assert!(
                    candidate.confidence <= Confidence::Guess,
                    "{value}: {} {:?}",
                    candidate.format,
                    candidate.confidence
                );
            }
        }
        drop(parsed);
    }
    assert!(seen > 900);
}

proptest! {
    #[test]
    fn any_text_is_analysed_without_a_panic(text in "\\PC{1,300}") {
        let Ok(parsed) = input::parse(&Secret::from_slice(text.as_bytes())) else { return Ok(()) };
        prop_assert!(parsed.items.len() <= 16);
        for report in reports(&text, true) {
            prop_assert!(!report.candidates.is_empty());
        }
    }

    #[test]
    fn any_bytes_are_refused_or_analysed(bytes in proptest::collection::vec(any::<u8>(), 1..300)) {
        if let Ok(parsed) = input::parse(&Secret::from_slice(&bytes)) {
            prop_assert!(!parsed.items.is_empty());
        }
    }
}
