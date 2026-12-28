//! Values made to stall or fool the program.

use std::time::{Duration, Instant};

use miniz_oxide::deflate::compress_to_vec_zlib;

use crate::common::{reports, run};

const LIMIT: Duration = Duration::from_secs(20);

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

fn flask_around(payload: &str) -> String {
    format!(".{payload}.azKJOA.i5fbZSLRHYOkA4nGM99tg7ps5Lk")
}

fn quickly(text: &str, arguments: &[&str]) -> crate::common::Run {
    let start = Instant::now();
    let result = run(arguments, text);
    assert!(start.elapsed() < LIMIT, "took {:?}", start.elapsed());
    assert!(
        matches!(result.code, Some(0..=4)),
        "{:?}\n{}",
        result.code,
        result.stderr
    );
    result
}

#[test]
fn compressed_data_that_grows_a_thousand_times_is_not_expanded_past_the_limit() {
    let zeros = vec![0u8; 100 * 1024 * 1024];
    let compressed = compress_to_vec_zlib(&zeros, 9);
    assert!(compressed.len() < 200_000, "{}", compressed.len());
    let value = flask_around(&b64url(&compressed));
    assert!(value.len() < 262_144);
    let result = quickly(&value, &[]);
    assert!(
        result.stdout.contains("expands beyond what is read here"),
        "{}",
        result.stdout
    );
    let result = quickly(&value, &["--json", "--known-secrets"]);
    assert!(result.stdout.contains("Flask"));
}

#[test]
fn a_bomb_inside_a_json_that_is_nearly_valid_is_also_stopped() {
    let mut text = String::from("{\"a\":\"");
    text.push_str(&"x".repeat(50 * 1024 * 1024));
    text.push_str("\"}");
    let compressed = compress_to_vec_zlib(text.as_bytes(), 9);
    let result = quickly(&flask_around(&b64url(&compressed)), &[]);
    assert!(
        result.stdout.contains("beyond what is read here"),
        "{}",
        result.stdout
    );
}

#[test]
fn json_nested_a_hundred_thousand_deep_is_not_followed() {
    let deep = "[".repeat(100_000);
    let encoded = b64url(deep.as_bytes());
    for value in [
        encoded.clone(),
        format!("{}.{encoded}.c2ln", b64url(br#"{"alg":"HS256"}"#)),
        format!("{}.{encoded}.c2ln", b64url(&deep.as_bytes()[..40_000])),
        flask_around(&encoded).trim_start_matches('.').to_owned(),
        format!("s:j:{deep}.{}", "A".repeat(43)),
        deep.clone(),
    ] {
        let result = quickly(&value, &["--json"]);
        assert!(serde_json::from_str::<serde_json::Value>(result.stdout.trim()).is_ok());
    }
    let result = quickly(
        &format!("{}.{encoded}.c2ln", b64url(br#"{"alg":"HS256"}"#)),
        &[],
    );
    assert!(
        result.stdout.contains("nested deeper than"),
        "{}",
        result.stdout
    );
}

#[test]
fn json_with_a_huge_number_of_entries_is_cut() {
    let wide = format!("[{}0]", "0,".repeat(60_000));
    let result = quickly(&b64url(wide.as_bytes()), &[]);
    assert!(
        result.stdout.contains("more entries than are read") || result.stdout.contains("Base64"),
        "{}",
        result.stdout
    );
    let object = format!("{{{}\"z\":0}}", "\"k\":0,".repeat(20_000));
    quickly(
        &format!(
            "{}.{}.c2ln",
            b64url(br#"{"alg":"HS256"}"#),
            b64url(object.as_bytes())
        ),
        &[],
    );
}

#[test]
fn erlang_terms_with_huge_counts_or_depth_are_refused_without_allocating() {
    let mut deep = vec![131u8];
    deep.extend(std::iter::repeat_n([104u8, 1], 30_000).flatten());
    deep.push(106);
    let huge_list = [131u8, 108, 255, 255, 255, 255, 106];
    let huge_map = [131u8, 116, 255, 255, 255, 255];
    let huge_binary = [131u8, 109, 255, 255, 255, 255, 1];
    for payload in [deep.as_slice(), &huge_list, &huge_map, &huge_binary] {
        let value = format!("SFMyNTY.{}.{}", b64url(payload), b64url(&[7u8; 32]));
        let result = quickly(&value, &[]);
        assert!(result.stdout.contains("Plug.Crypto"), "{}", result.stdout);
    }
}

#[test]
fn a_value_of_the_largest_size_is_read_in_time() {
    for filler in ["a", "a.", "a:", "a--", "%41", "%2541", "=", "s:"] {
        let value = filler.repeat(262_144 / filler.len());
        quickly(&value, &[]);
        quickly(&value, &["--json", "--known-secrets"]);
    }
}

#[test]
fn many_values_in_one_input_are_all_judged() {
    let line = format!("Set-Cookie: c={}\n", "a".repeat(20));
    let text = line.repeat(16);
    let result = quickly(&text, &["--json"]);
    assert_eq!(result.stdout.lines().count(), 16);
}

#[test]
fn a_hundred_random_mutations_of_every_format_never_panic() {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let corpus =
        std::fs::read_dir(format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"))).unwrap();
    for entry in corpus {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        let line = text.lines().next().unwrap();
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        let value = row["value"].as_str().unwrap();
        for _ in 0..100 {
            let mut bytes = value.as_bytes().to_vec();
            for _ in 0..=(next() % 4) {
                let index = usize::try_from(next()).unwrap() % bytes.len();
                match next() % 3 {
                    0 => bytes[index] = u8::try_from(32 + next() % 95).unwrap(),
                    1 => {
                        bytes.remove(index);
                    }
                    _ => bytes.insert(index, u8::try_from(32 + next() % 95).unwrap()),
                }
                if bytes.is_empty() {
                    bytes.push(b'a');
                }
            }
            let mutated = String::from_utf8(bytes).unwrap();
            if mutated.trim().is_empty() {
                continue;
            }
            for report in reports(&mutated, true) {
                assert!(!report.candidates.is_empty());
            }
        }
    }
}
