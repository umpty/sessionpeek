//! Base64 in both alphabets, and base 62 as Django writes its times.

use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alphabet {
    Standard,
    Url,
    Either,
}

fn digit(byte: u8, alphabet: Alphabet) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' if alphabet != Alphabet::Url => Some(62),
        b'/' if alphabet != Alphabet::Url => Some(63),
        b'-' if alphabet != Alphabet::Standard => Some(62),
        b'_' if alphabet != Alphabet::Standard => Some(63),
        _ => None,
    }
}

/// Decodes base64 with or without padding. Anything outside the alphabet, a
/// length that cannot be base64 and padding in the middle are refused.
pub fn decode(text: &str, alphabet: Alphabet) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = text.as_bytes();
    let padding = bytes.iter().rev().take_while(|byte| **byte == b'=').count();
    if padding > 2 {
        return None;
    }
    let body = &bytes[..bytes.len() - padding];
    if body.len() % 4 == 1 || (padding > 0 && !(body.len() + padding).is_multiple_of(4)) {
        return None;
    }
    let mut mixed = (false, false);
    let mut out = Zeroizing::new(Vec::with_capacity(body.len() / 4 * 3 + 3));
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for &byte in body {
        if alphabet == Alphabet::Either {
            mixed.0 |= matches!(byte, b'+' | b'/');
            mixed.1 |= matches!(byte, b'-' | b'_');
        }
        accumulator = accumulator << 6 | u32::from(digit(byte, alphabet)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(accumulator >> bits & 0xff).ok()?);
        }
    }
    if mixed.0 && mixed.1 {
        return None;
    }
    let spare = accumulator & ((1 << bits) - 1);
    (spare == 0).then_some(out)
}

pub fn is_url_safe(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub fn decode_base62(text: &str) -> Option<u64> {
    if text.is_empty() || text.len() > 10 {
        return None;
    }
    text.bytes().try_fold(0u64, |total, byte| {
        let value = BASE62.iter().position(|candidate| *candidate == byte)?;
        total
            .checked_mul(62)?
            .checked_add(u64::try_from(value).ok()?)
    })
}

pub fn big_endian(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    Some(
        bytes
            .iter()
            .fold(0u64, |total, byte| total << 8 | u64::from(*byte)),
    )
}

pub fn hex_decode(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    if !text.len().is_multiple_of(2) || text.is_empty() {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() / 2));
    for pair in text.as_bytes().chunks(2) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        out.push(u8::try_from(high << 4 | low).ok()?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_both_alphabets_with_and_without_padding() {
        for text in ["aGVsbG8", "aGVsbG8="] {
            assert_eq!(&**decode(text, Alphabet::Url).unwrap(), b"hello");
        }
        assert_eq!(&**decode("-_8", Alphabet::Url).unwrap(), &[0xfb, 0xff]);
        assert_eq!(
            &**decode("+/8=", Alphabet::Standard).unwrap(),
            &[0xfb, 0xff]
        );
        assert!(decode("-_8", Alphabet::Standard).is_none());
        assert!(decode("+-8", Alphabet::Either).is_none());
    }

    #[test]
    fn refuses_what_is_not_base64() {
        for text in ["a", "ab=c", "ab===", "a b", "aGVsbG9=x", "aGVsbG9"] {
            assert!(decode(text, Alphabet::Either).is_none(), "{text}");
        }
        assert!(decode("aGVsbG9=", Alphabet::Either).is_none());
    }

    #[test]
    fn base62_reads_django_times() {
        assert_eq!(decode_base62("Z"), Some(35));
        assert_eq!(decode_base62("z"), Some(61));
        assert_eq!(decode_base62("1xiDSV"), Some(1_798_474_827));
        assert_eq!(decode_base62("10"), Some(62));
        assert!(decode_base62("a-").is_none());
        assert!(decode_base62("").is_none());
    }
}
