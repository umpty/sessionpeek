//! Getting the value in: from a file, from standard input or from a question without echo, and cutting it into items.

use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

use rustix::fd::AsFd;
use rustix::stdio;
use rustix::termios::{self, LocalModes, OptionalActions, SpecialCodeIndex};
use zeroize::Zeroizing;

use crate::cookie::{Attributes, parse_attributes};
use crate::secret::Secret;

pub const MAX_INPUT: usize = 256 * 1024;
const MAX_ITEMS: usize = 64;
const MAX_NAME: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub enum InputError {
    Empty,
    TooLarge,
    NotText,
    TooMany,
    Unreadable(io::ErrorKind),
    Cancelled,
}

impl fmt::Display for InputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InputError::Empty => write!(formatter, "nothing to read: the input is empty"),
            InputError::TooLarge => write!(
                formatter,
                "the input is larger than {MAX_INPUT} bytes, which no cookie or token is"
            ),
            InputError::NotText => write!(
                formatter,
                "the input is not text: it holds bytes that cannot be part of a cookie or token"
            ),
            InputError::TooMany => write!(
                formatter,
                "the input holds more than {MAX_ITEMS} values: give fewer"
            ),
            InputError::Unreadable(kind) => write!(
                formatter,
                "cannot read the input: {}",
                io::Error::from(*kind)
            ),
            InputError::Cancelled => write!(formatter, "cancelled"),
        }
    }
}

fn read_all(fd: impl AsFd) -> Result<Secret, InputError> {
    let mut buffer = Zeroizing::new(vec![0u8; MAX_INPUT + 1]);
    let mut length = 0;
    loop {
        match rustix::io::read(&fd, &mut buffer[length..]) {
            Ok(0) => break,
            Ok(count) => {
                length += count;
                if length > MAX_INPUT {
                    return Err(InputError::TooLarge);
                }
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(error) => return Err(InputError::Unreadable(io::Error::from(error).kind())),
        }
    }
    Ok(Secret::from_slice(&buffer[..length]))
}

pub fn read_file(path: &Path) -> Result<Secret, InputError> {
    let file = File::open(path).map_err(|error| InputError::Unreadable(error.kind()))?;
    read_all(&file)
}

pub fn read_stdin() -> Result<Secret, InputError> {
    read_all(stdio::stdin())
}

pub fn stdin_is_terminal() -> bool {
    termios::isatty(stdio::stdin())
}

struct Restore<'a> {
    original: termios::Termios,
    fd: rustix::fd::BorrowedFd<'a>,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        let _ = termios::tcflush(self.fd, termios::QueueSelector::IFlush);
        let _ = termios::tcsetattr(self.fd, OptionalActions::Now, &self.original);
    }
}

/// How long the terminal has to be silent before a paste counts as finished.
const SILENCE_TENTHS: u8 = 5;

/// The same, inside a paste that has a start mark and is waited for until its end mark.
const MARKED_SILENCE_TENTHS: u8 = 30;

/// Asks for a paste on the terminal and shows nothing of what is typed or pasted. The paste is read until the
/// terminal has been silent for a moment, or to the end mark of a marked paste. A paste that is too large, or that holds
/// a control-D, is still read to its end and thrown away, and what is left is thrown away before the terminal is given back.
pub fn ask(prompt: &str) -> Result<Secret, InputError> {
    let fd = stdio::stdin();
    let original = termios::tcgetattr(fd)
        .map_err(|error| InputError::Unreadable(io::Error::from(error).kind()))?;
    let mut quiet = original.clone();
    quiet
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
    quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
    quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
    termios::tcsetattr(fd, OptionalActions::Now, &quiet)
        .map_err(|error| InputError::Unreadable(io::Error::from(error).kind()))?;
    let _restore = Restore { original, fd };
    let mut err = io::stderr();
    let _ = write!(err, "\x1b[?2004h{prompt}");
    let _ = err.flush();
    let mut value = Zeroizing::new(Vec::with_capacity(MAX_INPUT + 1));
    let mut chunk = Zeroizing::new([0u8; 256]);
    let mut timed = false;
    let mut pasting = false;
    let mut ending: Option<Result<(), InputError>> = None;
    let mut escape: Vec<u8> = Vec::new();
    let wait_for_silence = |tenths: u8| {
        let mut waiting = quiet.clone();
        waiting.special_codes[SpecialCodeIndex::VMIN] = 0;
        waiting.special_codes[SpecialCodeIndex::VTIME] = tenths;
        let _ = termios::tcsetattr(fd, OptionalActions::Now, &waiting);
    };
    let outcome = 'read: loop {
        let count = match rustix::io::read(fd, &mut chunk[..]) {
            Ok(0) => break ending.take().unwrap_or(Ok(())),
            Ok(count) => count,
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => break Err(InputError::Unreadable(io::Error::from(error).kind())),
        };
        for &byte in &chunk[..count] {
            if byte == 0x1b || !escape.is_empty() {
                escape.push(byte);
                if escape.len() >= 3 && (0x40..=0x7e).contains(&byte) || escape.len() > 8 {
                    match escape.as_slice() {
                        b"\x1b[200~" => pasting = true,
                        b"\x1b[201~" => break 'read ending.take().unwrap_or(Ok(())),
                        _ => {}
                    }
                    escape.clear();
                }
                continue;
            }
            if ending.is_some() {
                continue;
            }
            match byte {
                3 => break 'read Err(InputError::Cancelled),
                4 if pasting => {
                    ending = Some(Ok(()));
                    wait_for_silence(MARKED_SILENCE_TENTHS);
                }
                4 => break 'read Ok(()),
                b'\n' | b'\r' => {
                    if value.last().is_some_and(|last| *last != b'\n') {
                        value.push(b'\n');
                    }
                    if !timed && !pasting && !value.is_empty() {
                        timed = true;
                        wait_for_silence(SILENCE_TENTHS);
                    }
                }
                0x7f | 0x08 => {
                    if value.last().is_some_and(|last| *last != b'\n') {
                        value.pop();
                    }
                }
                _ if value.len() >= MAX_INPUT => {
                    ending = Some(Err(InputError::TooLarge));
                    wait_for_silence(if pasting {
                        MARKED_SILENCE_TENTHS
                    } else {
                        SILENCE_TENTHS
                    });
                }
                _ => value.push(byte),
            }
        }
    };
    let _ = writeln!(err, "\x1b[?2004l");
    outcome.map(|()| Secret::from_slice(&value))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    SetCookie,
    Cookie,
    Authorization,
    Bare,
}

#[derive(Debug)]
pub struct Item {
    pub source: Source,
    pub name: Option<Zeroizing<String>>,
    pub scheme: Option<Zeroizing<String>>,
    pub value: Secret,
    pub size: usize,
    pub url_decoded: u8,
    pub attributes: Option<Attributes>,
    pub taken_off: Vec<String>,
}

#[derive(Debug)]
pub struct Parsed {
    pub items: Vec<Item>,
    pub ignored_lines: usize,
}

const SCHEMES: &[&str] = &[
    "Bearer",
    "Basic",
    "Digest",
    "Token",
    "JWT",
    "Negotiate",
    "NTLM",
    "Bot",
    "OAuth",
    "Hawk",
];
const ATTRIBUTES: &[&str] = &[
    "expires",
    "max-age",
    "domain",
    "path",
    "secure",
    "httponly",
    "samesite",
    "partitioned",
    "priority",
    "comment",
];

pub fn parse(input: &Secret) -> Result<Parsed, InputError> {
    let text = input
        .as_text()
        .filter(|text| !text.contains('\0'))
        .ok_or(InputError::NotText)?
        .trim_start_matches('\u{feff}');
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .map(|line| {
            line.strip_prefix("< ")
                .or_else(|| line.strip_prefix("> "))
                .map_or(line, str::trim)
        })
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() {
        return Err(InputError::Empty);
    }
    let headers: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| header_name(line).is_some())
        .collect();
    let (selected, ignored_lines) = if headers.is_empty() {
        (lines.clone(), 0)
    } else {
        (headers.clone(), lines.len() - headers.len())
    };
    let mut items = Vec::new();
    for line in selected {
        match header_name(line) {
            Some(("set-cookie", rest)) => {
                items.push(set_cookie(
                    rest,
                    Source::SetCookie,
                    "read as a Set-Cookie line",
                ));
            }
            Some(("cookie", rest)) => {
                cookie_header(rest, Source::Cookie, "read as a Cookie header", &mut items);
            }
            Some((_, rest)) => items.push(authorization(rest)),
            None => bare(line, &mut items),
        }
        if items.len() > MAX_ITEMS {
            return Err(InputError::TooMany);
        }
    }
    Ok(Parsed {
        items,
        ignored_lines,
    })
}

fn header_name(line: &str) -> Option<(&'static str, &str)> {
    let (name, rest) = line.split_once(':')?;
    let name = crate::text::lower(name.trim());
    let known = match name.as_str() {
        "set-cookie" => "set-cookie",
        "cookie" => "cookie",
        "authorization" | "proxy-authorization" => "authorization",
        _ => return None,
    };
    Some((known, rest.trim()))
}

fn is_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn name_value(text: &str) -> Option<(&str, &str)> {
    let (name, value) = text.split_once('=')?;
    let name = name.trim();
    let value = value.trim();
    (is_cookie_name(name) && !value.is_empty() && value.bytes().any(|byte| byte != b'='))
        .then_some((name, value))
}

fn is_attribute(part: &str) -> bool {
    let name = part.split_once('=').map_or(part, |(name, _)| name);
    ATTRIBUTES.contains(&crate::text::lower(name.trim()).as_str())
}

fn is_pair(part: &str) -> bool {
    part.split_once('=')
        .is_some_and(|(name, _)| is_cookie_name(name.trim()))
}

fn bare(line: &str, items: &mut Vec<Item>) {
    let (line, mut taken_off) = unwrap_value(line);
    if let Some((scheme, token)) = line.split_once(' ')
        && SCHEMES
            .iter()
            .any(|known| known.eq_ignore_ascii_case(scheme))
        && !token.trim().is_empty()
        && !token.trim().contains(' ')
    {
        taken_off.push(format!(
            "the word {scheme} in front of the value was taken off"
        ));
        let mut parsed = item(Source::Bare, None, token.trim(), None);
        parsed.scheme = Some(Zeroizing::new(scheme.to_owned()));
        parsed.taken_off.extend(taken_off);
        items.push(parsed);
        return;
    }
    if line.contains(';') {
        let parts: Vec<&str> = line
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .collect();
        if parts.len() > 1 && parts[1..].iter().all(|part| is_attribute(part)) {
            items.push(set_cookie(line, Source::Bare, "read as a Set-Cookie line"));
            return;
        }
        if parts.iter().all(|part| is_pair(part)) {
            cookie_header(line, Source::Cookie, "read as a Cookie header", items);
            return;
        }
    }
    let list_of_pairs = line.matches('=').count() >= 2 && line.contains(['&', ',', '|']);
    let mut parsed = match name_value(line) {
        Some((name, value)) if !line.contains(';') && !list_of_pairs => {
            item(Source::Bare, Some(name), value, None)
        }
        _ => item(Source::Bare, None, line, None),
    };
    parsed.taken_off.extend(taken_off);
    items.push(parsed);
}

fn unwrap_value(line: &str) -> (&str, Vec<String>) {
    match line
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        Some(inner) if !inner.is_empty() => (
            inner,
            vec!["quotes around the value were taken off".to_owned()],
        ),
        _ => (line, Vec::new()),
    }
}

fn cookie_header(text: &str, source: Source, said: &str, items: &mut Vec<Item>) {
    for pair in text
        .split(';')
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
    {
        let mut parsed = match name_value(pair) {
            Some((name, value)) => item(source, Some(name), value, None),
            None => item(source, None, pair, None),
        };
        parsed.taken_off.push(said.to_owned());
        items.push(parsed);
    }
}

fn set_cookie(text: &str, source: Source, said: &str) -> Item {
    let mut parts = text.split(';').map(str::trim);
    let first = parts.next().unwrap_or("");
    let attributes = parse_attributes(parts);
    let empty = first
        .split_once('=')
        .filter(|(name, value)| is_cookie_name(name.trim()) && value.trim().is_empty())
        .map(|(name, _)| name.trim());
    let mut parsed = match name_value(first).or_else(|| empty.map(|name| (name, ""))) {
        Some((name, value)) => item(source, Some(name), value, Some(attributes)),
        None => item(
            source,
            None,
            first.trim_start_matches('='),
            Some(attributes),
        ),
    };
    parsed.taken_off.push(said.to_owned());
    parsed
}

fn authorization(text: &str) -> Item {
    let mut parsed = match text.split_once(' ') {
        Some((scheme, token)) => {
            let mut parsed = item(Source::Authorization, None, token.trim(), None);
            parsed.scheme = Some(Zeroizing::new(scheme.to_owned()));
            parsed
        }
        None => item(Source::Authorization, None, text, None),
    };
    parsed
        .taken_off
        .push("read as an Authorization header".to_owned());
    parsed
}

fn item(source: Source, name: Option<&str>, value: &str, attributes: Option<Attributes>) -> Item {
    let size = name.map_or(0, str::len) + value.len();
    let mut taken_off = Vec::new();
    let value = match value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        Some(inner) => {
            taken_off.push("quotes around the value were taken off".to_owned());
            inner
        }
        None => value,
    };
    let (decoded, url_decoded) = percent_decode(value);
    Item {
        source,
        name: name.map(|name| Zeroizing::new(name.to_owned())),
        scheme: None,
        value: decoded,
        size,
        url_decoded,
        attributes,
        taken_off,
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

fn percent_once(bytes: &[u8]) -> Option<Secret> {
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut changed = false;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(index + 1).and_then(|byte| hex_value(*byte)),
                bytes.get(index + 2).and_then(|byte| hex_value(*byte)),
            )
        {
            out.push(high << 4 | low);
            index += 3;
            changed = true;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    changed.then(|| Secret::from_slice(&out))
}

/// Undoes URL encoding up to twice, as long as the result is still text.
pub fn percent_decode(value: &str) -> (Secret, u8) {
    let mut current = Secret::from_slice(value.as_bytes());
    let mut times = 0;
    while times < 2 {
        let Some(next) = percent_once(current.as_bytes()) else {
            break;
        };
        if next.as_text().is_none_or(|text| text.contains('\0')) {
            break;
        }
        current = next;
        times += 1;
    }
    (current, times)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Parsed {
        parse(&Secret::from_slice(text.as_bytes())).unwrap()
    }

    fn value(item: &Item) -> &str {
        item.value.as_text().unwrap()
    }

    #[test]
    fn a_bare_value_has_no_name() {
        let result = parsed("eyJhIjoxfQ.abc.def\n");
        assert_eq!(result.items.len(), 1);
        assert_eq!(
            (
                result.items[0].source,
                result.items[0].name.as_ref().map(|name| name.as_str())
            ),
            (Source::Bare, None)
        );
        assert_eq!(value(&result.items[0]), "eyJhIjoxfQ.abc.def");
    }

    #[test]
    fn padding_is_not_a_cookie_name() {
        for line in ["YWJj==", "abc=", "abcdef=="] {
            let result = parsed(line);
            assert_eq!(result.items[0].name, None, "{line}");
            assert_eq!(value(&result.items[0]), line);
        }
    }

    #[test]
    fn reads_a_set_cookie_line_with_or_without_the_header_name() {
        for line in [
            "Set-Cookie: sid=abc123; Path=/; HttpOnly",
            "sid=abc123; Path=/; HttpOnly",
        ] {
            let result = parsed(line);
            let item = &result.items[0];
            assert_eq!(
                (item.name.as_ref().map(|name| name.as_str()), value(item)),
                (Some("sid"), "abc123")
            );
            let attributes = item.attributes.as_ref().unwrap();
            assert!(attributes.http_only && !attributes.secure);
            assert_eq!(attributes.path.as_deref(), Some("/"));
        }
    }

    #[test]
    fn reads_a_cookie_header_as_several_items() {
        let result = parsed("Cookie: a=1; b=two; c");
        let names: Vec<_> = result
            .items
            .iter()
            .map(|item| item.name.as_ref().map(|name| name.as_str()))
            .collect();
        assert_eq!(names, [Some("a"), Some("b"), None]);
    }

    #[test]
    fn reads_an_authorization_header() {
        let result = parsed("Authorization: Bearer aaa.bbb.ccc");
        assert_eq!(
            result.items[0].scheme.as_ref().map(|name| name.as_str()),
            Some("Bearer")
        );
        assert_eq!(value(&result.items[0]), "aaa.bbb.ccc");
    }

    #[test]
    fn in_a_response_only_the_headers_that_matter_are_read() {
        let result = parsed(
            "HTTP/1.1 200 OK\nContent-Type: text/html\nSet-Cookie: a=1; Secure\nSet-Cookie: b=2\n",
        );
        assert_eq!(result.items.len(), 2);
        assert_eq!(result.ignored_lines, 2);
    }

    #[test]
    fn undoes_url_encoding_at_most_twice() {
        let (once, times) = percent_decode("s%3Aabc%2Bdef");
        assert_eq!((once.as_text().unwrap(), times), ("s:abc+def", 1));
        let (twice, times) = percent_decode("s%253Aabc");
        assert_eq!((twice.as_text().unwrap(), times), ("s:abc", 2));
        let (thrice, times) = percent_decode("%25252541");
        assert_eq!((thrice.as_text().unwrap(), times), ("%2541", 2));
        let (plain, times) = percent_decode("100%");
        assert_eq!((plain.as_text().unwrap(), times), ("100%", 0));
        let (binary, times) = percent_decode("%ff%fe");
        assert_eq!((binary.as_text().unwrap(), times), ("%ff%fe", 0));
    }

    #[test]
    fn refuses_empty_and_binary_input() {
        assert_eq!(
            parse(&Secret::from_slice(b" \n\n")).err(),
            Some(InputError::Empty)
        );
        assert_eq!(
            parse(&Secret::from_slice(&[0xff, 0xfe])).err(),
            Some(InputError::NotText)
        );
        assert_eq!(
            parse(&Secret::from_slice(b"a\0b")).err(),
            Some(InputError::NotText)
        );
        let many = "a.b.c\n".repeat(65);
        assert_eq!(
            parse(&Secret::from_slice(many.as_bytes())).err(),
            Some(InputError::TooMany)
        );
    }

    #[test]
    fn a_byte_order_mark_and_windows_line_ends_are_not_part_of_the_value() {
        let result = parsed("\u{feff}Set-Cookie: a=b; Secure\r\nSet-Cookie: c=d\r\n");
        assert_eq!(result.items.len(), 2);
        assert_eq!(
            result.items[0].name.as_ref().map(|name| name.as_str()),
            Some("a")
        );
        assert_eq!(value(&result.items[1]), "d");
    }

    #[test]
    fn strips_quotes_around_a_value() {
        assert_eq!(value(&parsed("sid=\"abc\"; Secure").items[0]), "abc");
    }
}
