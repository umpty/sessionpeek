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
const MAX_ITEMS: usize = 16;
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
        let _ = termios::tcsetattr(self.fd, OptionalActions::Now, &self.original);
    }
}

/// Asks for one line on the terminal and shows nothing of what is typed or pasted.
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
    let _ = write!(err, "{prompt}");
    let _ = err.flush();
    let mut value = Zeroizing::new(Vec::with_capacity(MAX_INPUT + 1));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    let outcome = 'read: loop {
        let count = match rustix::io::read(fd, &mut chunk[..]) {
            Ok(0) => break Ok(()),
            Ok(count) => count,
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => break Err(InputError::Unreadable(io::Error::from(error).kind())),
        };
        for &byte in &chunk[..count] {
            match byte {
                3 => break 'read Err(InputError::Cancelled),
                4 | b'\n' | b'\r' => break 'read Ok(()),
                0x7f | 0x08 => {
                    value.pop();
                }
                _ if value.len() >= MAX_INPUT => break 'read Err(InputError::TooLarge),
                _ => value.push(byte),
            }
        }
    };
    let _ = writeln!(err);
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
    pub name: Option<String>,
    pub scheme: Option<String>,
    pub value: Secret,
    pub size: usize,
    pub url_decoded: u8,
    pub attributes: Option<Attributes>,
}

#[derive(Debug)]
pub struct Parsed {
    pub items: Vec<Item>,
    pub ignored_lines: usize,
}

pub fn parse(input: &Secret) -> Result<Parsed, InputError> {
    let text = input
        .as_text()
        .filter(|text| !text.contains('\0'))
        .ok_or(InputError::NotText)?
        .trim_start_matches('\u{feff}');
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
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
            Some(("set-cookie", rest)) => items.push(set_cookie(rest, Source::SetCookie)),
            Some(("cookie", rest)) => {
                for pair in rest
                    .split(';')
                    .map(str::trim)
                    .filter(|pair| !pair.is_empty())
                {
                    items.push(match name_value(pair) {
                        Some((name, value)) => item(Source::Cookie, Some(name), value, None),
                        None => item(Source::Cookie, None, pair, None),
                    });
                }
            }
            Some((_, rest)) => items.push(authorization(rest)),
            None => items.push(bare(line)),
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
    let name = name.trim().to_ascii_lowercase();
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

fn bare(line: &str) -> Item {
    if line.contains(';') {
        return set_cookie(line, Source::Bare);
    }
    match name_value(line) {
        Some((name, value)) => item(Source::Bare, Some(name), value, None),
        None => item(Source::Bare, None, line, None),
    }
}

fn set_cookie(text: &str, source: Source) -> Item {
    let mut parts = text.split(';').map(str::trim);
    let first = parts.next().unwrap_or("");
    let attributes = parse_attributes(parts);
    let empty = first
        .split_once('=')
        .filter(|(name, value)| is_cookie_name(name.trim()) && value.trim().is_empty())
        .map(|(name, _)| name.trim());
    match name_value(first).or_else(|| empty.map(|name| (name, ""))) {
        Some((name, value)) => item(source, Some(name), value, Some(attributes)),
        None => item(
            source,
            None,
            first.trim_start_matches('='),
            Some(attributes),
        ),
    }
}

fn authorization(text: &str) -> Item {
    match text.split_once(' ') {
        Some((scheme, token)) => {
            let mut parsed = item(Source::Authorization, None, token.trim(), None);
            parsed.scheme = Some(scheme.to_owned());
            parsed
        }
        None => item(Source::Authorization, None, text, None),
    }
}

fn item(source: Source, name: Option<&str>, value: &str, attributes: Option<Attributes>) -> Item {
    let size = name.map_or(0, str::len) + value.len();
    let value = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(value);
    let (decoded, url_decoded) = percent_decode(value);
    Item {
        source,
        name: name.map(str::to_owned),
        scheme: None,
        value: decoded,
        size,
        url_decoded,
        attributes,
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
            (result.items[0].source, result.items[0].name.as_deref()),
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
            assert_eq!((item.name.as_deref(), value(item)), (Some("sid"), "abc123"));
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
            .map(|item| item.name.as_deref())
            .collect();
        assert_eq!(names, [Some("a"), Some("b"), None]);
    }

    #[test]
    fn reads_an_authorization_header() {
        let result = parsed("Authorization: Bearer aaa.bbb.ccc");
        assert_eq!(result.items[0].scheme.as_deref(), Some("Bearer"));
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
        let many = "a.b.c\n".repeat(17);
        assert_eq!(
            parse(&Secret::from_slice(many.as_bytes())).err(),
            Some(InputError::TooMany)
        );
    }

    #[test]
    fn a_byte_order_mark_and_windows_line_ends_are_not_part_of_the_value() {
        let result = parsed("\u{feff}Set-Cookie: a=b; Secure\r\nSet-Cookie: c=d\r\n");
        assert_eq!(result.items.len(), 2);
        assert_eq!(result.items[0].name.as_deref(), Some("a"));
        assert_eq!(value(&result.items[1]), "d");
    }

    #[test]
    fn strips_quotes_around_a_value() {
        assert_eq!(value(&parsed("sid=\"abc\"; Secure").items[0]), "abc");
    }
}
