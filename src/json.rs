//! A strict JSON reader with limits on depth and size, that keeps repeated names.

use zeroize::Zeroizing;

pub const MAX_DEPTH: usize = 48;
const MAX_NODES: usize = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonError {
    Syntax,
    TooDeep,
    TooLarge,
}

pub enum Json {
    Null,
    Bool(bool),
    Number { value: f64, integer: bool },
    Text(Zeroizing<String>),
    Array(Vec<Json>),
    Object(Vec<(Zeroizing<String>, Json)>),
}

pub fn parse(text: &str) -> Result<Json, JsonError> {
    let mut reader = Reader {
        bytes: text.as_bytes(),
        position: 0,
        nodes: 0,
    };
    reader.skip_space();
    let value = reader.value(0)?;
    reader.skip_space();
    if reader.position == reader.bytes.len() {
        Ok(value)
    } else {
        Err(JsonError::Syntax)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
    nodes: usize,
}

impl Reader<'_> {
    fn skip_space(&mut self) {
        while matches!(
            self.bytes.get(self.position),
            Some(b' ' | b'\t' | b'\n' | b'\r')
        ) {
            self.position += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), JsonError> {
        if self.peek() == Some(byte) {
            self.position += 1;
            Ok(())
        } else {
            Err(JsonError::Syntax)
        }
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), JsonError> {
        if self.bytes[self.position..].starts_with(word) {
            self.position += word.len();
            Ok(())
        } else {
            Err(JsonError::Syntax)
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, JsonError> {
        if depth > MAX_DEPTH {
            return Err(JsonError::TooDeep);
        }
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(JsonError::TooLarge);
        }
        match self.peek().ok_or(JsonError::Syntax)? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => Ok(Json::Text(self.string()?)),
            b't' => self.literal(b"true").map(|()| Json::Bool(true)),
            b'f' => self.literal(b"false").map(|()| Json::Bool(false)),
            b'n' => self.literal(b"null").map(|()| Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(JsonError::Syntax),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, JsonError> {
        self.expect(b'{')?;
        let mut members = Vec::new();
        self.skip_space();
        if self.peek() == Some(b'}') {
            self.position += 1;
            return Ok(Json::Object(members));
        }
        loop {
            self.skip_space();
            let key = self.string()?;
            self.skip_space();
            self.expect(b':')?;
            self.skip_space();
            members.push((key, self.value(depth + 1)?));
            self.skip_space();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b'}') => {
                    self.position += 1;
                    return Ok(Json::Object(members));
                }
                _ => return Err(JsonError::Syntax),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, JsonError> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_space();
        if self.peek() == Some(b']') {
            self.position += 1;
            return Ok(Json::Array(items));
        }
        loop {
            self.skip_space();
            items.push(self.value(depth + 1)?);
            self.skip_space();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    return Ok(Json::Array(items));
                }
                _ => return Err(JsonError::Syntax),
            }
        }
    }

    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        match self.peek() {
            Some(b'0') => self.position += 1,
            Some(b'1'..=b'9') => self.digits(),
            _ => return Err(JsonError::Syntax),
        }
        let mut integer = true;
        if self.peek() == Some(b'.') {
            integer = false;
            self.position += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::Syntax);
            }
            self.digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            integer = false;
            self.position += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.position += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::Syntax);
            }
            self.digits();
        }
        let text = std::str::from_utf8(&self.bytes[start..self.position])
            .map_err(|_| JsonError::Syntax)?;
        let value = text.parse::<f64>().map_err(|_| JsonError::Syntax)?;
        Ok(Json::Number { value, integer })
    }

    fn digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.position += 1;
        }
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let digits = self
            .bytes
            .get(self.position..self.position + 4)
            .ok_or(JsonError::Syntax)?;
        let mut value = 0;
        for byte in digits {
            value = value << 4 | char::from(*byte).to_digit(16).ok_or(JsonError::Syntax)?;
        }
        self.position += 4;
        Ok(value)
    }

    fn string(&mut self) -> Result<Zeroizing<String>, JsonError> {
        self.expect(b'"')?;
        let start = self.position;
        let mut end = start;
        loop {
            match self.bytes.get(end).ok_or(JsonError::Syntax)? {
                b'"' => break,
                b'\\' => end += 2,
                byte if *byte < 0x20 => return Err(JsonError::Syntax),
                _ => end += 1,
            }
        }
        let mut out = Zeroizing::new(String::with_capacity(end.saturating_sub(start)));
        while self.position < end {
            let byte = self.bytes[self.position];
            if byte == b'\\' {
                self.position += 1;
                let escape = self.peek().ok_or(JsonError::Syntax)?;
                self.position += 1;
                match escape {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let mut code = self.hex4()?;
                        if (0xd800..0xdc00).contains(&code)
                            && self.bytes[self.position..].starts_with(b"\\u")
                        {
                            let saved = self.position;
                            self.position += 2;
                            let low = self.hex4()?;
                            if (0xdc00..0xe000).contains(&low) {
                                code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                            } else {
                                self.position = saved;
                            }
                        }
                        out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                    }
                    _ => return Err(JsonError::Syntax),
                }
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.position..end])
                    .map_err(|_| JsonError::Syntax)?;
                let character = rest.chars().next().ok_or(JsonError::Syntax)?;
                out.push(character);
                self.position += character.len_utf8();
            }
        }
        if self.position != end {
            return Err(JsonError::Syntax);
        }
        self.position += 1;
        Ok(out)
    }
}

impl Json {
    pub fn get(&self, name: &str) -> Option<&Json> {
        match self {
            Json::Object(members) => members
                .iter()
                .find(|(key, _)| key.as_str() == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Json::Text(text) => Some(text.as_str()),
            _ => None,
        }
    }

    pub fn number(&self) -> Option<f64> {
        match self {
            Json::Number { value, .. } => Some(*value),
            _ => None,
        }
    }

    pub fn is_object(&self) -> bool {
        matches!(self, Json::Object(_))
    }

    /// Names that occur twice in one object, at any depth.
    pub fn repeated_names(&self) -> Vec<String> {
        let mut found = Vec::new();
        self.collect_repeated(&mut found);
        found
    }

    fn collect_repeated(&self, found: &mut Vec<String>) {
        match self {
            Json::Object(members) => {
                for (index, (key, value)) in members.iter().enumerate() {
                    if members[..index]
                        .iter()
                        .any(|(earlier, _)| earlier.as_str() == key.as_str())
                        && !found.iter().any(|known| known == key.as_str())
                        && found.len() < 8
                    {
                        found.push(key.as_str().to_owned());
                    }
                    value.collect_repeated(found);
                }
            }
            Json::Array(items) => items.iter().for_each(|item| item.collect_repeated(found)),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_values_and_keeps_repeated_names() {
        let json =
            parse(r#"{"a":1,"a":[true,null,"x\u00e9\ud83d\ude00"],"b":{"c":-1.5e2}}"#).unwrap();
        assert_eq!(json.repeated_names(), vec!["a".to_owned()]);
        assert_eq!(
            json.get("b").unwrap().get("c").unwrap().number(),
            Some(-150.0)
        );
        assert_eq!(json.get("a").unwrap().number(), Some(1.0));
    }

    #[test]
    fn refuses_what_is_not_json() {
        for text in [
            "", "{", "{\"a\"}", "[1,]", "01", "1.", "\"a\nb\"", "{} x", "nul", "\"\\x\"", "[1 2]",
        ] {
            assert_eq!(parse(text).err(), Some(JsonError::Syntax), "{text:?}");
        }
    }

    #[test]
    fn stops_at_the_depth_limit_without_recursing_further() {
        let deep = "[".repeat(100_000);
        assert_eq!(parse(&deep).err(), Some(JsonError::TooDeep));
        let fine = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(parse(&fine).is_ok());
    }

    #[test]
    fn stops_at_the_size_limit() {
        let wide = format!("[{}0]", "0,".repeat(30_000));
        assert_eq!(parse(&wide).err(), Some(JsonError::TooLarge));
    }
}
