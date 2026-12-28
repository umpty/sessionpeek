//! Reads Erlang external term format as data. Nothing in it is ever run: atoms are only text.

use zeroize::Zeroizing;

use crate::json::Json;

const MAX_DEPTH: usize = 16;
const MAX_NODES: usize = 4000;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum EtfError {
    Truncated,
    Unsupported(u8),
    TooDeep,
    TooLarge,
}

pub(super) fn decode(bytes: &[u8]) -> Result<Json, EtfError> {
    if bytes.first() != Some(&131) {
        return Err(EtfError::Unsupported(bytes.first().copied().unwrap_or(0)));
    }
    let mut reader = Reader {
        bytes,
        position: 1,
        nodes: 0,
    };
    reader.term(0)
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
    nodes: usize,
}

fn text(value: &str) -> Json {
    Json::Text(Zeroizing::new(value.to_owned()))
}

fn number(value: f64, integer: bool) -> Json {
    Json::Number { value, integer }
}

impl Reader<'_> {
    fn take(&mut self, count: usize) -> Result<&[u8], EtfError> {
        let end = self
            .position
            .checked_add(count)
            .ok_or(EtfError::Truncated)?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or(EtfError::Truncated)?;
        self.position = end;
        Ok(slice)
    }

    fn byte(&mut self) -> Result<u8, EtfError> {
        Ok(self.take(1)?[0])
    }

    fn unsigned(&mut self, width: usize) -> Result<usize, EtfError> {
        let value = self
            .take(width)?
            .iter()
            .fold(0u64, |total, byte| total << 8 | u64::from(*byte));
        usize::try_from(value).map_err(|_| EtfError::Truncated)
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }

    fn atom(name: &str) -> Json {
        match name {
            "nil" => Json::Null,
            "true" => Json::Bool(true),
            "false" => Json::Bool(false),
            other => text(other),
        }
    }

    fn term(&mut self, depth: usize) -> Result<Json, EtfError> {
        if depth > MAX_DEPTH {
            return Err(EtfError::TooDeep);
        }
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(EtfError::TooLarge);
        }
        let tag = self.byte()?;
        match tag {
            97 => Ok(number(f64::from(self.byte()?), true)),
            98 => {
                let raw = u32::try_from(self.unsigned(4)?).map_err(|_| EtfError::Truncated)?;
                Ok(number(
                    f64::from(i32::from_be_bytes(raw.to_be_bytes())),
                    true,
                ))
            }
            70 => {
                let raw = self.take(8)?;
                let mut array = [0u8; 8];
                array.copy_from_slice(raw);
                Ok(number(f64::from_be_bytes(array), false))
            }
            110 | 111 => {
                let count = if tag == 110 {
                    self.unsigned(1)?
                } else {
                    self.unsigned(4)?
                };
                let negative = self.byte()? == 1;
                let digits = self.take(count)?;
                let value = digits
                    .iter()
                    .rev()
                    .fold(0f64, |total, byte| total * 256.0 + f64::from(*byte));
                Ok(number(if negative { -value } else { value }, true))
            }
            100 | 118 => {
                let length = self.unsigned(2)?;
                Ok(Self::atom(&String::from_utf8_lossy(self.take(length)?)))
            }
            115 | 119 => {
                let length = self.unsigned(1)?;
                Ok(Self::atom(&String::from_utf8_lossy(self.take(length)?)))
            }
            109 => {
                let length = self.unsigned(4)?;
                let bytes = self.take(length)?;
                Ok(match std::str::from_utf8(bytes) {
                    Ok(valid) => text(valid),
                    Err(_) => text(&format!("({length} bytes)")),
                })
            }
            107 => {
                let length = self.unsigned(2)?;
                let bytes = self.take(length)?;
                if bytes.iter().all(|byte| (0x20..0x7f).contains(byte)) {
                    Ok(text(&String::from_utf8_lossy(bytes)))
                } else {
                    Ok(Json::Array(
                        bytes
                            .iter()
                            .map(|byte| number(f64::from(*byte), true))
                            .collect(),
                    ))
                }
            }
            104 | 105 => {
                let arity = if tag == 104 {
                    self.unsigned(1)?
                } else {
                    self.unsigned(4)?
                };
                self.sequence(arity, depth)
            }
            106 => Ok(Json::Array(Vec::new())),
            108 => {
                let length = self.unsigned(4)?;
                let list = self.sequence(length, depth)?;
                let tail = self.term(depth + 1)?;
                if !matches!(&tail, Json::Array(items) if items.is_empty()) {
                    return Err(EtfError::Unsupported(108));
                }
                Ok(list)
            }
            116 => self.map(depth),
            other => Err(EtfError::Unsupported(other)),
        }
    }

    fn map(&mut self, depth: usize) -> Result<Json, EtfError> {
        let arity = self.unsigned(4)?;
        if arity > self.remaining() {
            return Err(EtfError::Truncated);
        }
        let mut members = Vec::with_capacity(arity);
        for _ in 0..arity {
            let key = self.term(depth + 1)?;
            let value = self.term(depth + 1)?;
            let name = match &key {
                Json::Text(name) => name.as_str().to_owned(),
                Json::Number { value, .. } => format!("{value}"),
                Json::Bool(flag) => flag.to_string(),
                _ => "(key)".to_owned(),
            };
            members.push((Zeroizing::new(name), value));
        }
        Ok(Json::Object(members))
    }

    fn sequence(&mut self, count: usize, depth: usize) -> Result<Json, EtfError> {
        if count > self.remaining() {
            return Err(EtfError::Truncated);
        }
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(self.term(depth + 1)?);
        }
        Ok(Json::Array(items))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_map_of_binaries_and_integers() {
        let bytes = [
            131, 116, 0, 0, 0, 1, 109, 0, 0, 0, 2, b'i', b'd', 98, 0, 0, 3, 232,
        ];
        let json = decode(&bytes).unwrap();
        assert_eq!(json.get("id").unwrap().number(), Some(1000.0));
    }

    #[test]
    fn refuses_what_it_does_not_know_and_what_is_cut() {
        assert_eq!(decode(&[131, 255]).err(), Some(EtfError::Unsupported(255)));
        assert_eq!(
            decode(&[131, 109, 0, 0, 0, 9, b'a']).err(),
            Some(EtfError::Truncated)
        );
        assert_eq!(decode(&[1, 2]).err(), Some(EtfError::Unsupported(1)));
    }

    #[test]
    fn a_huge_count_does_not_allocate() {
        assert_eq!(
            decode(&[131, 105, 255, 255, 255, 255]).err(),
            Some(EtfError::Truncated)
        );
        assert_eq!(
            decode(&[131, 116, 255, 255, 255, 255]).err(),
            Some(EtfError::Truncated)
        );
    }

    #[test]
    fn deep_nesting_stops() {
        let mut bytes = vec![131];
        bytes.extend(std::iter::repeat_n([104u8, 1], 1000).flatten());
        bytes.push(106);
        assert_eq!(decode(&bytes).err(), Some(EtfError::TooDeep));
    }
}
