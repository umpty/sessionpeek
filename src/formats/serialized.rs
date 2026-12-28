//! Serialized objects of other languages. They are recognised by their first bytes and never loaded.

use zeroize::Zeroizing;

use super::Subject;
use crate::b64::{self, Alphabet};
use crate::model::{Candidate, Confidence, Finding, Protection};

const JAVA: [u8; 4] = [0xac, 0xed, 0x00, 0x05];
const PICKLE_TEXT_STARTS: [&[u8]; 10] = [
    b"(dp",
    b"(lp",
    b"}q\x00",
    b"]q\x00",
    b"ccopy_reg",
    b"c__builtin__",
    b"cbuiltins",
    b"ccollections",
    b"cdjango",
    b"(i",
];

fn plain(
    format: &'static str,
    title: &str,
    confidence: Confidence,
    finding: Finding,
    size: usize,
) -> Candidate {
    let mut candidate = Candidate::new(format, title, confidence, Protection::Plain)
        .summary("nothing in this value signs or encrypts it");
    candidate.fact(format!(
        "{size} bytes, recognised by its first bytes only and never loaded"
    ));
    candidate.find(finding);
    candidate
}

pub(super) fn detect(subject: &Subject) -> Option<Candidate> {
    let value = subject.value;
    if let Some(finding) = php(value) {
        return Some(plain(
            "php",
            "PHP serialized object",
            Confidence::Likely,
            finding,
            value.len(),
        ));
    }
    let bytes = bytes_of(value)?;
    if bytes.starts_with(&JAVA) {
        return Some(plain(
            "java",
            "Java serialized object",
            Confidence::Certain,
            Finding::weak(
                "SP-JAVA-SERIALIZED",
                "a serialized Java object: a server that reads it back with ObjectInputStream builds objects of the sender's choice, which has led to code running on the server. Use a signed JSON value or an id instead",
            ),
            bytes.len(),
        ));
    }
    if bytes.len() >= 4
        && bytes[0] == 0x80
        && (2..=5).contains(&bytes[1])
        && bytes.last() == Some(&b'.')
    {
        return Some(plain(
            "pickle",
            "Python pickle",
            Confidence::Likely,
            Finding::weak(
                "SP-PICKLE",
                "a pickled Python object: loading it runs code of the sender's choice, so a server that loads it from a cookie that anybody can change can be taken over",
            ),
            bytes.len(),
        ));
    }
    if bytes.last() == Some(&b'.')
        && PICKLE_TEXT_STARTS
            .iter()
            .any(|start| bytes.starts_with(start))
    {
        return Some(plain(
            "pickle",
            "Python pickle (old protocol)",
            Confidence::Likely,
            Finding::weak(
                "SP-PICKLE",
                "it looks like a pickled Python object: loading it runs code of the sender's choice",
            ),
            bytes.len(),
        ));
    }
    if bytes.len() > 8
        && bytes[0] == 4
        && bytes[1] == 8
        && bytes[2..4].iter().all(|byte| (0x20..0x7f).contains(byte))
    {
        return Some(plain(
            "marshal",
            "Ruby Marshal data",
            Confidence::Guess,
            Finding::weak(
                "SP-MARSHAL",
                "it looks like Ruby Marshal data: loading it can run code of the sender's choice",
            ),
            bytes.len(),
        ));
    }
    None
}

fn bytes_of(value: &str) -> Option<Zeroizing<Vec<u8>>> {
    if value
        .get(..8)
        .is_some_and(|start| start.eq_ignore_ascii_case("aced0005"))
        && let Some(bytes) = b64::hex_decode(value)
    {
        return Some(Zeroizing::new(bytes));
    }
    b64::decode(value, Alphabet::Either)
}

pub(super) fn php(value: &str) -> Option<Finding> {
    let object = value.starts_with("O:") && value.contains(":\"") && value.ends_with('}');
    if object {
        Some(Finding::weak(
            "SP-PHP-OBJECT",
            "a serialized PHP object: unserialize() on a value that anybody can change lets the sender build objects of their choice",
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Context;

    fn analyze(value: &str) -> Option<Candidate> {
        detect(&Subject {
            value,
            name: None,
            scheme: None,
            context: Context { now: 0 },
        })
    }

    #[test]
    fn recognises_java_by_its_first_bytes() {
        assert_eq!(analyze("rO0ABXQAAmhp").unwrap().format, "java");
        assert_eq!(analyze("aced0005740002686900").unwrap().format, "java");
        assert!(analyze("rO0A").is_none());
        assert_eq!(
            analyze("O:4:\"User\":1:{s:2:\"id\";i:1;}").unwrap().format,
            "php"
        );
    }

    #[test]
    fn recognises_pickle() {
        assert_eq!(
            analyze("gASVCAAAAAAAAACMBGhlbGxvlC4=").unwrap().format,
            "pickle"
        );
        assert!(analyze("gASVCAAAAAAAAACMBGhlbGxvlA==").is_none());
    }
}
