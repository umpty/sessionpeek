//! What the program learns about a value, as plain data that the output turns into words.

use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Note,
    Weak,
}

impl Severity {
    pub fn word(self) -> &'static str {
        match self {
            Severity::Weak => "weak",
            Severity::Note => "note",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub id: &'static str,
    pub severity: Severity,
    pub text: String,
}

impl Finding {
    pub fn weak(id: &'static str, text: impl Into<String>) -> Self {
        Self {
            id,
            severity: Severity::Weak,
            text: text.into(),
        }
    }

    pub fn note(id: &'static str, text: impl Into<String>) -> Self {
        Self {
            id,
            severity: Severity::Note,
            text: text.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Guess,
    Likely,
    Certain,
}

impl Confidence {
    pub fn word(self) -> &'static str {
        match self {
            Confidence::Certain => "certain",
            Confidence::Likely => "likely",
            Confidence::Guess => "guess",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    Signed,
    Encrypted,
    Plain,
    IdOnly,
    Unknown,
}

impl Protection {
    pub fn word(self) -> &'static str {
        match self {
            Protection::Signed => "signed",
            Protection::Encrypted => "encrypted",
            Protection::Plain => "plain",
            Protection::IdOnly => "id",
            Protection::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub shown: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mac {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scheme {
    Itsdangerous,
    Django,
    Express,
    Jwt,
}

/// What a secret from the built-in list is tried against. Never printed.
pub struct Verifier {
    pub scheme: Scheme,
    pub mac: Mac,
    pub message: Zeroizing<Vec<u8>>,
    pub signature: Zeroizing<Vec<u8>>,
    /// The name of the cookie, which Django uses as a salt for the cookies that it signs.
    pub name: Option<String>,
}

pub struct Candidate {
    pub format: &'static str,
    pub title: String,
    pub confidence: Confidence,
    pub protection: Protection,
    pub summary: String,
    pub fields: Vec<Field>,
    pub personal: Vec<&'static str>,
    pub facts: Vec<String>,
    pub issued: Option<i64>,
    pub expires: Option<i64>,
    pub findings: Vec<Finding>,
    pub verifier: Option<Verifier>,
}

impl Candidate {
    pub fn new(
        format: &'static str,
        title: impl Into<String>,
        confidence: Confidence,
        protection: Protection,
    ) -> Self {
        Self {
            format,
            title: title.into(),
            confidence,
            protection,
            summary: String::new(),
            fields: Vec::new(),
            personal: Vec::new(),
            facts: Vec::new(),
            issued: None,
            expires: None,
            findings: Vec::new(),
            verifier: None,
        }
    }

    #[must_use]
    pub fn summary(mut self, text: impl Into<String>) -> Self {
        self.summary = text.into();
        self
    }

    pub fn fact(&mut self, text: impl Into<String>) {
        self.facts.push(text.into());
    }

    pub fn find(&mut self, finding: Finding) {
        self.findings.push(finding);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Context {
    pub now: i64,
    pub reveal: bool,
}
