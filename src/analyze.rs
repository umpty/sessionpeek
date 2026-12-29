//! Puts the pieces together for one item: what it is, what is weak in it, and what could not be seen.

use zeroize::Zeroizing;

use crate::cookie::{self, Judgement};
use crate::formats::{self, Subject};
use crate::input::{Item, Source};
use crate::model::{Candidate, Confidence, Context, Finding, Protection, Severity};
use crate::secrets::{self, Hit};

const KNOWN_SCHEMES: &[&str] = &[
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
    "AWS4-HMAC-SHA256",
    "Mutual",
];

pub struct KnownSecrets {
    pub tried: usize,
    pub hit: Option<Hit>,
}

/// What can be said of the value itself, apart from the cookie line round it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueStatus {
    Judged,
    IdOnly,
    NotJudged,
}

impl ValueStatus {
    pub fn word(self) -> &'static str {
        match self {
            ValueStatus::Judged => "judged",
            ValueStatus::IdOnly => "id_only",
            ValueStatus::NotJudged => "not_judged",
        }
    }
}

/// What was said of the Set-Cookie line: its flags, scope and lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineStatus {
    pub judged: bool,
    pub weak: usize,
}

pub struct ItemReport {
    pub source: Source,
    pub name: Option<String>,
    pub scheme: Option<String>,
    pub size: usize,
    pub url_decoded: u8,
    pub candidates: Vec<Candidate>,
    pub cookie: Option<Judgement>,
    pub known_secrets: Option<KnownSecrets>,
    pub not_known: Vec<String>,
    pub taken_off: Vec<String>,
    pub judged: bool,
    pub value: ValueStatus,
    pub line: Option<LineStatus>,
}

impl ItemReport {
    pub fn counted(candidate: &Candidate) -> bool {
        candidate.confidence >= Confidence::Likely || candidate.format == "unknown"
    }

    pub fn findings(&self) -> Vec<&Finding> {
        let mut all: Vec<&Finding> = Vec::new();
        for candidate in self
            .candidates
            .iter()
            .filter(|candidate| Self::counted(candidate))
        {
            for finding in &candidate.findings {
                if !all
                    .iter()
                    .any(|known| known.id == finding.id && known.text == finding.text)
                {
                    all.push(finding);
                }
            }
        }
        if let Some(judgement) = &self.cookie {
            all.extend(judgement.findings.iter());
        }
        all
    }
}

pub fn known_secret_finding(hit: &Hit) -> Finding {
    Finding::weak(
        "SP-SECRET-KNOWN",
        format!(
            "the signing secret is in the list of known secrets: {} ({} characters). Anybody with this list can make values that the server accepts",
            hit.shown, hit.length
        ),
    )
}

fn detect(item: &Item, name: &mut Option<Zeroizing<String>>, context: Context) -> Vec<Candidate> {
    let scheme = item.scheme.as_ref().map(|scheme| scheme.as_str());
    if item.value.is_empty() {
        return vec![
            Candidate::new(
                "unknown",
                "No value",
                Confidence::Guess,
                Protection::Unknown,
            )
            .summary("the cookie has no value"),
        ];
    }
    let Some(value) = item.value.as_text() else {
        return vec![formats::opaque::candidate("")];
    };
    let mut subject = Subject {
        value,
        name: name.as_ref().map(|name| name.as_str()),
        scheme,
        context,
    };
    let mut candidates = formats::detect(&subject);
    let certain = |found: &[Candidate]| {
        found
            .iter()
            .any(|candidate| candidate.confidence == Confidence::Certain)
    };
    if item.source == Source::Bare
        && name.is_some()
        && item.attributes.is_none()
        && !certain(&candidates)
    {
        let whole = Zeroizing::new(format!(
            "{}={value}",
            name.as_ref().map_or("", |name| name.as_str())
        ));
        subject.value = &whole;
        subject.name = None;
        let alternative = formats::detect(&subject);
        let likely = |found: &[Candidate]| {
            found
                .iter()
                .any(|candidate| candidate.confidence >= Confidence::Likely)
        };
        if certain(&alternative) || (likely(&alternative) && !likely(&candidates)) {
            candidates = alternative;
            *name = None;
        }
    }
    candidates
}

fn try_known(candidates: &mut [Candidate]) -> Option<KnownSecrets> {
    let mut tried = false;
    let mut hit = None;
    for candidate in candidates.iter() {
        if let Some(verifier) = &candidate.verifier {
            tried = true;
            hit = hit.or_else(|| secrets::try_known(verifier));
        }
    }
    if let Some(hit) = &hit
        && let Some(first) = candidates
            .iter_mut()
            .find(|candidate| candidate.verifier.is_some())
    {
        first.find(known_secret_finding(hit));
        first.confidence = Confidence::Certain;
    }
    tried.then(|| KnownSecrets {
        tried: secrets::LIST.len(),
        hit,
    })
}

/// A line that deletes the cookie or has no value is not judged, and a value of an unknown format in a cookie whose name
/// does not say that it is a session is not called weak. Returns whether the answer can claim that nothing is weak: only
/// when the format was recognised for certain, and never because of a name.
fn weigh(
    item: &Item,
    name: Option<&str>,
    context: Context,
    candidates: &mut [Candidate],
    cookie: &mut Option<Judgement>,
    not_known: &mut Vec<String>,
) -> (bool, bool, bool) {
    let deleted = item
        .attributes
        .as_ref()
        .is_some_and(|attributes| attributes.deletes(context.now));
    let empty = deleted || item.value.is_empty();
    if empty {
        for candidate in candidates.iter_mut() {
            candidate.findings.clear();
        }
        if let Some(judgement) = cookie {
            judgement.findings.clear();
            if !deleted {
                judgement
                    .facts
                    .push("the cookie has no value, so its flags are not judged".to_owned());
            }
        }
    }
    let recognised = candidates
        .first()
        .is_some_and(|candidate| candidate.confidence == Confidence::Certain);
    let other = name.is_some_and(|name| !session_like(name)) && !recognised;
    if other && !empty {
        for candidate in candidates.iter_mut() {
            let (shape, rest): (Vec<Finding>, Vec<Finding>) =
                std::mem::take(&mut candidate.findings)
                    .into_iter()
                    .partition(|finding| {
                        finding.id.starts_with("SP-ID-") || finding.id == "SP-UNSIGNED-READABLE"
                    });
            let mut shape = shape;
            soften(&mut shape);
            candidate.findings = rest;
            candidate.findings.extend(shape);
        }
        if let Some(judgement) = cookie {
            soften(&mut judgement.findings);
        }
        not_known.push(
            "whether this is a session cookie: the name does not say so, so its weak points are only notes"
                .to_owned(),
        );
    }
    (recognised && !empty, empty, other && !empty)
}

/// A value that looks like only an id: the exact form of the session id of a known framework, or a signed id of
/// express-session, and nothing readable comes out of it when it is read in the usual ways.
fn only_an_id(item: &Item, candidates: &[Candidate]) -> bool {
    let Some(top) = candidates.first() else {
        return false;
    };
    if top.protection == Protection::IdOnly {
        return true;
    }
    let Some(value) = item.value.as_text() else {
        return false;
    };
    top.format == "unknown"
        && formats::opaque::is_framework_id(value)
        && !formats::opaque::holds_something_readable(value)
}

const NAME_HINTS: &[(&str, &str)] = &[
    (
        "phpsessid",
        "PHPSESSID is the usual id of PHP: a random id, and the data is kept on the server",
    ),
    (
        "jsessionid",
        "JSESSIONID is the usual id of a Java server: a random id, and the data is kept on the server",
    ),
    (
        "asp.net_sessionid",
        "ASP.NET_SessionId is the usual id of ASP.NET sessions: a random id, and the data is kept on the server",
    ),
    (
        "sessionid",
        "sessionid is the usual id of a Django session that is kept on the server: a random id, and the data is on the server",
    ),
    (
        "connect.sid",
        "connect.sid is the usual id of an Express session",
    ),
];

pub fn analyze(item: &Item, context: Context, try_secrets: bool) -> ItemReport {
    let mut name: Option<Zeroizing<String>> = item.name.clone();
    let mut candidates = detect(item, &mut name, context);
    let known_secrets = if try_secrets {
        try_known(&mut candidates)
    } else {
        None
    };
    let name_text = name.as_ref().map(|name| name.as_str());
    let mut cookie = item
        .attributes
        .as_ref()
        .map(|attributes| cookie::judge(name_text.unwrap_or(""), item.size, attributes, context));
    let mut not_known = not_known(
        &candidates,
        cookie.is_some(),
        try_secrets,
        known_secrets.as_ref(),
    );
    if let Some(hint) = name_text.and_then(|name| {
        NAME_HINTS
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, hint)| *hint)
    }) && let Some(first) = candidates
        .first_mut()
        .filter(|first| first.format == "unknown")
    {
        first.fact(hint);
    }
    let (recognised, empty, softened) = weigh(
        item,
        name_text,
        context,
        &mut candidates,
        &mut cookie,
        &mut not_known,
    );
    let value = if recognised {
        ValueStatus::Judged
    } else if !empty && !softened && only_an_id(item, &candidates) {
        ValueStatus::IdOnly
    } else {
        ValueStatus::NotJudged
    };
    let line = cookie.as_ref().map(|judgement| LineStatus {
        judged: !empty && !softened,
        weak: judgement
            .findings
            .iter()
            .filter(|finding| finding.severity == Severity::Weak)
            .count(),
    });
    let judged = match value {
        ValueStatus::NotJudged => false,
        ValueStatus::IdOnly => line.is_some_and(|line| line.judged),
        ValueStatus::Judged => true,
    };
    let shown_name = name_text
        .filter(|name| {
            item.source != Source::Bare || item.attributes.is_some() || cookie::is_common_name(name)
        })
        .map(str::to_owned);
    ItemReport {
        source: item.source,
        name: shown_name,
        scheme: item
            .scheme
            .as_ref()
            .map(|scheme| scheme.as_str())
            .filter(|scheme| {
                KNOWN_SCHEMES
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(scheme))
            })
            .map(str::to_owned),
        size: item.size,
        url_decoded: item.url_decoded,
        candidates,
        cookie,
        known_secrets,
        not_known,
        taken_off: item.taken_off.clone(),
        judged,
        value,
        line,
    }
}

const SESSION_WORDS: &[&str] = &[
    "session",
    "sess",
    "sessid",
    "sessionid",
    "sid",
    "ssid",
    "token",
    "jwt",
    "login",
    "ticket",
    "credential",
    "credentials",
    "secret",
    "identity",
    "authorization",
];
const SESSION_PIECES: &[&str] = &["session", "sessid", "remember", "logged"];
const OTHER_WORDS: &[&str] = &[
    "consent",
    "lang",
    "language",
    "locale",
    "theme",
    "pref",
    "prefs",
    "preference",
    "preferences",
    "gdpr",
    "optanon",
    "cookieconsent",
    "banner",
    "tracking",
    "analytics",
    "ga",
    "gid",
];

/// The words of a name: split at anything that is not a letter or a digit, and at the change from small to capital letters.
fn name_words(name: &str) -> Vec<Zeroizing<String>> {
    let mut words = Vec::new();
    let fresh = || Zeroizing::new(String::with_capacity(name.len()));
    let mut current = fresh();
    let mut previous: Option<char> = None;
    for character in name.chars() {
        if !character.is_ascii_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::replace(&mut current, fresh()));
            }
            previous = None;
            continue;
        }
        if character.is_ascii_uppercase()
            && previous.is_some_and(|before| before.is_ascii_lowercase() || before.is_ascii_digit())
            && !current.is_empty()
        {
            words.push(std::mem::replace(&mut current, fresh()));
        }
        current.push(character.to_ascii_lowercase());
        previous = Some(character);
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// Whether the name of a cookie says that it holds a session: whole words, not pieces of words.
fn session_like(name: &str) -> bool {
    let words = name_words(name);
    if words
        .iter()
        .any(|word| OTHER_WORDS.contains(&word.as_str()))
    {
        return false;
    }
    words.iter().any(|word| {
        SESSION_WORDS.contains(&word.as_str())
            || (word.len() >= 6 && SESSION_PIECES.iter().any(|piece| word.contains(piece)))
            || (word.contains("auth") && !word.starts_with("author"))
    })
}

/// A value that is not known to be a session cookie, such as one of a whole Cookie header, is not told to be weak.
fn soften(findings: &mut [Finding]) {
    for finding in findings
        .iter_mut()
        .filter(|finding| finding.severity == Severity::Weak)
    {
        finding.severity = Severity::Note;
        finding.text = format!("if this is a session cookie: {}", finding.text);
    }
}

fn not_known(
    candidates: &[Candidate],
    has_line: bool,
    asked: bool,
    known: Option<&KnownSecrets>,
) -> Vec<String> {
    let mut list = Vec::new();
    let top = candidates.first();
    match top.map(|candidate| (candidate.protection, candidate.confidence)) {
        Some((Protection::Signed, _)) => {
            list.push("whether the server checks the signature at all".to_owned());
            list.push(
                "whether the server enforces the time, and refuses the value after sign out"
                    .to_owned(),
            );
        }
        Some((Protection::Encrypted, _)) => {
            list.push("what is inside".to_owned());
            list.push("whether the server refuses an old copy after sign out".to_owned());
        }
        Some((Protection::IdOnly, _)) => {
            list.push("whether the server issues a new id at sign in".to_owned());
            list.push(
                "how long the server keeps the session, and whether sign out ends it".to_owned(),
            );
        }
        Some((Protection::Plain, _)) => {
            list.push("whether anything outside this value signs it".to_owned());
        }
        _ => {
            list.push("what the value is for and whether the server trusts it".to_owned());
            list.push("whether the value is random: one value cannot show that".to_owned());
        }
    }
    if !has_line {
        list.push(
            "the flags and lifetime of the cookie: give the whole Set-Cookie line to judge them"
                .to_owned(),
        );
    }
    let signable = candidates
        .iter()
        .any(|candidate| candidate.verifier.is_some());
    match (asked, signable, known) {
        (false, true, _) => list.push("whether the signing secret is guessable: --known-secrets tries a short list, for your own application only".to_owned()),
        (true, true, Some(KnownSecrets { hit: None, tried })) => {
            list.push(format!("the signing secret is none of the {tried} in the list, which says nothing about its strength"));
        }
        _ => {}
    }
    if asked && !signable {
        list.push("a signing secret: no format here can be tried against the list".to_owned());
    }
    list
}

pub fn weak_count(report: &ItemReport) -> usize {
    report
        .findings()
        .iter()
        .filter(|finding| finding.severity == Severity::Weak)
        .count()
}
