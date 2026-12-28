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

fn detect(item: &Item, name: &mut Option<String>, context: Context) -> Vec<Candidate> {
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
        name: name.as_deref(),
        scheme: item.scheme.as_deref(),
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
        let whole = Zeroizing::new(format!("{}={value}", name.as_deref().unwrap_or("")));
        subject.value = &whole;
        subject.name = None;
        let alternative = formats::detect(&subject);
        if certain(&alternative) {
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
    }
    tried.then(|| KnownSecrets {
        tried: secrets::LIST.len(),
        hit,
    })
}

/// A line that deletes the cookie or has no value is not judged, and a value that is not known to be a session is not called weak.
fn weigh(
    item: &Item,
    name: Option<&str>,
    context: Context,
    candidates: &mut [Candidate],
    cookie: &mut Option<Judgement>,
    not_known: &mut Vec<String>,
) {
    let deleted = item
        .attributes
        .as_ref()
        .is_some_and(|attributes| attributes.deletes(context.now));
    if deleted || item.value.is_empty() {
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
    let unrecognised = candidates
        .first()
        .is_none_or(|candidate| candidate.format == "unknown");
    if unrecognised && name.is_some_and(|name| !session_like(name)) {
        for candidate in candidates.iter_mut() {
            soften(&mut candidate.findings);
        }
        if let Some(judgement) = cookie {
            soften(&mut judgement.findings);
        }
        not_known.push(
            "whether this is a session cookie: the name does not say so, so its weak points are only notes"
                .to_owned(),
        );
    }
}

pub fn analyze(item: &Item, context: Context, try_secrets: bool) -> ItemReport {
    let mut name = item.name.clone();
    let mut candidates = detect(item, &mut name, context);
    let known_secrets = if try_secrets {
        try_known(&mut candidates)
    } else {
        None
    };
    let mut cookie = item.attributes.as_ref().map(|attributes| {
        cookie::judge(
            name.as_deref().unwrap_or(""),
            item.size,
            attributes,
            context,
        )
    });
    let mut not_known = not_known(
        &candidates,
        cookie.is_some(),
        try_secrets,
        known_secrets.as_ref(),
    );
    weigh(
        item,
        name.as_deref(),
        context,
        &mut candidates,
        &mut cookie,
        &mut not_known,
    );
    let shown_name = name.filter(|name| {
        item.source != Source::Bare || item.attributes.is_some() || cookie::is_common_name(name)
    });
    ItemReport {
        source: item.source,
        name: shown_name,
        scheme: item.scheme.clone().filter(|scheme| {
            KNOWN_SCHEMES
                .iter()
                .any(|known| known.eq_ignore_ascii_case(scheme))
        }),
        size: item.size,
        url_decoded: item.url_decoded,
        candidates,
        cookie,
        known_secrets,
        not_known,
    }
}

const SESSION_WORDS: &[&str] = &[
    "sess",
    "sid",
    "auth",
    "token",
    "jwt",
    "login",
    "remember",
    "secret",
    "ticket",
    "credential",
    "key",
    "user",
    "account",
];

fn session_like(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SESSION_WORDS.iter().any(|word| lower.contains(word))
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
