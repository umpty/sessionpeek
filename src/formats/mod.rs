//! Recognising the format of a value. Each module reads one family and never runs anything it finds.

mod aspnet;
mod django;
mod etf;
mod express;
mod generic;
mod itsdangerous;
mod jwt;
mod laravel;
pub mod opaque;
mod phoenix;
mod rails;
mod serialized;

use miniz_oxide::inflate::{TINFLStatus, decompress_to_vec_zlib_with_limit};
use zeroize::Zeroizing;

use crate::content::{self, Rendered};
use crate::json::{self, Json, JsonError};
use crate::model::{Candidate, Confidence, Context, Finding, Protection};

pub const INFLATE_LIMIT: usize = 1 << 20;

pub struct Subject<'a> {
    pub value: &'a str,
    pub name: Option<&'a str>,
    pub scheme: Option<&'a str>,
    pub context: Context,
}

pub fn detect(subject: &Subject) -> Vec<Candidate> {
    let mut found = Vec::new();
    if let Some(scheme) = subject.scheme
        && scheme.eq_ignore_ascii_case("basic")
    {
        found.extend(generic::basic(subject));
    } else {
        found.extend(jwt::detect(subject));
        found.extend(itsdangerous::detect(subject));
        found.extend(django::detect(subject));
        found.extend(express::detect(subject));
        found.extend(rails::detect(subject));
        found.extend(laravel::detect(subject));
        found.extend(phoenix::detect(subject));
        found.extend(aspnet::detect(subject));
        found.extend(serialized::detect(subject));
        found.extend(generic::detect(subject));
    }
    if found
        .iter()
        .any(|candidate| candidate.confidence == Confidence::Certain)
    {
        found.retain(|candidate| candidate.confidence == Confidence::Certain);
    }
    found.sort_by_key(|candidate| std::cmp::Reverse(candidate.confidence));
    if !found
        .iter()
        .any(|candidate| candidate.confidence >= Confidence::Likely)
    {
        found.push(opaque::candidate(subject.value));
    }
    found
}

pub enum Inflated {
    Bytes(Zeroizing<Vec<u8>>),
    TooLarge,
    Broken,
}

pub fn inflate(bytes: &[u8]) -> Inflated {
    match decompress_to_vec_zlib_with_limit(bytes, INFLATE_LIMIT) {
        Ok(out) => Inflated::Bytes(Zeroizing::new(out)),
        Err(error) if error.status == TINFLStatus::HasMoreOutput => Inflated::TooLarge,
        Err(_) => Inflated::Broken,
    }
}

pub enum Parsed {
    Json(Json),
    TooDeep,
    TooLarge,
    NotJson,
}

pub fn parse_json(bytes: &[u8]) -> Parsed {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Parsed::NotJson;
    };
    match json::parse(text) {
        Ok(json) => Parsed::Json(json),
        Err(JsonError::TooDeep) => Parsed::TooDeep,
        Err(JsonError::TooLarge) => Parsed::TooLarge,
        Err(JsonError::Syntax) => Parsed::NotJson,
    }
}

/// Puts what is readable in a value into the candidate, with personal data cut down.
pub fn attach(candidate: &mut Candidate, json: &Json) {
    let Rendered {
        fields,
        personal,
        cut,
    } = content::render(json);
    candidate.fields = fields;
    candidate.personal = personal;
    if cut {
        candidate.fact("more fields than are shown here");
    }
    readable_personal(candidate);
}

pub fn readable_personal(candidate: &mut Candidate) {
    if candidate.personal.is_empty() || candidate.protection == Protection::Encrypted {
        return;
    }
    candidate.find(Finding::note(
        "SP-READABLE-PERSONAL",
        format!(
            "personal data in a value that anybody holding it can read: {}",
            candidate.personal.join(", ")
        ),
    ));
}

pub fn too_deep_fact(candidate: &mut Candidate, parsed: &Parsed) {
    match parsed {
        Parsed::TooDeep => candidate.fact(format!(
            "the JSON inside is nested deeper than {} levels and was not read further",
            json::MAX_DEPTH
        )),
        Parsed::TooLarge => candidate.fact("the JSON inside has more entries than are read"),
        _ => {}
    }
}
