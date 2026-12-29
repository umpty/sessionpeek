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
mod readable;
mod remember;
mod serialized;
mod tornado;

use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};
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
        found.extend(remember::spring(subject));
        found.extend(remember::symfony(subject));
        found.extend(tornado::detect(subject));
        found.extend(serialized::detect(subject));
        found.extend(generic::detect(subject));
        if !found.iter().any(|candidate| candidate.format == "express") {
            found.extend(readable::detect(subject));
        }
    }
    let certain = found
        .iter()
        .filter(|candidate| candidate.confidence == Confidence::Certain)
        .count();
    if certain == 1 {
        found.retain(|candidate| candidate.confidence == Confidence::Certain);
    } else if certain > 1 {
        for candidate in &mut found {
            candidate.confidence = candidate.confidence.min(Confidence::Likely);
        }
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

/// Decompresses into one buffer of fixed size that is overwritten when it is dropped, so that no copy is left behind by
/// a buffer that grows.
fn inflate_with(bytes: &[u8], flags: u32) -> Inflated {
    let mut out = Zeroizing::new(vec![0u8; INFLATE_LIMIT + 1]);
    let mut state = Box::new(DecompressorOxide::new());
    let flags = flags | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let (status, _, written) = decompress(&mut state, bytes, &mut out, 0, flags);
    match status {
        TINFLStatus::Done if written <= INFLATE_LIMIT => {
            out.truncate(written);
            Inflated::Bytes(out)
        }
        TINFLStatus::Done | TINFLStatus::HasMoreOutput => Inflated::TooLarge,
        _ if written > INFLATE_LIMIT => Inflated::TooLarge,
        _ => Inflated::Broken,
    }
}

pub fn inflate(bytes: &[u8]) -> Inflated {
    inflate_with(bytes, inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER)
}

pub fn inflate_raw(bytes: &[u8]) -> Inflated {
    inflate_with(bytes, 0)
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
pub fn attach(candidate: &mut Candidate, json: &Json, reveal: bool) {
    let Rendered {
        fields,
        personal,
        cut,
        ..
    } = content::render(json, reveal);
    candidate.fields = fields;
    candidate.personal = personal;
    if cut {
        candidate.fact("more fields than are shown here");
    }
    readable_personal(candidate);
}

/// The same for a value whose text is the content itself, such as plain JSON: the names of its fields are pieces of what
/// was pasted, so they are shown only when it is asked for.
pub fn attach_literal(candidate: &mut Candidate, json: &Json, reveal: bool) {
    attach(candidate, json, reveal);
    if !reveal {
        for (number, field) in candidate.fields.iter_mut().enumerate() {
            field.name = format!("field {}", number + 1);
        }
    }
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
