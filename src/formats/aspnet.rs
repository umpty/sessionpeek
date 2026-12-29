//! ASP.NET Core Data Protection: `CfDJ8` is the base64 of its fixed header.

use super::Subject;
use crate::b64::{self, Alphabet};
use crate::model::{Candidate, Confidence, Protection};

const MAGIC: [u8; 4] = [0x09, 0xf0, 0xc9, 0xf0];

fn guid(bytes: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[3],
        bytes[2],
        bytes[1],
        bytes[0],
        bytes[5],
        bytes[4],
        bytes[7],
        bytes[6],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

pub(super) fn detect(subject: &Subject) -> Option<Candidate> {
    if !subject.value.starts_with("CfDJ8") {
        return None;
    }
    let bytes = b64::decode(subject.value, Alphabet::Either)?;
    if bytes.len() < 40 || bytes[..4] != MAGIC {
        return None;
    }
    let mut candidate = Candidate::new(
        "aspnet",
        "ASP.NET Core Data Protection value",
        Confidence::Certain,
        Protection::Encrypted,
    )
    .summary("encrypted: only the holder of the key ring can read it");
    candidate.fact(format!(
        "key id {}",
        crate::content::label(&guid(&bytes[4..20]), subject.context.reveal)
    ));
    candidate.fact(format!("{} bytes of content", bytes.len() - 20));
    candidate.fact("what is inside (a sign-in ticket, a session id, an anti-forgery token), and when it ends, cannot be seen");
    Some(candidate)
}
