//! The remember-me cookies of Spring Security and Symfony: a readable user name and end time with a hash or a signature.

use zeroize::Zeroizing;

use super::Subject;
use crate::b64::{self, Alphabet};
use crate::content::{self, Rendered};
use crate::model::{Candidate, Confidence, Finding, Protection};
use crate::time;

fn is_digits(text: &str, lengths: std::ops::RangeInclusive<usize>) -> bool {
    lengths.contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn user_fact(candidate: &mut Candidate, user: &str, reveal: bool) {
    let mut rendered = Rendered::default();
    let shown = content::string(&mut rendered, "username", user, reveal);
    candidate.personal = rendered.personal;
    candidate.fact(format!("user name {shown}"));
}

fn expiry_facts(candidate: &mut Candidate, expires: i64, now: i64) {
    candidate.expires = Some(expires);
    if expires < now {
        candidate.fact(format!(
            "it ended {} ({})",
            time::format_utc(expires),
            time::relative(now, expires)
        ));
    } else {
        candidate.fact(format!(
            "valid until {} ({})",
            time::format_utc(expires),
            time::relative(now, expires)
        ));
    }
}

fn token_note(candidate: &mut Candidate) {
    candidate.find(Finding::note(
        "SP-REMEMBER-TOKEN",
        "a stolen cookie works until its end time, and the server cannot take back one cookie: it can only change what the hash covers, such as the password",
    ));
}

pub(super) fn spring(subject: &Subject) -> Option<Candidate> {
    let bytes = b64::decode(subject.value, Alphabet::Standard)?;
    let text = std::str::from_utf8(&bytes).ok()?;
    if text.bytes().any(|byte| !(0x20..0x7f).contains(&byte)) {
        return None;
    }
    let parts: Vec<&str> = text.split(':').collect();
    let (user, expiry, algorithm, digest) = match parts.as_slice() {
        [user, expiry, algorithm, digest] => (*user, *expiry, Some(*algorithm), *digest),
        [user, expiry, digest] => (*user, *expiry, None, *digest),
        _ => return None,
    };
    let length_of = |name: &str| match name {
        "MD5" => Some(32),
        "SHA256" => Some(64),
        "SHA512" => Some(128),
        _ => None,
    };
    let expected = match algorithm {
        Some(name) => length_of(name)?,
        None => 32,
    };
    if user.is_empty()
        || !is_digits(expiry, 13..=14)
        || digest.len() != expected
        || b64::hex_decode(digest).is_none()
    {
        return None;
    }
    let milliseconds: i64 = expiry.parse().ok()?;
    let confidence = if algorithm.is_some() {
        Confidence::Certain
    } else {
        Confidence::Likely
    };
    let mut candidate = Candidate::new(
        "spring-remember-me",
        "Spring Security remember-me cookie",
        confidence,
        Protection::Signed,
    )
    .summary("signed with a hash, NOT encrypted: the user name and the end time are readable");
    user_fact(&mut candidate, user, subject.context.reveal);
    expiry_facts(&mut candidate, milliseconds / 1000, subject.context.now);
    candidate.fact(format!(
        "hash {} over the user name, the end time, the password and a key of the server",
        algorithm.unwrap_or("MD5")
    ));
    if algorithm.is_none_or(|name| name == "MD5") {
        candidate.find(Finding::weak(
            "SP-REMEMBER-MD5",
            "the hash is MD5: it is no longer safe to rely on, and Spring Security uses SHA-256 unless it is told otherwise",
        ));
    }
    token_note(&mut candidate);
    Some(candidate)
}

fn is_tilde_base64(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_~-".contains(&byte))
}

fn symfony_parts(text: &str) -> Option<(Zeroizing<String>, i64)> {
    let parts: Vec<&str> = text.split(':').collect();
    let [class, user, expires, hash] = parts.as_slice() else {
        return None;
    };
    let class_like = class
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"_\\".contains(&byte));
    if !class_like
        || !is_tilde_base64(user)
        || !is_digits(expires, 9..=11)
        || hash.len() < 40
        || !is_tilde_base64(hash)
    {
        return None;
    }
    let standard: Zeroizing<String> = Zeroizing::new(
        user.chars()
            .map(|character| match character {
                '~' => '=',
                '-' => '+',
                '_' => '/',
                other => other,
            })
            .collect(),
    );
    let name = b64::decode(&standard, Alphabet::Standard)?;
    let name = Zeroizing::new(std::str::from_utf8(&name).ok()?.to_owned());
    Some((name, expires.parse().ok()?))
}

pub(super) fn symfony(subject: &Subject) -> Option<Candidate> {
    let value = subject.value;
    let found = if value.contains(':') {
        symfony_parts(value)
    } else {
        let bytes = b64::decode(value, Alphabet::Either)?;
        symfony_parts(std::str::from_utf8(&bytes).ok()?)
    };
    let (user, expires) = found?;
    let mut candidate = Candidate::new(
        "symfony-remember-me",
        "Symfony remember-me cookie",
        Confidence::Certain,
        Protection::Signed,
    )
    .summary("signed with a key of the application, NOT encrypted: the user name and the end time are readable");
    user_fact(&mut candidate, &user, subject.context.reveal);
    expiry_facts(&mut candidate, expires, subject.context.now);
    candidate.fact("the signature covers the user name, the end time and fields of the user such as the password hash");
    token_note(&mut candidate);
    Some(candidate)
}
