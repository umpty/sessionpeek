//! Turns decoded data into the lines that are shown: personal data and anything that looks like a credential is cut down or hidden.

use crate::json::Json;
use crate::model::Field;
use crate::text;

const MAX_FIELDS: usize = 24;
const MAX_DEPTH: usize = 3;
const MAX_ITEMS: usize = 6;

const CREDENTIAL_WORDS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "key",
    "hash",
    "salt",
    "csrf",
    "xsrf",
    "sid",
    "session",
    "signature",
    "api",
    "auth",
    "jwt",
    "otp",
    "pin",
    "code",
    "private",
    "credential",
    "cvv",
    "card",
    "nonce",
    "cookie",
];
const PERSONAL_WORDS: &[(&str, &str)] = &[
    ("email", "email"),
    ("mail", "email"),
    ("phone", "phone"),
    ("mobile", "phone"),
    ("name", "name"),
    ("address", "address"),
    ("street", "address"),
    ("city", "address"),
    ("postal", "address"),
    ("zip", "address"),
    ("birth", "birth date"),
    ("dob", "birth date"),
    ("ssn", "id number"),
    ("iban", "bank account"),
    ("ip", "ip address"),
];

#[derive(Default)]
pub struct Rendered {
    pub fields: Vec<Field>,
    pub personal: Vec<&'static str>,
    pub cut: bool,
}

impl Rendered {
    fn add_personal(&mut self, kind: &'static str) {
        if !self.personal.contains(&kind) {
            self.personal.push(kind);
        }
    }
}

pub fn render(json: &Json) -> Rendered {
    let mut rendered = Rendered::default();
    match json {
        Json::Object(members) => {
            for (key, value) in members {
                walk(&mut rendered, key.as_str(), value, 1);
            }
        }
        other => walk(&mut rendered, "value", other, 1),
    }
    rendered
}

fn walk(rendered: &mut Rendered, path: &str, value: &Json, depth: usize) {
    if rendered.fields.len() >= MAX_FIELDS {
        rendered.cut = true;
        return;
    }
    let name = text::name(path);
    match value {
        Json::Object(members) if depth < MAX_DEPTH => {
            for (key, inner) in members {
                walk(
                    rendered,
                    &format!("{path}.{}", text::name(key.as_str())),
                    inner,
                    depth + 1,
                );
            }
        }
        Json::Object(members) => rendered.fields.push(Field {
            name,
            shown: format!("object of {} entries", members.len()),
        }),
        Json::Array(items) => {
            let simple = items
                .iter()
                .take(MAX_ITEMS)
                .all(|item| !matches!(item, Json::Object(_) | Json::Array(_)));
            if simple && depth <= MAX_DEPTH {
                let last = path.rsplit('.').next().unwrap_or(path);
                let shown: Vec<String> = items
                    .iter()
                    .take(MAX_ITEMS)
                    .map(|item| scalar(rendered, last, item))
                    .collect();
                let more = if items.len() > MAX_ITEMS {
                    format!(", and {} more", items.len() - MAX_ITEMS)
                } else {
                    String::new()
                };
                rendered.fields.push(Field {
                    name,
                    shown: format!("[{}{more}]", shown.join(", ")),
                });
            } else {
                rendered.fields.push(Field {
                    name,
                    shown: format!("list of {} items", items.len()),
                });
            }
        }
        scalar_value => {
            let last = path.rsplit('.').next().unwrap_or(path);
            let shown = scalar(rendered, last, scalar_value);
            rendered.fields.push(Field { name, shown });
        }
    }
}

fn scalar(rendered: &mut Rendered, key: &str, value: &Json) -> String {
    match value {
        Json::Null => "null".to_owned(),
        Json::Bool(flag) => flag.to_string(),
        Json::Number { value, integer } => number(*value, *integer),
        Json::Text(text) => string(rendered, key, text.as_str()),
        Json::Array(_) | Json::Object(_) => "nested".to_owned(),
    }
}

fn number(value: f64, integer: bool) -> String {
    if integer && value.abs() < 1e15 {
        format!("{value:.0}")
    } else {
        format!("{value}")
    }
}

pub fn string(rendered: &mut Rendered, key: &str, value: &str) -> String {
    let lower = key.to_ascii_lowercase();
    let length = value.chars().count();
    if let Some(masked) = email(value) {
        rendered.add_personal("email");
        return masked;
    }
    if CREDENTIAL_WORDS.iter().any(|word| lower.contains(word)) || looks_like_token(value) {
        return format!("hidden ({length} characters)");
    }
    if let Some((_, kind)) = PERSONAL_WORDS
        .iter()
        .find(|(word, _)| word_in(&lower, word))
    {
        rendered.add_personal(kind);
        return initial(value, length);
    }
    if is_ip(value) {
        rendered.add_personal("ip address");
        return initial(value, length);
    }
    if is_phone(value) {
        rendered.add_personal("phone");
        return initial(value, length);
    }
    if length > 64 {
        return format!(
            "{} ({length} characters)",
            text::clean(&value.chars().take(16).collect::<String>(), 16)
        );
    }
    text::clean(value, 64)
}

/// A text that is signed but not hidden, such as the value of a signed cookie: one letter and the length.
pub fn masked_text(value: &str) -> String {
    email(value).unwrap_or_else(|| initial(value, value.chars().count()))
}

fn word_in(key: &str, word: &str) -> bool {
    key.split(|character: char| !character.is_ascii_alphanumeric())
        .any(|part| {
            part == word
                || (word.len() > 3 && part.contains(word))
                || (word == "name" && part.ends_with("name"))
        })
}

fn initial(value: &str, length: usize) -> String {
    let first: String = value.chars().take(1).collect();
    format!("{}*** ({length} characters)", text::clean(&first, 1))
}

fn email(value: &str) -> Option<String> {
    let (local, domain) = value.split_once('@')?;
    if local.is_empty()
        || value.matches('@').count() != 1
        || !domain.contains('.')
        || domain.ends_with('.')
        || value.contains(' ')
    {
        return None;
    }
    let first: String = local.chars().take(1).collect();
    Some(format!(
        "{}***@{}",
        text::clean(&first, 1),
        text::clean(domain, 40)
    ))
}

fn is_ip(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty() && part.len() <= 3 && part.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn is_phone(value: &str) -> bool {
    let digits = value.trim_start_matches('+');
    value.starts_with('+')
        && (8..=15).contains(&digits.len())
        && digits.bytes().all(|byte| byte.is_ascii_digit())
}

/// A long run of letters and digits without spaces looks like a key, a token or an identifier.
pub fn looks_like_token(value: &str) -> bool {
    let length = value.chars().count();
    if length < 16 || value.contains(' ') {
        return false;
    }
    let has_digit = value.bytes().any(|byte| byte.is_ascii_digit());
    let has_letter = value.bytes().any(|byte| byte.is_ascii_alphabetic());
    let all_token_characters = value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-_+/=.".contains(&byte));
    all_token_characters && ((has_digit && has_letter) || length >= 32) && !value.contains("://")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn shown(source: &str) -> (Vec<(String, String)>, Vec<&'static str>) {
        let rendered = render(&parse(source).unwrap());
        (
            rendered
                .fields
                .into_iter()
                .map(|field| (field.name, field.shown))
                .collect(),
            rendered.personal,
        )
    }

    #[test]
    fn masks_emails_and_names_and_hides_credentials() {
        let (fields, personal) = shown(
            r#"{"user_id":4711,"email":"alice@example.com","role":"admin","first_name":"Alice","password":"hunter2","sid":"abc123abc123abc123abc123","ip":"10.1.2.3"}"#,
        );
        assert_eq!(fields[0], ("user_id".into(), "4711".into()));
        assert_eq!(fields[1], ("email".into(), "a***@example.com".into()));
        assert_eq!(fields[2], ("role".into(), "admin".into()));
        assert_eq!(
            fields[3],
            ("first_name".into(), "A*** (5 characters)".into())
        );
        assert_eq!(
            fields[4],
            ("password".into(), "hidden (7 characters)".into())
        );
        assert_eq!(fields[5], ("sid".into(), "hidden (24 characters)".into()));
        assert_eq!(fields[6], ("ip".into(), "1*** (8 characters)".into()));
        assert_eq!(personal, vec!["email", "name", "ip address"]);
    }

    #[test]
    fn hides_token_shaped_values_under_harmless_names() {
        let (fields, _) = shown(
            r#"{"note":"kF3x9Qm2LpA8vR7tYw1Z","title":"hello there","url":"https://issuer.example"}"#,
        );
        assert_eq!(fields[0].1, "hidden (20 characters)");
        assert_eq!(fields[1].1, "hello there");
        assert_eq!(fields[2].1, "https://issuer.example");
    }

    #[test]
    fn shortens_nested_and_long_data() {
        let (fields, _) = shown(
            r#"{"a":{"b":{"c":{"d":1}}},"list":[1,2,3,4,5,6,7,8],"text":"0123456789012345678901234567890123456789012345678901234567890123456789 end"}"#,
        );
        assert_eq!(fields[0], ("a.b.c".into(), "object of 1 entries".into()));
        assert_eq!(fields[1].1, "[1, 2, 3, 4, 5, 6, and 2 more]");
        assert!(fields[2].1.ends_with("(74 characters)"));
    }

    #[test]
    fn writes_control_characters_out() {
        let (fields, _) = shown(r#"{"role":"adm\u001b[31min\u202e"}"#);
        assert_eq!(fields[0].1, "adm\\u{1b}[31min\\u{202e}");
    }
}
