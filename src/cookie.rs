//! The line in which a cookie is set, and what is weak in it.

use crate::model::{Context, Finding};
use crate::text;
use crate::time;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSite {
    Strict,
    Lax,
    None,
    Other,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per attribute of the line, as written"
)]
pub struct Attributes {
    pub http_only: bool,
    pub secure: bool,
    pub same_site: Option<SameSite>,
    pub path: Option<String>,
    pub domain: Option<String>,
    pub max_age: Option<i64>,
    pub expires: Option<i64>,
    pub expires_unreadable: bool,
    pub partitioned: bool,
}

impl Attributes {
    pub fn deletes(&self, now: i64) -> bool {
        self.max_age.map_or_else(
            || self.expires.is_some_and(|moment| moment <= now),
            |seconds| seconds <= 0,
        )
    }
}

pub fn parse_attributes<'a>(parts: impl Iterator<Item = &'a str>) -> Attributes {
    let mut attributes = Attributes::default();
    for part in parts {
        let (name, value) = part
            .split_once('=')
            .map_or((part, ""), |(name, value)| (name, value));
        let value = value.trim();
        match text::lower(name.trim()).as_str() {
            "httponly" => attributes.http_only = true,
            "secure" => attributes.secure = true,
            "partitioned" => attributes.partitioned = true,
            "samesite" => {
                attributes.same_site = Some(match text::lower(value).as_str() {
                    "strict" => SameSite::Strict,
                    "lax" => SameSite::Lax,
                    "none" => SameSite::None,
                    _ => SameSite::Other,
                });
            }
            "path" => attributes.path = Some(value.to_owned()),
            "domain" => attributes.domain = (!value.is_empty()).then(|| value.to_owned()),
            "max-age" => attributes.max_age = value.parse().ok(),
            "expires" => match time::parse_http_date(value) {
                Some(moment) => attributes.expires = Some(moment),
                None => attributes.expires_unreadable = true,
            },
            _ => {}
        }
    }
    attributes
}

const COMMON_NAMES: &[&str] = &[
    "session",
    "sessionid",
    "session_id",
    "sid",
    "phpsessid",
    "jsessionid",
    "connect.sid",
    "csrftoken",
    "laravel_session",
    "xsrf-token",
    "_session_id",
    "id",
    "token",
    "auth",
    "access_token",
    "refresh_token",
    "jwt",
    "remember_token",
    "asp.net_sessionid",
    "sessionkey",
];

/// A name that is safe to print when the line has no header or attribute to show that it is a name: it could be a piece of a value.
pub fn is_common_name(name: &str) -> bool {
    let lower = text::lower(name);
    COMMON_NAMES.contains(&lower.as_str())
        || lower.starts_with("__host-")
        || lower.starts_with("__secure-")
        || lower.starts_with(".aspnetcore.")
}

pub struct Judgement {
    pub status: String,
    pub facts: Vec<String>,
    pub findings: Vec<Finding>,
}

const BROWSER_LIMIT: usize = 4096;
const LONG_LIFETIME: i64 = 30 * 86_400;

fn lifetime(
    attributes: &Attributes,
    context: Context,
    facts: &mut Vec<String>,
    findings: &mut Vec<Finding>,
) {
    let lifetime = attributes
        .max_age
        .map(|seconds| (seconds, "Max-Age"))
        .or_else(|| {
            attributes
                .expires
                .map(|moment| (moment.saturating_sub(context.now), "Expires"))
        });
    match lifetime {
        Some((seconds, _)) if seconds <= 0 => {
            facts.push("this line deletes the cookie, so its flags are not judged".to_owned());
        }
        Some((seconds, source)) => {
            facts.push(format!("the browser keeps it for {} ({source})", time::format_duration(seconds)));
            if seconds > LONG_LIFETIME {
                findings.push(Finding::note(
                    "SP-COOKIE-LIFETIME",
                    format!("the browser keeps this cookie for {}: a stolen cookie works as long", time::format_duration(seconds)),
                ));
            }
        }
        None if attributes.expires_unreadable => facts.push("Expires is there but its date could not be read".to_owned()),
        None => facts.push("no Expires or Max-Age: the browser drops it when it closes, most browsers may restore it".to_owned()),
    }
    if let Some(path) = &attributes.path {
        facts.push(format!("Path={}", text::clean(path, 60)));
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one list of checks, each a few lines"
)]
pub fn judge(name: &str, size: usize, attributes: &Attributes, context: Context) -> Judgement {
    let lower = text::lower(name);
    let prefix = if lower.starts_with("__host-") {
        Some("__Host-")
    } else if lower.starts_with("__secure-") {
        Some("__Secure-")
    } else {
        None
    };
    let scripts_read_it = lower.contains("csrf") || lower.contains("xsrf");
    let mut findings = Vec::new();
    let mut facts = Vec::new();

    if !attributes.secure {
        findings.push(Finding::weak(
            "SP-COOKIE-SECURE",
            "Secure is missing: the browser also sends this cookie over plain HTTP, where anybody on the network can read it",
        ));
    }
    if !attributes.http_only {
        if scripts_read_it {
            findings.push(Finding::note(
                "SP-COOKIE-HTTPONLY-CSRF",
                "HttpOnly is missing: the name says that scripts are meant to read this cookie",
            ));
        } else {
            findings.push(Finding::weak(
                "SP-COOKIE-HTTPONLY",
                "HttpOnly is missing: any script on the page, also an injected one, can read this cookie",
            ));
        }
    }
    match attributes.same_site {
        None => findings.push(Finding::note(
            "SP-COOKIE-SAMESITE",
            "SameSite is missing: Chromium treats that as Lax, other browsers do not have to",
        )),
        Some(SameSite::None) if !attributes.secure => findings.push(Finding::weak(
            "SP-COOKIE-SAMESITE-NONE-INSECURE",
            "SameSite=None without Secure: browsers refuse the cookie",
        )),
        Some(SameSite::None) => findings.push(Finding::note(
            "SP-COOKIE-SAMESITE-NONE",
            "SameSite=None: the cookie is sent on requests from other sites",
        )),
        Some(SameSite::Other) => findings.push(Finding::note(
            "SP-COOKIE-SAMESITE-VALUE",
            "SameSite has a value that is not Strict, Lax or None",
        )),
        Some(SameSite::Strict | SameSite::Lax) => {}
    }
    match prefix {
        Some("__Host-") => {
            let mut broken = Vec::new();
            if !attributes.secure {
                broken.push("Secure is missing");
            }
            if attributes.path.as_deref() != Some("/") {
                broken.push("Path is not /");
            }
            if attributes.domain.is_some() {
                broken.push("Domain is set");
            }
            if !broken.is_empty() {
                findings.push(Finding::weak(
                    "SP-COOKIE-PREFIX-BROKEN",
                    format!("the name starts with __Host- but {}: browsers refuse the cookie", broken.join(" and ")),
                ));
            }
        }
        Some(_) => {
            if !attributes.secure {
                findings.push(Finding::weak(
                    "SP-COOKIE-PREFIX-BROKEN",
                    "the name starts with __Secure- but Secure is missing: browsers refuse the cookie",
                ));
            }
        }
        None => findings.push(Finding::note(
            "SP-COOKIE-PREFIX",
            "the name has no __Host- prefix: another site of the same domain can set a cookie with this name",
        )),
    }
    if let Some(domain) = &attributes.domain {
        findings.push(Finding::note(
            "SP-COOKIE-DOMAIN",
            format!(
                "Domain={} makes every subdomain receive this cookie",
                text::clean(domain, 60)
            ),
        ));
    }
    if size > BROWSER_LIMIT {
        findings.push(Finding::weak(
            "SP-COOKIE-SIZE",
            format!("name and value are {size} bytes: browsers drop cookies above {BROWSER_LIMIT}"),
        ));
    }
    lifetime(attributes, context, &mut facts, &mut findings);

    let same_site = match attributes.same_site {
        None => "SameSite missing".to_owned(),
        Some(SameSite::Strict) => "SameSite=Strict".to_owned(),
        Some(SameSite::Lax) => "SameSite=Lax".to_owned(),
        Some(SameSite::None) => "SameSite=None".to_owned(),
        Some(SameSite::Other) => "SameSite has an unknown value".to_owned(),
    };
    let status = format!(
        "HttpOnly {}, Secure {}, {same_site}, {}",
        if attributes.http_only {
            "present"
        } else {
            "missing"
        },
        if attributes.secure {
            "present"
        } else {
            "missing"
        },
        prefix.map_or("name without __Host-".to_owned(), |prefix| format!(
            "name with {prefix}"
        )),
    );
    if attributes.deletes(context.now) {
        findings.clear();
    }
    Judgement {
        status,
        facts,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn judged(line: &str, name: &str) -> Judgement {
        let attributes = parse_attributes(line.split(';').map(str::trim));
        judge(
            name,
            100,
            &attributes,
            Context {
                now: 1_798_474_827,
                reveal: true,
            },
        )
    }

    fn ids(judgement: &Judgement) -> Vec<&'static str> {
        judgement
            .findings
            .iter()
            .map(|finding| finding.id)
            .collect()
    }

    #[test]
    fn a_bare_cookie_has_the_usual_faults() {
        let judgement = judged("Path=/", "session");
        assert_eq!(
            ids(&judgement),
            [
                "SP-COOKIE-SECURE",
                "SP-COOKIE-HTTPONLY",
                "SP-COOKIE-SAMESITE",
                "SP-COOKIE-PREFIX"
            ]
        );
        assert_eq!(
            judgement.status,
            "HttpOnly missing, Secure missing, SameSite missing, name without __Host-"
        );
    }

    #[test]
    fn a_hardened_cookie_has_no_weak_point() {
        let judgement = judged("Path=/; Secure; HttpOnly; SameSite=Lax", "__Host-sid");
        assert!(judgement.findings.is_empty(), "{:?}", judgement.findings);
        assert_eq!(
            judgement.status,
            "HttpOnly present, Secure present, SameSite=Lax, name with __Host-"
        );
    }

    #[test]
    fn a_prefix_that_the_browser_refuses_is_weak() {
        let judgement = judged(
            "Secure; HttpOnly; Domain=example.com; Path=/app; SameSite=Lax",
            "__Host-sid",
        );
        assert!(
            judgement
                .findings
                .iter()
                .any(|finding| finding.id == "SP-COOKIE-PREFIX-BROKEN"
                    && finding.text.contains("Path is not / and Domain is set"))
        );
        let judgement = judged("HttpOnly; SameSite=None", "__Secure-sid");
        assert!(ids(&judgement).contains(&"SP-COOKIE-SAMESITE-NONE-INSECURE"));
    }

    #[test]
    fn scripts_may_read_a_csrf_cookie() {
        let judgement = judged("Secure; SameSite=Lax", "XSRF-TOKEN");
        assert!(ids(&judgement).contains(&"SP-COOKIE-HTTPONLY-CSRF"));
        assert!(!ids(&judgement).contains(&"SP-COOKIE-HTTPONLY"));
    }

    #[test]
    fn reads_lifetimes() {
        let judgement = judged(
            "Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=31536000",
            "__Host-a",
        );
        assert_eq!(ids(&judgement), ["SP-COOKIE-LIFETIME"]);
        let judgement = judged(
            "Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
            "__Host-a",
        );
        assert!(judgement.facts[0].contains("deletes the cookie"));
        let judgement = judged(
            "Path=/; Secure; HttpOnly; SameSite=Lax; Expires=Mon, 28 Dec 2026 17:21:20 GMT",
            "__Host-a",
        );
        assert!(judgement.facts[0].contains("Expires"));
        let judgement = judged("Expires=whenever", "__Host-a");
        assert!(
            judgement
                .facts
                .iter()
                .any(|fact| fact.contains("could not be read"))
        );
    }

    #[test]
    fn a_line_that_deletes_the_cookie_is_not_judged() {
        let judgement = judged("Max-Age=0", "sid");
        assert_eq!(judgement.findings.len(), 0);
        assert!(judgement.facts[0].contains("deletes the cookie"));
        let judgement = judged("Expires=Thu, 01 Jan 1970 00:00:00 GMT", "sid");
        assert_eq!(judgement.findings.len(), 0);
    }

    #[test]
    fn a_cookie_above_the_browser_limit_is_weak() {
        let attributes =
            parse_attributes(["Path=/", "Secure", "HttpOnly", "SameSite=Lax"].into_iter());
        let judgement = judge(
            "__Host-a",
            4097,
            &attributes,
            Context {
                now: 0,
                reveal: true,
            },
        );
        assert_eq!(ids(&judgement), ["SP-COOKIE-SIZE"]);
    }
}
