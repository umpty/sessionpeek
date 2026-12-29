//! Writes what was found as text for people or as JSON for programs. Every line passes through one cleaner on its way out.

use std::fmt::Write as _;

use crate::analyze::{ItemReport, ValueStatus};
use crate::input::Source;
use crate::model::{Candidate, Confidence, Finding, Severity};
use crate::text;

pub const SCHEMA: u32 = 1;
const WIDE: usize = 96;

fn headline(candidate: &Candidate) -> String {
    match candidate.confidence {
        Confidence::Certain => candidate.title.clone(),
        Confidence::Likely => format!("Looks like {}", candidate.title),
        Confidence::Guess => format!("{} (a guess)", candidate.title),
    }
}

fn source_name(source: Source) -> &'static str {
    match source {
        Source::SetCookie => "set-cookie",
        Source::Cookie => "cookie",
        Source::Authorization => "authorization",
        Source::Bare => "value",
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

pub fn text(reports: &[ItemReport], ignored_lines: usize) -> String {
    let mut out = String::new();
    for (index, report) in reports.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        item_text(&mut out, report, reports.len() > 1, index + 1);
    }
    if ignored_lines > 0 {
        let _ = writeln!(
            out,
            "\n{ignored_lines} other lines in the input are not cookies or tokens and were not looked at"
        );
    }
    clean_lines(&out)
}

fn clean_lines(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        out.push_str(&text::clean(line, usize::MAX));
        out.push('\n');
    }
    out
}

fn item_text(out: &mut String, report: &ItemReport, several: bool, number: usize) {
    if several || report.name.is_some() {
        let label = report.name.as_deref().map_or_else(
            || format!("value {number}"),
            |name| format!("cookie {}", text::name(name)),
        );
        let place = match report.source {
            Source::SetCookie => " (Set-Cookie)",
            Source::Cookie => " (Cookie header)",
            Source::Authorization => " (Authorization)",
            Source::Bare => "",
        };
        let _ = writeln!(out, "{label}{place}");
    }
    if let Some(scheme) = &report.scheme {
        let _ = writeln!(out, "Authorization scheme {}", text::name(scheme));
    }
    let relevant: Vec<&Candidate> = report
        .candidates
        .iter()
        .filter(|candidate| ItemReport::counted(candidate))
        .collect();
    let others: Vec<&Candidate> = report
        .candidates
        .iter()
        .filter(|candidate| !ItemReport::counted(candidate))
        .collect();
    let lead = if relevant.len() > 1 { "  " } else { "" };
    if relevant.len() > 1 {
        let _ = writeln!(out, "More than one format fits:");
    }
    for candidate in &relevant {
        candidate_text(out, candidate, lead);
    }
    if !others.is_empty() {
        let _ = writeln!(out, "Also possible, as a weaker guess:");
        for candidate in &others {
            candidate_text(out, candidate, "  ");
        }
    }
    for said in &report.taken_off {
        let _ = writeln!(out, "  {said}");
    }
    if report.url_decoded > 0 {
        let times = if report.url_decoded == 1 {
            "once"
        } else {
            "twice"
        };
        let _ = writeln!(
            out,
            "  the value was URL-encoded {times} and has been decoded"
        );
    }
    if let Some(judgement) = &report.cookie {
        let _ = writeln!(out, "Set-Cookie: {}", judgement.status);
        for fact in &judgement.facts {
            let _ = writeln!(out, "  {fact}");
        }
    }
    if let Some(known) = &report.known_secrets {
        match &known.hit {
            Some(hit) => {
                let _ = writeln!(
                    out,
                    "Known secrets: found {} ({} characters) among {} tried",
                    hit.shown, hit.length, known.tried
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "Known secrets: none of the {} tried with {}. The secret can still be in the list when the application uses a salt of its own",
                    known.tried,
                    crate::secrets::TRIED
                );
            }
        }
    }
    findings_text(out, report);
    if !report.not_known.is_empty() {
        let _ = writeln!(out, "Not known:");
        for entry in &report.not_known {
            let _ = writeln!(out, "  {entry}");
        }
    }
}

fn candidate_text(out: &mut String, candidate: &Candidate, lead: &str) {
    let summary = if candidate.summary.is_empty() {
        String::new()
    } else {
        format!(", {}", candidate.summary)
    };
    let _ = writeln!(out, "{lead}{}{summary}", headline(candidate));
    if !candidate.fields.is_empty() {
        let joined = candidate
            .fields
            .iter()
            .map(|field| format!("{} {}", field.name, field.shown))
            .collect::<Vec<_>>()
            .join(", ");
        if joined.len() <= WIDE {
            let _ = writeln!(out, "{lead}  {joined}");
        } else {
            for field in &candidate.fields {
                let _ = writeln!(out, "{lead}  {} {}", field.name, field.shown);
            }
        }
    }
    for fact in &candidate.facts {
        let _ = writeln!(out, "{lead}  {fact}");
    }
    if !ItemReport::counted(candidate) {
        for finding in &candidate.findings {
            let _ = writeln!(
                out,
                "{lead}  if it is this: {} {}: {}",
                finding.severity.word(),
                finding.id,
                finding.text
            );
        }
    }
}

fn findings_text(out: &mut String, report: &ItemReport) {
    let findings = report.findings();
    let weak = findings
        .iter()
        .filter(|finding| finding.severity == Severity::Weak)
        .count();
    let notes = findings.len() - weak;
    if let Some(line) = report.line {
        let said = if !line.judged {
            "not judged: it deletes the cookie, has no value, or the name does not say that this is a session cookie".to_owned()
        } else if line.weak == 0 {
            "in order".to_owned()
        } else {
            plural(line.weak, "weak point", "weak points")
        };
        let _ = writeln!(out, "cookie line: {said}");
    } else {
        let _ = writeln!(out, "cookie line: not given");
    }
    let value = match report.value {
        ValueStatus::Judged => "judged",
        ValueStatus::IdOnly => "looks like only an id: nothing readable was recognised in it",
        ValueStatus::NotJudged => "not judged",
    };
    let _ = writeln!(out, "value: {value}");
    let counted = if report.judged {
        plural(weak, "weak point", "weak points")
    } else if weak == 0 {
        "not judged: a part was not judged, so nothing here says that the cookie is fine".to_owned()
    } else {
        format!(
            "{} (a part was not judged)",
            plural(weak, "weak point", "weak points")
        )
    };
    let _ = writeln!(out, "{counted}, {}", plural(notes, "note", "notes"));
    for severity in [Severity::Weak, Severity::Note] {
        for finding in findings
            .iter()
            .filter(|finding| finding.severity == severity)
        {
            let _ = writeln!(
                out,
                "  {} {}: {}",
                finding.severity.word(),
                finding.id,
                finding.text
            );
        }
    }
}

pub fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(character),
            other => {
                let mut units = [0u16; 2];
                for unit in other.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
    out
}

fn list<T>(items: &[T], each: impl Fn(&T) -> String) -> String {
    format!("[{}]", items.iter().map(each).collect::<Vec<_>>().join(","))
}

fn optional(value: Option<i64>) -> String {
    value.map_or_else(|| "null".to_owned(), |number| number.to_string())
}

fn finding_json(finding: &Finding) -> String {
    format!(
        "{{\"id\":{},\"severity\":{},\"text\":{}}}",
        quote(finding.id),
        quote(finding.severity.word()),
        quote(&finding.text)
    )
}

fn candidate_json(candidate: &Candidate) -> String {
    format!(
        "{{\"format\":{},\"title\":{},\"confidence\":{},\"protection\":{},\"summary\":{},\"fields\":{},\"personal\":{},\"facts\":{},\"issued\":{},\"expires\":{},\"findings\":{}}}",
        quote(candidate.format),
        quote(&candidate.title),
        quote(candidate.confidence.word()),
        quote(candidate.protection.word()),
        quote(&candidate.summary),
        list(&candidate.fields, |field| format!(
            "{{\"name\":{},\"value\":{}}}",
            quote(&field.name),
            quote(&field.shown)
        )),
        list(&candidate.personal, |kind| quote(kind)),
        list(&candidate.facts, |fact| quote(fact)),
        optional(candidate.issued),
        optional(candidate.expires),
        list(&candidate.findings, finding_json),
    )
}

pub fn json_line(report: &ItemReport) -> String {
    let findings = report.findings();
    let weak = findings
        .iter()
        .filter(|finding| finding.severity == Severity::Weak)
        .count();
    let cookie = report.cookie.as_ref().map_or_else(
        || "null".to_owned(),
        |judgement| {
            format!(
                "{{\"status\":{},\"facts\":{}}}",
                quote(&judgement.status),
                list(&judgement.facts, |fact| quote(fact))
            )
        },
    );
    let known = report.known_secrets.as_ref().map_or_else(
        || "null".to_owned(),
        |known| match &known.hit {
            Some(hit) => format!(
                "{{\"tried\":{},\"found\":true,\"shown\":{},\"length\":{}}}",
                known.tried,
                quote(&hit.shown),
                hit.length
            ),
            None => format!(
                "{{\"tried\":{},\"found\":false,\"how\":{},\"note\":\"the secret can still be in the list when the application uses a salt of its own\"}}",
                known.tried,
                quote(crate::secrets::TRIED)
            ),
        },
    );
    format!(
        "{{\"schema\":{SCHEMA},\"source\":{},\"name\":{},\"scheme\":{},\"size\":{},\"url_decoded\":{},\"candidates\":{},\"cookie\":{cookie},\"known_secrets\":{known},\"findings\":{},\"weak\":{weak},\"notes\":{},\"not_known\":{},\"judged\":{},\"line\":{},\"value\":{},\"taken_off\":{}}}",
        quote(source_name(report.source)),
        report
            .name
            .as_deref()
            .map_or_else(|| "null".to_owned(), quote),
        report
            .scheme
            .as_deref()
            .map_or_else(|| "null".to_owned(), quote),
        report.size,
        report.url_decoded,
        list(&report.candidates, candidate_json),
        list(&findings, |finding| finding_json(finding)),
        findings.len() - weak,
        list(&report.not_known, |entry| quote(entry)),
        report.judged,
        report.line.map_or_else(
            || "null".to_owned(),
            |line| format!("{{\"judged\":{},\"weak\":{}}}", line.judged, line.weak)
        ),
        quote(report.value.word()),
        list(&report.taken_off, |entry| quote(entry)),
    )
}

pub fn json(reports: &[ItemReport]) -> String {
    let mut out = String::new();
    for report in reports {
        let _ = writeln!(out, "{}", json_line(report));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_cleaner_catches_what_a_reader_missed() {
        let mut candidate = Candidate::new(
            "x",
            "title \u{1b}[31m red \u{202e}",
            Confidence::Certain,
            crate::model::Protection::Plain,
        );
        candidate.fact("fact with a \u{7}bell and a name \u{200b}");
        let report = ItemReport {
            source: Source::Bare,
            name: Some("na\u{1b}me".to_owned()),
            scheme: None,
            size: 1,
            url_decoded: 0,
            candidates: vec![candidate],
            cookie: None,
            known_secrets: None,
            not_known: vec!["not \u{85} known".to_owned()],
            taken_off: Vec::new(),
            judged: true,
            value: ValueStatus::Judged,
            line: None,
        };
        let shown = text(&[report], 0);
        assert!(
            shown
                .chars()
                .all(|character| character == '\n' || (' '..='~').contains(&character)),
            "{shown:?}"
        );
        assert!(shown.contains("title \\u{1b}[31m red \\u{202e}"), "{shown}");
    }

    #[test]
    fn quotes_json_and_writes_everything_outside_ascii_as_escapes() {
        assert_eq!(quote("a\"b\\c\n"), "\"a\\\"b\\\\c\\u000a\"");
        assert_eq!(quote("\u{e9}\u{1f600}"), "\"\\u00e9\\ud83d\\ude00\"");
    }
}
