use std::fmt::Write;

use crate::detect::{Finding, Report};

pub fn text(report: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} lines, {} ssh events, {} source addresses, {} failed, {} accepted",
        report.lines, report.events, report.sources, report.failed, report.accepted
    );
    if report.findings.is_empty() {
        out.push_str("\nNothing to report.\n");
        return out;
    }
    for finding in &report.findings {
        let _ = writeln!(
            out,
            "\n{:<7} {}",
            finding.severity.name().to_uppercase(),
            title(finding.kind)
        );
        let _ = writeln!(out, "        {}", describe(finding));
    }
    out
}

fn title(kind: &str) -> &'static str {
    match kind {
        "login_after_failures" => "login after failed attempts",
        "root_password_login" => "root logged in with a password",
        "password_spraying" => "password spraying",
        _ => "brute force",
    }
}

fn describe(finding: &Finding) -> String {
    let ip = &finding.ip;
    match (&finding.user, &finding.method) {
        (Some(user), Some(method)) if finding.kind == "login_after_failures" => format!(
            "{ip} logged in as {} ({}) at {} after {} failed attempts",
            printable(user),
            printable(method),
            finding.last_seen,
            finding.attempts
        ),
        (Some(user), Some(_)) => format!(
            "{ip} logged in as {} at {}",
            printable(user),
            finding.last_seen
        ),
        _ => {
            let mut names: Vec<String> = finding.usernames.iter().map(|n| printable(n)).collect();
            if finding.username_count > names.len() {
                names.push(format!("+{}", finding.username_count - names.len()));
            }
            format!(
                "{ip}  {} attempts on {} {} ({})  {} to {}",
                finding.attempts,
                finding.username_count,
                if finding.username_count == 1 {
                    "username"
                } else {
                    "usernames"
                },
                names.join(", "),
                finding.first_seen,
                finding.last_seen
            )
        }
    }
}

// Usernames come from the attacker. Keep escape sequences out of the terminal.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

pub fn json(report: &Report) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"lines\":{},\"events\":{},\"sources\":{},\"failed\":{},\"accepted\":{},\"findings\":[",
        report.lines, report.events, report.sources, report.failed, report.accepted
    );
    for (index, finding) in report.findings.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"severity\":{},\"kind\":{},\"ip\":{},\"attempts\":{},\"first_seen\":{},\"last_seen\":{}",
            quote(finding.severity.name()),
            quote(finding.kind),
            quote(&finding.ip),
            finding.attempts,
            quote(&finding.first_seen),
            quote(&finding.last_seen)
        );
        if let Some(user) = &finding.user {
            let _ = write!(out, ",\"user\":{}", quote(user));
        }
        if let Some(method) = &finding.method {
            let _ = write!(out, ",\"method\":{}", quote(method));
        }
        if finding.user.is_none() {
            let names: Vec<String> = finding.usernames.iter().map(|n| quote(n)).collect();
            let _ = write!(
                out,
                ",\"username_count\":{},\"usernames\":[{}]",
                finding.username_count,
                names.join(",")
            );
        }
        out.push('}');
    }
    out.push_str("]}\n");
    out
}

fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_strings_are_escaped() {
        assert_eq!(quote("a\"b\\c\n\u{1b}"), "\"a\\\"b\\\\c\\n\\u001b\"");
    }

    #[test]
    fn control_characters_never_reach_the_terminal() {
        assert_eq!(printable("ro\u{1b}[31mot"), "ro?[31mot");
    }
}
