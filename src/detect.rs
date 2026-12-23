use std::collections::{BTreeMap, BTreeSet};

use crate::parse::{parse_line, Kind};

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub brute: u64,
    pub spray: u64,
    pub after: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            brute: 10,
            spray: 5,
            after: 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    High,
    Medium,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Severity::High => "high",
            Severity::Medium => "medium",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub kind: &'static str,
    pub ip: String,
    pub attempts: u64,
    pub first_seen: String,
    pub last_seen: String,
    pub user: Option<String>,
    pub method: Option<String>,
    pub usernames: Vec<String>,
    pub username_count: usize,
}

#[derive(Debug)]
pub struct Report {
    pub lines: u64,
    pub events: u64,
    pub sources: usize,
    pub failed: u64,
    pub accepted: u64,
    pub findings: Vec<Finding>,
}

#[derive(Default)]
struct Source {
    failed: u64,
    invalid: u64,
    users: BTreeSet<String>,
    first_seen: String,
    last_seen: String,
}

impl Source {
    // "Invalid user" is followed by "Failed password" for the same try when
    // passwords are on, so it only counts when there is nothing else.
    fn attempts(&self) -> u64 {
        if self.failed > 0 {
            self.failed
        } else {
            self.invalid
        }
    }
}

struct Login {
    ip: String,
    user: String,
    method: String,
    time: String,
    attempts_before: u64,
}

#[derive(Default)]
pub struct Analyzer {
    lines: u64,
    events: u64,
    failed: u64,
    accepted: u64,
    sources: BTreeMap<String, Source>,
    logins: Vec<Login>,
}

impl Analyzer {
    pub fn push_line(&mut self, line: &str) {
        self.lines += 1;
        let Some(event) = parse_line(line) else {
            return;
        };
        self.events += 1;
        let source = self.sources.entry(event.ip.clone()).or_default();
        if source.first_seen.is_empty() {
            source.first_seen = event.time.clone();
        }
        source.last_seen = event.time.clone();
        match event.kind {
            Kind::Failed => {
                self.failed += event.count;
                source.failed += event.count;
                source.users.insert(event.user);
            }
            Kind::Invalid => {
                source.invalid += event.count;
                source.users.insert(event.user);
            }
            Kind::Accepted { method } => {
                self.accepted += event.count;
                self.logins.push(Login {
                    ip: event.ip,
                    user: event.user,
                    method,
                    time: event.time,
                    attempts_before: source.attempts(),
                });
            }
        }
    }

    pub fn finish(self, limits: Limits) -> Report {
        let mut findings = Vec::new();

        for login in &self.logins {
            let source = &self.sources[&login.ip];
            let after_failures = login.attempts_before >= limits.after;
            let root_password = login.user == "root" && login.method == "password";
            if !after_failures && !root_password {
                continue;
            }
            findings.push(Finding {
                severity: if after_failures {
                    Severity::High
                } else {
                    Severity::Medium
                },
                kind: if after_failures {
                    "login_after_failures"
                } else {
                    "root_password_login"
                },
                ip: login.ip.clone(),
                attempts: login.attempts_before,
                first_seen: source.first_seen.clone(),
                last_seen: login.time.clone(),
                user: Some(login.user.clone()),
                method: Some(login.method.clone()),
                usernames: Vec::new(),
                username_count: 0,
            });
        }

        for (ip, source) in &self.sources {
            let attempts = source.attempts();
            if attempts < limits.brute {
                continue;
            }
            let spraying = source.users.len() as u64 >= limits.spray;
            findings.push(Finding {
                severity: Severity::Medium,
                kind: if spraying {
                    "password_spraying"
                } else {
                    "brute_force"
                },
                ip: ip.clone(),
                attempts,
                first_seen: source.first_seen.clone(),
                last_seen: source.last_seen.clone(),
                user: None,
                method: None,
                usernames: source.users.iter().take(3).cloned().collect(),
                username_count: source.users.len(),
            });
        }

        findings.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then(b.attempts.cmp(&a.attempts))
                .then(a.ip.cmp(&b.ip))
        });

        Report {
            lines: self.lines,
            events: self.events,
            sources: self.sources.len(),
            failed: self.failed,
            accepted: self.accepted,
            findings,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(user: &str, ip: &str) -> String {
        format!("Dec 23 09:00:00 box sshd[1]: Failed password for {user} from {ip} port 4000 ssh2")
    }

    fn accepted(method: &str, user: &str, ip: &str) -> String {
        format!(
            "Dec 23 09:30:00 box sshd[1]: Accepted {method} for {user} from {ip} port 4000 ssh2"
        )
    }

    fn run(lines: &[String]) -> Report {
        let mut analyzer = Analyzer::default();
        for line in lines {
            analyzer.push_line(line);
        }
        analyzer.finish(Limits::default())
    }

    #[test]
    fn many_failures_for_one_account_is_brute_force() {
        let lines: Vec<String> = (0..12).map(|_| failed("root", "203.0.113.7")).collect();
        let report = run(&lines);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].kind, "brute_force");
        assert_eq!(report.findings[0].attempts, 12);
    }

    #[test]
    fn many_accounts_from_one_address_is_spraying() {
        let lines: Vec<String> = (0..12)
            .map(|n| failed(&format!("user{n}"), "203.0.113.7"))
            .collect();
        let report = run(&lines);
        assert_eq!(report.findings[0].kind, "password_spraying");
        assert_eq!(report.findings[0].username_count, 12);
        assert_eq!(report.findings[0].usernames.len(), 3);
    }

    #[test]
    fn login_after_failures_is_high_and_listed_first() {
        let mut lines: Vec<String> = (0..20).map(|_| failed("deploy", "203.0.113.7")).collect();
        lines.push(accepted("password", "deploy", "203.0.113.7"));
        let report = run(&lines);
        assert_eq!(report.findings[0].severity, Severity::High);
        assert_eq!(report.findings[0].kind, "login_after_failures");
        assert_eq!(report.findings[0].attempts, 20);
        assert_eq!(report.findings[1].kind, "brute_force");
    }

    #[test]
    fn failures_after_the_login_do_not_count_against_it() {
        let mut lines = vec![accepted("publickey", "deploy", "203.0.113.7")];
        lines.extend((0..6).map(|_| failed("deploy", "203.0.113.7")));
        let report = run(&lines);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn a_couple_of_typos_before_a_login_is_quiet() {
        let lines = vec![
            failed("ato", "198.51.100.4"),
            failed("ato", "198.51.100.4"),
            accepted("password", "ato", "198.51.100.4"),
        ];
        assert!(run(&lines).findings.is_empty());
    }

    #[test]
    fn root_logging_in_with_a_password_is_flagged() {
        let report = run(&[accepted("password", "root", "198.51.100.4")]);
        assert_eq!(report.findings[0].kind, "root_password_login");
        assert_eq!(report.findings[0].severity, Severity::Medium);
        assert!(run(&[accepted("publickey", "root", "198.51.100.4")])
            .findings
            .is_empty());
    }

    #[test]
    fn invalid_user_lines_count_when_passwords_are_off() {
        let lines: Vec<String> = (0..15)
            .map(|n| {
                format!("Dec 23 09:00:00 box sshd[1]: Invalid user u{n} from 203.0.113.7 port 4000")
            })
            .collect();
        let report = run(&lines);
        assert_eq!(report.findings[0].kind, "password_spraying");
        assert_eq!(report.findings[0].attempts, 15);
    }

    #[test]
    fn invalid_user_lines_do_not_double_count() {
        let mut lines = Vec::new();
        for _ in 0..6 {
            lines.push(
                "Dec 23 09:00:00 box sshd[1]: Invalid user admin from 203.0.113.7 port 4000"
                    .to_string(),
            );
            lines.push(failed("invalid user admin", "203.0.113.7"));
        }
        let report = run(&lines);
        assert!(report.findings.is_empty());
        assert_eq!(report.failed, 6);
    }
}
