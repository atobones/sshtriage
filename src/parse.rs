#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Failed,
    Invalid,
    Accepted { method: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub time: String,
    pub kind: Kind,
    pub user: String,
    pub ip: String,
    pub count: u64,
}

pub fn parse_line(line: &str) -> Option<Event> {
    let line = line.trim_end_matches(['\r', '\n']);
    let tag = line.find("sshd")?;
    let message = &line[tag..];
    let message = &message[message.find(": ")? + 2..];
    let (message, count) = unwrap_repeated(message);
    let (kind, user, ip) = parse_message(message)?;
    Some(Event {
        time: timestamp(&line[..tag]),
        kind,
        user: user.to_string(),
        ip: ip.to_string(),
        count,
    })
}

fn timestamp(prefix: &str) -> String {
    let mut tokens = prefix.split_whitespace();
    let first = tokens.next().unwrap_or("");
    if first.contains('T') {
        return first.to_string();
    }
    let parts: Vec<&str> = std::iter::once(first).chain(tokens).take(3).collect();
    parts.join(" ")
}

fn unwrap_repeated(message: &str) -> (&str, u64) {
    let Some(rest) = message.strip_prefix("message repeated ") else {
        return (message, 1);
    };
    let Some((number, tail)) = rest.split_once(" times: [") else {
        return (message, 1);
    };
    let Ok(count) = number.trim().parse::<u64>() else {
        return (message, 1);
    };
    let inner = tail.trim_end().trim_end_matches(']').trim();
    (inner, count.max(1))
}

fn parse_message(message: &str) -> Option<(Kind, &str, &str)> {
    if let Some(rest) = message.strip_prefix("Failed ") {
        let rest = &rest[rest.find(" for ")? + 5..];
        let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
        let (user, ip) = user_and_ip(rest)?;
        return Some((Kind::Failed, user, ip));
    }
    if let Some(rest) = message.strip_prefix("Accepted ") {
        let (method, rest) = rest.split_once(" for ")?;
        let (user, ip) = user_and_ip(rest)?;
        let kind = Kind::Accepted {
            method: method.to_string(),
        };
        return Some((kind, user, ip));
    }
    if let Some(rest) = message.strip_prefix("Invalid user ") {
        let (user, ip) = user_and_ip(rest)?;
        return Some((Kind::Invalid, user, ip));
    }
    None
}

// The username is chosen by the client, so it can contain " from 10.0.0.1"
// itself. sshd appends the real address last, so split on the last " from ".
fn user_and_ip(rest: &str) -> Option<(&str, &str)> {
    let split = rest.rfind(" from ")?;
    let user = &rest[..split];
    let ip = rest[split + 6..].split_whitespace().next()?;
    if !looks_like_address(ip) {
        return None;
    }
    Some((user, ip))
}

fn looks_like_address(text: &str) -> bool {
    text.parse::<std::net::IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(line: &str) -> Event {
        parse_line(line).expect("line should parse")
    }

    #[test]
    fn failed_password_for_a_real_account() {
        let e = event("Dec 23 09:29:45 box sshd[811]: Failed password for root from 203.0.113.7 port 51234 ssh2");
        assert_eq!(e.kind, Kind::Failed);
        assert_eq!(e.user, "root");
        assert_eq!(e.ip, "203.0.113.7");
        assert_eq!(e.time, "Dec 23 09:29:45");
        assert_eq!(e.count, 1);
    }

    #[test]
    fn failed_password_for_an_unknown_account() {
        let e = event("Dec 23 09:29:46 box sshd[811]: Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2");
        assert_eq!(e.kind, Kind::Failed);
        assert_eq!(e.user, "admin");
    }

    #[test]
    fn accepted_login_keeps_the_method() {
        let e = event("Dec 23 09:31:02 box sshd[901]: Accepted publickey for deploy from 198.51.100.4 port 40022 ssh2: ED25519 SHA256:abc");
        assert_eq!(
            e.kind,
            Kind::Accepted {
                method: "publickey".to_string()
            }
        );
        assert_eq!(e.user, "deploy");
        assert_eq!(e.ip, "198.51.100.4");
    }

    #[test]
    fn invalid_user_line() {
        let e =
            event("Dec 23 09:29:44 box sshd[811]: Invalid user oracle from 2001:db8::9 port 51234");
        assert_eq!(e.kind, Kind::Invalid);
        assert_eq!(e.user, "oracle");
        assert_eq!(e.ip, "2001:db8::9");
    }

    #[test]
    fn iso_timestamp_and_session_process_name() {
        let e = event("2026-12-23T09:29:45.123456+00:00 box sshd-session[811]: Failed password for root from 203.0.113.7 port 51234 ssh2");
        assert_eq!(e.time, "2026-12-23T09:29:45.123456+00:00");
        assert_eq!(e.kind, Kind::Failed);
    }

    #[test]
    fn repeated_messages_carry_their_count() {
        let e = event("Dec 23 09:29:50 box sshd[811]: message repeated 4 times: [ Failed password for root from 203.0.113.7 port 51234 ssh2]");
        assert_eq!(e.kind, Kind::Failed);
        assert_eq!(e.count, 4);
        assert_eq!(e.ip, "203.0.113.7");
    }

    #[test]
    fn username_cannot_forge_the_source_address() {
        let e = event("Dec 23 09:29:45 box sshd[811]: Failed password for invalid user x from 10.0.0.1 port 22 ssh2 from 203.0.113.7 port 51234 ssh2");
        assert_eq!(e.ip, "203.0.113.7");
        assert_eq!(e.user, "x from 10.0.0.1 port 22 ssh2");
    }

    #[test]
    fn other_lines_are_ignored() {
        assert!(parse_line(
            "Dec 23 09:29:45 box sshd[811]: Connection closed by 203.0.113.7 port 51234 [preauth]"
        )
        .is_none());
        assert!(parse_line(
            "Dec 23 09:29:45 box cron[5]: Failed password for root from 203.0.113.7 port 1 ssh2"
        )
        .is_none());
        assert!(parse_line(
            "Dec 23 09:29:45 box sshd[811]: Failed password for root from nowhere port 1 ssh2"
        )
        .is_none());
        assert!(parse_line("").is_none());
    }
}
