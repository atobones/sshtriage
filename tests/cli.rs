use std::io::Write;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_sshtriage");
const SAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/auth.log");

#[test]
fn sample_log_reports_the_compromise_and_exits_with_one() {
    let output = Command::new(BIN).arg(SAMPLE).output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(text.contains("192.0.2.44 logged in as deploy (password)"));
    assert!(text.contains("after 35 failed attempts"));
    assert!(text.contains("203.0.113.7  48 attempts on 15 usernames"));
    assert!(text.contains("198.51.100.77 logged in as root"));
    assert!(!text.contains("198.51.100.20"));
    assert!(!text.contains("10.0.0.1"));
}

#[test]
fn json_output_lists_findings_by_severity() {
    let output = Command::new(BIN).args(["--json", SAMPLE]).output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.starts_with("{\"lines\":173,"));
    let high = text.find("\"kind\":\"login_after_failures\"").unwrap();
    let medium = text.find("\"kind\":\"password_spraying\"").unwrap();
    assert!(high < medium);
}

#[test]
fn quiet_log_from_standard_input_exits_with_zero() {
    let mut child = Command::new(BIN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"Dec 23 09:31:02 box sshd[9]: Accepted publickey for ato from 198.51.100.20 port 4 ssh2\n\xff\xfe broken bytes\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains("Nothing to report."));
}

#[test]
fn thresholds_can_be_raised() {
    let output = Command::new(BIN)
        .args(["--brute", "1000", "--after", "1000", SAMPLE])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(!text.contains("brute force"));
    assert!(text.contains("root logged in with a password"));
}

#[test]
fn bad_arguments_exit_with_two() {
    for args in [
        vec!["--nope"],
        vec!["--brute", "0"],
        vec!["--brute"],
        vec!["/no/such/file"],
    ] {
        let output = Command::new(BIN).args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(!output.stderr.is_empty());
    }
}
