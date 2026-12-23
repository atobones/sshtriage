mod detect;
mod parse;
mod report;

use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::process::ExitCode;

use detect::{Analyzer, Limits, Severity};

const USAGE: &str = "\
Usage: sshtriage [OPTIONS] [FILE]...

Reads sshd log lines from the files, or from standard input when no file
is given, and reports brute force, password spraying and logins that came
after a run of failures.

Options:
      --json         Print the report as JSON
      --brute <N>    Failed attempts from one address to report it [default: 10]
      --spray <N>    Distinct usernames that turn it into spraying [default: 5]
      --after <N>    Failures before a login that make it suspicious [default: 5]
  -h, --help         Print help
  -V, --version      Print version

Exit status: 0 nothing serious, 1 a login followed failed attempts, 2 error.
";

struct Options {
    json: bool,
    limits: Limits,
    files: Vec<String>,
}

enum Parsed {
    Run(Options),
    Print(String),
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<Parsed, String> {
    let mut options = Options {
        json: false,
        limits: Limits::default(),
        files: Vec::new(),
    };
    let mut args = args;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Parsed::Print(USAGE.to_string())),
            "-V" | "--version" => {
                return Ok(Parsed::Print(format!(
                    "sshtriage {}\n",
                    env!("CARGO_PKG_VERSION")
                )))
            }
            "--json" => options.json = true,
            "--brute" => options.limits.brute = number(&arg, args.next())?,
            "--spray" => options.limits.spray = number(&arg, args.next())?,
            "--after" => options.limits.after = number(&arg, args.next())?,
            "-" => options.files.push(arg),
            flag if flag.starts_with('-') => return Err(format!("unknown option {flag}")),
            _ => options.files.push(arg),
        }
    }
    Ok(Parsed::Run(options))
}

fn number(flag: &str, value: Option<String>) -> Result<u64, String> {
    let value = value.ok_or_else(|| format!("{flag} needs a number"))?;
    match value.parse::<u64>() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(format!("{flag} needs a number above zero, got {value}")),
    }
}

fn feed(mut reader: impl BufRead, analyzer: &mut Analyzer) -> io::Result<()> {
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        if reader.read_until(b'\n', &mut buffer)? == 0 {
            return Ok(());
        }
        analyzer.push_line(&String::from_utf8_lossy(&buffer));
    }
}

fn run(options: Options) -> Result<ExitCode, String> {
    let mut analyzer = Analyzer::default();
    if options.files.is_empty() {
        feed(io::stdin().lock(), &mut analyzer).map_err(|e| format!("standard input: {e}"))?;
    }
    for path in &options.files {
        if path == "-" {
            feed(io::stdin().lock(), &mut analyzer).map_err(|e| format!("standard input: {e}"))?;
            continue;
        }
        let file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
        feed(BufReader::new(file), &mut analyzer).map_err(|e| format!("{path}: {e}"))?;
    }

    let report = analyzer.finish(options.limits);
    let output = if options.json {
        report::json(&report)
    } else {
        report::text(&report)
    };
    if io::stdout().write_all(output.as_bytes()).is_err() {
        return Ok(ExitCode::from(2));
    }
    let serious = report
        .findings
        .iter()
        .any(|finding| finding.severity == Severity::High);
    Ok(ExitCode::from(u8::from(serious)))
}

fn main() -> ExitCode {
    let outcome = match parse_args(std::env::args().skip(1)) {
        Ok(Parsed::Print(text)) => {
            print!("{text}");
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Run(options)) => run(options),
        Err(message) => Err(format!("{message}\nTry sshtriage --help")),
    };
    match outcome {
        Ok(code) => code,
        Err(message) => {
            eprintln!("sshtriage: {message}");
            ExitCode::from(2)
        }
    }
}
