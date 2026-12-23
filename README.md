# sshtriage

Reads sshd logs and tells you which addresses were guessing passwords, and whether any of them got in.

```
$ sshtriage /var/log/auth.log
173 lines, 123 ssh events, 5 source addresses, 85 failed, 4 accepted

HIGH    login after failed attempts
        192.0.2.44 logged in as deploy (password) at Dec 22 04:01:27 after 35 failed attempts

MEDIUM  password spraying
        203.0.113.7  48 attempts on 15 usernames (admin, deploy, ftpuser, +12)  Dec 22 02:00:08 to Dec 22 02:03:58

MEDIUM  brute force
        192.0.2.44  35 attempts on 1 username (deploy)  Dec 22 04:00:02 to Dec 22 04:01:27

MEDIUM  root logged in with a password
        198.51.100.77 logged in as root at Dec 22 07:00:40
```

Every internet facing SSH server collects thousands of failed logins a day. Almost all of it is noise. The line that matters is the successful login from an address that was failing a minute earlier, and that is what the tool puts first.

## Install

```sh
cargo install --git https://github.com/atobones/sshtriage
```

It is a single binary with no dependencies outside the Rust standard library.

## Use

```sh
sshtriage /var/log/auth.log
sshtriage /var/log/auth.log /var/log/auth.log.1
journalctl -u ssh -o short-iso | sshtriage
zcat /var/log/auth.log.*.gz | sshtriage --json
```

Give files oldest first. The tool reads lines in the order it gets them.

| Option | Meaning | Default |
| :-- | :-- | --: |
| `--brute <N>` | Failed attempts from one address before it is reported | 10 |
| `--spray <N>` | Distinct usernames that turn brute force into spraying | 5 |
| `--after <N>` | Failures before a login that make the login suspicious | 5 |
| `--json` | Print the report as JSON | |

The exit status is 0 when nothing serious was found, 1 when a login followed failed attempts, and 2 on an error. That makes it usable from cron:

```sh
sshtriage /var/log/auth.log > /tmp/ssh-report.txt || mail -s "ssh triage" you@example.com < /tmp/ssh-report.txt
```

## What it reports

| Finding | Severity | Rule |
| :-- | :-- | :-- |
| Login after failed attempts | high | An accepted login from an address that already had `--after` or more failures |
| Password spraying | medium | `--brute` or more failures from one address across `--spray` or more usernames |
| Brute force | medium | `--brute` or more failures from one address on fewer usernames |
| Root logged in with a password | medium | Any accepted password login for root |

Failures that come after a login do not count against it, and two typos before a real login stay quiet.

## Log input is hostile

The username in an sshd log line is chosen by whoever is connecting, so the parser treats it as attacker controlled:

- A username such as `x from 10.0.0.1 port 22 ssh2` cannot forge the source address. sshd writes the real address last, and the parser splits on the last ` from `.
- Control characters in usernames are replaced before printing, so a crafted name cannot send escape sequences to your terminal. JSON output escapes them.
- Bytes that are not valid UTF-8 are read without failing.

## Limits

- It understands OpenSSH messages in syslog and journald short formats: `Failed ... for`, `Invalid user`, `Accepted ... for` and `message repeated N times`. Other auth sources are ignored.
- Thresholds apply to the whole input, with no sliding time window. Slow attacks spread over many rotated files are counted only across the files you pass.
- Attacks spread across many addresses are not correlated.
- It reads logs. It does not block anything.

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

`tests/data/auth.log` is a synthetic log. All addresses in it come from the documentation ranges.

## License

MIT
