//! Login and account messages from sshd, sudo and useradd, in syslog format.

use super::Record;
use chrono::{DateTime, Datelike, Local, NaiveDateTime, TimeZone};
use regex::Regex;
use std::net::IpAddr;
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq)]
pub struct AuthRecord {
    pub ts: i64,
    pub event: AuthEvent,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AuthEvent {
    /// `Invalid user x from`: sshd follows it with a "Failed password" line for the same try.
    SshInvalidUser {
        ip: IpAddr,
        user: String,
    },
    SshFailed {
        ip: IpAddr,
        user: String,
        invalid: bool,
        times: u32,
    },
    /// Disconnected before logging in. The only trace on servers without password login.
    SshGaveUp {
        ip: IpAddr,
        user: String,
    },
    SshAccepted {
        ip: IpAddr,
        user: String,
        method: String,
    },
    SudoDenied {
        user: String,
        reason: String,
    },
    SudoRan {
        user: String,
        command: String,
    },
    UserCreated {
        user: String,
        uid: u32,
    },
}

#[expect(clippy::unwrap_used, reason = "constant patterns, covered by tests")]
fn re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

pub fn parse(line: &str, now: i64) -> Option<Record> {
    static PREFIX: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(?:([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})|(\d{4}-\d{2}-\d{2}T\S+)) \S+ ([\w./-]+)(?:\[\d+\])?: (.*)$",
        )
    });
    let c = PREFIX.captures(line)?;
    let ts = match (c.get(1), c.get(2)) {
        (Some(short), _) => short_time(short.as_str(), now)?,
        (_, Some(iso)) => iso_time(iso.as_str())?,
        _ => return None,
    };
    Some(message(ts, &c[3], &c[4]))
}

/// Classifies the message of one program. Also used for journald, which has no prefix.
pub fn message(ts: i64, program: &str, message: &str) -> Record {
    let program = program.rsplit('/').next().unwrap_or(program);
    let event = match program {
        "sshd" | "sshd-session" | "sshd-auth" => ssh(message),
        "sudo" => sudo(message),
        "useradd" | "adduser" => useradd(message),
        _ => None,
    };
    event.map_or(Record::Other, |event| {
        Record::Auth(AuthRecord { ts, event })
    })
}

// User names are chosen by the attacker, so `.*` is greedy and the pattern is anchored at the
// end: only the last `from <ip> port <n>`, which sshd wrote itself, counts.
fn ssh(message: &str) -> Option<AuthEvent> {
    static REPEATED: LazyLock<Regex> =
        LazyLock::new(|| re(r"^message repeated (\d{1,6}) times: \[ (.*)\]$"));
    static FAILED: LazyLock<Regex> = LazyLock::new(|| {
        re(r"^Failed \S+ for (invalid user )?(.*) from (\S+) port \d+(?: ssh2)?(?:: \S+ \S+)?$")
    });
    static INVALID: LazyLock<Regex> =
        LazyLock::new(|| re(r"^(?:Invalid|Illegal) user (.*) from (\S+)(?: port \d+)?$"));
    static GAVE_UP: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(?:Connection (?:closed|reset) by|Disconnected from) authenticating user (.*) (\S+) port \d+ \[preauth\]$",
        )
    });
    static ACCEPTED: LazyLock<Regex> =
        LazyLock::new(|| re(r"^Accepted (\S+) for (.*) from (\S+) port \d+(?: ssh2)?(?:: .*)?$"));

    let (times, message) = match REPEATED.captures(message) {
        Some(c) => (c[1].parse().unwrap_or(1), c.get(2)?.as_str()),
        None => (1, message),
    };
    if let Some(c) = FAILED.captures(message) {
        return Some(AuthEvent::SshFailed {
            ip: crate::net::parse_ip(&c[3])?,
            user: c[2].to_string(),
            invalid: c.get(1).is_some(),
            times,
        });
    }
    if let Some(c) = INVALID.captures(message) {
        return Some(AuthEvent::SshInvalidUser {
            ip: crate::net::parse_ip(&c[2])?,
            user: c[1].to_string(),
        });
    }
    if let Some(c) = ACCEPTED.captures(message) {
        return Some(AuthEvent::SshAccepted {
            ip: crate::net::parse_ip(&c[3])?,
            user: c[2].to_string(),
            method: c[1].to_string(),
        });
    }
    let c = GAVE_UP.captures(message)?;
    Some(AuthEvent::SshGaveUp {
        ip: crate::net::parse_ip(&c[2])?,
        user: c[1].to_string(),
    })
}

fn sudo(message: &str) -> Option<AuthEvent> {
    static DENIED: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^\s*(\S+) : (\d+ incorrect password attempts?|user NOT in sudoers|command not allowed|user NOT authorized on host) ;",
        )
    });
    // Without a terminal, as over `ssh host sudo ...`, there is no TTY field.
    static RAN: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*(\S+) : [A-Z]+=.*? ; COMMAND=(.*)$"));
    if let Some(c) = DENIED.captures(message) {
        return Some(AuthEvent::SudoDenied {
            user: c[1].to_string(),
            reason: c[2].to_string(),
        });
    }
    let c = RAN.captures(message)?;
    Some(AuthEvent::SudoRan {
        user: c[1].to_string(),
        command: c[2].to_string(),
    })
}

fn useradd(message: &str) -> Option<AuthEvent> {
    static NEW: LazyLock<Regex> = LazyLock::new(|| re(r"^new user: name=([^,]+), UID=(\d+),"));
    let c = NEW.captures(message)?;
    Some(AuthEvent::UserCreated {
        user: c[1].to_string(),
        uid: c[2].parse().ok()?,
    })
}

/// Classic syslog time has no year and no zone: use local time, and the year that does not put
/// the line in the future.
fn short_time(text: &str, now: i64) -> Option<i64> {
    let now = DateTime::from_timestamp(now, 0)?.with_timezone(&Local);
    let at = |year: i32| {
        let full = format!("{year} {text}");
        let naive = NaiveDateTime::parse_from_str(&full, "%Y %b %e %H:%M:%S").ok()?;
        Local
            .from_local_datetime(&naive)
            .earliest()
            .map(|t| t.timestamp())
    };
    let day = 86_400;
    at(now.year())
        .filter(|ts| *ts <= now.timestamp() + day)
        .or_else(|| at(now.year() - 1))
}

fn iso_time(text: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(text)
        .or_else(|_| DateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f%z"))
        .ok()
        .map(|t| t.timestamp())
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use super::*;

    const NOW: i64 = 1_797_476_400; // 2026-12-17

    fn event(line: &str) -> Option<AuthEvent> {
        match parse(&format!("Dec 17 02:00:00 web sshd[12]: {line}"), NOW)? {
            Record::Auth(r) => Some(r.event),
            _ => None,
        }
    }

    #[test]
    fn ssh_messages() {
        assert!(matches!(
            event("Failed password for root from 1.2.3.4 port 99 ssh2"),
            Some(AuthEvent::SshFailed {
                invalid: false,
                times: 1,
                ..
            })
        ));
        assert!(matches!(
            event(
                "message repeated 5 times: [ Failed password for root from 1.2.3.4 port 99 ssh2]"
            ),
            Some(AuthEvent::SshFailed { times: 5, .. })
        ));
        assert!(matches!(
            event("Invalid user admin from 1.2.3.4 port 99"),
            Some(AuthEvent::SshInvalidUser { .. })
        ));
        assert!(
            matches!(event("Accepted publickey for bob from 1.2.3.4 port 99 ssh2: ED25519 SHA256:abc"),
            Some(AuthEvent::SshAccepted { method, .. }) if method == "publickey")
        );
        assert!(matches!(
            event("Connection closed by authenticating user root 1.2.3.4 port 99 [preauth]"),
            Some(AuthEvent::SshGaveUp { .. })
        ));
        assert!(event("Server listening on 0.0.0.0 port 22.").is_none());
    }

    #[test]
    fn user_name_cannot_forge_the_address() {
        let e = event(
            "Failed password for invalid user x from 9.9.9.9 port 1 ssh2 from 1.2.3.4 port 99 ssh2",
        )
        .unwrap();
        assert!(matches!(e, AuthEvent::SshFailed { ip, .. } if ip.to_string() == "1.2.3.4"));
        let e = event(
            "Invalid user Accepted password for root from 9.9.9.9 port 1 from 1.2.3.4 port 99",
        )
        .unwrap();
        assert!(matches!(e, AuthEvent::SshInvalidUser { ip, .. } if ip.to_string() == "1.2.3.4"));
    }

    #[test]
    fn sudo_and_useradd() {
        let get = |p: &str, m: &str| match message(1, p, m) {
            Record::Auth(r) => Some(r.event),
            _ => None,
        };
        assert!(matches!(
            get(
                "sudo",
                "     bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/su"
            ),
            Some(AuthEvent::SudoDenied { .. })
        ));
        assert!(matches!(
            get(
                "sudo",
                "  deploy : PWD=/home/deploy ; USER=root ; COMMAND=/usr/sbin/useradd -m x"
            ),
            Some(AuthEvent::SudoRan { .. })
        ));
        assert!(
            matches!(get("sudo", "     bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update"),
            Some(AuthEvent::SudoRan { command, .. }) if command == "/usr/bin/apt update")
        );
        assert!(matches!(
            get(
                "useradd",
                "new user: name=eve, UID=1002, GID=1002, home=/home/eve, shell=/bin/bash, from=none"
            ),
            Some(AuthEvent::UserCreated { uid: 1002, .. })
        ));
    }

    #[test]
    fn times() {
        let line =
            "2026-12-17T03:00:00.123456+00:00 web sshd[1]: Invalid user a from 1.2.3.4 port 1";
        assert!(matches!(parse(line, NOW), Some(Record::Auth(r)) if r.ts == 1_797_476_400));
        // In January, a December line belongs to last year.
        let january = NOW + 20 * 86_400;
        let line = "Dec 30 02:00:00 web sshd[1]: Invalid user a from 1.2.3.4 port 1";
        assert!(matches!(parse(line, january), Some(Record::Auth(r)) if r.ts < january));
    }
}
