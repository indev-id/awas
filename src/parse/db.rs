//! Logs of databases: Redis (also Valkey), MongoDB, PostgreSQL, MySQL and MariaDB. The line
//! itself shows which one it is.
//!
//! What they log differs a lot. Redis never logs a wrong password, and PostgreSQL only names
//! the address when its `log_line_prefix` has `%h`.

use super::Record;
use crate::net::parse_ip;
use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use regex::Regex;
use serde_json::Value;
use std::net::IpAddr;
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq)]
pub struct DbRecord {
    pub ts: i64,
    pub service: &'static str,
    pub event: DbEvent,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DbEvent {
    LoginFailed {
        ip: Option<IpAddr>,
        user: String,
        /// For MongoDB, which may log one try twice: the connection, and whether this is the
        /// first of the two.
        connection: Option<(String, bool)>,
    },
    LoginWorked {
        ip: IpAddr,
        user: String,
    },
    /// Somebody who may not even try to log in, or who does not speak the language.
    Probe {
        ip: IpAddr,
        what: &'static str,
    },
    /// Redis was told to copy everything from another server: the usual way to take it over.
    Replica {
        ip: Option<IpAddr>,
        main: String,
    },
    /// Redis loads code from a file, or tried to.
    Module {
        path: String,
        worked: bool,
    },
    Dropped {
        name: String,
    },
    NoPassword,
}

#[expect(clippy::unwrap_used, reason = "constant patterns, covered by tests")]
fn re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

pub fn parse(line: &str, now: i64) -> Option<Record> {
    let (service, ts, event) = if line.starts_with("{\"t\":") {
        mongodb(line)?
    } else if let Some(found) = redis(line).or_else(|| mysql(line, now)) {
        found
    } else {
        postgresql(line, now)?
    };
    Some(event.map_or(Record::Other, |event| {
        Record::Db(DbRecord { ts, service, event })
    }))
}

type Found = (&'static str, i64, Option<DbEvent>);

fn mongodb(line: &str) -> Option<Found> {
    let value: Value = serde_json::from_str(line).ok()?;
    let ts = DateTime::parse_from_rfc3339(value.pointer("/t/$date")?.as_str()?).ok()?;
    let attr = |names: &[&str]| {
        let found = names.iter().find_map(|name| value.get("attr")?.get(name));
        found.and_then(Value::as_str).unwrap_or_default()
    };
    // `client` since MongoDB 7, `remote` before.
    let client = attr(&["client", "remote"]);
    let ip = address(client);
    let user = attr(&["user", "principalName"]).to_string();
    let event = match value.get("id").and_then(Value::as_i64)? {
        5_286_307 | 20_249 => Some(DbEvent::LoginFailed {
            ip,
            user,
            connection: Some((
                client.to_string(),
                ["isSpeculative", "speculative"]
                    .iter()
                    .any(|name| value["attr"][*name] == true),
            )),
        }),
        5_286_306 | 20_250 => ip.map(|ip| DbEvent::LoginWorked { ip, user }),
        20_337 => Some(DbEvent::Dropped {
            name: attr(&["db"]).to_string(),
        }),
        22_120 => Some(DbEvent::NoPassword),
        _ => None,
    };
    Some(("MongoDB", ts.timestamp(), event))
}

fn redis(line: &str) -> Option<Found> {
    static LINE: LazyLock<Regex> = LazyLock::new(|| {
        re(r"^\d+:[A-Z] (\d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2})\.\d+ [.*#-] (.*)$")
    });
    static REPLICA: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(?:REPLICAOF|SLAVE OF) (\S+) enabled \(user request from '(?:id=\d+ )?addr=(\S+) (.*)\)$",
        )
    });
    static MODULE: LazyLock<Regex> =
        LazyLock::new(|| re(r"^Module (?:'.*' loaded from (.+)|(.+) failed to load: .*)$"));
    static ATTACK: LazyLock<Regex> = LazyLock::new(|| {
        re(r"^Possible SECURITY ATTACK detected\..*Connection from (\S+) aborted")
    });

    if line.starts_with(|c: char| !c.is_ascii_digit()) {
        return None;
    }
    let c = LINE.captures(line)?;
    let ts = local(&c[1], "%d %b %Y %H:%M:%S")?;
    let message = &c[2];
    let event = if let Some(c) = REPLICA.captures(message) {
        Some(DbEvent::Replica {
            ip: address(&c[2]),
            main: c[1].to_string(),
        })
    } else if let Some(c) = MODULE.captures(message) {
        let path = c.get(1).or_else(|| c.get(2))?.as_str().to_string();
        let worked = c.get(1).is_some();
        // Modules from the configuration are loaded at every start.
        let odd = [
            "/tmp/",
            "/var/tmp/",
            "/dev/shm/",
            "/data/",
            "/var/lib/redis",
            "./",
        ]
        .iter()
        .any(|place| path.starts_with(place));
        odd.then_some(DbEvent::Module { path, worked })
    } else {
        ATTACK
            .captures(message)
            .and_then(|c| address(&c[1]))
            .map(|ip| DbEvent::Probe {
                ip,
                what: "sent web requests to Redis",
            })
    };
    Some(("Redis", ts, event))
}

fn mysql(line: &str, now: i64) -> Option<Found> {
    static LINE: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(\d{4}-\d{2}-\d{2}[T ]\s?\d{1,2}:\d{2}:\d{2}\S*) +\d+ \[(?:Note|System|Warning|Error|ERROR)\] (.*)$",
        )
    });
    // The user name comes from outside, so only what the server wrote last counts.
    static DENIED: LazyLock<Regex> = LazyLock::new(|| {
        re(r"Access denied for user '(.*)'@'([^']*)' \(using password: (?:YES|NO)\)\s*$")
    });
    // MariaDB writes its version and a few other lines without a time.
    if line.starts_with("Version: '") {
        return Some(("MySQL", now, None));
    }
    let c = LINE.captures(line)?;
    let event = DENIED.captures(&c[2]).map(|c| DbEvent::LoginFailed {
        ip: parse_ip(&c[2]),
        user: c[1].to_string(),
        connection: None,
    });
    Some(("MySQL", time(&c[1]).unwrap_or(now), event))
}

fn postgresql(line: &str, now: i64) -> Option<Found> {
    static LEVEL: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(.*?)\b(?:LOG|FATAL|ERROR|PANIC|WARNING|NOTICE|INFO|DEBUG\d?|DETAIL|HINT|CONTEXT|STATEMENT|QUERY|LOCATION):  (.*)$",
        )
    });
    static FAILED: LazyLock<Regex> =
        LazyLock::new(|| re(r#"^\S+ authentication failed for user "(.*)"$"#));
    static REFUSED: LazyLock<Regex> = LazyLock::new(|| {
        re(r#"^(?:no pg_hba\.conf entry for|pg_hba\.conf rejects) (?:\w+ )*host "([^"]*)", user ""#)
    });
    static WORKED: LazyLock<Regex> = LazyLock::new(|| re(r"^connection authorized: user=(\S+)"));
    // The second line of a message starts with a tab.
    if line.starts_with('\t') {
        return Some(("PostgreSQL", now, None));
    }
    let c = LEVEL.captures(line)?;
    let (prefix, message) = (&c[1], &c[2]);
    let ts = time(prefix).unwrap_or(now);
    let event = if let Some(c) = FAILED.captures(message) {
        Some(DbEvent::LoginFailed {
            ip: in_prefix(prefix, &c[1]),
            user: c[1].to_string(),
            connection: None,
        })
    } else if let Some(c) = REFUSED.captures(message) {
        parse_ip(&c[1]).map(|ip| DbEvent::Probe {
            ip,
            what: "was refused by pg_hba.conf of PostgreSQL",
        })
    } else {
        WORKED.captures(message).and_then(|c| {
            Some(DbEvent::LoginWorked {
                ip: in_prefix(prefix, &c[1])?,
                user: c[1].to_string(),
            })
        })
    };
    Some(("PostgreSQL", ts, event))
}

/// The address in a `log_line_prefix`. A user or database can be named like an address, so
/// this gives nothing when there is any doubt.
fn in_prefix(prefix: &str, user: &str) -> Option<IpAddr> {
    let rest = prefix.replace(user, " ");
    let mut found = rest
        .split(|c: char| !(c.is_ascii_hexdigit() || ".:@".contains(c)))
        .filter(|word| word.len() > 2 && !word.contains('@'))
        .filter_map(parse_ip);
    let first = found.next()?;
    found.all(|other| other == first).then_some(first)
}

/// `1.2.3.4:567`, `[::1]:567` or only the address.
pub fn address(text: &str) -> Option<IpAddr> {
    parse_ip(text).or_else(|| {
        let (ip, port) = text.rsplit_once(':')?;
        port.parse::<u16>().ok()?;
        parse_ip(ip.trim_start_matches('[').trim_end_matches(']'))
    })
}

pub(super) fn local(text: &str, format: &str) -> Option<i64> {
    let naive = NaiveDateTime::parse_from_str(text, format).ok()?;
    Some(Local.from_local_datetime(&naive).earliest()?.timestamp())
}

/// The first time in a text. Without a zone, or with the name of one other than UTC, it is
/// taken as local time.
pub(super) fn time(text: &str) -> Option<i64> {
    static TIME: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(\d{4}-\d{2}-\d{2})[T ]\s?(\d{1,2}:\d{2}:\d{2})(?:[.,]\d+)?(?: ?(Z|UTC|GMT|[+-]\d{2}:?\d{2}))?",
        )
    });
    let c = TIME.captures(text)?;
    let plain = format!("{} {}", &c[1], &c[2]);
    match c.get(3).map(|zone| zone.as_str()) {
        None => local(&plain, "%Y-%m-%d %H:%M:%S"),
        Some("Z" | "UTC" | "GMT") => {
            DateTime::parse_from_str(&format!("{plain} +0000"), "%Y-%m-%d %H:%M:%S %z")
                .ok()
                .map(|t| t.timestamp())
        }
        Some(zone) => DateTime::parse_from_str(&format!("{plain} {zone}"), "%Y-%m-%d %H:%M:%S %z")
            .ok()
            .map(|t| t.timestamp()),
    }
}

/// All samples come from real servers that were attacked, with their versions.
#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_797_504_455; // 2026-12-17 10:47:35 UTC

    fn event(line: &str) -> (i64, Option<DbEvent>) {
        match parse(line, 0).unwrap_or_else(|| panic!("not understood: {line}")) {
            Record::Db(r) => (r.ts, Some(r.event)),
            _ => (0, None),
        }
    }

    fn failed(line: &str) -> (i64, Option<String>, String) {
        match event(line) {
            (ts, Some(DbEvent::LoginFailed { ip, user, .. })) => {
                (ts, ip.map(|ip| ip.to_string()), user)
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn mongodb_8_and_5() {
        let new = r#"{"t":{"$date":"2026-12-17T10:47:35.914+00:00"},"s":"I",  "c":"ACCESS",   "id":5286307, "ctx":"conn6","msg":"Failed to authenticate","attr":{"client":"172.28.0.4:37304","isSpeculative":true,"isClusterMember":false,"mechanism":"SCRAM-SHA-256","user":"ghost","db":"admin","error":"UserNotFound: Could not find user \"ghost\" for db \"admin\"","result":11}}"#;
        assert_eq!(failed(new), (T, Some("172.28.0.4".into()), "ghost".into()));
        let old = r#"{"t":{"$date":"2026-12-17T10:47:35.154+00:00"},"s":"I",  "c":"ACCESS",   "id":20249,   "ctx":"conn1","msg":"Authentication failed","attr":{"mechanism":"SCRAM-SHA-256","speculative":true,"principalName":"root","authenticationDatabase":"admin","remote":"172.28.0.14:57060","extraInfo":{},"error":"AuthenticationFailed: SCRAM authentication failed, storedKey mismatch"}}"#;
        assert_eq!(failed(old), (T, Some("172.28.0.14".into()), "root".into()));
        let drop = r#"{"t":{"$date":"2026-12-17T10:47:37.174+00:00"},"s":"I",  "c":"COMMAND",  "id":20337,   "ctx":"conn12","msg":"dropDatabase - starting","attr":{"db":"shop"}}"#;
        assert!(matches!(event(drop).1, Some(DbEvent::Dropped { name }) if name == "shop"));
        let other = r#"{"t":{"$date":"2026-12-17T10:47:37.159+00:00"},"s":"I",  "c":"ACCESS",   "id":6788604, "ctx":"conn9","msg":"Auth metrics report","attr":{"metric":"acquireUser","micros":1}}"#;
        assert_eq!(event(other).1, None);
    }

    #[test]
    fn redis_7() {
        let replica = "1:S 17 Dec 2026 10:47:33.860 * REPLICAOF 203.0.113.9:6379 enabled (user request from 'id=5 addr=172.28.0.14:51622 laddr=172.28.0.2:6379 fd=12 name= age=0 idle=0 flags=N db=0 events=r cmd=slaveof user=default redir=-1 resp=2 lib-name= lib-ver=')";
        assert!(
            matches!(event(replica).1, Some(DbEvent::Replica { ip: Some(ip), main }) if ip.to_string() == "172.28.0.14" && main == "203.0.113.9:6379")
        );
        let module = "1:S 17 Dec 2026 10:47:35.872 # Module /tmp/x.so failed to load: /tmp/x.so: cannot open shared object file: No such file or directory";
        assert!(
            matches!(event(module).1, Some(DbEvent::Module { path, worked: false }) if path == "/tmp/x.so")
        );
        let usual = "1:M 17 Dec 2026 10:44:47.855 * Module 'search' loaded from /opt/redis-stack/lib/redisearch.so";
        assert_eq!(event(usual).1, None);
        let attack = "1:M 17 Dec 2026 10:47:35.881 # Possible SECURITY ATTACK detected. It looks like somebody is sending POST or Host: commands to Redis. This is likely due to an attacker attempting to use Cross Protocol Scripting to compromise your Redis instance. Connection from 172.28.0.14:34957 aborted.";
        assert!(matches!(event(attack).1, Some(DbEvent::Probe { .. })));
    }

    #[test]
    fn postgresql_17() {
        let plain = r#"2026-12-17 10:47:35.896 UTC [70] FATAL:  password authentication failed for user "postgres""#;
        assert_eq!(failed(plain), (T, None, "postgres".into()));
        let with_address = r#"2026-12-17 10:47:35.929 UTC [77] 172.28.0.19 bob@shop FATAL:  password authentication failed for user "bob""#;
        assert_eq!(
            failed(with_address),
            (T, Some("172.28.0.19".into()), "bob".into())
        );
        let refused = r#"2026-12-17 10:48:30.924 UTC [76] FATAL:  no pg_hba.conf entry for host "172.28.0.19", user "bob", database "x", no encryption"#;
        assert!(matches!(event(refused).1, Some(DbEvent::Probe { .. })));
        let rejected = r#"2026-12-17 10:48:30.922 UTC [75] 172.28.0.19 postgres@postgres FATAL:  pg_hba.conf rejects connection for host "172.28.0.19", user "postgres", database "postgres", no encryption"#;
        assert!(matches!(event(rejected).1, Some(DbEvent::Probe { .. })));
        let worked = "2026-12-17 10:48:30.938 UTC [67] 172.28.0.19 postgres@postgres LOG:  connection authorized: user=postgres database=postgres application_name=psql";
        assert!(matches!(event(worked).1, Some(DbEvent::LoginWorked { .. })));
        assert_eq!(event("\tConnection matched file \"x\" line 128").1, None);
    }

    #[test]
    fn mysql_8_and_mariadb_11() {
        let mysql = "2026-12-17T10:47:35.934565Z 8 [Note] [MY-010926] [Server] Access denied for user 'root'@'172.28.0.14' (using password: YES)";
        assert_eq!(
            failed(mysql),
            (T, Some("172.28.0.14".into()), "root".into())
        );
        let maria = "2026-12-17 10:47:35 3 [Warning] Access denied for user 'nobody'@'localhost' (using password: YES)";
        assert_eq!((failed(maria).1, failed(maria).2), (None, "nobody".into()));
    }

    #[test]
    fn names_cannot_forge_an_address() {
        let mysql = "2026-12-17T10:47:35.9Z 8 [Note] [MY-010926] [Server] Access denied for user 'a'@'9.9.9.9' (using password: YES)'@'1.2.3.4' (using password: YES)";
        assert_eq!(failed(mysql).1, Some("1.2.3.4".into()));
        for name in ["9.9.9.9", "x 9.9.9.9 "] {
            let line = format!(
                r#"2026-12-17 10:47:35.9 UTC [7] {name}@shop FATAL:  password authentication failed for user "{name}""#
            );
            assert_eq!(failed(&line).1, None, "{line}");
        }
    }
}
