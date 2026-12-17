//! Turns log lines into records. A line that is not understood gives `None` and is counted,
//! never ignored in silence.

pub mod auth;
pub mod db;
pub mod web;

use auth::AuthRecord;
use db::DbRecord;
use regex::Regex;
use serde::Deserialize;
use std::borrow::Cow;
use std::sync::LazyLock;
use web::WebRecord;

#[derive(Debug, Clone, PartialEq)]
pub enum Record {
    Web(WebRecord),
    Auth(AuthRecord),
    Db(DbRecord),
    /// Understood, and of no interest.
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Web,
    Auth,
    Database,
    /// Try all. Used by `awas scan`, where the user only gives a file.
    Auto,
}

impl Record {
    pub fn ts(&self) -> Option<i64> {
        match self {
            Self::Web(r) => Some(r.ts),
            Self::Auth(r) => Some(r.ts),
            Self::Db(r) => Some(r.ts),
            Self::Other => None,
        }
    }
}

impl Format {
    /// How many of 100 lines may be unknown before the format counts as wrong. Databases also
    /// write free text, above all when they start.
    pub fn tolerance(self) -> u64 {
        if self == Self::Database { 90 } else { 50 }
    }
}

pub fn parse_line(format: Format, line: &str, now: i64) -> Option<Record> {
    let (line, is_error) = unwrap(line);
    let found = parse(format, &line, now);
    // Containers mix their messages with the access log, but on another stream.
    found.or(is_error.then_some(Record::Other))
}

/// Removes what Docker and Kubernetes put around each line. Also returns whether the line
/// comes from stderr.
fn unwrap(line: &str) -> (Cow<'_, str>, bool) {
    #[derive(Deserialize)]
    struct Docker {
        log: String,
        #[serde(default)]
        stream: String,
    }
    static KUBERNETES: LazyLock<Regex> = LazyLock::new(|| {
        #[expect(clippy::unwrap_used, reason = "constant pattern, covered by tests")]
        Regex::new(r"^\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:\d{2}) (stdout|stderr) [FP] ")
            .unwrap()
    });
    if line.starts_with("{\"log\":")
        && let Ok(docker) = serde_json::from_str::<Docker>(line)
    {
        let text = docker.log.trim_end_matches(['\r', '\n']).to_string();
        return (text.into(), docker.stream == "stderr");
    }
    // Cheap check first: this runs for every line.
    if line.starts_with("20")
        && let Some(c) = KUBERNETES.captures(line)
    {
        return (line[c[0].len()..].into(), &c[1] == "stderr");
    }
    (line.into(), false)
}

fn parse(format: Format, line: &str, now: i64) -> Option<Record> {
    match format {
        Format::Web => web::parse(line, now)
            .map(Record::Web)
            .or_else(|| web::is_app_message(line).then_some(Record::Other)),
        Format::Database => db::parse(line, now),
        Format::Auth => auth::parse(line, now),
        // Databases first: their JSON looks like a message of an app.
        Format::Auto => db::parse(line, now)
            .or_else(|| parse(Format::Web, line, now))
            .or_else(|| auth::parse(line, now)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_logs() {
        let plain = r#"1.2.3.4 - - [17/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 5 "-" "x""#;
        let expected = parse_line(Format::Web, plain, 0);
        assert!(expected.is_some());
        let docker = serde_json::json!({"log": format!("{plain}\n"), "stream": "stdout", "time": "2026-12-17T10:00:00Z"});
        let docker = format!(
            "{{\"log\":{},\"stream\":\"stdout\",\"time\":\"2026-12-17T10:00:00Z\"}}",
            docker["log"]
        );
        assert_eq!(parse_line(Format::Web, &docker, 0), expected);
        let kubernetes = format!("2026-12-17T10:00:00.123456789Z stdout F {plain}");
        assert_eq!(parse_line(Format::Web, &kubernetes, 0), expected);
        let error = "2026-12-17T10:00:00.1+07:00 stderr F 2026/12/17 [notice] 1#1: start";
        assert_eq!(parse_line(Format::Web, error, 0), Some(Record::Other));
        let other = "2026-12-17T10:00:00.1Z stdout F server started";
        assert_eq!(parse_line(Format::Web, other, 0), None);
    }

    /// Hostile input must never panic. A small generator keeps this free of dependencies.
    #[test]
    fn survives_random_input() {
        let pieces = [
            "Dec 17 03:37:00 host sshd[1]: ",
            "Failed password for ",
            "invalid user ",
            " from ",
            "1.2.3.4",
            " port 22 ssh2",
            "\"GET /",
            "%",
            "%u",
            "\\x",
            "\\",
            "\"",
            " - - [",
            "17/Dec/2026:03:37:00 +0700",
            "] ",
            "é",
            "\u{202e}",
            "{\"ts\":",
            "}",
            "${",
            "/*",
            "*/",
            " ",
            "999999999999999999999",
            "sudo: ",
            "COMMAND=",
            "::ffff:",
            "message repeated ",
            "1:M 17 Dec 2026 10:47:35.881 # ",
            "REPLICAOF ",
            "FATAL:  ",
            "Access denied for user '",
            "'@'",
            "{\"t\":",
            "{\"request\":",
            "[2026-12-17T10:47:33.856Z] ",
            "/1/1/0/0 ",
        ];
        let mut seed = 42_u64;
        let mut next = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % n as u64).unwrap_or(0)
        };
        for _ in 0..50_000 {
            let line: String = (0..next(14)).map(|_| pieces[next(pieces.len())]).collect();
            let _ = parse_line(Format::Auto, &line, 1_800_000_000);
            let _ = crate::text::sample(&line);
        }
    }
}
