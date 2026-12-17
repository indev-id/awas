//! Turns log lines into records. A line that is not understood gives `None` and is counted,
//! never ignored in silence.

pub mod auth;
pub mod web;

use auth::AuthRecord;
use web::WebRecord;

#[derive(Debug, Clone, PartialEq)]
pub enum Record {
    Web(WebRecord),
    Auth(AuthRecord),
    /// Understood, and of no interest.
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Web,
    Auth,
    /// Try both. Used by `awas scan`, where the user only gives a file.
    Auto,
}

pub fn parse_line(format: Format, line: &str, now: i64) -> Option<Record> {
    match format {
        Format::Web => web::parse(line).map(Record::Web),
        Format::Auth => auth::parse(line, now),
        Format::Auto => web::parse(line)
            .map(Record::Web)
            .or_else(|| auth::parse(line, now)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
