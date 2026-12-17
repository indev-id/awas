//! Reads login messages from journald through `journalctl`. Many current distributions no
//! longer write /var/log/auth.log.

use crate::parse::{Record, auth};
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

const PROGRAMS: [&str; 6] = [
    "sshd",
    "sshd-session",
    "sshd-auth",
    "sudo",
    "useradd",
    "adduser",
];
const MAX_LINES: usize = 5_000;

pub struct Journal {
    pub cursor: Option<String>,
    from_start: bool,
}

impl Journal {
    pub fn new(cursor: Option<String>, from_start: bool) -> Self {
        Self { cursor, from_start }
    }

    /// New records, and whether there are more.
    pub fn poll(&mut self) -> Result<(Vec<Record>, bool)> {
        if self.cursor.is_none() && !self.from_start {
            // Start at the end of the journal.
            self.cursor = read(&["-n", "1"])?.cursor;
            return Ok((Vec::new(), false));
        }
        let mut args: Vec<String> = Vec::new();
        for program in PROGRAMS {
            args.extend(["-t".into(), program.into()]);
        }
        if let Some(cursor) = &self.cursor {
            args.push(format!("--after-cursor={cursor}"));
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let found = read(&args)?;
        if found.cursor.is_some() {
            self.cursor = found.cursor;
        }
        Ok((found.records, found.more))
    }
}

#[derive(Default)]
struct Found {
    records: Vec<Record>,
    cursor: Option<String>,
    more: bool,
}

fn read(args: &[&str]) -> Result<Found> {
    let mut child = Command::new("journalctl")
        .args(["-o", "json", "--no-pager", "--quiet"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("cannot run journalctl")?;
    let stdout = child.stdout.take().context("no output from journalctl")?;
    let (mut found, mut entries) = (Found::default(), 0);
    for line in BufReader::new(stdout).lines() {
        if let Ok(value) = serde_json::from_str(&line?) {
            entries += 1;
            found.cursor = cursor(&value).or(found.cursor);
            found.records.extend(record(&value));
        }
        if entries >= MAX_LINES {
            let _ = child.kill();
            let _ = child.wait();
            found.more = true;
            return Ok(found);
        }
    }
    let status = child.wait()?;
    if !status.success() && entries == 0 {
        bail!("journalctl failed; is this user in the systemd-journal group?");
    }
    Ok(found)
}

fn cursor(entry: &Value) -> Option<String> {
    Some(entry.get("__CURSOR")?.as_str()?.to_string())
}

fn record(entry: &Value) -> Option<Record> {
    let micros: i64 = entry.get("__REALTIME_TIMESTAMP")?.as_str()?.parse().ok()?;
    let program = entry.get("SYSLOG_IDENTIFIER")?.as_str()?;
    let message = match entry.get("MESSAGE")? {
        Value::String(text) => text.clone(),
        // Messages that are not valid UTF-8 come as a list of bytes.
        Value::Array(bytes) => {
            let bytes: Vec<u8> = bytes
                .iter()
                .filter_map(|b| u8::try_from(b.as_u64()?).ok())
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => return None,
    };
    Some(auth::message(micros / 1_000_000, program, &message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_entries() {
        let entry = json!({"__REALTIME_TIMESTAMP": "1797476400000000", "SYSLOG_IDENTIFIER": "sshd-session",
            "MESSAGE": "Invalid user a from 1.2.3.4 port 1"});
        assert!(matches!(record(&entry), Some(Record::Auth(r)) if r.ts == 1_797_476_400));
        let bytes =
            json!({"__REALTIME_TIMESTAMP": "1", "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": [255, 65]});
        assert_eq!(record(&bytes), Some(Record::Other));
    }
}
