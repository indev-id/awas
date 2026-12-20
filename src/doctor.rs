//! `awas doctor`: what awas can and cannot see on this server.

use crate::config::{Config, Source};
use crate::link::{Link, LinkState};
use crate::net::{is_cloudflare, is_private, proxy};
use crate::parse::{Format, Record, parse_line};
use crate::render::Style;
use crate::store::Store;
use crate::watch::{Health, expand_path};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// `awas doctor | head` is not an error.
macro_rules! say {
    ($($text:tt)*) => {{ let _ = writeln!(std::io::stdout(), $($text)*); }};
}

/// Prints the report. Returns whether everything configured works.
pub fn run(config: &Config, now: i64, style: &Style) -> bool {
    let mut healthy = true;
    let mut note = |ok: bool, text: String| {
        healthy &= ok;
        say!(
            "  {}  {text}",
            if ok {
                style.good("ok ")
            } else {
                style.bad("bad")
            }
        );
    };
    let (mut ssh, mut web, mut database) = (false, false, false);

    say!("{}", style.bold("Sources"));
    if config.sources.is_empty() && config.agents.is_none() {
        note(false, "no sources configured".into());
    }
    for source in &config.sources {
        let (path, format) = match source {
            Source::Journald {} => {
                let works = crate::journal::Journal::new(None, false).poll();
                ssh |= works.is_ok();
                note(
                    works.is_ok(),
                    match works {
                        Ok(_) => "journald is readable".into(),
                        Err(e) => format!("journald: {e:#}"),
                    },
                );
                continue;
            }
            Source::Ssh { path } => (path, Format::Auth),
            Source::Web { path } => (path, Format::Web),
            Source::Database { path } => (path, Format::Database),
        };
        let files = expand_path(path);
        if files.is_empty() {
            note(false, format!("{path}: no such file"));
        }
        for file in files {
            let name = file.display();
            match last_lines(&file) {
                Err(e) => note(
                    false,
                    format!("{name}: {e}. Is this user in the 'adm' group?"),
                ),
                Ok(lines) if lines.is_empty() => {
                    note(true, format!("{name}: readable, but empty"));
                    *covered(format, &mut ssh, &mut web, &mut database) = true;
                }
                Ok(lines) => {
                    let records: Vec<Record> = lines
                        .iter()
                        .filter_map(|l| parse_line(format, l, now))
                        .collect();
                    // Stricter than `awas watch`, to find a problem before it grows.
                    let needed = if format == Format::Database { 10 } else { 80 };
                    let good = records.len() * 100 >= lines.len() * needed;
                    note(
                        good,
                        format!(
                            "{name}: understood {} of the last {} lines",
                            records.len(),
                            lines.len()
                        ),
                    );
                    if !good {
                        say!("       {}", help(format));
                    }
                    *covered(format, &mut ssh, &mut web, &mut database) |= good;
                    let web_ips: Vec<_> = records
                        .iter()
                        .filter_map(|r| {
                            if let Record::Web(r) = r {
                                Some(r.ip)
                            } else {
                                None
                            }
                        })
                        .collect();
                    let count = |test: fn(std::net::IpAddr) -> bool| {
                        web_ips.iter().filter(|ip| test(**ip)).count() as u64
                    };
                    let (private, cloudflare) = (count(is_private), count(is_cloudflare));
                    if let Some(text) = proxy(web_ips.len() as u64, private, cloudflare) {
                        note(false, format!("{name}: {text}"));
                        say!(
                            "       awas sees your proxy, not the visitor. Set up real_ip (nginx) or mod_remoteip (Apache)."
                        );
                    }
                }
            }
        }
    }

    // This command may run as another user. What counts is what the running awas can read.
    let store = Store::open_read_only(&config.database()).ok();
    let health: BTreeMap<String, Health> = store
        .as_ref()
        .and_then(|s| s.meta("health").ok().flatten())
        .unwrap_or_default();
    for (name, health) in &health {
        if let Some(error) = &health.error {
            note(false, format!("the running awas says: {name}: {error}"));
        }
    }

    say!("\n{}", style.bold("Coverage"));
    let see = |visible: bool, text: &str| {
        say!(
            "  {}  {text}",
            if visible {
                style.good("yes")
            } else {
                style.dim("no ")
            }
        );
    };
    see(ssh, "SSH logins, brute force, sudo and new users");
    see(
        web,
        "attacks in web addresses, scanners, exposed files, login brute force",
    );
    see(
        database,
        "databases: failed logins and takeovers, as far as they log them",
    );
    see(
        false,
        "attacks inside POST bodies: access logs do not contain them",
    );
    see(false, "shell commands, new SSH keys, cron jobs, processes");

    say!("\n{}", style.bold("Alerts"));
    for name in &config.missing_env {
        note(
            false,
            format!("environment variable {name} is not set in this shell"),
        );
    }
    let link: Option<Link> = store.as_ref().and_then(|s| s.meta("link").ok().flatten());
    let state: LinkState = store
        .and_then(|s| s.meta("link_state").ok().flatten())
        .unwrap_or_default();
    if let Some(link) = link {
        let text = format!("alerts come from the main server, {}", link.address);
        note(state.error.is_none(), state.error.unwrap_or(text));
    } else if config.notifications.is_empty() {
        say!(
            "  {}",
            style.dim("no channel configured; incidents only appear in `awas status`")
        );
    } else {
        note(
            true,
            format!(
                "{} channel(s), from level {}. Try `awas test-notify`",
                config.notifications.len(),
                config.alerts.min_level.name()
            ),
        );
    }
    say!("\n{}", style.bold("Storage"));
    let limit = config.max_database_mb * 1_048_576;
    let database = config.database();
    let size = crate::store::Store::open_read_only(&database)
        .and_then(|s| Ok((s.incident_bytes()?, s.size()?.1)));
    match size {
        Ok((incidents, file)) => note(
            incidents <= limit,
            format!(
                "database {}, of which incidents {} of {} MB. Incidents are kept {} days, low ones {}",
                megabytes(file),
                megabytes(incidents),
                config.max_database_mb,
                config.retention_days,
                config.retention_days.min(7)
            ),
        ),
        Err(_) if !database.exists() => say!(
            "  {}",
            style.dim("no database yet; `awas watch` creates it")
        ),
        Err(e) => note(false, format!("cannot read {}: {e:#}", database.display())),
    }
    if running_as_root() {
        say!(
            "\n{}",
            style.dim("You are root. `awas watch` does not need that; see packaging/awas.service.")
        );
    }
    healthy
}

fn covered<'a>(
    format: Format,
    ssh: &'a mut bool,
    web: &'a mut bool,
    database: &'a mut bool,
) -> &'a mut bool {
    match format {
        Format::Web => web,
        Format::Database => database,
        Format::Auth | Format::Auto => ssh,
    }
}

fn help(format: Format) -> &'static str {
    match format {
        Format::Web => {
            "Use the 'combined' format, or see docs/configuration.md#sources for others."
        }
        Format::Database => {
            "awas knows Redis, MongoDB 4.4 and newer, PostgreSQL, MySQL and MariaDB."
        }
        Format::Auth | Format::Auto => "awas expects messages of sshd and sudo in syslog format.",
    }
}

fn last_lines(path: &Path) -> std::io::Result<Vec<String>> {
    let mut file = File::open(path)?;
    let start = file.metadata()?.len().saturating_sub(128 << 10);
    file.seek(SeekFrom::Start(start))?;
    let mut buffer = Vec::new();
    file.take(128 << 10).read_to_end(&mut buffer)?;
    let mut lines: Vec<String> = buffer
        .split(|b| *b == b'\n')
        .map(crate::tail::to_text)
        .filter(|l| !l.is_empty())
        .collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0); // Probably half a line.
    }
    Ok(lines.split_off(lines.len().saturating_sub(200)))
}

fn megabytes(bytes: i64) -> String {
    let megabytes = bytes as f64 / 1_048_576.0;
    if megabytes < 1.0 {
        format!("{:.0} KB", bytes as f64 / 1_024.0)
    } else {
        format!("{megabytes:.1} MB")
    }
}

pub fn running_as_root() -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
    }
    #[cfg(not(target_os = "linux"))]
    false
}
