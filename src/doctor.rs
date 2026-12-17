//! `awas doctor`: what awas can and cannot see on this server.

use crate::config::{Config, Source};
use crate::link::{Link, LinkState};
use crate::net::is_private;
use crate::parse::{Format, Record, parse_line};
use crate::render::Style;
use crate::store::Store;
use crate::watch::expand_path;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Prints the report. Returns whether everything configured works.
pub fn run(config: &Config, now: i64, style: &Style) -> bool {
    let mut healthy = true;
    let mut note = |ok: bool, text: String| {
        healthy &= ok;
        println!(
            "  {}  {text}",
            if ok {
                style.good("ok ")
            } else {
                style.bad("bad")
            }
        );
    };
    let (mut ssh, mut web) = (false, false);

    println!("{}", style.bold("Sources"));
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
                    if format == Format::Web {
                        web = true
                    } else {
                        ssh = true
                    }
                }
                Ok(lines) => {
                    let records: Vec<Record> = lines
                        .iter()
                        .filter_map(|l| parse_line(format, l, now))
                        .collect();
                    let good = records.len() * 10 >= lines.len() * 8;
                    note(
                        good,
                        format!(
                            "{name}: understood {} of the last {} lines",
                            records.len(),
                            lines.len()
                        ),
                    );
                    if !good {
                        println!("       Use the standard 'combined' format for access logs.");
                    }
                    if format == Format::Web {
                        web |= good
                    } else {
                        ssh |= good
                    }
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
                    if web_ips.len() >= 10 && web_ips.iter().all(|ip| is_private(*ip)) {
                        note(
                            false,
                            format!("{name}: every visitor has a private address"),
                        );
                        println!(
                            "       awas sees your proxy, not the visitor. Set up real_ip (nginx) or mod_remoteip (Apache)."
                        );
                    }
                }
            }
        }
    }

    println!("\n{}", style.bold("Coverage"));
    let see = |visible: bool, text: &str| {
        println!(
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
        false,
        "attacks inside POST bodies: access logs do not contain them",
    );
    see(
        false,
        "shell commands, new SSH keys, cron jobs, processes, databases",
    );

    println!("\n{}", style.bold("Alerts"));
    for name in &config.missing_env {
        note(
            false,
            format!("environment variable {name} is not set in this shell"),
        );
    }
    let store = Store::open_read_only(&config.database()).ok();
    let link: Option<Link> = store.as_ref().and_then(|s| s.meta("link").ok().flatten());
    let state: LinkState = store
        .and_then(|s| s.meta("link_state").ok().flatten())
        .unwrap_or_default();
    if let Some(link) = link {
        let text = format!("alerts come from the main server, {}", link.address);
        note(state.error.is_none(), state.error.unwrap_or(text));
    } else if config.notifications.is_empty() {
        println!(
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
    if running_as_root() {
        println!(
            "\n{}",
            style.dim("You are root. `awas watch` does not need that; see packaging/awas.service.")
        );
    }
    healthy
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

pub fn running_as_root() -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
    }
    #[cfg(not(target_os = "linux"))]
    false
}
