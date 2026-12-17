//! The commands.

use crate::ai::{Ai, facts};
use crate::config::{Config, SYSTEM_CONFIG, hostname};
use crate::detect::Detector;
use crate::engine::{Engine, Incident, Level, rank};
use crate::net::{Allowlist, is_private};
use crate::notify::Notifier;
use crate::parse::{Format, Record, parse_line};
use crate::render::{Style, ago, describe, explain, incident_table};
use crate::rules::Rules;
use crate::store::{Store, count_levels};
use crate::watch::{HEARTBEAT, Health, Watcher};
use crate::{doctor, render, tail};
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[derive(Parser)]
#[command(
    version,
    about = "Tells you which attacks on your server matter, and why"
)]
struct Cli {
    /// Configuration file [default: ./awas.yaml, then /etc/awas/awas.yaml]
    #[arg(short, long, global = true, env = "AWAS_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check log files once, without any setup. Use - for standard input
    Scan {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Only show this level and above
        #[arg(long, default_value = "low")]
        min_level: Level,
        #[arg(long)]
        json: bool,
    },
    /// Create awas.yaml with the logs found on this server
    Init {
        /// Where to write it
        #[arg(default_value = "awas.yaml")]
        path: PathBuf,
    },
    /// Watch the configured logs and send alerts
    Watch {
        /// Check once and stop, for example from cron
        #[arg(long)]
        once: bool,
        /// On the first run, also read what is already in the logs
        #[arg(long)]
        from_start: bool,
    },
    /// Is awas running, and what did it find
    Status {
        /// Hours to look back
        #[arg(long, default_value_t = 24)]
        hours: i64,
        #[arg(long)]
        json: bool,
    },
    /// Show where the score of one incident comes from
    Explain {
        id: i64,
        #[arg(long)]
        json: bool,
        /// Ask the configured AI now
        #[arg(long, conflicts_with = "json")]
        ai: bool,
        /// Print exactly what an AI would get, and send nothing
        #[arg(long, conflicts_with_all = ["json", "ai"])]
        ai_preview: bool,
    },
    /// Check the setup, and show what awas cannot see
    Doctor,
    /// List the rules
    Rules {
        /// Check every rule against its samples
        #[arg(long)]
        test: bool,
    },
    /// Send a test message to every channel
    TestNotify,
    /// Ask the configured AI about an invented incident
    TestAi,
}

pub fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            // `awas status | head` is not an error.
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
            {
                return ExitCode::SUCCESS;
            }
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let now = chrono::Utc::now().timestamp();
    let style = Style::detect();
    let config = || load(cli.config.as_deref());
    match &cli.command {
        Command::Scan {
            files,
            min_level,
            json,
        } => {
            // A scan works without a configuration, but respects one that is there.
            let config = match find(cli.config.as_deref()) {
                Some(path) => Config::load(&path)?,
                None => Config::default(),
            };
            scan(&config, files, *min_level, *json, now, &style)?;
        }
        Command::Init { path } => init(path)?,
        Command::Watch { once, from_start } => watch(config()?, *once, *from_start, now)?,
        Command::Status { hours, json } => return status(&config()?, *hours, *json, now, &style),
        Command::Explain {
            id,
            json,
            ai,
            ai_preview,
        } => {
            let config = config()?;
            let rules = Rules::load(config.rules_dir.as_deref())?;
            let incident = Store::open_read_only(&config.database())?
                .incident(*id)?
                .with_context(|| format!("there is no incident {id}"))?;
            if *ai_preview {
                print(&format!("{:#}\n", facts(&incident, &rules)))?;
            } else if *json {
                print(&format!("{:#}\n", describe(&incident, &rules)))?;
            } else {
                print(&explain(&incident, &rules, &style))?;
            }
            if *ai {
                return ask_ai(&config, &incident, &rules, &style);
            }
        }
        Command::Doctor => {
            if !doctor::run(&config()?, now, &style) {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Rules { test } => {
            let dir = match find(cli.config.as_deref()) {
                Some(path) => Config::load(&path)?.rules_dir,
                None => None,
            };
            let rules = Rules::load(dir.as_deref())?;
            if *test {
                let (count, failures) = rules.test();
                for failure in &failures {
                    eprintln!("{failure}");
                }
                println!("{count} samples, {} failed", failures.len());
                if !failures.is_empty() {
                    return Ok(ExitCode::FAILURE);
                }
            } else {
                let mut out = String::new();
                for rule in rules.iter() {
                    out += &format!(
                        "{:<28} {:>3.0} points, at most {:>3.0}  {:<10} {}\n",
                        rule.id, rule.points, rule.cap, rule.attack, rule.title
                    );
                }
                print(&out)?;
            }
        }
        Command::TestAi => {
            let config = config()?;
            let rules = Rules::load(config.rules_dir.as_deref())?;
            let incident = invented(&rules, now).context("cannot build the example")?;
            return ask_ai(&config, &incident, &rules, &style);
        }
        Command::TestNotify => {
            let config = config()?;
            if !config.missing_env.is_empty() {
                bail!(
                    "these environment variables are not set: {}",
                    config.missing_env.join(", ")
                );
            }
            if config.notifications.is_empty() {
                bail!("no notifications configured");
            }
            let notifier = Notifier::new(&config.notifications, &config.alerts, &config.server);
            let mut failed = false;
            for (name, result) in notifier.broadcast(
                "test",
                &format!("awas on {} can reach you here.", config.server),
            ) {
                match result {
                    Ok(()) => println!("{name}: sent"),
                    Err(error) => {
                        failed = true;
                        println!("{name}: {error}");
                    }
                }
            }
            if failed {
                return Ok(ExitCode::FAILURE);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn ask_ai(config: &Config, incident: &Incident, rules: &Rules, style: &Style) -> Result<ExitCode> {
    if !config.missing_env.is_empty() {
        bail!(
            "these environment variables are not set: {}",
            config.missing_env.join(", ")
        );
    }
    let ai = Ai::new(&config.ai);
    if !ai.is_on() {
        bail!("no AI configured; see `ai` in docs/configuration.md");
    }
    let mut code = ExitCode::SUCCESS;
    for (name, result) in ai.ask(incident, rules) {
        match result {
            Ok(opinion) => print(&render::opinion(&opinion, style))?,
            Err(error) => {
                println!("\n{name}: {error:#}");
                code = ExitCode::FAILURE;
            }
        }
    }
    Ok(code)
}

/// A believable incident from invented log lines.
fn invented(rules: &Rules, now: i64) -> Option<Incident> {
    let time = chrono::DateTime::from_timestamp(now, 0)?.format("%d/%b/%Y:%H:%M:%S +0000");
    let mut detector = Detector::default();
    let mut engine = Engine::new(60.0, 1, Vec::new());
    for (target, status, bytes) in [
        ("/.git/config", 404, 150),
        (
            "/products?id=1%27%20UNION%20SELECT%20null,version()--",
            500,
            90,
        ),
        ("/products?id=1%27%20AND%20sleep(5)--", 200, 4100),
        ("/.env", 200, 812),
    ] {
        let line = format!(
            r#"192.0.2.44 - - [{time}] "GET {target} HTTP/1.1" {status} {bytes} "-" "sqlmap/1.8""#
        );
        let record = parse_line(Format::Web, &line, now)?;
        for signal in detector.observe(&record, rules, &Allowlist::default(), 24) {
            engine.apply(&signal, rules);
        }
    }
    engine.into_ranked().into_iter().next()
}

fn print(text: &str) -> Result<()> {
    Ok(std::io::stdout().lock().write_all(text.as_bytes())?)
}

fn find(given: Option<&Path>) -> Option<PathBuf> {
    match given {
        Some(path) => Some(path.to_path_buf()),
        None => ["awas.yaml", SYSTEM_CONFIG]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.exists()),
    }
}

fn load(given: Option<&Path>) -> Result<Config> {
    let path =
        find(given).context("no awas.yaml here or in /etc/awas; create one with `awas init`")?;
    Config::load(&path)
}

fn scan(
    config: &Config,
    files: &[PathBuf],
    min: Level,
    as_json: bool,
    now: i64,
    style: &Style,
) -> Result<()> {
    let rules = Rules::load(config.rules_dir.as_deref())?;
    let allow = Allowlist::new(&config.allowlist)?;
    let mut detector = Detector::default();
    let mut engine = Engine::new(config.half_life_minutes, 1, Vec::new());
    let mut incidents: Vec<Incident> = Vec::new();
    let (mut lines, mut unknown, mut requests, mut private) = (0_u64, 0_u64, 0_u64, 0_u64);
    for file in files {
        let input: Box<dyn Read> = if file.as_os_str() == "-" {
            Box::new(std::io::stdin())
        } else {
            Box::new(
                std::fs::File::open(file)
                    .with_context(|| format!("cannot read {}", file.display()))?,
            )
        };
        let mut input = BufReader::with_capacity(1 << 20, input);
        let mut line = Vec::new();
        loop {
            line.clear();
            // Bounded, so a file without line breaks cannot fill the memory.
            let limit = 4 << 20;
            if input.by_ref().take(limit).read_until(b'\n', &mut line)? == 0 {
                break;
            }
            let text = tail::to_text(line.strip_suffix(b"\n").unwrap_or(&line));
            if text.is_empty() {
                continue;
            }
            lines += 1;
            let Some(record) = parse_line(Format::Auto, &text, now) else {
                unknown += 1;
                continue;
            };
            if let Record::Web(r) = &record {
                requests += 1;
                private += u64::from(is_private(r.ip));
            }
            for signal in detector.observe(&record, &rules, &allow, config.learning_hours) {
                incidents.extend(engine.apply(&signal, &rules));
            }
        }
    }
    if lines > 0 && unknown == lines {
        bail!(
            "no line was understood. awas reads auth.log, and access logs in the 'combined' format or Caddy's JSON"
        );
    }
    incidents.extend(engine.into_ranked());
    rank(&mut incidents);
    let counts = count_levels(&incidents);
    incidents.retain(|i| i.level >= min);
    if as_json {
        let all: Vec<_> = incidents.iter().map(|i| describe(i, &rules)).collect();
        return print(&format!(
            "{:#}\n",
            json!({"version": 1, "lines": lines, "lines_not_understood": unknown, "incidents": all})
        ));
    }
    let mut out = format!(
        "Read {lines} lines, {unknown} not understood\n{}\n\n",
        level_line(&counts, style)
    );
    if incidents.is_empty() {
        out += "Nothing to show.\n";
    } else {
        out += &incident_table(&incidents, &rules, 20, style);
        for incident in incidents.iter().filter(|i| i.level >= Level::High).take(3) {
            out += &format!(
                "\n{}\n{}",
                style.dim(&"-".repeat(72)),
                explain(incident, &rules, style)
            );
        }
    }
    if requests >= 10 && private == requests {
        out += "\nNote: every visitor has a private address, so awas sees your proxy instead of the visitor.\n";
    }
    print(&out)
}

fn level_line(counts: &[(Level, usize)], style: &Style) -> String {
    let parts: Vec<String> = counts
        .iter()
        .map(|(level, n)| format!("{} {n}", style.level(*level).replace("  ", "")))
        .collect();
    parts.join("   ")
}

fn init(path: &Path) -> Result<()> {
    use std::fmt::Write;
    if path.exists() {
        bail!("{} already exists", path.display());
    }
    let mut sources = String::new();
    let auth = ["/var/log/auth.log", "/var/log/secure"];
    if let Some(log) = auth.iter().find(|p| Path::new(p).exists()) {
        let _ = writeln!(sources, "  - type: ssh\n    path: {log}");
    } else if Path::new("/run/systemd/journal").exists() {
        let _ = writeln!(sources, "  - type: journald");
    }
    for dir in [
        "/var/log/nginx/*access.log",
        "/var/log/apache2/*access.log",
        "/var/log/httpd/*access_log",
        "/var/log/caddy/*.log",
    ] {
        if !crate::watch::expand_path(dir).is_empty() {
            let _ = writeln!(sources, "  - type: web\n    path: {dir}");
        }
    }
    let found = !sources.is_empty();
    if !found {
        sources = "  # No logs found here. Examples:\n  # - type: ssh\n  #   path: /var/log/auth.log\n  # - type: web\n  #   path: /var/log/nginx/*access.log\n".into();
    }
    let data_dir = if path.starts_with("/etc") {
        "/var/lib/awas"
    } else {
        ".awas"
    };
    let text = include_str!("../packaging/awas.yaml")
        .replace("{server}", &serde_json::to_string(&hostname())?)
        .replace("{data_dir}", data_dir)
        .replace("{sources}", sources.trim_end());
    Config::parse(&text).context("the new file is not valid")?;
    let mut file = std::fs::File::create_new(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(text.as_bytes())?;
    println!("Created {}", path.display());
    if found {
        println!("Next: awas doctor, then awas watch");
    } else {
        println!("No logs were found. Add your log files under `sources`, then run awas doctor");
    }
    Ok(())
}

fn watch(config: Config, once: bool, from_start: bool, now: i64) -> Result<()> {
    let interval = Duration::from_secs(config.interval);
    let mut watcher = Watcher::new(config, from_start, now)?;
    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed))?;
    eprintln!(
        "awas {} is watching {}",
        env!("CARGO_PKG_VERSION"),
        watcher.watching()
    );
    while !stop.load(Ordering::Relaxed) {
        let more = watcher.tick(chrono::Utc::now().timestamp())?;
        if more {
            continue;
        }
        if once {
            break;
        }
        let mut waited = Duration::ZERO;
        while waited < interval && !stop.load(Ordering::Relaxed) {
            let step = Duration::from_millis(250);
            std::thread::sleep(step);
            waited += step;
        }
    }
    Ok(())
}

fn status(config: &Config, hours: i64, as_json: bool, now: i64, style: &Style) -> Result<ExitCode> {
    let rules = Rules::load(config.rules_dir.as_deref())?;
    let store = Store::open_read_only(&config.database())?;
    let heartbeat: i64 = store.meta("heartbeat")?.unwrap_or(0);
    let health: BTreeMap<String, Health> = store.meta("health")?.unwrap_or_default();
    let mut incidents = store.incidents_since(now - hours.max(1) * 3_600)?;
    rank(&mut incidents);
    let counts = count_levels(&incidents);
    let limit = HEARTBEAT * 3 + 2 * i64::try_from(config.interval).unwrap_or(i64::MAX / 4);
    let online = now - heartbeat <= limit;
    // Scripts can use the exit code.
    let code = if online {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    };
    if as_json {
        let levels: BTreeMap<&str, usize> = counts.iter().map(|(l, n)| (l.name(), *n)).collect();
        let all: Vec<_> = incidents.iter().map(|i| describe(i, &rules)).collect();
        print(&format!(
            "{:#}\n",
            json!({"version": 1, "server": config.server, "online": online,
            "last_check": heartbeat, "levels": levels, "sources": health, "incidents": all})
        ))?;
        return Ok(code);
    }
    let state = if online {
        style.good("online")
    } else {
        style.bad("OFFLINE")
    };
    let last = if heartbeat == 0 {
        "never".into()
    } else {
        ago(now - heartbeat)
    };
    let mut out = format!(
        "{}  {state}  last check {last}\n\n",
        style.bold(&config.server)
    );
    for (name, h) in &health {
        let detail = match &h.error {
            Some(error) => style.bad(error),
            None if h.unknown > 0 => format!(
                "{} lines since start, {} not understood",
                h.lines, h.unknown
            ),
            None => format!("{} lines since start", h.lines),
        };
        out += &format!("  {name}: {detail}\n");
    }
    out += &format!("\nLast {hours} hours: {}\n\n", level_line(&counts, style));
    if incidents.is_empty() {
        out += "Nothing suspicious.\n";
    } else {
        out += &incident_table(
            &incidents,
            &rules,
            if std::io::stdout().is_terminal() {
                15
            } else {
                1_000
            },
            style,
        );
        out += &format!("\n{}\n", style.dim("Details: awas explain <ID>"));
    }
    print(&out)?;
    Ok(code)
}
