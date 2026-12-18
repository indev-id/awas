//! The commands.

use crate::ai::{Ai, facts};
use crate::config::{Config, SYSTEM_CONFIG, hostname};
use crate::detect::Detector;
use crate::engine::{Engine, Incident, Level, rank};
use crate::hub::invite;
use crate::link::{self, JoinCode, Link, LinkState};
use crate::net::{Allowlist, is_cloudflare, is_private, proxy};
use crate::notify::Notifier;
use crate::parse::{Format, Record, parse_line};
use crate::render::{Style, ago, describe, explain, incident_table};
use crate::rules::Rules;
use crate::store::{Agent, Store, count_levels};
use crate::watch::{BLIND, HEARTBEAT, Health, Watcher};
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
    /// Servers that report to this one
    #[command(subcommand)]
    Agent(AgentCommand),
    /// Report to a main server from now on, instead of alerting from here
    Join {
        /// From `awas agent add` on the main server
        code: String,
    },
    /// Stop reporting to the main server
    Leave,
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

#[derive(Subcommand)]
enum AgentCommand {
    /// Get the command that connects another server
    Add { name: String },
    /// Show all agents
    List,
    /// Stop accepting an agent. Its incidents stay
    Remove { name: String },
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
        Command::Agent(command) => agent(&config()?, command, now, &style)?,
        Command::Join { code } => join_main(cli.config.as_deref(), code)?,
        Command::Leave => {
            let mut store = Store::open(&config()?.database())?;
            if store.meta::<Link>("link")?.is_none() {
                bail!("this server does not report to a main server");
            }
            store.leave()?;
            println!("This server works on its own again. Restart awas to apply it.");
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
                &format!("Awas on {} can reach you here.", config.server),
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
    let (mut lines, mut unknown) = (0_u64, 0_u64);
    let (mut requests, mut private, mut cloudflare) = (0_u64, 0_u64, 0_u64);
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
                cloudflare += u64::from(is_cloudflare(r.ip));
            }
            for signal in detector.observe(&record, &rules, &allow, config.learning_hours) {
                incidents.extend(engine.apply(&signal, &rules));
            }
        }
    }
    if lines > 0 && unknown == lines {
        bail!(
            "no line was understood. awas reads auth.log, access logs of web servers, and logs of Redis, MongoDB, PostgreSQL, MySQL and MariaDB"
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
    if let Some(text) = proxy(requests, private, cloudflare) {
        out += &format!(
            "\nNote: {text}, so awas sees your proxy instead of the visitor. See `awas doctor`.\n"
        );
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
        "/var/log/lighttpd/*access.log",
        "/var/log/haproxy.log",
        "/var/log/traefik/*access*.log",
        "/usr/local/lsws/logs/*access.log",
        "/var/log/tomcat*/localhost_access_log*.txt",
    ] {
        if !crate::watch::expand_path(dir).is_empty() {
            let _ = writeln!(sources, "  - type: web\n    path: {dir}");
        }
    }
    for dir in [
        "/var/log/redis/*.log",
        "/var/log/valkey/*.log",
        "/var/log/mongodb/*.log",
        "/var/log/postgresql/*.log",
        "/var/lib/pgsql/data/log/*.log",
        "/var/log/mysql/error.log",
        "/var/log/mysqld.log",
        "/var/log/mariadb/*.log",
    ] {
        if !crate::watch::expand_path(dir).is_empty() {
            let _ = writeln!(sources, "  - type: database\n    path: {dir}");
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

fn agent(config: &Config, command: &AgentCommand, now: i64, style: &Style) -> Result<()> {
    let mut store = Store::open(&config.database())?;
    match command {
        AgentCommand::Add { name } => {
            let code = invite(&mut store, config, name, now)?;
            println!(
                "Run this on {name}. It works once, within a day:\n\n  sudo awas join {code}\n"
            );
        }
        AgentCommand::List => {
            let agents = store.agents()?;
            if agents.is_empty() {
                println!("No agents yet. Add one with: awas agent add <NAME>");
            }
            print(&agent_lines(&agents, config, now, style))?;
        }
        AgentCommand::Remove { name } => {
            if !store.remove_agent(name)? {
                bail!("there is no agent {name}");
            }
            println!("{name} can no longer report to this server.");
        }
    }
    Ok(())
}

fn agent_lines(agents: &[Agent], config: &Config, now: i64, style: &Style) -> String {
    let limit = config.agents.as_ref().map_or(5, |a| a.silent_after_minutes) * 60;
    let width = agents.iter().map(|a| a.name.len()).max().unwrap_or(0);
    let mut out = String::new();
    for agent in agents {
        let Some(seen) = agent.last_seen else {
            out += &format!(
                "  {:<width$}  {}\n",
                agent.name,
                style.dim("has not joined yet")
            );
            continue;
        };
        let state = if now - seen < limit {
            style.good("online")
        } else {
            style.bad("SILENT")
        };
        out += &format!(
            "  {:<width$}  {state}  last report {}",
            agent.name,
            ago(now - seen)
        );
        let info = &agent.info;
        if info.waiting > 0 {
            out += &format!(", {} more findings on their way", info.waiting);
        }
        out += &format!("  {}\n", style.dim(&info.version));
        if info.clock.abs() > 120 {
            let text = format!("its clock is off by {} minutes", info.clock.abs() / 60);
            out += &format!("  {:<width$}  {}\n", "", style.bad(&text));
        }
        for (name, health) in &info.sources {
            if let Some(error) = &health.error {
                let text = style.bad(&format!("{name}: {error}"));
                out += &format!("  {:<width$}  {text}\n", "");
            }
        }
    }
    out
}

fn join_main(given: Option<&Path>, code: &str) -> Result<()> {
    let code = JoinCode::read(code)?;
    let path = match find(given).filter(|p| p.exists()) {
        Some(path) => path,
        None => {
            let system = doctor::running_as_root();
            let default = PathBuf::from(if system { SYSTEM_CONFIG } else { "awas.yaml" });
            let path = given.map_or(default, Path::to_path_buf);
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)
                    .with_context(|| format!("cannot create {}", dir.display()))?;
            }
            init(&path)?;
            path
        }
    };
    let config = Config::load(&path)?;
    if config.agents.is_some() {
        bail!(
            "{} has an `agents` section, so this is a main server",
            path.display()
        );
    }
    // Opened first: a code works once, so it must not be used up when saving is impossible.
    let mut store = Store::open(&config.database())?;
    store.set_meta("link_state", &LinkState::default())?;
    let link = link::join(&code)?;
    store.set_meta("link", &link)?;
    println!("Joined {} as {}.", link.address, link.name);
    if !config.notifications.is_empty() || config.ai.is_set() {
        println!(
            "Alerts and AI now come from the main server; you can remove their keys from {}.",
            path.display()
        );
    }
    println!("Next: restart awas, or start it with `awas watch`.");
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
    if let Some(connected) = watcher.connected() {
        eprintln!("{connected}");
    }
    while !stop.load(Ordering::Relaxed) {
        let more = watcher.tick(chrono::Utc::now().timestamp());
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
    let link: Option<Link> = store.meta("link")?;
    let link_state: LinkState = store.meta("link_state")?.unwrap_or_default();
    let agents = if link.is_some() {
        Vec::new()
    } else {
        store.agents()?
    };
    let mut incidents = store.incidents_since(now - hours.max(1) * 3_600)?;
    rank(&mut incidents);
    let counts = count_levels(&incidents);
    let limit = HEARTBEAT * 3 + 2 * i64::try_from(config.interval).unwrap_or(i64::MAX / 4);
    let online = now - heartbeat <= limit;
    let blind = health
        .values()
        .any(|h| h.since.is_some_and(|since| now - since >= BLIND));
    // Scripts can use the exit code.
    let code = if online && !blind {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    };
    if as_json {
        let levels: BTreeMap<&str, usize> = counts.iter().map(|(l, n)| (l.name(), *n)).collect();
        let all: Vec<_> = incidents.iter().map(|i| describe(i, &rules)).collect();
        let silent = config.agents.as_ref().map_or(5, |a| a.silent_after_minutes) * 60;
        let agents_json: Vec<_> = agents
            .iter()
            .map(|a| {
                json!({"name": a.name, "last_report": a.last_seen, "version": a.info.version,
                    "online": a.last_seen.is_some_and(|seen| now - seen < silent),
                    "waiting": a.info.waiting, "sources": a.info.sources})
            })
            .collect();
        let main = match &link {
            Some(link) => json!({"address": link.address, "last_contact": link_state.last_contact,
                "error": link_state.error, "waiting": store.queue(1)?.1}),
            None => serde_json::Value::Null,
        };
        print(&format!(
            "{:#}\n",
            json!({"version": 1, "server": config.server, "online": online,
            "last_check": heartbeat, "levels": levels, "sources": health, "incidents": all, "agents": agents_json, "main": main})
        ))?;
        return Ok(code);
    }
    let state = if online && blind {
        style.bad("online, but it cannot read everything")
    } else if online {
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
        style.bold(link.as_ref().map_or(&config.server, |l| &l.name))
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
        let detail = match h.last {
            Some(last) => format!("{detail}, last one {}", ago(now - last)),
            None => detail,
        };
        out += &format!("  {name}: {detail}\n");
    }
    if let Some(link) = &link {
        let waiting = store.queue(1)?.1;
        let state = match &link_state.error {
            Some(error) => format!("{}; {waiting} findings wait", style.bad(error)),
            None if link_state.last_contact == 0 => "no contact yet; restart awas".into(),
            None => format!("last contact {}", ago(now - link_state.last_contact)),
        };
        out += &format!("\nReports to {} as {}: {state}\n", link.address, link.name);
        out += "Incidents are on the main server.\n";
        print(&out)?;
        return Ok(code);
    }
    if !agents.is_empty() {
        out += &format!(
            "\n{}\n{}",
            style.bold("Agents"),
            agent_lines(&agents, config, now, style)
        );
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
