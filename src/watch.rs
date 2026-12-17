//! The watcher: reads every source, scores, saves and notifies, at a fixed interval.

use crate::ai::Ai;
use crate::config::{Config, Source};
use crate::detect::{Detector, Signal};
use crate::engine::Engine;
use crate::http;
use crate::hub::Hub;
use crate::journal::Journal;
use crate::link::{Link, Sender, Settings, merge};
use crate::net::Allowlist;
use crate::notify::{Notifier, digest_text};
use crate::parse::{Format, Record, parse_line};
use crate::rules::Rules;
use crate::slack;
use crate::store::{Save, Store};
use crate::tail::{Position, Tail};
use anyhow::{Context, Result, bail};
use chrono::{Local, Timelike};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::PathBuf;
use std::time::Duration;

const DAY: i64 = 86_400;
/// The least often the heartbeat is written, to spare the disk on quiet servers.
pub const HEARTBEAT: i64 = 30;

/// How one source is doing, for `awas status`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Health {
    pub lines: u64,
    pub unknown: u64,
    pub error: Option<String>,
}

struct LogFile {
    format: Format,
    tail: Tail,
}

pub struct Watcher {
    config: Config,
    rules: Rules,
    allow: Allowlist,
    store: Store,
    engine: Engine,
    detector: Detector,
    notifier: Notifier,
    ai: Ai,
    /// On a main server.
    hub: Option<Hub>,
    /// On an agent: findings go to the main server instead of being scored here.
    sender: Option<Sender>,
    web: ureq::Agent,
    started: i64,
    last_ping: i64,
    ping_failed: bool,
    retry_silent: i64,
    files: BTreeMap<String, LogFile>,
    journal: Option<Journal>,
    health: BTreeMap<String, Health>,
    last_save: i64,
    last_expire: i64,
    _lock: File,
}

impl Watcher {
    pub fn new(config: Config, from_start: bool, now: i64) -> Result<Self> {
        if !config.missing_env.is_empty() {
            bail!(
                "these environment variables are not set: {}",
                config.missing_env.join(", ")
            );
        }
        if config.sources.is_empty() && config.agents.is_none() {
            bail!("no sources configured; add at least one, or run `awas init`");
        }
        std::fs::create_dir_all(&config.data_dir)
            .with_context(|| format!("cannot create {}", config.data_dir.display()))?;
        let lock =
            File::create(config.data_dir.join("awas.lock")).context("cannot create awas.lock")?;
        if lock.try_lock().is_err() {
            bail!(
                "awas is already watching with {}",
                config.data_dir.display()
            );
        }
        let mut store = Store::open(&config.database())?;
        let link: Option<Link> = store.meta("link")?;
        if link.is_some() && config.agents.is_some() {
            bail!("this server has joined a main server, so it cannot accept agents itself");
        }
        let (rules, allow, sender) = match link {
            Some(link) => {
                let settings: Settings = store.meta("settings")?.unwrap_or_default();
                let (rules, allow) = shared(&config, &settings)?;
                (rules, allow, Some(Sender::new(link, &settings)))
            }
            None => {
                let rules = Rules::load(config.rules_dir.as_deref())?;
                (rules, Allowlist::new(&config.allowlist)?, None)
            }
        };
        let positions: BTreeMap<String, Position> = store.meta("positions")?.unwrap_or_default();
        let cursor: Option<String> = store.meta("journal_cursor")?.flatten();
        let detector: Detector = store.meta("detector")?.unwrap_or_default();
        let open = latest_per_source(store.incidents_since(now - DAY)?);
        let engine = Engine::new(config.half_life_minutes, store.next_id()?, open);
        if store.meta::<String>("digest_day")?.is_none() {
            store.set_meta("digest_day", &today())?;
        }
        let journal = config
            .sources
            .iter()
            .any(|s| matches!(s, Source::Journald {}))
            .then(|| Journal::new(cursor, from_start));
        let notifier = Notifier::new(&config.notifications, &config.alerts, &config.server);
        let ai = Ai::new(&config.ai);
        let hub = match &config.agents {
            Some(agents) => Some(Hub::start(&config, agents.listen)?),
            None => None,
        };
        let mut watcher = Self {
            rules,
            allow,
            store,
            engine,
            detector,
            notifier,
            ai,
            hub,
            sender,
            web: http::agent(Duration::from_secs(10)),
            started: now,
            last_ping: 0,
            ping_failed: false,
            retry_silent: 0,
            journal,
            config,
            files: BTreeMap::new(),
            health: BTreeMap::new(),
            last_save: 0,
            last_expire: 0,
            _lock: lock,
        };
        watcher.find_files(&positions, !from_start);
        Ok(watcher)
    }

    /// What is being read, for people.
    pub fn watching(&self) -> String {
        let mut names: Vec<&str> = self.files.keys().map(String::as_str).collect();
        if self.journal.is_some() {
            names.push("journald");
        }
        if names.is_empty() && self.config.sources.is_empty() {
            "its agents only".into()
        } else if names.is_empty() {
            "nothing yet; waiting for the files to appear".into()
        } else {
            names.join(", ")
        }
    }

    /// The other servers involved, for people.
    pub fn connected(&self) -> Option<String> {
        let hub = self
            .hub
            .as_ref()
            .map(|h| format!("accepting agents on {}", h.address));
        let sender = self.sender.as_ref();
        hub.or(sender.map(|s| format!("reporting to the main server {}", s.address())))
    }

    /// Where agents connect.
    pub fn listening(&self) -> Option<std::net::SocketAddr> {
        self.hub.as_ref().map(|h| h.address)
    }

    /// Looks for log files, also new ones that start to match a `*`.
    fn find_files(&mut self, positions: &BTreeMap<String, Position>, from_end: bool) {
        for source in &self.config.sources {
            let (path, format) = match source {
                Source::Ssh { path } => (path, Format::Auth),
                Source::Web { path } => (path, Format::Web),
                Source::Journald {} => continue,
            };
            let found = expand_path(path);
            if found.is_empty() {
                let health = self.health.entry(path.clone()).or_default();
                health.error = Some("no such file".into());
                continue;
            }
            if !found.iter().any(|f| f.to_string_lossy() == *path) {
                self.health.remove(path); // The `*` matches something now.
            }
            for file in found {
                let name = file.to_string_lossy().into_owned();
                self.files.entry(name.clone()).or_insert_with(|| LogFile {
                    format,
                    tail: Tail::new(file, positions.get(&name).copied(), from_end),
                });
            }
        }
    }

    /// One round. Returns whether there is more to read right now.
    pub fn tick(&mut self, now: i64) -> Result<bool> {
        self.find_files(&BTreeMap::new(), false);
        let mut more = false;
        let mut records = Vec::new();
        for (name, file) in &mut self.files {
            let health = self.health.entry(name.clone()).or_default();
            match file.tail.poll() {
                Ok(batch) => {
                    health.error = None;
                    more |= batch.more;
                    for line in batch.lines.iter().filter(|l| !l.is_empty()) {
                        health.lines += 1;
                        match parse_line(file.format, line, now) {
                            Some(record) => records.push(record),
                            None => health.unknown += 1,
                        }
                    }
                }
                Err(error) => report(health, name, &error),
            }
        }
        if let Some(journal) = &mut self.journal {
            let health = self.health.entry("journald".into()).or_default();
            match journal.poll() {
                Ok((found, rest)) => {
                    health.error = None;
                    health.lines += found.len() as u64;
                    more |= rest;
                    records.extend(found);
                }
                Err(error) => report(health, "journald", &error),
            }
        }

        let mut signals = Vec::new();
        for record in records.iter().filter(|r| **r != Record::Other) {
            let hours = self.config.learning_hours;
            signals.extend(
                self.detector
                    .observe(record, &self.rules, &self.allow, hours),
            );
        }
        let busy = !records.is_empty() || now - self.last_save >= HEARTBEAT;
        if self.sender.is_some() {
            if busy {
                self.save(Vec::new(), &merge(signals), 0, now)?;
            }
            self.deliver(now)?;
            self.ping(now);
            return Ok(more);
        }

        let mut scored = 0;
        if self.hub.is_some() {
            for signal in &mut signals {
                signal.server.clone_from(&self.config.server);
            }
            let (received, last) = self.store.inbox()?;
            signals.extend(received);
            scored = last;
        }
        let mut finished = Vec::new();
        for signal in &signals {
            finished.extend(self.engine.apply(signal, &self.rules));
        }
        if busy || scored > 0 {
            self.save(finished, &[], scored, now)?;
        }

        // Saved before asking, so a slow answer cannot lose an incident.
        let min = self.config.alerts.min_level;
        let mut touched = self
            .ai
            .review(self.engine.open_mut(), &self.rules, min, now);
        touched.extend(
            self.notifier
                .send_due(self.engine.open_mut(), &self.rules, now),
        );
        if !touched.is_empty() {
            touched
                .iter()
                .for_each(|source| self.engine.mark_changed(source));
            let changed = self.engine.take_changed();
            self.store.save(&changed, &[])?;
        }
        self.engine.prune(now);
        self.check_agents(now)?;
        self.daily(now)?;
        self.ping(now);
        Ok(more)
    }

    fn deliver(&mut self, now: i64) -> Result<()> {
        let Some(sender) = &mut self.sender else {
            return Ok(());
        };
        let Some(settings) = sender.deliver(&mut self.store, &self.health, now)? else {
            return Ok(());
        };
        // Rules for a newer awas may not work here. Then the old ones stay in use.
        match shared(&self.config, &settings) {
            Ok((rules, allow)) => {
                (self.rules, self.allow) = (rules, allow);
                self.store.set_meta("settings", &settings)?;
                eprintln!("got the allowlist and rules of the main server");
            }
            Err(error) => eprintln!("cannot use the rules of the main server: {error:#}"),
        }
        Ok(())
    }

    /// Tells about agents that went silent, or came back.
    fn check_agents(&mut self, now: i64) -> Result<()> {
        let Some(config) = self
            .config
            .agents
            .as_ref()
            .filter(|_| now >= self.retry_silent)
        else {
            return Ok(());
        };
        for agent in self.store.agents()? {
            let Some(seen) = agent.last_seen else {
                continue;
            };
            // After a pause of this server, agents get time to report again.
            let quiet = now - seen.max(self.started);
            let silent = quiet >= config.silent_after_minutes * 60;
            if silent == agent.silent {
                continue;
            }
            if !silent && seen <= self.started {
                continue;
            }
            let text = if silent {
                format!(
                    "[SILENT] {}: no report for {} minutes. The server, its network or awas is down, or someone stopped awas.",
                    agent.name,
                    (now - seen) / 60
                )
            } else {
                format!("{} reports again.", agent.name)
            };
            eprintln!("{text}");
            let results = self.notifier.broadcast("agent", &text);
            for (name, result) in &results {
                if let Err(error) = result {
                    eprintln!("{name}: {error}");
                }
            }
            if results.is_empty() || results.iter().any(|(_, r)| r.is_ok()) {
                self.store.set_silent(&agent.name, silent)?;
            } else {
                self.retry_silent = now + 300;
                break;
            }
        }
        Ok(())
    }

    fn ping(&mut self, now: i64) {
        let Some(url) = self
            .config
            .alerts
            .ping_url
            .as_ref()
            .filter(|_| now - self.last_ping >= 60)
        else {
            return;
        };
        self.last_ping = now;
        let result = http::ping(&self.web, url);
        if let Err(error) = &result
            && !self.ping_failed
        {
            eprintln!("ping_url: {error}");
        }
        self.ping_failed = result.is_err();
    }

    fn save(
        &mut self,
        mut incidents: Vec<crate::engine::Incident>,
        queue: &[Signal],
        scored: i64,
        now: i64,
    ) -> Result<()> {
        self.detector.prune(now);
        incidents.extend(self.engine.take_changed());
        let positions: BTreeMap<&String, Position> = self
            .files
            .iter()
            .filter_map(|(name, f)| Some((name, f.tail.position()?)))
            .collect();
        let cursor = self.journal.as_ref().and_then(|j| j.cursor.as_ref());
        self.store.save_all(&Save {
            incidents: &incidents,
            queue,
            scored,
            delivered: 0,
            meta: &[
                ("positions", serde_json::to_string(&positions)?),
                ("journal_cursor", serde_json::to_string(&cursor)?),
                ("detector", serde_json::to_string(&self.detector)?),
                ("health", serde_json::to_string(&self.health)?),
                ("next_id", serde_json::to_string(&self.engine.next_id())?),
                ("heartbeat", serde_json::to_string(&now)?),
            ],
        })?;
        self.last_save = now;
        Ok(())
    }

    fn daily(&mut self, now: i64) -> Result<()> {
        if now - self.last_expire >= DAY {
            self.store.expire(now - self.config.retention_days * DAY)?;
            self.last_expire = now;
        }
        let Some(hour) = self.config.alerts.digest_hour else {
            return Ok(());
        };
        let day = today();
        if Local::now().hour() < hour
            || self.store.meta::<String>("digest_day")?.as_ref() == Some(&day)
        {
            return Ok(());
        }
        let mut incidents = self.store.incidents_since(now - DAY)?;
        let agents = self.store.agents()?;
        let silent: Vec<&str> = agents
            .iter()
            .filter(|a| a.silent)
            .map(|a| a.name.as_str())
            .collect();
        let agents = match (agents.len(), silent.is_empty()) {
            (0, _) => String::new(),
            (n, true) => format!("Agents: {n}, all reporting"),
            (n, false) => format!("Agents: {n}, silent: {}", silent.join(", ")),
        };
        let server = &self.config.server;
        let blocks = slack::digest(&mut incidents, &self.rules, server, &agents);
        let text = digest_text(&mut incidents, &self.rules, server);
        let text = format!("{text}\n{agents}");
        for (name, result) in self
            .notifier
            .broadcast_with("digest", text.trim_end(), &blocks)
        {
            if let Err(error) = result {
                eprintln!("{name}: daily summary not sent: {error}");
            }
        }
        self.store.set_meta("digest_day", &day)
    }
}

/// Rules and allowlist of an agent: those of the main server, and its own allowlist.
fn shared(config: &Config, settings: &Settings) -> Result<(Rules, Allowlist)> {
    let allow = [config.allowlist.as_slice(), &settings.allowlist].concat();
    Ok((Rules::with(&settings.rules)?, Allowlist::new(&allow)?))
}

fn report(health: &mut Health, name: &str, error: &anyhow::Error) {
    let text = format!("{error:#}");
    if health.error.as_ref() != Some(&text) {
        eprintln!("{name}: {text}");
    }
    health.error = Some(text);
}

pub fn expand_path(path: &str) -> Vec<PathBuf> {
    glob::glob(path)
        .map(|found| found.flatten().filter(|p| p.is_file()).collect())
        .unwrap_or_default()
}

fn latest_per_source(incidents: Vec<crate::engine::Incident>) -> Vec<crate::engine::Incident> {
    let mut latest: BTreeMap<String, crate::engine::Incident> = BTreeMap::new();
    for incident in incidents {
        if latest
            .get(&incident.source)
            .is_none_or(|other| other.id < incident.id)
        {
            latest.insert(incident.source.clone(), incident);
        }
    }
    latest.into_values().collect()
}

fn today() -> String {
    Local::now().format("%Y-%m-%d").to_string()
}
