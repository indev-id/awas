//! The watcher: reads every source, scores, saves and notifies, at a fixed interval.

use crate::ai::Ai;
use crate::config::{Config, Source};
use crate::detect::Detector;
use crate::engine::Engine;
use crate::journal::Journal;
use crate::net::Allowlist;
use crate::notify::{Notifier, digest_text};
use crate::parse::{Format, Record, parse_line};
use crate::rules::Rules;
use crate::store::Store;
use crate::tail::{Position, Tail};
use anyhow::{Context, Result, bail};
use chrono::{Local, Timelike};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::PathBuf;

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
        if config.sources.is_empty() {
            bail!("no sources configured; add at least one, or run `awas init`");
        }
        let rules = Rules::load(config.rules_dir.as_deref())?;
        let allow = Allowlist::new(&config.allowlist)?;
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
        let mut watcher = Self {
            rules,
            allow,
            store,
            engine,
            detector,
            notifier,
            ai,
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
        if names.is_empty() {
            "nothing yet; waiting for the files to appear".into()
        } else {
            names.join(", ")
        }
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

        let busy = !records.is_empty();
        let mut finished = Vec::new();
        for record in records.iter().filter(|r| **r != Record::Other) {
            let hours = self.config.learning_hours;
            for signal in self
                .detector
                .observe(record, &self.rules, &self.allow, hours)
            {
                finished.extend(self.engine.apply(&signal, &self.rules));
            }
        }
        if busy || now - self.last_save >= HEARTBEAT {
            self.save(finished, now)?;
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
        self.daily(now)?;
        Ok(more)
    }

    fn save(&mut self, mut incidents: Vec<crate::engine::Incident>, now: i64) -> Result<()> {
        self.detector.prune(now);
        incidents.extend(self.engine.take_changed());
        let positions: BTreeMap<&String, Position> = self
            .files
            .iter()
            .filter_map(|(name, f)| Some((name, f.tail.position()?)))
            .collect();
        let cursor = self.journal.as_ref().and_then(|j| j.cursor.as_ref());
        self.store.save(
            &incidents,
            &[
                ("positions", serde_json::to_string(&positions)?),
                ("journal_cursor", serde_json::to_string(&cursor)?),
                ("detector", serde_json::to_string(&self.detector)?),
                ("health", serde_json::to_string(&self.health)?),
                ("next_id", serde_json::to_string(&self.engine.next_id())?),
                ("heartbeat", serde_json::to_string(&now)?),
            ],
        )?;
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
        let text = digest_text(&mut incidents, &self.rules, &self.config.server);
        for (name, result) in self.notifier.broadcast("digest", &text) {
            if let Err(error) = result {
                eprintln!("{name}: daily summary not sent: {error}");
            }
        }
        self.store.set_meta("digest_day", &day)
    }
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
