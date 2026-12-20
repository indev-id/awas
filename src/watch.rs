//! The watcher: reads every source, scores, saves and notifies, at a fixed interval.

use crate::ai::Ai;
use crate::config::{Config, Source};
use crate::detect::{Detector, Signal};
use crate::engine::{Engine, Incident};
use crate::http;
use crate::hub::Hub;
use crate::ignore::Ignores;
use crate::journal::Journal;
use crate::link::{Link, Sender, Settings, merge};
use crate::net::Allowlist;
use crate::notify::{Notifier, digest_text};
use crate::parse::{Format, Record, parse_line};
use crate::rules::Rules;
use crate::slack;
use crate::store::{Save, Store};
use crate::tail::{Offsets, Position, Tail};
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
/// A source that does not work for this long is reported.
pub const BLIND: i64 = 600;
/// Findings an agent keeps in memory while it cannot save them.
const MAX_UNSAVED: usize = 50_000;
/// Files with a lot to read that are read in one round, 1 MB each.
const MAX_READS: usize = 4;
const DATABASE: &str = "database";

/// How one source is doing, for `awas status`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Health {
    pub lines: u64,
    pub unknown: u64,
    pub error: Option<String>,
    /// Since when there is an error.
    #[serde(default)]
    pub since: Option<i64>,
    /// When the last line came.
    #[serde(default)]
    pub last: Option<i64>,
}

struct LogFile {
    format: Format,
    tail: Tail,
    /// Found through a `*`.
    listed: bool,
    /// Lines since the last check of the format, and how many were not understood.
    recent: (u64, u64),
    /// When awas had read everything.
    caught_up: Option<i64>,
    /// How many times in a row new lines had a wrong time.
    off: u32,
    /// What is wrong with the lines.
    problem: Option<String>,
}

/// Something that does not work, so awas may miss attacks.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Blind {
    since: i64,
    told: bool,
}

pub struct Watcher {
    config: Config,
    rules: Rules,
    allow: Allowlist,
    ignores: Ignores,
    /// The last `awas resolve` that was applied.
    resolved_seq: i64,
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
    offsets: Offsets,
    last_read: String,
    journal: Option<Journal>,
    health: BTreeMap<String, Health>,
    last_save: i64,
    last_expire: i64,
    /// When to save the detector again, which can be large.
    save_detector: i64,
    /// The last message from agents that was scored.
    scored: i64,
    /// Not saved yet: incidents that are over, and what an agent found.
    finished: Vec<Incident>,
    unsent: Vec<Signal>,
    blind: BTreeMap<String, Blind>,
    retry_blind: i64,
    retry_daily: i64,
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
        // Rewrites the file once; with too little disk for that, awas still runs.
        match store.compact_from_now_on() {
            Ok(true) => eprintln!("converted the database once, so that it can shrink"),
            Ok(false) => {}
            Err(e) => eprintln!("could not convert the database so that it can shrink: {e:#}"),
        }
        let positions: BTreeMap<String, Position> = store.meta("positions")?.unwrap_or_default();
        let cursor: Option<String> = store.meta("journal_cursor")?.flatten();
        let detector: Detector = store.meta("detector")?.unwrap_or_default();
        let mut recent = store.incidents_since(now - 7 * DAY)?;
        let quiet = config.resolve_after_hours * 3_600;
        let resolved = store.resolutions()?;
        recent.retain(|i| !i.is_over(now, quiet) && !resolved.contains_key(&i.id));
        let (_, resolved_seq) = store.resolved_after(0)?;
        let open = latest_per_source(recent);
        let blind = store.meta("blind")?.unwrap_or_default();
        let added: Vec<crate::ignore::IgnoreRule> = store.meta("ignores")?.unwrap_or_default();
        let mut ignores = Ignores::new(&config.ignore, &added)?;
        ignores.hits = store.meta("ignore_hits")?.unwrap_or_default();
        ignores.forget_removed();
        let engine =
            Engine::new(config.half_life_minutes, store.next_id()?, open).resolve_after(quiet);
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
            ignores,
            resolved_seq,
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
            offsets: Offsets::default(),
            last_read: String::new(),
            health: BTreeMap::new(),
            last_save: 0,
            last_expire: 0,
            save_detector: 0,
            scored: 0,
            finished: Vec::new(),
            unsent: Vec::new(),
            blind,
            retry_blind: 0,
            retry_daily: 0,
            _lock: lock,
        };
        watcher.offsets.resume(&positions, now);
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
                Source::Database { path } => (path, Format::Database),
                Source::Journald {} => continue,
            };
            let found = expand_path(path);
            if found.is_empty() {
                let health = self.health.entry(path.clone()).or_default();
                report(health, path, "no such file");
                continue;
            }
            let listed = !found.iter().any(|f| f.to_string_lossy() == *path);
            if listed {
                self.health.remove(path); // The `*` matches something now.
            }
            for file in found {
                let name = file.to_string_lossy().into_owned();
                self.files.entry(name.clone()).or_insert_with(|| LogFile {
                    format,
                    tail: Tail::new(file, positions.get(&name).copied(), from_end),
                    listed,
                    recent: (0, 0),
                    caught_up: None,
                    off: 0,
                    problem: None,
                });
            }
        }
    }

    /// One round. Returns whether there is more to read right now.
    ///
    /// Nothing that goes wrong here may stop awas: it keeps watching and tells about it.
    pub fn tick(&mut self, now: i64) -> bool {
        self.find_files(&BTreeMap::new(), false);
        self.check_ignores();
        self.check_resolved();
        self.detector.at(now);
        let before = self.health.values().map(|h| h.lines).sum::<u64>();
        let mut more = false;
        // One file after the other, and not too much before saving, so neither their number nor
        // their size matters for the memory. The next round goes on where this one ended.
        let mut names: Vec<String> = self.files.keys().cloned().collect();
        let first = names.partition_point(|name| *name <= self.last_read);
        names.rotate_left(first);
        let mut long = 0;
        for name in names {
            if long >= MAX_READS {
                more = true;
                break;
            }
            let Some(mut file) = self.files.remove(&name) else {
                continue;
            };
            let (rest, gone) = self.read(&name, &mut file, now);
            more |= rest;
            long += usize::from(rest);
            if gone {
                self.health.remove(&name);
            } else {
                self.files.insert(name.clone(), file);
            }
            self.last_read = name;
        }
        self.offsets.forget(now);
        if let Some(journal) = &mut self.journal {
            let health = self.health.entry("journald".into()).or_default();
            match journal.poll() {
                Ok((found, rest)) => {
                    health.error = None;
                    health.lines += found.len() as u64;
                    if !found.is_empty() {
                        health.last = Some(now);
                    }
                    more |= rest;
                    self.score(&found);
                }
                Err(error) => report(health, "journald", &format!("{error:#}")),
            }
        }
        let after = self.health.values().map(|h| h.lines).sum::<u64>();
        let mut busy = after != before || now - self.last_save >= HEARTBEAT;

        if self.sender.is_some() {
            if busy {
                self.save(now);
            }
            let result = self.deliver(now).and_then(|()| self.tidy(now));
            self.check_database(result.err());
            self.check_sources(now);
            self.ping(now);
            return more;
        }

        if self.hub.is_some() {
            match self.store.inbox(self.scored) {
                Ok((mut received, last)) => {
                    busy |= last > self.scored;
                    self.scored = last;
                    received.retain(|signal| !self.ignores.ignores(signal, now));
                    self.apply(&received);
                }
                Err(error) => self.check_database(Some(error)),
            }
        }
        if busy {
            self.save(now);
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
            self.save(now);
        }
        self.engine.prune(now);
        let result = self.check_agents(now).and_then(|()| self.daily(now));
        if let Err(error) = result {
            self.check_database(Some(error));
        }
        self.check_sources(now);
        self.ping(now);
        more
    }

    /// Reads and scores what is new in one file. Returns whether there is more, and whether the
    /// file is gone for good.
    fn read(&mut self, name: &str, file: &mut LogFile, now: i64) -> (bool, bool) {
        let health = self.health.entry(name.into()).or_default();
        let batch = match file.tail.poll(&mut self.offsets, now) {
            Ok(batch) => batch,
            Err(error) => {
                let gone = file.listed && !std::path::Path::new(name).exists();
                report(health, name, &format!("{error:#}"));
                return (false, gone);
            }
        };
        let mut records = Vec::new();
        let (mut lines, mut unknown) = (0, 0);
        for line in batch.lines.iter().filter(|l| !l.is_empty()) {
            lines += 1;
            match parse_line(file.format, line, now) {
                Some(record) => records.push(record),
                None => unknown += 1,
            }
        }
        if lines > 0 {
            health.lines += lines;
            health.unknown += unknown;
            health.last = Some(now);
            let newest = records.iter().filter_map(Record::ts).max();
            let patience = 120 + 2 * i64::try_from(self.config.interval).unwrap_or(0);
            file.check(lines, unknown, newest, now, patience);
        }
        file.caught_up = (!batch.more).then_some(now);
        let problem = if batch.missing {
            Some("no such file")
        } else {
            file.problem.as_deref()
        };
        match problem {
            Some(problem) => report(health, name, problem),
            None => health.error = None,
        }
        let gone = file.listed && batch.missing && lines == 0 && !batch.more;
        drop(batch);
        self.score(&records);
        (file.caught_up.is_none(), gone)
    }

    fn score(&mut self, records: &[Record]) {
        let mut signals = Vec::new();
        for record in records.iter().filter(|r| **r != Record::Other) {
            let hours = self.config.learning_hours;
            signals.extend(
                self.detector
                    .observe(record, &self.rules, &self.allow, hours),
            );
        }
        let now = chrono::Utc::now().timestamp();
        signals.retain(|signal| !self.ignores.ignores(signal, now));
        if signals.is_empty() {
            return;
        }
        if self.sender.is_some() {
            self.unsent.append(&mut signals);
            self.unsent = merge(std::mem::take(&mut self.unsent));
            if self.unsent.len() > MAX_UNSAVED {
                self.unsent.retain(|signal| signal.floor.is_some());
                self.unsent.truncate(MAX_UNSAVED);
            }
            return;
        }
        if self.hub.is_some() {
            for signal in &mut signals {
                signal.server.clone_from(&self.config.server);
            }
        }
        self.apply(&signals);
    }

    fn apply(&mut self, signals: &[Signal]) {
        for signal in signals {
            let finished = self.engine.apply(signal, &self.rules);
            if self.finished.len() < MAX_UNSAVED {
                self.finished.extend(finished);
            }
        }
    }

    /// Closes incidents that were resolved with `awas resolve`, so new activity starts a new one.
    fn check_resolved(&mut self) {
        match self.store.resolved_after(self.resolved_seq) {
            Ok((ids, last)) => {
                self.resolved_seq = last;
                for id in ids {
                    if let Some(incident) = self.engine.close(id)
                        && self.finished.len() < MAX_UNSAVED
                    {
                        self.finished.push(incident);
                    }
                }
            }
            Err(error) => eprintln!("resolved incidents: {error:#}"),
        }
    }

    /// Takes rules from `awas ignore add` and `remove` without a restart.
    fn check_ignores(&mut self) {
        let added = match self.store.meta::<Vec<crate::ignore::IgnoreRule>>("ignores") {
            Ok(added) => added.unwrap_or_default(),
            Err(error) => {
                eprintln!("ignore rules: {error:#}");
                return;
            }
        };
        for problem in self.ignores.update(&self.config.ignore, &added) {
            eprintln!("left out: {problem}");
        }
    }

    /// A full disk, for example. awas goes on from memory, and tells about it.
    fn check_database(&mut self, error: Option<anyhow::Error>) {
        if let Some(error) = error {
            let health = self.health.entry(DATABASE.into()).or_default();
            report(health, DATABASE, &format!("{error:#}"));
        }
    }

    /// Tells when awas cannot see something for a while, here or on an agent.
    fn check_sources(&mut self, now: i64) {
        let mut broken: BTreeMap<String, String> = BTreeMap::new();
        for (name, health) in &mut self.health {
            match &health.error {
                Some(error) => {
                    health.since.get_or_insert(now);
                    broken.insert(name.clone(), error.clone());
                }
                None => health.since = None,
            }
        }
        if self.hub.is_some() {
            for agent in self.store.agents().unwrap_or_default() {
                for (name, health) in &agent.info.sources {
                    if let Some(error) = &health.error {
                        broken.insert(format!("{}: {name}", agent.name), error.clone());
                    }
                }
            }
        }
        let mut changed = false;
        for name in broken.keys() {
            let new = Blind {
                since: now,
                told: false,
            };
            self.blind.entry(name.clone()).or_insert(new);
        }
        // After a start it takes a while to see that something is still broken.
        let sure = now - self.started >= BLIND;
        let mut works = Vec::new();
        self.blind.retain(|name, blind| {
            let keep = broken.contains_key(name) || (blind.told && !sure);
            if !keep && blind.told {
                works.push(name.clone());
            }
            keep
        });
        if !works.is_empty() {
            changed = true;
            self.tell(&format!("Awas can read this again: {}", works.join(", ")));
        }
        if now >= self.retry_blind {
            let new: Vec<String> = self
                .blind
                .iter()
                .filter(|(name, blind)| {
                    let wait = if *name == DATABASE { 60 } else { BLIND };
                    !blind.told && now - blind.since >= wait
                })
                .map(|(name, _)| name.clone())
                .collect();
            if !new.is_empty() {
                let list: Vec<String> = new
                    .iter()
                    .take(10)
                    .filter_map(|name| Some(format!("- {name}: {}", broken.get(name)?)))
                    .collect();
                let text = format!(
                    "Awas [BLIND] {}: it has a problem and may miss attacks.\n{}",
                    self.config.server,
                    list.join("\n")
                );
                if self.tell(&text) {
                    changed = true;
                    for name in &new {
                        if let Some(blind) = self.blind.get_mut(name) {
                            blind.told = true;
                        }
                    }
                } else {
                    self.retry_blind = now + 300;
                }
            }
        }
        if changed && let Err(error) = self.store.set_meta("blind", &self.blind) {
            self.check_database(Some(error));
        }
    }

    /// Sends a message about awas itself. Returns whether somebody got it, or nobody could.
    fn tell(&self, text: &str) -> bool {
        eprintln!("{text}");
        if self.sender.is_some() {
            return true; // The main server tells about it.
        }
        let results = self.notifier.broadcast("awas", text);
        for (name, result) in &results {
            if let Err(error) = result {
                eprintln!("{name}: {error}");
            }
        }
        results.is_empty() || results.iter().any(|(_, r)| r.is_ok())
    }

    /// Problems of this server that were told, for the summary and the ping.
    fn problems(&self) -> Vec<&str> {
        self.blind
            .iter()
            .filter(|(name, blind)| blind.told && self.health.contains_key(*name))
            .map(|(name, _)| name.as_str())
            .collect()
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
                    "Awas [SILENT] {}: no report for {} minutes. The server, its network or awas is down, or someone stopped awas.",
                    agent.name,
                    (now - seen) / 60
                )
            } else {
                format!("Awas: {} reports again.", agent.name)
            };
            if self.tell(&text) {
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
            .filter(|_| now - self.last_ping >= 60 && self.problems().is_empty())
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

    fn save(&mut self, now: i64) {
        match self.try_save(now) {
            Ok(()) => {
                self.engine.saved();
                self.finished.clear();
                self.unsent.clear();
                self.last_save = now;
                self.health.remove(DATABASE);
            }
            // Everything stays in memory for the next time.
            Err(error) => self.check_database(Some(error)),
        }
    }

    fn try_save(&mut self, now: i64) -> Result<()> {
        let mut incidents = self.engine.changed();
        incidents.extend(self.finished.iter().cloned());
        let positions: BTreeMap<&String, Position> = self
            .files
            .iter()
            .filter_map(|(name, f)| Some((name, f.tail.position(&self.offsets)?)))
            .collect();
        let cursor = self.journal.as_ref().and_then(|j| j.cursor.as_ref());
        let mut meta = vec![
            ("positions", serde_json::to_string(&positions)?),
            ("journal_cursor", serde_json::to_string(&cursor)?),
            ("health", serde_json::to_string(&self.health)?),
            ("next_id", serde_json::to_string(&self.engine.next_id())?),
            ("heartbeat", serde_json::to_string(&now)?),
            ("ignore_hits", serde_json::to_string(&self.ignores.hits)?),
        ];
        if now >= self.save_detector {
            self.detector.prune(now);
            let text = serde_json::to_string(&self.detector)?;
            // At most 64 KB per second on average, to spare the disk during a flood.
            self.save_detector = now + i64::try_from(text.len() / 65_536).unwrap_or(0);
            meta.push(("detector", text));
        }
        self.store.save_all(&Save {
            incidents: &incidents,
            queue: &self.unsent,
            scored: self.scored,
            delivered: 0,
            meta: &meta,
        })
    }

    /// Once an hour: deletes old incidents, keeps the database below its limit, and gives free
    /// space back to the disk, for example after a flood or after the main server was away.
    fn tidy(&mut self, now: i64) -> Result<()> {
        if now - self.last_expire < 3_600 {
            return Ok(());
        }
        self.last_expire = now;
        let max = self.config.max_database_mb * 1_048_576;
        let deleted = self.store.tidy(now, self.config.retention_days, max)?;
        if deleted > 0 {
            eprintln!(
                "the database reached {} MB: deleted {deleted} old incidents, the least serious first",
                self.config.max_database_mb
            );
        }
        Ok(())
    }

    fn daily(&mut self, now: i64) -> Result<()> {
        self.tidy(now)?;
        let Some(hour) = self.config.alerts.digest_hour else {
            return Ok(());
        };
        let day = today();
        if now < self.retry_daily
            || Local::now().hour() < hour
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
        let agents = match self.problems().as_slice() {
            [] => agents,
            list => format!("{agents}\nawas cannot read: {}", list.join(", "))
                .trim_start()
                .to_string(),
        };
        let server = &self.config.server;
        let blocks = slack::digest(&mut incidents, &self.rules, server, &agents);
        let text = digest_text(&mut incidents, &self.rules, server);
        let text = format!("{text}\n{agents}");
        let results = self
            .notifier
            .broadcast_with("digest", text.trim_end(), &blocks);
        for (name, result) in &results {
            if let Err(error) = result {
                eprintln!("{name}: daily summary not sent: {error}");
            }
        }
        if !results.is_empty() && results.iter().all(|(_, r)| r.is_err()) {
            self.retry_daily = now + 1_800;
            return Ok(());
        }
        self.store.set_meta("digest_day", &day)
    }
}

impl Drop for Watcher {
    /// Saves what is only saved now and then.
    fn drop(&mut self) {
        self.save_detector = 0;
        let now = self.last_save;
        if now > 0 {
            self.save(now);
        }
    }
}

impl LogFile {
    /// Looks for signs that awas reads this file, but does not understand it.
    fn check(&mut self, lines: u64, unknown: u64, newest: Option<i64>, now: i64, patience: i64) {
        self.recent.0 += lines;
        self.recent.1 += unknown;
        let (all, bad) = self.recent;
        if all >= 100 || (all >= 20 && bad == all) {
            self.recent = (0, 0);
            self.problem = (bad * 100 > all * self.format.tolerance())
                .then(|| "most lines are not understood; try `awas doctor`".into());
        }
        // Only new lines can tell whether the clocks agree.
        let live = self.caught_up.is_some_and(|at| now - at <= patience);
        if let Some(newest) = newest.filter(|_| live) {
            let hours = (newest - now + if newest > now { 1_800 } else { -1_800 }) / 3_600;
            let was_off = self.off >= 3;
            self.off = if hours == 0 { 0 } else { self.off + 1 };
            if self.off == 3 {
                self.problem = Some(format!(
                    "its times are {} hours {}; check the time zone of awas and of the log",
                    hours.abs(),
                    if hours > 0 { "ahead" } else { "behind" }
                ));
            } else if was_off && self.off == 0 {
                self.problem = None;
            }
        }
    }
}

/// Rules and allowlist of an agent: those of the main server, and its own allowlist.
fn shared(config: &Config, settings: &Settings) -> Result<(Rules, Allowlist)> {
    let allow = [config.allowlist.as_slice(), &settings.allowlist].concat();
    Ok((Rules::with(&settings.rules)?, Allowlist::new(&allow)?))
}

fn report(health: &mut Health, name: &str, error: &str) {
    if health.error.as_deref() != Some(error) {
        eprintln!("{name}: {error}");
        health.error = Some(error.to_string());
    }
}

/// Rotated logs that cannot be read.
const PACKED: [&str; 5] = ["gz", "bz2", "xz", "zst", "zip"];

pub fn expand_path(path: &str) -> Vec<PathBuf> {
    glob::glob(path)
        .map(|found| {
            let packed = |p: &PathBuf| {
                p.extension()
                    .is_some_and(|e| PACKED.iter().any(|packed| e == *packed))
            };
            found
                .flatten()
                .filter(|p| p.is_file() && !packed(p))
                .collect()
        })
        .unwrap_or_default()
}

fn latest_per_source(incidents: Vec<Incident>) -> Vec<Incident> {
    let mut latest: BTreeMap<String, Incident> = BTreeMap::new();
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
