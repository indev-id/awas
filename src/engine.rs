//! Scoring. Each source has at most one open incident, whose score grows with every signal
//! and fades with time.
//!
//! Attempts alone never score above [`ATTEMPT_CAP`]: "critical" always means there is evidence
//! that something worked. What every server on the internet gets all day stays at [`NOISE_CAP`],
//! however much variety it has, unless somebody keeps working on one app.

use crate::ai::Opinion;
use crate::detect::Signal;
use crate::rules::Rules;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const ATTEMPT_CAP: f64 = 79.0;
const HIGH: f64 = 50.0;
/// The most that random scanning and password guessing can score.
pub const NOISE_CAP: f64 = 49.0;
/// So many attacks on the input of existing pages are more than a scanner passing by tries.
pub const MANY_ATTACKS: u64 = 100;
/// An incident ends after a day without signals.
/// Without new activity for this long, an incident is resolved. `resolve_after_hours` changes it.
pub const QUIET: i64 = 86_400;
const MAX_OPEN: usize = 20_000;
/// An incident whose alert could not be sent yet is kept this long.
const WAITING: i64 = 7 * 86_400;
const SEVERAL_SERVERS: &str = "fleet.several-servers";

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub const ALL: [Self; 4] = [Self::Critical, Self::High, Self::Medium, Self::Low];

    pub fn of(score: f64) -> Self {
        match score {
            s if s >= 80.0 => Self::Critical,
            s if s >= HIGH => Self::High,
            s if s >= 20.0 => Self::Medium,
            _ => Self::Low,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Hit {
    pub count: u64,
    pub points: f64,
    pub last: i64,
    pub sample: String,
    /// How many of them the web server answered with content.
    #[serde(default)]
    pub answered: u64,
    /// How many were attacks on the input of a page that exists.
    #[serde(default)]
    pub on_app: u64,
    /// The strongest evidence this rule gave.
    #[serde(default)]
    pub floor: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Told {
    pub at: i64,
    pub proofs: u64,
    /// How many rules had evidence.
    pub kinds: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub id: i64,
    pub source: String,
    pub first_seen: i64,
    pub last_seen: i64,
    /// Highest score reached. The level follows it, so an alert never loses its incident.
    pub score: f64,
    pub level: Level,
    pub events: u64,
    pub rules: BTreeMap<String, Hit>,
    pub targets: BTreeSet<String>,
    /// Where it was seen. Empty when awas watches one server only.
    #[serde(default)]
    pub servers: BTreeSet<String>,
    /// Evidence that something worked: minimum score and reason.
    pub evidence: Vec<(f64, String)>,
    /// How often new evidence was found.
    #[serde(default)]
    pub proofs: u64,
    /// The highest level each channel was told about.
    #[serde(default)]
    pub notified: BTreeMap<String, Level>,
    /// The evidence each channel was told about.
    #[serde(default)]
    pub told: BTreeMap<String, Told>,
    /// There is an alert about evidence that could not be sent yet.
    #[serde(default)]
    pub waiting: bool,
    #[serde(default)]
    pub ai: Opinion,
}

/// Whether random scanners cause this on any server. Rules of your own, and what happens on the
/// server itself, are not noise.
fn is_noise(rule: &str) -> bool {
    rule.starts_with("web.")
        || matches!(
            rule,
            "ssh.bruteforce"
                | "ssh.spray"
                | "ssh.distributed"
                | "db.bruteforce"
                | "db.probe"
                | SEVERAL_SERVERS
        )
}

impl Incident {
    /// Adds a signal. `half_life` is in seconds.
    fn add(&mut self, signal: &Signal, points: f64, cap: f64, half_life: f64) {
        self.events += signal.count;
        self.first_seen = self.first_seen.min(signal.ts);
        self.last_seen = self.last_seen.max(signal.ts);
        let fade = |points: f64, last: i64, now: i64| {
            let age = (now - last).max(0) as f64;
            points * 0.5_f64.powf(age / half_life)
        };
        let hit = self.rules.entry(signal.rule.to_string()).or_default();
        let faded = fade(hit.points, hit.last, signal.ts);
        hit.points = (faded + points * signal.weight).min(cap);
        hit.last = hit.last.max(signal.ts);
        hit.count += signal.count;
        hit.answered += signal.answered;
        hit.on_app += signal.on_app;
        if !signal.sample.is_empty() {
            hit.sample = signal.on_server(&signal.sample);
        }
        if !signal.target.is_empty() && self.targets.len() < 10 {
            self.targets.insert(signal.target.clone());
        }
        if let Some((score, _)) = &signal.floor {
            hit.floor = hit.floor.max(*score);
        }
        if let Some((score, reason)) = &signal.floor
            && let evidence = (*score, signal.on_server(reason))
            && !self.evidence.contains(&evidence)
        {
            // Strongest first, so a flood of weak evidence cannot push it out.
            let full = self.evidence.len() >= 10;
            if !full || self.evidence.last().is_some_and(|last| last.0 < evidence.0) {
                self.proofs += 1;
                self.evidence.push(evidence);
                self.evidence.sort_by(|a, b| b.0.total_cmp(&a.0));
                self.evidence.truncate(10);
            }
        }
        let now = self.last_seen;
        let sum = |noise: bool| -> f64 {
            let rules = self.rules.iter().filter(|(id, _)| is_noise(id) == noise);
            rules.map(|(_, h)| fade(h.points, h.last, now)).sum()
        };
        let noise = if self.keeps_attacking() {
            sum(true).max(HIGH)
        } else {
            sum(true).min(NOISE_CAP)
        };
        let sum = noise + sum(false);
        let floor = self
            .evidence
            .iter()
            .map(|(score, _)| *score)
            .fold(0.0, f64::max);
        self.score = self.score.max(sum.min(ATTEMPT_CAP)).max(floor);
        self.level = Level::of(self.score);
    }

    /// Whether this is more than a scanner that passes by.
    pub fn keeps_attacking(&self) -> bool {
        self.rules.values().map(|hit| hit.on_app).sum::<u64>() >= MANY_ATTACKS
    }

    /// How many rules found evidence that something worked.
    pub fn kinds(&self) -> usize {
        self.rules.values().filter(|hit| hit.floor > 0.0).count()
    }

    /// Whether it is over. Not before its alert was sent.
    pub fn is_over(&self, now: i64, quiet: i64) -> bool {
        now - self.last_seen
            > if self.waiting {
                WAITING.max(quiet)
            } else {
                quiet
            }
    }

    /// Open, or resolved by somebody or because nothing happened for long.
    pub fn state(&self, manual: Option<&Resolution>, now: i64, quiet: i64) -> State {
        if let Some(manual) = manual {
            return State::Resolved {
                at: manual.at,
                note: manual.note.clone(),
                auto: false,
            };
        }
        if self.is_over(now, quiet) {
            return State::Resolved {
                at: self.last_seen + quiet,
                note: String::new(),
                auto: true,
            };
        }
        State::Open
    }
}

/// `awas resolve`. It is kept apart from the incident, which only the running awas writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolution {
    pub at: i64,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum State {
    Open,
    Resolved { at: i64, note: String, auto: bool },
}

impl State {
    pub fn is_open(&self) -> bool {
        *self == Self::Open
    }
}

pub struct Engine {
    half_life: f64,
    quiet: i64,
    next_id: i64,
    open: HashMap<String, Incident>,
    changed: BTreeSet<String>,
}

impl Engine {
    pub fn new(half_life_minutes: f64, next_id: i64, open: Vec<Incident>) -> Self {
        Self {
            half_life: half_life_minutes * 60.0,
            quiet: QUIET,
            next_id,
            open: open.into_iter().map(|i| (i.source.clone(), i)).collect(),
            changed: BTreeSet::new(),
        }
    }

    /// Scores a signal. Returns an incident that this signal pushed out, to be saved.
    pub fn apply(&mut self, signal: &Signal, rules: &Rules) -> Option<Incident> {
        let rule = rules.get(&signal.rule)?;
        if rule.points == 0.0 {
            return None; // Switched off.
        }
        let mut finished = None;
        if self
            .open
            .get(&signal.source)
            .is_some_and(|i| i.is_over(signal.ts, self.quiet))
        {
            finished = self.open.remove(&signal.source);
        }
        let incident = self.open.entry(signal.source.clone()).or_insert_with(|| {
            let id = self.next_id;
            self.next_id += 1;
            Incident {
                id,
                source: signal.source.clone(),
                first_seen: signal.ts,
                last_seen: signal.ts,
                score: 0.0,
                level: Level::Low,
                events: 0,
                rules: BTreeMap::new(),
                targets: BTreeSet::new(),
                servers: BTreeSet::new(),
                evidence: Vec::new(),
                proofs: 0,
                notified: BTreeMap::new(),
                told: BTreeMap::new(),
                waiting: false,
                ai: Opinion::default(),
            }
        });
        incident.add(signal, rule.points, rule.cap, self.half_life);
        if !signal.server.is_empty()
            && incident.servers.len() < 100
            && incident.servers.insert(signal.server.clone())
            && incident.servers.len() > 1
            && let Some(rule) = rules.get(SEVERAL_SERVERS).filter(|r| r.points > 0.0)
        {
            let seen = incident.servers.len();
            let mut extra = Signal::new(signal.ts, signal.source.clone(), SEVERAL_SERVERS);
            extra.sample = format!("seen on {seen} of your servers");
            incident.add(&extra, rule.points, rule.cap, self.half_life);
        }
        self.changed.insert(signal.source.clone());
        finished
    }

    /// Seconds without activity after which an incident is resolved.
    #[must_use]
    pub fn resolve_after(mut self, seconds: i64) -> Self {
        self.quiet = seconds;
        self
    }

    /// Ends an incident that was resolved by hand, so new activity starts a new one.
    pub fn close(&mut self, id: i64) -> Option<Incident> {
        let source = self.open.iter().find(|(_, i)| i.id == id)?.0.clone();
        self.changed.remove(&source);
        self.open.remove(&source)
    }

    pub fn next_id(&self) -> i64 {
        self.next_id
    }

    /// Incidents that are not saved yet.
    pub fn changed(&self) -> Vec<Incident> {
        self.changed
            .iter()
            .filter_map(|source| self.open.get(source).cloned())
            .collect()
    }

    pub fn saved(&mut self) {
        self.changed.clear();
    }

    pub fn mark_changed(&mut self, source: &str) {
        self.changed.insert(source.to_string());
    }

    /// Drops what is over from memory; it stays in the database. Call after saving.
    pub fn prune(&mut self, now: i64) {
        let quiet = self.quiet;
        self.open.retain(|_, i| !i.is_over(now, quiet));
        if self.open.len() > MAX_OPEN {
            // The id decides between thousands that came in the same second.
            let key = |i: &Incident| (i.waiting, i.level, i.last_seen, i.id);
            let mut ranked: Vec<_> = self.open.values().map(key).collect();
            ranked.sort_unstable();
            let cut = ranked[ranked.len() - MAX_OPEN / 2];
            self.open.retain(|_, i| key(i) >= cut);
        }
    }

    pub fn open_mut(&mut self) -> impl Iterator<Item = &mut Incident> {
        self.open.values_mut()
    }

    /// Worst first.
    pub fn into_ranked(self) -> Vec<Incident> {
        let mut all: Vec<Incident> = self.open.into_values().collect();
        rank(&mut all);
        all
    }
}

pub fn rank(incidents: &mut [Incident]) {
    incidents.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then(b.last_seen.cmp(&a.last_seen))
            .then(a.id.cmp(&b.id))
    });
}
