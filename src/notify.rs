//! Alerts and the daily summary, sent to Slack, Telegram or any webhook.

use crate::ai::Verdict;
use crate::config::{Alerts, Channel};
use crate::engine::{Hit, Incident, Level, Told, rank};
use crate::http;
use crate::net::is_cloudflare_source;
use crate::render::{clock, describe};
use crate::rules::{Rule, Rules};
use crate::slack;
use crate::store::count_levels;
use crate::text::redact;
use anyhow::Result;
use serde_json::{Value, json};
use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::fmt::Write;
use std::time::Duration;

const HOUR: i64 = 3_600;
/// After awas was down for long, old alerts below critical only appear in `status`.
const STALE: i64 = 24 * HOUR;

/// Every message starts with this, so it can't be taken for another tool's.
pub const NAME: &str = "Awas";

/// Telegram allows 4,096 characters.
const MAX_TEXT: usize = 3_500;
/// For critical alerts, in case a hacked agent invents them.
const MAX_CRITICAL: usize = 100;

#[derive(Default)]
struct ChannelState {
    /// When alerts were sent: attempts, evidence and critical. Each has its own limit, so noise
    /// cannot use up the alerts for a real break-in.
    sent: [VecDeque<i64>; 3],
    failures: u32,
    retry_at: i64,
    /// Incidents whose alert the channel did not accept, and when to try again.
    refused: HashMap<i64, i64>,
}

pub struct Notifier {
    channels: Vec<(String, Channel)>,
    alerts: Alerts,
    server: String,
    agent: ureq::Agent,
    state: HashMap<String, ChannelState>,
}

impl Notifier {
    pub fn new(channels: &[Channel], alerts: &Alerts, server: &str) -> Self {
        let channels = channels.iter().enumerate().map(|(i, channel)| {
            let kind = match channel {
                Channel::Slack { .. } => "slack",
                Channel::Telegram { .. } => "telegram",
                Channel::Webhook { .. } => "webhook",
            };
            (format!("{kind}-{}", i + 1), channel.clone())
        });
        Self {
            channels: channels.collect(),
            alerts: alerts.clone(),
            server: server.to_string(),
            agent: http::agent(Duration::from_secs(10)),
            state: HashMap::new(),
        }
    }

    /// Sends what is due and records it in each incident. Returns the changed sources.
    pub fn send_due<'a>(
        &mut self,
        incidents: impl Iterator<Item = &'a mut Incident>,
        rules: &Rules,
        now: i64,
    ) -> Vec<String> {
        if self.channels.is_empty() {
            return Vec::new();
        }
        let mut due: Vec<&mut Incident> = incidents
            .filter(|i| i.level >= self.alerts.min_level)
            .filter(|i| !i.evidence.is_empty() || now - i.last_seen < STALE)
            .filter(|i| self.channels.iter().any(|(name, _)| is_due(i, name, now)))
            .collect();
        due.sort_by(|a, b| {
            let key = |i: &Incident| (!i.evidence.is_empty(), i.score);
            key(b).partial_cmp(&key(a)).unwrap_or(Ordering::Equal)
        });
        let mut changed = Vec::new();
        for incident in due {
            for (name, channel) in &self.channels {
                if !is_due(incident, name, now) {
                    continue;
                }
                let state = self.state.entry(name.clone()).or_default();
                let (kind, limit) = match incident.level {
                    Level::Critical => (2, MAX_CRITICAL.max(self.alerts.max_per_hour)),
                    _ => (
                        usize::from(!incident.evidence.is_empty()),
                        self.alerts.max_per_hour,
                    ),
                };
                let sent = &mut state.sent[kind];
                while sent.front().is_some_and(|t| *t <= now - HOUR) {
                    sent.pop_front();
                }
                state.refused.retain(|_, retry| *retry > now);
                if sent.len() >= limit
                    || state.retry_at > now
                    || state.refused.contains_key(&incident.id)
                {
                    continue;
                }
                let text = alert_text(incident, rules, &self.server);
                let payload = json!({
                    "version": 1, "type": "incident", "server": self.server, "text": text,
                    "incident": describe(incident, rules),
                });
                let blocks = || slack::alert(incident, rules, &self.server);
                match send(&self.agent, channel, &text, &payload, blocks) {
                    Ok(()) => {
                        state.sent[kind].push_back(now);
                        state.failures = 0;
                        incident.notified.insert(name.clone(), incident.level);
                        let told = Told {
                            at: now,
                            proofs: incident.proofs,
                            kinds: incident.kinds(),
                        };
                        incident.told.insert(name.clone(), told);
                        changed.push(incident.source.clone());
                    }
                    // One bad message must not hold up the others, unless all are refused.
                    Err(error) if http::refused(&error) && state.refused.len() < 5 => {
                        state.refused.insert(incident.id, now + HOUR);
                        eprintln!("{name}: alert {}: {error}; trying again later", incident.id);
                    }
                    Err(error) => {
                        state.failures += 1;
                        let wait = (60 << state.failures.min(5)).min(1_800);
                        state.retry_at = now + wait;
                        eprintln!("{name}: {error}; trying again in {} minutes", wait / 60);
                    }
                }
            }
            let waiting = !incident.evidence.is_empty()
                && self.channels.iter().any(|(n, _)| is_due(incident, n, now));
            if incident.waiting != waiting {
                incident.waiting = waiting;
                changed.push(incident.source.clone());
            }
        }
        changed
    }

    /// Sends one text to every channel.
    pub fn broadcast(&self, kind: &str, text: &str) -> Vec<(String, Result<()>)> {
        self.broadcast_with(kind, text, &Value::Null)
    }

    /// The same, with Slack's layout for it.
    pub fn broadcast_with(
        &self,
        kind: &str,
        text: &str,
        blocks: &Value,
    ) -> Vec<(String, Result<()>)> {
        let payload = json!({"version": 1, "type": kind, "server": self.server, "text": text});
        self.channels
            .iter()
            .map(|(name, channel)| {
                let sent = send(&self.agent, channel, text, &payload, || blocks.clone());
                (name.clone(), sent)
            })
            .collect()
    }
}

/// A higher level, or new evidence. More of the same kind is told once an hour at most.
fn is_due(incident: &Incident, channel: &str, now: i64) -> bool {
    let Some(level) = incident.notified.get(channel) else {
        return true;
    };
    let told = incident.told.get(channel).cloned().unwrap_or_default();
    *level < incident.level
        || (incident.proofs > told.proofs
            && (incident.kinds() > told.kinds || now - told.at >= HOUR))
}

fn send(
    agent: &ureq::Agent,
    channel: &Channel,
    text: &str,
    payload: &Value,
    blocks: impl FnOnce() -> Value,
) -> Result<()> {
    let text = &branded(text);
    let mut payload = payload.clone();
    payload["text"] = json!(text);
    let payload = &payload;
    match channel {
        Channel::Slack { webhook_url } => {
            let mut body = json!({"text": slack::escape(text), "unfurl_links": false});
            let blocks = blocks();
            if blocks.is_null() {
                return http::post(agent, webhook_url, &[], &body);
            }
            body["blocks"] = blocks;
            let sent = http::post(agent, webhook_url, &[], &body);
            if sent.as_ref().is_err_and(http::refused) {
                // A plain alert is better than none.
                let body = json!({"text": body["text"], "unfurl_links": false});
                return http::post(agent, webhook_url, &[], &body);
            }
            sent
        }
        Channel::Telegram { bot_token, chat_id } => {
            let url = format!("https://api.telegram.org/bot{bot_token}/sendMessage");
            // No parse_mode: the text is shown as it is.
            let body = json!({"chat_id": chat_id.to_string(), "text": text,
                              "link_preview_options": {"is_disabled": true}});
            http::post(agent, &url, &[], &body)
        }
        Channel::Webhook { url, bearer_token } => {
            let key = bearer_token.as_ref().map(|token| format!("Bearer {token}"));
            let headers: Vec<(&str, &str)> = key
                .iter()
                .map(|key| ("Authorization", key.as_str()))
                .collect();
            let sent = http::post(agent, url, &headers, payload);
            if sent.as_ref().is_err_and(http::refused) && payload.get("incident").is_some() {
                let mut short = payload.clone();
                short["incident"] = Value::Null;
                return http::post(agent, url, &headers, &short);
            }
            sent
        }
    }
}

/// Puts the name in front of a message that doesn't start with it.
pub fn branded(text: &str) -> String {
    if text.starts_with(NAME) {
        text.to_string()
    } else {
        format!("{NAME}: {text}")
    }
}

/// Keeps chat apps from turning an attacker's address into something to click. Also removes
/// secrets once more, in case something was stored by an older version.
pub(crate) fn defang(text: &str) -> String {
    redact(text).replace("://", "[:]//").replace('@', "(at)")
}

pub(crate) fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let start: String = text.chars().take(max - 1).collect();
    format!("{start}…")
}

/// The alert as plain text: what happened, what to do, then the details.
pub fn alert_text(incident: &Incident, rules: &Rules, server: &str) -> String {
    let main = main_rule(incident, rules);
    let mut text = format!(
        "{NAME} [{}] {}: {}\n",
        incident.level.name().to_uppercase(),
        place(incident, server),
        main.map_or("Suspicious activity", |r| r.title.as_str()),
    );
    for (_, reason) in incident.evidence.iter().take(5) {
        let _ = writeln!(text, "! {}", shorten(&defang(reason), 200));
    }
    let (first, last) = (clock(incident.first_seen), zoned(incident.last_seen));
    let _ = writeln!(
        text,
        "\nFrom: {}\nScore: {:.0} of 100, {} events",
        origin(incident),
        incident.score,
        incident.events,
    );
    if incident.last_seen - incident.first_seen < 60 {
        let _ = writeln!(text, "Seen: {last}");
    } else {
        let _ = writeln!(text, "Seen: {first} to {last}");
    }
    if let Some(rule) = main.filter(|r| !r.advice.is_empty()) {
        let _ = writeln!(text, "\nWhat to do: {}", rule.advice);
    }
    if let Some(explanation) = &incident.ai.explanation {
        let _ = writeln!(
            text,
            "\nAI explanation (can be wrong): {}",
            shorten(&defang(&explanation.summary), 800)
        );
        for (i, step) in explanation.steps.iter().enumerate() {
            let _ = writeln!(text, "{}. {}", i + 1, shorten(&defang(step), 300));
        }
    }
    let mut hits: Vec<_> = incident.rules.iter().collect();
    hits.sort_by(|a, b| b.1.points.total_cmp(&a.1.points));
    text.push_str("\nWhat awas saw:\n");
    for (id, hit) in hits.iter().take(5) {
        let title = rules.get(id).map_or(id.as_str(), |r| r.title.as_str());
        let _ = write!(text, "- {title}, {}x", hit.count);
        if !hit.sample.is_empty() {
            let _ = write!(text, ": {}", shorten(&defang(&hit.sample), 120));
        }
        text.push('\n');
    }
    text.push('\n');
    if let Some(verdict) = &incident.ai.verdict {
        let _ = writeln!(text, "AI classifier: {}", verdict_text(verdict));
    }
    let end = format!("Details: awas explain {}", incident.id);
    format!("{}\n\n{end}", shorten(text.trim_end(), MAX_TEXT))
}

/// With the time zone, because the reader may be in another one.
fn zoned(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M (UTC%:z)")
                .to_string()
        })
        .unwrap_or_default()
}

/// The source, and a warning when it is a proxy that stands for all visitors.
pub(crate) fn origin(incident: &Incident) -> String {
    let source = shorten(&defang(&incident.source), 100);
    if is_cloudflare_source(&incident.source) {
        format!("{source} (Cloudflare, not the attacker; see `awas doctor`)")
    } else {
        source
    }
}

/// The servers where it was seen.
pub(crate) fn place(incident: &Incident, server: &str) -> String {
    let names: Vec<&str> = incident
        .servers
        .iter()
        .take(3)
        .map(String::as_str)
        .collect();
    match incident.servers.len() {
        0 => server.to_string(),
        n if n > 3 => format!("{} and {} more", names.join(", "), n - 3),
        _ => names.join(", "),
    }
}

pub fn verdict_text(verdict: &Verdict) -> String {
    let raised = if verdict.raised {
        "; this raised the level to high"
    } else {
        ""
    };
    format!(
        "{} ({:.0}% sure){raised}",
        verdict.kind.describe(),
        verdict.confidence * 100.0
    )
}

/// The most serious finding: evidence of success comes before mere attempts.
pub fn main_rule<'a>(incident: &Incident, rules: &'a Rules) -> Option<&'a Rule> {
    incident
        .rules
        .iter()
        .filter_map(|(id, hit)| Some((rules.get(id)?, hit)))
        .max_by(|(a, x), (b, y)| {
            let key = |r: &Rule, h: &Hit| (h.floor, r.points, h.points);
            key(a, x).partial_cmp(&key(b, y)).unwrap_or(Ordering::Equal)
        })
        .map(|(rule, _)| rule)
}

pub fn digest_text(incidents: &mut [Incident], rules: &Rules, server: &str) -> String {
    let mut text = format!("{NAME} daily summary for {server}\n");
    if incidents.is_empty() {
        text.push_str("Nothing suspicious in the last 24 hours.");
        return text;
    }
    let counts = count_levels(incidents);
    let counts: Vec<String> = counts
        .iter()
        .map(|(l, n)| format!("{n} {}", l.name()))
        .collect();
    let _ = writeln!(text, "Last 24 hours: {}", counts.join(", "));
    rank(incidents);
    for incident in incidents.iter().take(5) {
        let title = main_rule(incident, rules).map_or("", |r| r.title.as_str());
        let _ = writeln!(
            text,
            "- [{}] {}: {title}, {} events (awas explain {})",
            incident.level.name(),
            defang(&incident.source),
            incident.events,
            incident.id
        );
    }
    text.trim_end().to_string()
}
