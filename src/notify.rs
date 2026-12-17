//! Alerts and the daily summary, sent to Slack, Telegram or any webhook.

use crate::ai::Verdict;
use crate::config::{Alerts, Channel};
use crate::engine::{Hit, Incident, Level, rank};
use crate::http;
use crate::render::{clock, describe};
use crate::rules::{Rule, Rules};
use crate::store::count_levels;
use anyhow::Result;
use serde_json::{Value, json};
use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::fmt::Write;
use std::time::Duration;

const HOUR: i64 = 3_600;
/// After awas was down for long, old alerts below critical only appear in `status`.
const STALE: i64 = 24 * HOUR;

#[derive(Default)]
struct ChannelState {
    sent: VecDeque<i64>,
    failures: u32,
    retry_at: i64,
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
            .filter(|i| i.level == Level::Critical || now - i.last_seen < STALE)
            .filter(|i| self.channels.iter().any(|(name, _)| is_due(i, name)))
            .collect();
        due.sort_by(|a, b| b.score.total_cmp(&a.score));
        let mut changed = Vec::new();
        for incident in due {
            for (name, channel) in &self.channels {
                if !is_due(incident, name) {
                    continue;
                }
                let state = self.state.entry(name.clone()).or_default();
                while state.sent.front().is_some_and(|t| *t <= now - HOUR) {
                    state.sent.pop_front();
                }
                let limited = state.sent.len() >= self.alerts.max_per_hour
                    && incident.level < Level::Critical;
                if limited || state.retry_at > now {
                    continue;
                }
                let text = alert_text(incident, rules, &self.server);
                let payload = json!({
                    "version": 1, "type": "incident", "server": self.server, "text": text,
                    "incident": describe(incident, rules),
                });
                match send(&self.agent, channel, &text, &payload) {
                    Ok(()) => {
                        state.sent.push_back(now);
                        state.failures = 0;
                        incident.notified.insert(name.clone(), incident.level);
                        changed.push(incident.source.clone());
                    }
                    Err(error) => {
                        state.failures += 1;
                        let wait = (60 << state.failures.min(5)).min(1_800);
                        state.retry_at = now + wait;
                        eprintln!("{name}: {error}; trying again in {} minutes", wait / 60);
                    }
                }
            }
        }
        changed
    }

    /// Sends one text to every channel.
    pub fn broadcast(&self, kind: &str, text: &str) -> Vec<(String, Result<()>)> {
        let payload = json!({"version": 1, "type": kind, "server": self.server, "text": text});
        self.channels
            .iter()
            .map(|(name, channel)| (name.clone(), send(&self.agent, channel, text, &payload)))
            .collect()
    }
}

fn is_due(incident: &Incident, channel: &str) -> bool {
    incident
        .notified
        .get(channel)
        .is_none_or(|told| *told < incident.level)
}

fn send(agent: &ureq::Agent, channel: &Channel, text: &str, payload: &Value) -> Result<()> {
    match channel {
        Channel::Slack { webhook_url } => {
            let body = json!({"text": slack_escape(text), "unfurl_links": false});
            http::post(agent, webhook_url, &[], &body)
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
            http::post(agent, url, &headers, payload)
        }
    }
}

/// Keeps log text from becoming a mention such as `<!channel>` or a link.
fn slack_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Keeps chat apps from turning an attacker's address into something to click.
fn defang(text: &str) -> String {
    text.replace("://", "[:]//").replace('@', "(at)")
}

pub fn alert_text(incident: &Incident, rules: &Rules, server: &str) -> String {
    let mut hits: Vec<_> = incident.rules.iter().collect();
    hits.sort_by(|a, b| b.1.points.total_cmp(&a.1.points));
    let title = |id: &str| rules.get(id).map_or(id.to_string(), |r| r.title.clone());
    let mut text = format!(
        "[{}] {}: {}\nScore {:.0}/100, {} events, {} to {}\n",
        incident.level.name().to_uppercase(),
        place(incident, server),
        defang(&incident.source),
        incident.score,
        incident.events,
        clock(incident.first_seen),
        clock(incident.last_seen),
    );
    for (_, reason) in &incident.evidence {
        let _ = writeln!(text, "! {}", defang(reason));
    }
    for (id, hit) in hits.iter().take(5) {
        let _ = writeln!(
            text,
            "- {} ({}x): {}",
            title(id),
            hit.count,
            defang(&hit.sample)
        );
    }
    if let Some(rule) = main_rule(incident, rules).filter(|r| !r.advice.is_empty()) {
        let _ = writeln!(text, "Next: {}", rule.advice);
    }
    if let Some(verdict) = &incident.ai.verdict {
        let _ = writeln!(text, "AI classifier: {}", verdict_text(verdict));
    }
    if let Some(explanation) = &incident.ai.explanation {
        let _ = writeln!(
            text,
            "AI explanation (can be wrong): {}",
            defang(&explanation.summary)
        );
        for step in &explanation.steps {
            let _ = writeln!(text, "  - {}", defang(step));
        }
    }
    let _ = write!(text, "Details: awas explain {}", incident.id);
    text
}

/// The servers where it was seen.
fn place(incident: &Incident, server: &str) -> String {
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
    let mut text = format!("awas daily summary for {server}\n");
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
