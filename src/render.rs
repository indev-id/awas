//! Terminal and JSON output.

use crate::ai::Opinion;
use crate::engine::{Incident, Level};
use crate::notify::{main_rule, verdict_text};
use crate::rules::Rules;
use chrono::{DateTime, Local};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt::Write;
use std::io::IsTerminal;

pub struct Style(bool);

impl Style {
    pub fn detect() -> Self {
        Self(std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none())
    }

    pub fn plain() -> Self {
        Self(false)
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.0 {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }

    pub fn good(&self, text: &str) -> String {
        self.paint("32", text)
    }

    pub fn bad(&self, text: &str) -> String {
        self.paint("1;31", text)
    }

    /// Padded before colouring, so columns stay aligned.
    pub fn level(&self, level: Level) -> String {
        let code = match level {
            Level::Critical => "1;97;41",
            Level::High => "1;31",
            Level::Medium => "33",
            Level::Low => "2",
        };
        self.paint(code, &format!("{:<8}", level.name()))
    }
}

pub fn clock(ts: i64) -> String {
    DateTime::from_timestamp(ts, 0)
        .map(|t| t.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

pub fn ago(seconds: i64) -> String {
    match seconds.max(0) {
        s if s < 60 => format!("{s}s ago"),
        s if s < 3_600 => format!("{}m ago", s / 60),
        s if s < 86_400 => format!("{}h ago", s / 3_600),
        s => format!("{}d ago", s / 86_400),
    }
}

pub fn incident_table(
    incidents: &[Incident],
    rules: &Rules,
    resolved: &BTreeSet<i64>,
    limit: usize,
    style: &Style,
) -> String {
    let mut out = String::new();
    let heading = format!(
        "{:>5}  {:<8}  {:>5}  {:<26}  {:>7}  {:<16}  WHAT",
        "ID", "LEVEL", "SCORE", "SOURCE", "EVENTS", "LAST SEEN"
    );
    let _ = writeln!(out, "{}", style.dim(&heading));
    for incident in incidents.iter().take(limit) {
        let first = main_rule(incident, rules).map_or("", |r| r.title.as_str());
        let others = incident.rules.len().saturating_sub(1);
        let mut what = if others > 0 {
            format!("{first} +{others} more")
        } else {
            first.to_string()
        };
        if resolved.contains(&incident.id) {
            what = format!("{what}  {}", style.dim("resolved"));
        }
        let _ = writeln!(
            out,
            "{:>5}  {}  {:>5.0}  {:<26}  {:>7}  {:<16}  {what}",
            incident.id,
            style.level(incident.level),
            incident.score,
            incident.source,
            incident.events,
            clock(incident.last_seen),
        );
    }
    if incidents.len() > limit {
        let _ = writeln!(
            out,
            "{}",
            style.dim(&format!("  ... and {} more", incidents.len() - limit))
        );
    }
    out
}

pub fn explain(incident: &Incident, rules: &Rules, style: &Style) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {}  score {:.0}/100\n{} to {}, {} events\n",
        style.level(incident.level),
        style.bold(&incident.source),
        incident.score,
        clock(incident.first_seen),
        clock(incident.last_seen),
        incident.events,
    );
    if incident.evidence.is_empty() {
        let _ = writeln!(
            out,
            "No evidence that anything succeeded. {}\n",
            if incident.keeps_attacking() {
                "But this source keeps attacking your app, so it is more than random scanning."
            } else {
                "Random scanning stops at 49 points."
            }
        );
    } else {
        let _ = writeln!(
            out,
            "{}",
            style.bold("Evidence that something may have worked")
        );
        for (floor, reason) in &incident.evidence {
            let _ = writeln!(
                out,
                "  {reason}\n    {}",
                style.dim(&format!("sets the score to at least {floor:.0}"))
            );
        }
        out.push('\n');
    }
    let _ = writeln!(out, "{}", style.bold("Where the points come from"));
    let mut hits: Vec<_> = incident.rules.iter().collect();
    hits.sort_by(|a, b| b.1.points.total_cmp(&a.1.points));
    for (id, hit) in hits {
        let rule = rules.get(id);
        let title = rule.map_or(id.as_str(), |r| r.title.as_str());
        let cap = rule.map_or(0.0, |r| r.cap);
        let _ = writeln!(out, "  {:>3.0}  {title}, {}x", hit.points, hit.count);
        let mut facts = format!("at most {cap:.0} points, {id}");
        if let Some(rule) = rule.filter(|r| !r.attack.is_empty()) {
            let _ = write!(facts, ", ATT&CK {}", rule.attack);
        }
        let _ = writeln!(out, "       {}", style.dim(&facts));
        if !hit.sample.is_empty() {
            let _ = writeln!(out, "       last: {}", hit.sample);
        }
        if let Some(advice) = rule.map(|r| &r.advice).filter(|a| !a.is_empty()) {
            let _ = writeln!(out, "       do:   {advice}");
        }
    }
    let _ = writeln!(
        out,
        "\n{}",
        style.dim("Points fade with time; the incident keeps its highest score.")
    );
    out += &opinion(&incident.ai, style);
    if !incident.servers.is_empty() {
        let servers: Vec<&str> = incident.servers.iter().map(String::as_str).collect();
        let _ = writeln!(out, "\n{}\n  {}", style.bold("Seen on"), servers.join(", "));
    }
    if !incident.targets.is_empty() {
        let targets: Vec<&str> = incident.targets.iter().map(String::as_str).collect();
        let _ = writeln!(
            out,
            "\n{}\n  {}",
            style.bold("Targets"),
            targets.join("\n  ")
        );
    }
    out
}

pub fn opinion(ai: &Opinion, style: &Style) -> String {
    let mut out = String::new();
    if let Some(verdict) = &ai.verdict {
        let _ = writeln!(
            out,
            "\n{}\n  {}",
            style.bold("AI classifier"),
            verdict_text(verdict)
        );
    }
    if let Some(explanation) = &ai.explanation {
        let _ = writeln!(
            out,
            "\n{} {}\n  {}",
            style.bold("AI explanation"),
            style.dim("(can be wrong)"),
            explanation.summary
        );
        for step in &explanation.steps {
            let _ = writeln!(out, "  - {step}");
        }
    }
    out
}

/// The stable JSON form, for `--json` and webhooks.
pub fn describe(incident: &Incident, rules: &Rules) -> Value {
    let findings: Vec<Value> = incident
        .rules
        .iter()
        .map(|(id, hit)| {
            let rule = rules.get(id);
            json!({
                "rule": id,
                "title": rule.map(|r| r.title.as_str()),
                "attack": rule.map(|r| r.attack.as_str()).filter(|a| !a.is_empty()),
                "owasp": rule.map(|r| r.owasp.as_str()).filter(|o| !o.is_empty()),
                "count": hit.count,
                "points": hit.points.round(),
                "sample": hit.sample,
                "advice": rule.map(|r| r.advice.as_str()),
            })
        })
        .collect();
    json!({
        "id": incident.id,
        "source": incident.source,
        "level": incident.level,
        "score": incident.score.round(),
        "events": incident.events,
        "first_seen": incident.first_seen,
        "last_seen": incident.last_seen,
        "evidence": incident.evidence.iter().map(|(_, reason)| reason).collect::<Vec<_>>(),
        "targets": incident.targets,
        "servers": incident.servers,
        "findings": findings,
        "ai": {"verdict": incident.ai.verdict, "explanation": incident.ai.explanation},
    })
}
