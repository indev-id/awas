//! Alerts and summaries in Slack's own layout.
//!
//! Text from logs and AI goes into `rich_text` and `plain_text`, which Slack shows as they are:
//! no mentions, links or formatting. Only awas itself writes in Slack's markup.

use crate::engine::{Incident, Level, rank};
use crate::net::is_cloudflare_source;
use crate::notify::{NAME, defang, main_rule, place, shorten, verdict_text};
use crate::rules::Rules;
use crate::store::count_levels;
use serde_json::{Value, json};
use std::fmt::Write;

pub fn icon(level: Level) -> &'static str {
    match level {
        Level::Critical => "🔴",
        Level::High => "🟠",
        Level::Medium => "🟡",
        Level::Low => "⚪",
    }
}

/// Keeps text from becoming a mention such as `<!channel>` or a link.
pub fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn code(text: &str) -> String {
    let text = shorten(&defang(text), 200).replace('`', "'");
    format!("`{}`", escape(&text))
}

fn title(text: &str) -> Value {
    json!({"type": "section", "text": {"type": "mrkdwn", "text": text}})
}

/// Small grey text in Slack's markup.
fn small(text: &str) -> Value {
    json!({"type": "context", "elements": [{"type": "mrkdwn", "text": text}]})
}

/// Small grey text, shown as it is.
fn small_plain(text: &str) -> Value {
    let text = shorten(&defang(text), 1_900);
    json!({"type": "context", "elements": [{"type": "plain_text", "text": text, "emoji": false}]})
}

/// A box with one line for each text, shown as they are.
fn code_box(lines: &[String]) -> Value {
    let lines: Vec<String> = lines
        .iter()
        .map(|line| shorten(&defang(line).replace(['\n', '\r'], " "), 160))
        .collect();
    json!({"type": "rich_text", "elements": [{"type": "rich_text_preformatted",
        "elements": [{"type": "text", "text": lines.join("\n")}]}]})
}

/// A time in the zone of whoever reads it.
fn time(ts: i64) -> String {
    let fallback = chrono::DateTime::from_timestamp(ts, 0)
        .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default();
    format!("<!date^{ts}^{{date_short_pretty}} {{time}}|{fallback}>")
}

pub fn alert(incident: &Incident, rules: &Rules, server: &str) -> Value {
    let main = main_rule(incident, rules);
    let level = incident.level.name();
    let level = format!("{}{}", level[..1].to_uppercase(), &level[1..]);
    let name = escape(main.map_or("Suspicious activity", |r| r.title.as_str()));
    let place = escape(&shorten(&defang(&place(incident, server)), 200));

    let proxy = if is_cloudflare_source(&incident.source) {
        " (Cloudflare, not the attacker; see `awas doctor`)"
    } else {
        ""
    };

    let mut lines: Vec<String> = incident
        .evidence
        .iter()
        .take(3)
        .map(|(_, reason)| format!("! {reason}"))
        .collect();
    let mut hits: Vec<_> = incident.rules.iter().collect();
    hits.sort_by(|a, b| b.1.points.total_cmp(&a.1.points));
    lines.extend(hits.iter().take(4).map(|(id, hit)| {
        let title = rules.get(id).map_or(id.as_str(), |r| r.title.as_str());
        let what = if hit.sample.is_empty() {
            title
        } else {
            &hit.sample
        };
        format!("{}x {what}", hit.count)
    }));

    let mut blocks = vec![
        title(&format!(
            "{} *{NAME} · {level}: {name}*",
            icon(incident.level)
        )),
        small(&format!("{}{proxy} on {place}", code(&incident.source))),
        code_box(&lines),
        small(&format!(
            "Score: *{:.0}/100*   Events: *{}*   First seen: *{}*   Last seen: *{}*",
            incident.score,
            incident.events,
            time(incident.first_seen),
            time(incident.last_seen),
        )),
    ];
    if let Some(rule) = main.filter(|r| !r.advice.is_empty()) {
        blocks.push(title(&format!(
            "*What to do:* {}",
            escape(&shorten(&rule.advice, 1_900))
        )));
    }
    if let Some(ai) = &incident.ai.explanation {
        let mut text = format!("AI explanation (can be wrong): {}", ai.summary);
        for (i, step) in ai.steps.iter().enumerate() {
            let _ = write!(text, "\n{}. {step}", i + 1);
        }
        blocks.push(small_plain(&text));
    }
    let mut end = format!("Details: `awas explain {}`", incident.id);
    if let Some(verdict) = &incident.ai.verdict {
        end = format!(
            "AI classifier: *{}*   {end}",
            escape(&verdict_text(verdict))
        );
    }
    blocks.push(small(&end));
    Value::Array(blocks)
}

/// `agents` is one line about the other servers, or empty.
pub fn digest(incidents: &mut [Incident], rules: &Rules, server: &str, agents: &str) -> Value {
    let server = escape(&shorten(&defang(server), 200));
    let mut blocks = vec![title(&format!("*{NAME} daily summary:* {server}"))];
    if incidents.is_empty() {
        blocks.push(small("✅ Nothing suspicious in the last 24 hours."));
    } else {
        let counts: Vec<String> = count_levels(incidents)
            .iter()
            .map(|(level, n)| format!("{} *{n}* {}", icon(*level), level.name()))
            .collect();
        blocks.push(small(&format!("Last 24 hours:   {}", counts.join("   "))));
        rank(incidents);
        let lines: Vec<String> = incidents
            .iter()
            .take(5)
            .map(|incident| {
                let title = main_rule(incident, rules).map_or("", |r| r.title.as_str());
                let level = incident.level.name();
                let source = shorten(&incident.source, 60);
                format!(
                    "#{} {level:<8} {source}  {title}, {} events",
                    incident.id, incident.events
                )
            })
            .collect();
        blocks.push(code_box(&lines));
        let more = match incidents.len() {
            0..=5 => String::new(),
            n => format!("and {} more in `awas status`   ", n - 5),
        };
        let first = incidents[0].id;
        blocks.push(small(&format!("{more}Details: `awas explain {first}`")));
    }
    if !agents.is_empty() {
        blocks.push(small_plain(agents));
    }
    Value::Array(blocks)
}
