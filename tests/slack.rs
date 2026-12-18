//! What Slack gets, with text as an attacker would like it.
#![expect(clippy::unwrap_used)]

mod common;

use awas::ai::Explanation;
use awas::config::{Alerts, Channel};
use awas::detect::Detector;
use awas::engine::{Engine, Incident};
use awas::net::Allowlist;
use awas::notify::Notifier;
use awas::parse::{Format, parse_line};
use awas::rules::Rules;
use awas::slack;
use common::server;
use serde_json::{Value, json};

const HOSTILE: &str = "<!channel> @here <https://evil.example|click> *bold* `code` &lt;";

fn incident(rules: &Rules) -> Incident {
    let mut detector = Detector::default();
    let mut engine = Engine::new(60.0, 1, Vec::new());
    let attack = "/item?id=1'%20UNION%20SELECT%201--%20%3C!channel%3E%20@here%20%3Chttps://evil.example%7Cclick%3E";
    for (target, status) in [(attack, 404), ("/.env", 200)] {
        let line = format!(
            r#"198.51.100.7 - - [17/Dec/2026:10:00:00 +0000] "GET {target} HTTP/1.1" {status} 99 "-" "x""#
        );
        let record = parse_line(Format::Web, &line, 0).unwrap();
        for signal in detector.observe(&record, rules, &Allowlist::default(), 24) {
            engine.apply(&signal, rules);
        }
    }
    engine.into_ranked().remove(0)
}

/// Fails if text that awas did not write can be read as Slack markup, or breaks a limit.
fn check(block: &Value) {
    match block {
        Value::Array(all) => all.iter().for_each(check),
        Value::Object(object) => {
            let text = object.get("text").and_then(Value::as_str);
            match (object.get("type").and_then(Value::as_str), text) {
                (Some("mrkdwn"), Some(text)) => {
                    assert!(text.chars().count() <= 2_000, "{text}");
                    let dates = text.split("<!date^").count();
                    assert_eq!(text.split('<').count(), dates, "{text}");
                    assert!(!text.contains("://"), "{text}");
                }
                (Some("plain_text" | "text"), Some(text)) => {
                    assert!(text.chars().count() <= 2_000, "{text}");
                    assert!(!text.is_empty() && !text.contains("://") && !text.contains('@'));
                }
                (Some(kind), _) => {
                    assert!(!["link", "user", "usergroup", "broadcast", "channel"].contains(&kind));
                }
                _ => {}
            }
            object.values().for_each(check);
        }
        _ => {}
    }
}

#[test]
fn hostile_text_stays_text() {
    let rules = Rules::load(None).unwrap();
    let mut found = incident(&rules);
    check(&slack::alert(&found, &rules, "web-1"));

    let long = format!("{HOSTILE} {}", "x".repeat(5_000));
    found.source = long.clone();
    found.servers = [long.clone(), "web-2".to_string()].into();
    for (_, reason) in &mut found.evidence {
        reason.clone_from(&long);
    }
    for hit in found.rules.values_mut() {
        hit.sample.clone_from(&long);
    }
    found.ai.explanation = Some(Explanation {
        summary: HOSTILE.into(),
        steps: vec![HOSTILE.into(), String::new()],
    });
    check(&slack::alert(&found, &rules, &long));
    let mut many = vec![found; 7];
    let digest = slack::digest(&mut many, &rules, &long, HOSTILE);
    check(&digest);
    assert!(digest.to_string().contains("and 2 more"));
    check(&slack::digest(&mut [], &rules, "web-1", ""));
}

#[test]
fn refused_layout_is_sent_as_text() {
    let rules = Rules::load(None).unwrap();
    for (first, requests) in [(200, 1), (400, 2), (500, 1)] {
        let (url, sent) = server(vec![(first, "x".into()), (200, "ok".into())]);
        let channel = Channel::Slack { webhook_url: url };
        let mut notifier = Notifier::new(&[channel], &Alerts::default(), "web-1");
        let mut found = incident(&rules);
        let now = found.last_seen;
        notifier.send_due(std::iter::once(&mut found), &rules, now);
        // A server error is retried later, with the layout.
        assert_eq!(found.notified.is_empty(), first == 500);
        let bodies: Vec<Value> = sent
            .try_iter()
            .map(|r| serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap())
            .collect();
        assert_eq!(bodies.len(), requests);
        assert!(bodies[0]["blocks"].is_array());
        assert!(
            bodies[0]["text"]
                .as_str()
                .unwrap()
                .contains("&lt;!channel&gt;")
        );
        if let Some(plain) = bodies.get(1) {
            assert_eq!(plain["blocks"], json!(null));
            assert_eq!(plain["text"], bodies[0]["text"]);
        }
    }
}

#[test]
fn every_message_says_awas() {
    let rules = Rules::load(None).unwrap();
    let (slack_url, slack_sent) = server(vec![(200, "ok".into()); 3]);
    let (hook_url, hook_sent) = server(vec![(200, "ok".into()); 3]);
    let channels = [
        Channel::Slack {
            webhook_url: slack_url,
        },
        Channel::Webhook {
            url: hook_url,
            bearer_token: None,
        },
    ];
    let mut notifier = Notifier::new(&channels, &Alerts::default(), "web-1");
    let mut found = incident(&rules);
    let now = found.last_seen;
    notifier.send_due(std::iter::once(&mut found), &rules, now);
    // A message written without the name, as a later one might be.
    notifier.broadcast("awas", "something new");
    let digest = slack::digest(&mut [found], &rules, "web-1", "");
    notifier.broadcast_with("digest", "a summary", &digest);

    let body =
        |r: String| -> Value { serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap() };
    let slack: Vec<Value> = slack_sent.try_iter().map(body).collect();
    let hook: Vec<Value> = hook_sent.try_iter().map(body).collect();
    assert_eq!((slack.len(), hook.len()), (3, 3));
    for message in slack.iter().chain(&hook) {
        assert!(
            message["text"].as_str().unwrap().starts_with("Awas"),
            "{message}"
        );
    }
    assert_eq!(hook[1]["text"], "Awas: something new");
    for message in [&slack[0], &slack[2]] {
        let title = message["blocks"][0]["text"]["text"].as_str().unwrap();
        assert!(title.contains("Awas"), "{title}");
    }
}
