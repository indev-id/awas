//! What can go wrong on a real server: channels, disks, log files and clocks that fail.
#![expect(clippy::unwrap_used)]

mod common;

use awas::config::{Alerts, Channel, Config};
use awas::detect::Signal;
use awas::engine::{Engine, Incident, Level};
use awas::notify::{Notifier, alert_text};
use awas::rules::Rules;
use awas::store::Store;
use awas::watch::Watcher;
use common::server;
use std::io::Write;
use std::path::Path;

const IP: &str = "198.51.100.7";

fn append(path: &Path, text: &str) {
    let mut file = std::fs::File::options()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn ssh(at: i64, what: &str) -> String {
    let time = chrono::DateTime::from_timestamp(at, 0)
        .unwrap()
        .format("%Y-%m-%dT%H:%M:%S+00:00");
    format!("{time} h sshd[1]: {what} password for root from {IP} port 1 ssh2\n")
}

fn config(dir: &Path, path: &str, extra: &str) -> Config {
    let text = format!(
        "server: t\nsources: [{{type: ssh, path: '{}/{path}'}}]\n{extra}",
        dir.display()
    );
    let mut config = Config::parse(&text).unwrap();
    config.data_dir = dir.join("data");
    config
}

fn webhook(url: &str) -> Vec<Channel> {
    vec![Channel::Webhook {
        url: url.into(),
        bearer_token: None,
    }]
}

/// An incident with evidence, or only attempts.
fn incident(engine: &mut Engine, source: &str, proof: Option<&str>) {
    let rules = Rules::load(None).unwrap();
    // So many that it is not a scanner passing by.
    for _ in 0..60 {
        for rule in [
            "web.sqli",
            "web.xss",
            "web.path-traversal",
            "web.scanner-ua",
            "ssh.bruteforce",
        ] {
            let mut signal = Signal::new(1_000, source.into(), rule);
            signal.on_app = u64::from(rule == "web.sqli" || rule == "web.xss");
            engine.apply(&signal, &rules);
        }
    }
    if let Some(proof) = proof {
        let mut signal = Signal::new(1_000, source.into(), "web.sensitive-file");
        signal.floor = Some((55.0, proof.into()));
        engine.apply(&signal, &rules);
    }
}

fn send(notifier: &mut Notifier, engine: &mut Engine, at: i64) -> usize {
    let rules = Rules::load(None).unwrap();
    notifier.send_due(engine.open_mut(), &rules, at).len()
}

fn files(dir: &Path) -> Vec<Incident> {
    let store = Store::open_read_only(&dir.join("data/awas.db")).unwrap();
    store.incidents_since(0).unwrap()
}

#[test]
fn new_evidence_is_told_even_at_the_same_level() {
    let (url, sent) = server(vec![(200, "x".into()); 4]);
    let mut notifier = Notifier::new(&webhook(&url), &Alerts::default(), "t");
    let mut engine = Engine::new(60.0, 1, Vec::new());
    incident(&mut engine, IP, None);
    send(&mut notifier, &mut engine, 1_000);
    assert_eq!(sent.try_iter().count(), 1);

    incident(&mut engine, IP, Some("/.env answered 200"));
    send(&mut notifier, &mut engine, 1_010);
    assert!(sent.recv().unwrap().contains("/.env answered 200"));

    // More of the same kind waits for an hour, and is told once.
    incident(&mut engine, IP, Some("/backup.sql answered 200"));
    send(&mut notifier, &mut engine, 1_020);
    assert_eq!(sent.try_iter().count(), 0);
    for at in [4_700, 4_710, 9_000] {
        send(&mut notifier, &mut engine, at);
    }
    assert_eq!(sent.try_iter().count(), 1);
}

#[test]
fn noise_cannot_use_up_the_alerts_for_a_leak() {
    let (url, sent) = server(vec![(200, "x".into()); 3]);
    let alerts = Alerts {
        max_per_hour: 2,
        ..Alerts::default()
    };
    let mut notifier = Notifier::new(&webhook(&url), &alerts, "t");
    let mut engine = Engine::new(60.0, 1, Vec::new());
    for i in 0..5 {
        incident(&mut engine, &format!("203.0.113.{i}"), None);
    }
    send(&mut notifier, &mut engine, 1_000);
    assert_eq!(sent.try_iter().count(), 2);
    incident(&mut engine, IP, Some("/.env answered 200"));
    send(&mut notifier, &mut engine, 1_010);
    assert!(sent.recv().unwrap().contains(IP));
}

#[test]
fn one_refused_alert_does_not_hold_up_the_others() {
    let answers = [400, 400, 200].map(|status| (status, "x".into()));
    let (url, sent) = server(answers.to_vec());
    let mut notifier = Notifier::new(&webhook(&url), &Alerts::default(), "t");
    let mut engine = Engine::new(60.0, 1, Vec::new());
    incident(&mut engine, "203.0.113.1", None);
    incident(&mut engine, "203.0.113.2", None);
    send(&mut notifier, &mut engine, 1_000);
    let sent: Vec<String> = sent.try_iter().collect();
    assert_eq!(sent.len(), 3);
    assert!(sent[1].contains("\"incident\": null"), "{}", sent[1]);
    let told = engine.open_mut().filter(|i| !i.notified.is_empty()).count();
    assert_eq!(told, 1);
}

#[test]
fn texts_fit_into_telegram() {
    let rules = Rules::load(None).unwrap();
    let mut engine = Engine::new(60.0, 1, Vec::new());
    for i in 0..10 {
        incident(
            &mut engine,
            IP,
            Some(&format!("/{i}{}", "a@b/".repeat(200))),
        );
    }
    let found = engine.into_ranked().remove(0);
    let text = alert_text(&found, &rules, "t");
    assert!(text.encode_utf16().count() < 4_096);
    assert!(text.ends_with("awas explain 1"), "{text}");
}

#[test]
fn a_break_in_is_told_after_days_without_a_channel() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("auth.log");
    let start = now();
    append(&log, &ssh(start, "Failed").repeat(12));
    append(&log, &ssh(start, "Accepted"));
    let nobody = "notifications: [{type: webhook, url: 'http://127.0.0.1:1/'}]";
    let mut watcher = Watcher::new(config(dir.path(), "auth.log", nobody), true, start).unwrap();
    watcher.tick(start);
    watcher.tick(start + 2 * 86_400);
    drop(watcher);

    let later = start + 3 * 86_400;
    let (url, sent) = server(vec![(200, "x".into())]);
    let hook = format!("notifications: [{{type: webhook, url: '{url}'}}]");
    let mut watcher = Watcher::new(config(dir.path(), "auth.log", &hook), false, later).unwrap();
    watcher.tick(later);
    assert!(sent.recv().unwrap().contains(IP));
    drop(watcher);
    assert!(!files(dir.path())[0].waiting);
}

#[test]
fn alerts_still_work_when_nothing_can_be_saved() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("auth.log");
    append(&log, "");
    let start = now();
    let (url, sent) = server(vec![(200, "x".into()); 2]);
    let hook = format!("notifications: [{{type: webhook, url: '{url}'}}]");
    let mut watcher = Watcher::new(config(dir.path(), "auth.log", &hook), false, start).unwrap();
    watcher.tick(start);

    let blocker = rusqlite::Connection::open(dir.path().join("data/awas.db")).unwrap();
    blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    append(&log, &ssh(start, "Failed").repeat(12));
    append(&log, &ssh(start, "Accepted"));
    watcher.tick(start + 5);
    assert!(sent.recv().unwrap().contains(IP));
    watcher.tick(start + 70);
    let alert = sent.recv().unwrap();
    assert!(alert.contains("[BLIND] t") && alert.contains("database"));

    blocker.execute_batch("COMMIT").unwrap();
    watcher.tick(start + 110);
    drop(watcher);
    let saved = files(dir.path());
    assert_eq!((saved.len(), saved[0].level), (1, Level::Critical));
    assert_eq!(saved[0].rules["ssh.bruteforce"].count, 12);
    assert_eq!(saved[0].notified.len(), 1);
}

#[test]
fn a_missing_log_is_told_once_and_stops_the_ping() {
    let dir = tempfile::tempdir().unwrap();
    let start = now();
    let (url, sent) = server(vec![(200, "x".into()); 4]);
    let hook =
        format!("notifications: [{{type: webhook, url: '{url}'}}]\nalerts: {{ping_url: '{url}'}}");
    let mut watcher = Watcher::new(config(dir.path(), "auth.log", &hook), false, start).unwrap();
    watcher.tick(start);
    assert!(sent.recv().unwrap().starts_with("GET"), "the ping");
    for later in [610, 700, 5_000] {
        watcher.tick(start + later);
    }
    let alert = sent.recv().unwrap();
    assert!(alert.contains("[BLIND]") && alert.contains("no such file"));
    assert_eq!(sent.try_iter().count(), 0);

    append(&dir.path().join("auth.log"), "");
    watcher.tick(start + 5_100);
    assert!(sent.recv().unwrap().contains("can read this again"));
    assert!(sent.recv().unwrap().starts_with("GET"));
}

#[test]
fn a_log_in_another_time_zone_is_understood_and_told() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("auth.log");
    append(&log, "");
    let start = now();
    let mut watcher = Watcher::new(config(dir.path(), "auth.log", ""), false, start).unwrap();
    watcher.tick(start);
    let wrong = start - 7 * 3_600;
    for i in 0..12 {
        append(&log, &ssh(wrong + i * 5, "Failed"));
        watcher.tick(start + i * 5);
    }
    append(&log, &ssh(wrong + 70, "Accepted"));
    watcher.tick(start + 70);
    drop(watcher);
    assert_eq!(files(dir.path())[0].level, Level::Critical);
    let store = Store::open_read_only(&dir.path().join("data/awas.db")).unwrap();
    let health = store.meta::<serde_json::Value>("health").unwrap().unwrap();
    assert!(health.to_string().contains("7 hours behind"), "{health}");
}

#[test]
fn a_log_in_an_unknown_format_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("auth.log");
    append(&log, "");
    let start = now();
    let mut watcher = Watcher::new(config(dir.path(), "auth.log", ""), false, start).unwrap();
    watcher.tick(start);
    append(&log, &"something else\n".repeat(30));
    watcher.tick(start);
    drop(watcher);
    let store = Store::open_read_only(&dir.path().join("data/awas.db")).unwrap();
    let health = store.meta::<serde_json::Value>("health").unwrap().unwrap();
    assert!(health.to_string().contains("not understood"), "{health}");
}

#[test]
fn rotated_files_that_match_too_are_read_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let start = now();
    let mut watcher = Watcher::new(config(dir.path(), "auth*", ""), true, start).unwrap();
    let mut count = 0;
    for round in 0..4 {
        append(&path("auth.log"), &ssh(start, "Failed").repeat(3));
        count += 3;
        watcher.tick(start);
        // As logrotate does it: 2 -> 3, 1 -> 2, the log -> 1, and a new log.
        for i in (1..3).rev() {
            let _ = std::fs::rename(
                path(&format!("auth.log.{i}")),
                path(&format!("auth.log.{}", i + 1)),
            );
        }
        std::fs::rename(path("auth.log"), path("auth.log.1")).unwrap();
        append(&path("auth.log.1"), &ssh(start, "Failed")); // Written late.
        append(&path("auth.log"), "");
        count += 1;
        for _ in 0..4 {
            watcher.tick(start);
        }
        if round == 1 {
            drop(watcher);
            append(&path("auth.log"), &ssh(start, "Failed"));
            std::fs::rename(path("auth.log"), path("auth-20261217")).unwrap();
            append(&path("auth.log"), &ssh(start, "Failed"));
            count += 2;
            watcher = Watcher::new(config(dir.path(), "auth*", ""), true, start).unwrap();
            for _ in 0..4 {
                watcher.tick(start);
            }
        }
    }
    std::fs::remove_file(path("auth.log.3")).unwrap();
    watcher.tick(start);
    watcher.tick(start);
    assert!(!watcher.watching().contains("auth.log.3"));
    drop(watcher);
    assert_eq!(files(dir.path())[0].rules["ssh.bruteforce"].count, count);
}

#[test]
fn old_incidents_go_first_when_they_are_low() {
    let mut store = Store::in_memory().unwrap();
    let mut engine = Engine::new(60.0, 1, Vec::new());
    incident(&mut engine, IP, None);
    let rules = Rules::load(None).unwrap();
    let probe = Signal::new(1_000, "203.0.113.1".into(), "web.xss");
    engine.apply(&probe, &rules);
    store.save(&engine.into_ranked(), &[]).unwrap();
    store.tidy(1_000 + 8 * 86_400, 30, i64::MAX).unwrap();
    let left = store.incidents_since(0).unwrap();
    assert_eq!((left.len(), left[0].level), (1, Level::High));
}

#[test]
fn a_proxy_is_not_called_the_attacker() {
    let mut engine = Engine::new(60.0, 1, Vec::new());
    incident(&mut engine, "104.18.2.3", None);
    let text = alert_text(&engine.into_ranked()[0], &Rules::load(None).unwrap(), "t");
    assert!(text.contains("Cloudflare, not the attacker"), "{text}");
}

#[test]
fn a_flood_within_one_second_cannot_fill_the_memory() {
    let rules = Rules::load(None).unwrap();
    let mut engine = Engine::new(60.0, 1, Vec::new());
    incident(&mut engine, IP, None);
    for i in 0..30_000 {
        engine.apply(
            &Signal::new(1_000, format!("flood-{i}"), "web.sqli"),
            &rules,
        );
    }
    engine.prune(1_000);
    let left = engine.into_ranked();
    assert_eq!((left.len(), left[0].source.as_str()), (10_000, IP));
}

#[test]
fn the_database_stays_below_its_limit_and_shrinks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("awas.db");
    let mut store = Store::open(&path).unwrap();
    let rules = Rules::load(None).unwrap();
    let now = 1_000_000;
    let mut engine = Engine::new(60.0, 1, Vec::new());
    incident(&mut engine, IP, None);
    for i in 0..20_000_u32 {
        let address = format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255);
        let mut probe = Signal::new(now, address, "web.xss");
        probe.sample = "GET /search?q=<script>".repeat(10);
        engine.apply(&probe, &rules);
    }
    let all = engine.into_ranked();
    let critical = all[0].id;
    store.save(&all, &[]).unwrap();
    let (_, before) = store.size().unwrap();
    assert!(before > 8 << 20, "{before}");

    let deleted = store.tidy(now, 30, 2 << 20).unwrap();
    let (incidents, after) = (store.incident_bytes().unwrap(), store.size().unwrap().1);
    assert!(deleted > 10_000, "{deleted}");
    assert!(
        incidents <= 2 << 20 && after <= 3 << 20,
        "{incidents} {after}"
    );
    assert!(
        std::fs::metadata(&path).unwrap().len() <= 3 << 20,
        "the file shrinks"
    );
    assert!(
        store.incident(critical).unwrap().is_some(),
        "the serious one stays"
    );
}

#[test]
fn an_old_database_is_converted_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("awas.db");
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("PRAGMA auto_vacuum = NONE; CREATE TABLE incidents (id INTEGER PRIMARY KEY, last_seen INTEGER NOT NULL, level TEXT NOT NULL, data TEXT NOT NULL);")
        .unwrap();
    let store = Store::open(&path).unwrap();
    assert!(store.compact_from_now_on().unwrap());
    assert!(!store.compact_from_now_on().unwrap());
}

#[test]
fn findings_waiting_do_not_push_out_incidents() {
    let mut store = Store::in_memory().unwrap();
    let mut engine = Engine::new(60.0, 1, Vec::new());
    incident(&mut engine, IP, None);
    let mut waiting = Signal::new(1_000, "203.0.113.9".into(), "web.xss");
    waiting.sample = "x".repeat(2_000);
    store
        .save_all(&awas::store::Save {
            incidents: &engine.into_ranked(),
            queue: &vec![waiting; 3_000],
            ..Default::default()
        })
        .unwrap();
    assert!(store.size().unwrap().0 > 4 << 20);
    assert_eq!(store.tidy(1_000, 30, 1 << 20).unwrap(), 0);
    assert_eq!(store.incidents_since(0).unwrap().len(), 1);
}
