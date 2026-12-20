//! A main server and its agents, over real connections.
#![expect(clippy::unwrap_used)]

mod common;

use awas::config::Config;
use awas::detect::Signal;
use awas::engine::{Incident, Level};
use awas::hub::invite;
use awas::link::{self, AgentInfo, JoinCode, Link, Reply, Report, Request, exchange, join};
use awas::store::Store;
use awas::watch::Watcher;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

struct Main {
    dir: PathBuf,
    port: u16,
    extra: String,
}

impl Main {
    fn new(dir: &Path, extra: &str) -> Self {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let dir = dir.join("main");
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            dir,
            port,
            extra: extra.into(),
        }
    }

    fn config(&self) -> Config {
        let text = format!(
            "server: main\nsources: [{{type: ssh, path: '{}/auth.log'}}]\nagents: {{address: 127.0.0.1, listen: '127.0.0.1:{}'}}\n{}",
            self.dir.display(),
            self.port,
            self.extra
        );
        let mut config = Config::parse(&text).unwrap();
        config.data_dir = self.dir.join("data");
        config
    }

    fn start(&self) -> Watcher {
        Watcher::new(self.config(), true, now()).unwrap()
    }

    fn store(&self) -> Store {
        Store::open(&self.config().database()).unwrap()
    }

    fn code(&self, name: &str) -> JoinCode {
        let code = invite(&mut self.store(), &self.config(), name, now()).unwrap();
        JoinCode::read(&code).unwrap()
    }

    fn incidents(&self) -> Vec<Incident> {
        self.store().incidents_since(0).unwrap()
    }
}

struct Server(PathBuf);

impl Server {
    /// Joins and gives the server an empty log.
    fn new(dir: &Path, main: &Main, name: &str) -> Self {
        let server = Self(dir.join(name));
        std::fs::create_dir_all(&server.0).unwrap();
        let mut store = Store::open(&server.config().database()).unwrap();
        store
            .set_meta("link", &join(&main.code(name)).unwrap())
            .unwrap();
        server.log("");
        server
    }

    fn config(&self) -> Config {
        let text = format!(
            "sources: [{{type: ssh, path: '{}/auth.log'}}]",
            self.0.display()
        );
        let mut config = Config::parse(&text).unwrap();
        config.data_dir = self.0.join("data");
        config
    }

    fn start(&self) -> Watcher {
        Watcher::new(self.config(), true, now()).unwrap()
    }

    fn log(&self, text: &str) {
        append(&self.0.join("auth.log"), text);
    }

    fn waiting(&self) -> u64 {
        Store::open(&self.config().database())
            .unwrap()
            .queue(1)
            .unwrap()
            .1
    }
}

fn append(path: &Path, text: &str) {
    let mut file = std::fs::File::options()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

fn line(ip: &str, what: &str) -> String {
    let time = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00");
    format!("{time} h sshd[1]: {what} password for root from {ip} port 1 ssh2\n")
}

fn report(link: &Link, signals: Vec<(i64, Signal)>) -> Reply {
    let info = AgentInfo {
        clock: now(),
        ..AgentInfo::default()
    };
    let report = Report {
        token: link.token.clone(),
        settings: String::new(),
        info,
        signals,
    };
    exchange(&link.address, &link.fingerprint, &Request::Report(report)).unwrap()
}

#[test]
fn one_attacker_on_three_servers_is_one_incident() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("rules");
    std::fs::create_dir(&rules).unwrap();
    let extra = format!("allowlist: [203.0.113.9]\nrules_dir: '{}'", rules.display());
    std::fs::write(
        rules.join("own.yaml"),
        "rules: [{id: own.admin, title: Own, points: 9, cap: 9, fields: [path], patterns: ['^/only-mine']}]",
    )
    .unwrap();
    let main = Main::new(dir.path(), &extra);
    let mut hub = main.start();
    let (one, two) = (
        Server::new(dir.path(), &main, "web-1"),
        Server::new(dir.path(), &main, "web-2"),
    );
    let (mut first, mut second) = (one.start(), two.start());
    first.tick(now()); // Gets the settings.
    second.tick(now());

    one.log(&line("198.51.100.7", "Failed").repeat(12));
    one.log(&line("203.0.113.9", "Failed").repeat(50)); // Allowed on the main server only.
    two.log(&line("198.51.100.7", "Failed").repeat(12));
    two.log(&line("198.51.100.7", "Accepted"));
    append(
        &main.dir.join("auth.log"),
        &line("198.51.100.7", "Failed").repeat(3),
    );
    first.tick(now());
    second.tick(now());
    hub.tick(now());
    hub.tick(now());

    let all = main.incidents();
    assert_eq!(all.len(), 1, "{all:#?}");
    assert_eq!(all[0].level, Level::Critical);
    assert_eq!(all[0].rules["ssh.bruteforce"].count, 27);
    assert!(all[0].servers.iter().eq(["main", "web-1", "web-2"]));
    assert!(
        all[0].evidence[0].1.starts_with("web-2: root logged in"),
        "{:?}",
        all[0].evidence
    );
    assert!(all[0].rules.contains_key("fleet.several-servers"));

    // An AI learns that there are several servers, but not their names.
    let loaded = awas::rules::Rules::load(None).unwrap();
    let facts = awas::ai::facts(&all[0], &loaded).to_string();
    assert!(
        facts.contains("\"servers_affected\":3") && !facts.contains("web-"),
        "{facts}"
    );

    let settings: link::Settings = Store::open(&one.config().database())
        .unwrap()
        .meta("settings")
        .unwrap()
        .unwrap();
    assert_eq!(settings.allowlist, ["203.0.113.9"]);
    assert!(settings.rules[0].1.contains("only-mine"));
}

#[test]
fn nothing_is_lost_or_repeated_when_either_side_stops() {
    let dir = tempfile::tempdir().unwrap();
    let main = Main::new(dir.path(), "");
    let hub = main.start();
    let server = Server::new(dir.path(), &main, "web-1");
    drop(hub);

    let mut agent = server.start();
    server.log(&line("198.51.100.7", "Failed").repeat(5));
    agent.tick(now());
    assert_eq!(server.waiting(), 1);
    drop(agent); // The agent restarts while the main server is down.
    server.log(&line("198.51.100.7", "Failed").repeat(7));
    let mut agent = server.start();
    agent.tick(now());
    assert_eq!(server.waiting(), 2);

    let hub = main.start();
    agent.tick(now() + 120);
    assert_eq!(server.waiting(), 0);
    drop(hub); // Received but not scored yet.
    let mut hub = main.start();
    hub.tick(now());
    hub.tick(now());
    drop(hub);
    let mut hub = main.start();
    hub.tick(now());
    assert_eq!(main.incidents()[0].rules["ssh.bruteforce"].count, 12);
}

#[test]
fn a_repeated_report_counts_once() {
    let dir = tempfile::tempdir().unwrap();
    let main = Main::new(dir.path(), "");
    let mut hub = main.start();
    let link = join(&main.code("web-1")).unwrap();
    let signal = |seq| {
        (
            seq,
            Signal::new(now(), "198.51.100.7".into(), "ssh.bruteforce"),
        )
    };
    for _ in 0..3 {
        let reply = report(&link, vec![signal(1), signal(2)]);
        assert!(matches!(reply, Reply::Accepted { last: 2, .. }));
    }
    report(&link, vec![signal(2), signal(3)]);
    hub.tick(now());
    assert_eq!(main.incidents()[0].events, 3);
}

#[test]
fn join_codes_work_once_and_agents_can_be_removed() {
    let dir = tempfile::tempdir().unwrap();
    let main = Main::new(dir.path(), "");
    let _hub = main.start();
    let code = main.code("web-1");
    let link = join(&code).unwrap();
    assert!(join(&code).is_err_and(|e| e.to_string().contains("used already")));

    // Two codes for one name: only the last one counts.
    let (old, new) = (main.code("web-2"), main.code("web-2"));
    assert!(join(&old).is_err() && join(&new).is_ok());

    let late = invite(&mut main.store(), &main.config(), "web-3", now() - 90_000).unwrap();
    assert!(join(&JoinCode::read(&late).unwrap()).is_err());

    // Someone who pretends to be the main server has another certificate.
    let mut fake = main.code("web-4");
    fake.fingerprint = link::random(32).unwrap();
    let error = join(&fake).err().unwrap().to_string();
    assert!(error.contains("not the main server"), "{error}");

    assert!(main.store().remove_agent("web-1").unwrap());
    assert!(matches!(report(&link, Vec::new()), Reply::Refused { .. }));
    for bad in ["", "main", "a b", "../x", "a:b"] {
        assert!(
            invite(&mut main.store(), &main.config(), bad, now()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn a_hacked_agent_stays_in_its_lane() {
    let dir = tempfile::tempdir().unwrap();
    let main = Main::new(dir.path(), "allowlist: [203.0.113.0/24]");
    let mut hub = main.start();
    let link = join(&main.code("web-1")).unwrap();
    let make = |source: &str, rule: &str| {
        let mut signal = Signal::new(now() + 999_999, source.into(), rule.to_string());
        signal.server = "web-9".into();
        signal.weight = 1e300;
        signal.count = u64::MAX;
        signal.floor = Some((1e300, "x\u{1b}[2J<!channel> password=hunter2".into()));
        signal.sample = "long ".repeat(9_000);
        signal
    };
    let signals = vec![
        make("198.51.100.7", "web.sqli"),
        make("user:root", "host.new-user"),
        make("203.0.113.9", "web.sqli"), // On the allowlist.
        make("not an address", "web.sqli"),
        make("198.51.100.8", "no.such-rule"),
    ];
    report(
        &link,
        signals
            .into_iter()
            .enumerate()
            .map(|(i, s)| (i as i64 + 1, s))
            .collect(),
    );
    hub.tick(now());

    let all = main.incidents();
    let sources: Vec<&str> = all.iter().map(|i| i.source.as_str()).collect();
    assert_eq!(all.len(), 2, "{sources:?}");
    assert!(sources.contains(&"198.51.100.7") && sources.contains(&"user:root@web-1"));
    for incident in &all {
        let text = serde_json::to_string(incident).unwrap();
        assert!(
            incident.servers.iter().eq(["web-1"]),
            "cannot speak for another server"
        );
        assert!(incident.score <= 100.0 && incident.last_seen <= now());
        assert!(text.len() < 3_000 && !text.contains("hunter2") && !text.contains("web-9"));
        assert!(!text.contains("\\u001b"), "{text}");
    }
}

#[test]
fn strangers_do_not_disturb() {
    let dir = tempfile::tempdir().unwrap();
    let main = Main::new(dir.path(), "");
    let _hub = main.start();
    let code = main.code("web-1");
    for _ in 0..50 {
        let mut stream = TcpStream::connect(("127.0.0.1", main.port)).unwrap();
        let _ = stream.write_all(b"GET / HTTP/1.1\r\n\r\n");
        let _ = stream.read(&mut [0; 64]);
    }
    let stuck: Vec<_> = (0..3)
        .map(|_| TcpStream::connect(("127.0.0.1", main.port)).unwrap())
        .collect();
    assert!(join(&code).is_ok());
    drop(stuck);
}

#[test]
fn silence_is_reported_once_and_so_is_the_return() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let hook = format!("http://{}/", listener.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut buffer = [0; 4096];
            let mut text = String::new();
            while !text.ends_with('}') {
                let n = stream.read(&mut buffer).unwrap();
                text += &String::from_utf8_lossy(&buffer[..n]);
            }
            write!(
                stream,
                "HTTP/1.1 200 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            tx.send(text).unwrap();
        }
    });
    let main = Main::new(
        dir.path(),
        &format!("notifications: [{{type: webhook, url: '{hook}'}}]"),
    );
    append(&main.dir.join("auth.log"), "");
    let mut hub = main.start();
    let link = join(&main.code("web-1")).unwrap();
    main.code("never-joined");
    let start = now();
    for later in [0, 200, 290] {
        hub.tick(start + later);
    }
    assert!(rx.try_recv().is_err(), "too early");
    for later in [400, 500, 4_000] {
        hub.tick(start + later);
    }
    let alert = rx.recv().unwrap();
    assert!(
        alert.contains("[SILENT] web-1: no report for 6 minutes"),
        "{alert}"
    );
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    report(&link, Vec::new());
    for _ in 0..3 {
        hub.tick(now());
    }
    assert!(rx.recv().unwrap().contains("web-1 reports again"));
    assert!(rx.try_recv().is_err(), "each alert is sent once");
}

#[test]
fn a_hacked_agent_cannot_fill_the_main_server() {
    let dir = tempfile::tempdir().unwrap();
    let main = Main::new(dir.path(), "");
    let _hub = main.start();
    let link = join(&main.code("web-1")).unwrap();
    let big = |seq: i64| {
        let mut signal = Signal::new(now(), format!("account:{}", "a".repeat(60)), "web.sqli");
        signal.sample = "long ".repeat(100);
        signal.target = "long ".repeat(100);
        (seq, signal)
    };
    let mut busy = false;
    for message in 0..60 {
        let signals = (1..=200).map(|i| big(message * 200 + i)).collect();
        busy |= matches!(report(&link, signals), Reply::Refused { .. });
    }
    assert!(busy);
    let (signals, _) = main.store().inbox(0).unwrap();
    assert!(signals.len() < 10_000, "{}", signals.len());
    let too_many = (1..=201).map(|i| big(100_000 + i)).collect();
    assert!(matches!(report(&link, too_many), Reply::Refused { .. }));
}

#[test]
fn the_main_server_tells_when_an_agent_cannot_read_a_log() {
    let dir = tempfile::tempdir().unwrap();
    let (url, sent) = common::server(vec![(200, "x".into())]);
    let hook = format!("notifications: [{{type: webhook, url: '{url}'}}]");
    let main = Main::new(dir.path(), &hook);
    append(&main.dir.join("auth.log"), "");
    let mut hub = main.start();
    let server = Server::new(dir.path(), &main, "web-1");
    std::fs::remove_file(server.0.join("auth.log")).unwrap();
    server.start().tick(now());
    hub.tick(now());
    hub.tick(now() + 250);
    assert!(sent.try_recv().is_err());
    // Silence is told after five minutes, so report again before.
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    main.store().set_silent("web-1", true).unwrap();
    hub.tick(now() + 610);
    let alert = sent.recv().unwrap();
    assert!(
        alert.contains("[BLIND]") && alert.contains("web-1: "),
        "{alert}"
    );
}

#[test]
fn the_main_server_ignores_what_it_is_told_to_while_running() {
    let dir = tempfile::tempdir().unwrap();
    let main = Main::new(
        dir.path(),
        "ignore: [{why: lab of web-2, server: web-2, source: 198.51.100.0/24}]",
    );
    let mut hub = main.start();
    let (one, two) = (
        Server::new(dir.path(), &main, "web-1"),
        Server::new(dir.path(), &main, "web-2"),
    );
    let (mut first, mut second) = (one.start(), two.start());
    first.tick(now());
    second.tick(now());

    two.log(&line("198.51.100.7", "Failed").repeat(12));
    second.tick(now());
    hub.tick(now());
    assert!(main.incidents().is_empty(), "{:#?}", main.incidents());

    // As `awas ignore add` does it, while the main server runs.
    let added = r#"[{"id": "i1", "why": "pentest", "server": "web-*", "rule": "ssh.*", "source": "192.0.2.0/24"}]"#;
    let added: Vec<awas::ignore::IgnoreRule> = serde_json::from_str(added).unwrap();
    main.store().set_meta("ignores", &added).unwrap();
    one.log(&line("192.0.2.5", "Failed").repeat(12));
    one.log(&line("198.51.100.7", "Failed").repeat(12));
    first.tick(now());
    hub.tick(now());
    hub.tick(now());

    let all = main.incidents();
    assert_eq!(all.len(), 1, "{all:#?}");
    assert_eq!(all[0].source, "198.51.100.7", "only web-2 ignores it");
    assert!(all[0].servers.iter().eq(["web-1"]));
    let hits: std::collections::BTreeMap<String, awas::ignore::Hits> =
        main.store().meta("ignore_hits").unwrap().unwrap();
    assert_eq!((hits["config-1"].findings, hits["i1"].findings), (12, 12));
}
