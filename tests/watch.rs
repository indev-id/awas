//! The watcher against real files and a real HTTP server.
#![expect(clippy::unwrap_used)]

use awas::config::Config;
use awas::engine::Level;
use awas::store::Store;
use awas::watch::Watcher;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::mpsc::{Receiver, channel};

fn append(path: &Path, text: &str) {
    std::fs::File::options()
        .create(true)
        .append(true)
        .open(path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

fn attack(now: i64, count: usize) -> String {
    let time = chrono::DateTime::from_timestamp(now, 0)
        .unwrap()
        .format("%Y-%m-%dT%H:%M:%S+00:00");
    let mut text =
        format!("{time} h sshd[1]: Failed password for root from 198.51.100.7 port 1 ssh2\n")
            .repeat(count);
    text +=
        &format!("{time} h sshd[1]: Accepted password for root from 198.51.100.7 port 1 ssh2\n");
    text
}

/// Answers each request with the next status and passes on its body.
fn server(statuses: Vec<u16>) -> (String, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for status in statuses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut text = String::new();
            let mut buffer = [0; 4096];
            loop {
                let n = stream.read(&mut buffer).unwrap();
                text += &String::from_utf8_lossy(&buffer[..n]);
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let length: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_lowercase()
                            .strip_prefix("content-length: ")
                            .map(|n| n.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                if body.len() >= length || n == 0 {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            tx.send(text).unwrap();
        }
    });
    (url, rx)
}

fn config(dir: &Path, url: Option<&str>) -> Config {
    let hook = url
        .map(|u| format!("\nnotifications: [{{type: webhook, url: '{u}', bearer_token: abc}}]"))
        .unwrap_or_default();
    let mut config = Config::parse(&format!(
        "server: t\nsources: [{{type: ssh, path: '{}/auth*.log'}}]{hook}",
        dir.display()
    ))
    .unwrap();
    config.data_dir = dir.join("data");
    config
}

#[test]
fn alerts_once_retries_and_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("auth.log");
    append(&log, "old line\n");
    let now = chrono::Utc::now().timestamp();
    let (url, requests) = server(vec![500, 200]);

    let mut watcher = Watcher::new(config(dir.path(), Some(&url)), false, now).unwrap();
    watcher.tick(now).unwrap();
    assert!(
        Watcher::new(config(dir.path(), None), false, now).is_err(),
        "two watchers on one database"
    );
    append(&log, &attack(now, 20));
    watcher.tick(now + 5).unwrap();
    assert_eq!(requests.iter().take(1).count(), 1); // Answered 500.
    watcher.tick(now + 10).unwrap(); // Too early to try again.
    drop(watcher);

    let mut watcher = Watcher::new(config(dir.path(), Some(&url)), false, now + 20).unwrap();
    watcher.tick(now + 20).unwrap();
    let request = requests.iter().next().unwrap();
    assert!(request.contains("uthorization: Bearer abc"), "{request}");
    assert!(
        request.contains("critical") && request.contains("198.51.100.7"),
        "{request}"
    );
    for i in 0..3 {
        watcher.tick(now + 4_000 + i).unwrap();
    }
    drop(watcher);

    let store = Store::open_read_only(&dir.path().join("data/awas.db")).unwrap();
    let all = store.incidents_since(0).unwrap();
    assert_eq!(all.len(), 1, "restart must not read lines twice: {all:#?}");
    assert_eq!(
        (all[0].level, all[0].rules["ssh.bruteforce"].count),
        (Level::Critical, 20)
    );
    assert_eq!(all[0].notified.len(), 1);
}

#[test]
fn remembers_failures_across_a_restart_and_finds_new_files() {
    let dir = tempfile::tempdir().unwrap();
    append(&dir.path().join("auth.log"), "");
    let now = chrono::Utc::now().timestamp();
    let text = attack(now, 20);
    let (failures, success) = text.split_at(
        text.rfind("\n")
            .map(|_| text.trim_end().rfind('\n').unwrap() + 1)
            .unwrap(),
    );
    let mut watcher = Watcher::new(config(dir.path(), None), false, now).unwrap();
    watcher.tick(now).unwrap();
    append(&dir.path().join("auth-2.log"), failures);
    watcher.tick(now + 5).unwrap();
    drop(watcher);
    append(&dir.path().join("auth-2.log"), success);
    let mut watcher = Watcher::new(config(dir.path(), None), false, now + 9).unwrap();
    watcher.tick(now + 10).unwrap();
    drop(watcher);
    let store = Store::open_read_only(&dir.path().join("data/awas.db")).unwrap();
    assert_eq!(store.incidents_since(0).unwrap()[0].level, Level::Critical);
}

/// Needs the internet: proves that TLS is set up. Run with `cargo test -- --ignored`.
#[test]
#[ignore = "needs the internet"]
fn https_works() {
    let text = "notifications: [{type: webhook, url: 'https://example.com/awas-test'}]";
    let config = Config::parse(text).unwrap();
    let notifier = awas::notify::Notifier::new(&config.notifications, &config.alerts, "t");
    let error = notifier.broadcast("test", "hello").remove(0).1;
    // Any HTTP answer will do; "cannot connect" would mean that TLS failed.
    assert!(
        error.as_ref().is_ok() || error.as_ref().unwrap_err().to_string().contains("answered"),
        "{error:?}"
    );
}
