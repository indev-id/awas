//! The main server's side of the link: lets agents join, and accepts their findings.
//!
//! An agent can be hacked, so nothing it says is taken as it is. It can add findings under its
//! own name, and learn the allowlist and the custom rules. It cannot read or change anything else.

use crate::config::Config;
use crate::detect::Signal;
use crate::link::{self, JoinCode, Reply, Report, Request, Settings, Timed};
use crate::net::{Allowlist, parse_ip, source_key};
use crate::store::{Received, Store};
use crate::text::{redact, sanitize};
use anyhow::{Context, Result, bail};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

const MAX_CONNECTIONS: usize = 32;
const MAX_PER_ADDRESS: usize = 4;
/// Extra connections for addresses where an agent has reported, so strangers cannot lock them out.
const RESERVED: usize = 32;
const CODE_VALID: i64 = 86_400;
const OLDEST: i64 = 30 * 86_400;

/// The certificate and key, created once and kept in the database.
#[derive(serde::Serialize, serde::Deserialize)]
struct Identity {
    certificate: Vec<u8>,
    key: Vec<u8>,
}

fn identity(store: &mut Store) -> Result<Identity> {
    if store.meta::<Identity>("identity")?.is_none() {
        let made = rcgen::generate_simple_self_signed(vec!["awas".to_string()])?;
        let identity = Identity {
            certificate: made.cert.der().to_vec(),
            key: made.signing_key.serialize_der(),
        };
        // `awas watch` and `awas agent add` may both do this at once; the first one counts.
        store.set_meta_once("identity", &identity)?;
    }
    store
        .meta("identity")?
        .context("cannot create a certificate")
}

/// Allows one server to join, and returns the code for it.
pub fn invite(store: &mut Store, config: &Config, name: &str, now: i64) -> Result<String> {
    let Some(agents) = &config.agents else {
        bail!(
            "this awas does not accept agents yet. Add this to awas.yaml and restart awas:\n\nagents:\n  address: <name or IP address of this server>"
        );
    };
    let valid = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    if name.is_empty() || name.len() > 40 || !name.chars().all(valid) {
        bail!("a name can have up to 40 letters, digits, dots, dashes and underscores");
    }
    if name == config.server {
        bail!("{name} is the name of this server");
    }
    let secret = link::random(16)?;
    let hash = link::fingerprint(link::encode(&secret).as_bytes());
    let identity = identity(store)?;
    store.invite(name, &hash, now + CODE_VALID)?;
    let fingerprint = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &identity.certificate);
    let code = JoinCode {
        address: agents.public_address(),
        fingerprint: fingerprint.as_ref().to_vec(),
        secret,
    };
    Ok(code.print())
}

struct Shared {
    tls: Arc<ServerConfig>,
    store: Mutex<Store>,
    settings: Settings,
    allow: Allowlist,
    open: Mutex<HashMap<IpAddr, usize>>,
    known: Mutex<HashSet<IpAddr>>,
    stop: AtomicBool,
}

/// Listens until it is dropped.
pub struct Hub {
    shared: Arc<Shared>,
    pub address: SocketAddr,
    thread: Option<JoinHandle<()>>,
}

impl Hub {
    pub fn start(config: &Config, listen: SocketAddr) -> Result<Self> {
        let mut store = Store::open(&config.database())?;
        let identity = identity(&mut store)?;
        let tls = ServerConfig::builder_with_provider(link::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(identity.certificate)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key)),
            )?;
        let listener =
            TcpListener::bind(listen).with_context(|| format!("cannot listen on {listen}"))?;
        let address = listener.local_addr()?;
        let shared = Arc::new(Shared {
            tls: Arc::new(tls),
            store: Mutex::new(store),
            settings: settings(config)?,
            allow: Allowlist::new(&config.allowlist)?,
            open: Mutex::default(),
            known: Mutex::default(),
            stop: AtomicBool::new(false),
        });
        let inner = Arc::clone(&shared);
        let thread = std::thread::spawn(move || accept(&listener, &inner));
        Ok(Self {
            shared,
            address,
            thread: Some(thread),
        })
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        let ip = match self.address.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
            ip => ip,
        };
        // Wakes the thread from `accept`.
        let wake = SocketAddr::new(ip, self.address.port());
        let woken = TcpStream::connect_timeout(&wake, Duration::from_secs(1)).is_ok();
        if let Some(thread) = self.thread.take().filter(|_| woken) {
            let _ = thread.join();
        }
    }
}

fn settings(config: &Config) -> Result<Settings> {
    let rules = crate::rules::files(config.rules_dir.as_deref())?;
    let mut settings = Settings {
        id: String::new(),
        allowlist: config.allowlist.clone(),
        rules,
    };
    let text = serde_json::to_vec(&settings)?;
    if text.len() > 500_000 {
        bail!("the rules in rules_dir are too large to share with agents");
    }
    settings.id = link::fingerprint(&text);
    Ok(settings)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Counts a connection, and forgets it when it ends.
struct Slot(Arc<Shared>, IpAddr);

impl Slot {
    fn take(shared: &Arc<Shared>, ip: IpAddr) -> Option<Self> {
        let mut open = lock(&shared.open);
        let (total, each) = if lock(&shared.known).contains(&ip) {
            (MAX_CONNECTIONS + RESERVED, RESERVED)
        } else {
            (MAX_CONNECTIONS, MAX_PER_ADDRESS)
        };
        let free = open.values().sum::<usize>() < total && open.get(&ip).is_none_or(|n| *n < each);
        free.then(|| {
            *open.entry(ip).or_default() += 1;
            Self(Arc::clone(shared), ip)
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = lock(&self.0.open);
        if let Some(n) = open.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.1);
            }
        }
    }
}

fn accept(listener: &TcpListener, shared: &Arc<Shared>) {
    for stream in listener.incoming() {
        if shared.stop.load(Ordering::Relaxed) {
            return;
        }
        let Ok(stream) = stream else {
            std::thread::sleep(Duration::from_millis(100)); // Out of file handles, for example.
            continue;
        };
        let Some(slot) = stream
            .peer_addr()
            .ok()
            .and_then(|peer| Slot::take(shared, peer.ip()))
        else {
            continue;
        };
        // Errors are the visitor's problem. Port scanners would fill the log with them.
        let _ = std::thread::Builder::new().spawn(move || serve(stream, &slot.0, slot.1));
    }
}

fn serve(stream: TcpStream, shared: &Shared, ip: IpAddr) -> Result<()> {
    let connection = ServerConnection::new(Arc::clone(&shared.tls))?;
    let mut stream = StreamOwned::new(connection, Timed::new(stream));
    let request: Request = link::receive(&mut stream)?;
    let now = chrono::Utc::now().timestamp();
    let reply = answer(request, shared, now).unwrap_or_else(|error| {
        eprintln!("agents: {error:#}");
        Reply::Refused {
            reason: "the main server has a problem; see its log".into(),
        }
    });
    if matches!(reply, Reply::Accepted { .. }) {
        let mut known = lock(&shared.known);
        if known.len() < 1_000 {
            known.insert(ip);
        }
    }
    link::send(&mut stream, &reply)?;
    stream.conn.send_close_notify();
    Ok(std::io::Write::flush(&mut stream)?)
}

fn answer(request: Request, shared: &Shared, now: i64) -> Result<Reply> {
    let refused = |reason: &str| {
        Ok(Reply::Refused {
            reason: reason.into(),
        })
    };
    match request {
        Request::Join { code } => {
            let token = link::encode(&link::random(32)?);
            let code = link::fingerprint(code.as_bytes());
            let hash = link::fingerprint(token.as_bytes());
            match lock(&shared.store).join(&code, &hash, now)? {
                Some(name) => {
                    eprintln!("agents: {name} joined");
                    Ok(Reply::Joined { name, token })
                }
                None => refused("the join code was used already or is older than a day"),
            }
        }
        Request::Report(Report {
            token,
            settings,
            mut info,
            signals,
        }) => {
            if signals.len() > link::BATCH {
                return refused("too many findings at once");
            }
            info.clock -= now;
            info.version = sanitize(&info.version, 20);
            info.sources = info
                .sources
                .into_iter()
                .take(50)
                .map(|(name, mut health)| {
                    health.error = health.error.map(|e| sanitize(&e, 200));
                    (sanitize(&name, 200), health)
                })
                .collect();
            let hash = link::fingerprint(token.as_bytes());
            let clean = |agent: &str, signal| check(signal, agent, &shared.allow, now);
            match lock(&shared.store).receive(&hash, &info, signals, clean, now)? {
                Received::Unknown => refused("this agent was removed; join again with a new code"),
                Received::Busy => refused("the main server is busy"),
                Received::Until(last) => {
                    let new = settings != shared.settings.id;
                    let settings = new.then(|| shared.settings.clone());
                    Ok(Reply::Accepted { last, settings })
                }
            }
        }
    }
}

/// Makes a finding from an agent safe to score, or drops it.
fn check(mut signal: Signal, agent: &str, allow: &Allowlist, now: i64) -> Option<Signal> {
    let clean = |text: &str| sanitize(&redact(text), 300);
    signal.source = match signal.source.split_once(':') {
        // The same name on two servers is not the same account.
        Some((kind @ ("account" | "user"), name)) => {
            format!("{kind}:{}@{agent}", sanitize(name, 64))
        }
        _ => {
            let ip = parse_ip(signal.source.trim_end_matches("/64"))?;
            if allow.contains(ip) {
                return None;
            }
            source_key(ip)
        }
    };
    if signal.rule.len() > 64 || !signal.weight.is_finite() {
        return None;
    }
    signal.server = agent.to_string();
    signal.ts = signal.ts.clamp(now - OLDEST, now);
    signal.weight = signal.weight.clamp(0.0, 10_000.0);
    signal.count = signal.count.clamp(1, 1_000_000);
    signal.answered = signal.answered.min(signal.count);
    signal.on_app = signal.on_app.min(signal.count);
    signal.target = clean(&signal.target);
    signal.sample = clean(&signal.sample);
    signal.floor = signal
        .floor
        .filter(|(score, _)| score.is_finite())
        .map(|(score, reason)| (score.clamp(0.0, 95.0), clean(&reason)));
    Some(signal)
}
