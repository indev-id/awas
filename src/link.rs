//! The connection between an agent and the main server, as seen by the agent.
//!
//! TLS 1.3, one question and one answer per connection, each a length and then JSON. The main
//! server has its own certificate. Agents know its fingerprint from the join code, so they
//! trust that server only, and no domain or public certificate is needed.

use crate::detect::Signal;
use crate::store::{Save, Store};
use crate::watch::Health;
use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::{digest, rand};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, StreamOwned,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_MESSAGE: usize = 1 << 20;
/// For a whole exchange.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// An agent reports at least this often, also when nothing happened.
pub const REPORT_EVERY: i64 = 30;
pub const BATCH: usize = 200;
/// Findings kept while the main server is away.
const MAX_WAITING: usize = 50_000;
const CODE_PREFIX: &str = "awas1-";

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Request {
    Join { code: String },
    Report(Report),
}

#[derive(Serialize, Deserialize)]
pub struct Report {
    pub token: String,
    /// Which settings the agent has.
    pub settings: String,
    pub info: AgentInfo,
    pub signals: Vec<(i64, Signal)>,
}

/// What `awas status` on the main server shows about an agent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentInfo {
    pub version: String,
    /// The agent's clock. The main server replaces it with the difference to its own.
    pub clock: i64,
    pub waiting: u64,
    pub sources: BTreeMap<String, Health>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Reply {
    Joined {
        name: String,
        token: String,
    },
    Accepted {
        last: i64,
        settings: Option<Settings>,
    },
    Refused {
        reason: String,
    },
}

/// What the main server decides for every agent.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    pub id: String,
    pub allowlist: Vec<String>,
    /// File name and content of each custom rule file.
    pub rules: Vec<(String, String)>,
}

// No `Debug`: it holds the token.
#[derive(Clone, Serialize, Deserialize)]
pub struct Link {
    pub name: String,
    pub address: String,
    pub fingerprint: String,
    pub token: String,
}

/// How the connection is doing, for `awas status` on the agent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinkState {
    pub last_contact: i64,
    pub error: Option<String>,
}

// ------------------------------------------------------------------- join codes

pub struct JoinCode {
    pub address: String,
    pub fingerprint: Vec<u8>,
    pub secret: Vec<u8>,
}

impl JoinCode {
    pub fn print(&self) -> String {
        let bytes = [&self.fingerprint, &self.secret, self.address.as_bytes()].concat();
        format!("{CODE_PREFIX}{}", BASE64_URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn read(text: &str) -> Result<Self> {
        let parse = || {
            let bytes = BASE64_URL_SAFE_NO_PAD
                .decode(text.trim().strip_prefix(CODE_PREFIX)?)
                .ok()?;
            let (fingerprint, rest) = bytes.split_at_checked(32)?;
            let (secret, address) = rest.split_at_checked(16)?;
            let address = String::from_utf8(address.to_vec())
                .ok()
                .filter(|a| a.contains(':'))?;
            Some(Self {
                address,
                fingerprint: fingerprint.to_vec(),
                secret: secret.to_vec(),
            })
        };
        parse().context("this is not a complete join code; get one with `awas agent add`")
    }
}

pub fn random(len: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    rand::fill(&mut bytes).map_err(|_| anyhow!("no random numbers available"))?;
    Ok(bytes)
}

pub fn encode(bytes: &[u8]) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

/// Secrets are only stored in this form on the main server.
pub fn fingerprint(bytes: &[u8]) -> String {
    encode(digest::digest(&digest::SHA256, bytes).as_ref())
}

/// Uses a join code. The result goes into the agent's database.
pub fn join(code: &JoinCode) -> Result<Link> {
    let pin = encode(&code.fingerprint);
    let request = Request::Join {
        code: encode(&code.secret),
    };
    match exchange(&code.address, &pin, &request)? {
        Reply::Joined { name, token } => Ok(Link {
            name,
            address: code.address.clone(),
            fingerprint: pin,
            token,
        }),
        Reply::Refused { reason } => bail!("{}: {reason}", code.address),
        Reply::Accepted { .. } => bail!("unexpected answer"),
    }
}

// --------------------------------------------------------------------- messages

/// A connection that ends at a fixed time, however slowly the other side sends.
pub struct Timed {
    stream: TcpStream,
    until: Instant,
}

impl Timed {
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            until: Instant::now() + TIMEOUT,
        }
    }

    fn left(&self) -> io::Result<Option<Duration>> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(ErrorKind::TimedOut.into())
        } else {
            Ok(Some(left))
        }
    }
}

impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.left()?)?;
        self.stream.read(buffer)
    }
}

impl Write for Timed {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(self.left()?)?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

pub fn send(stream: &mut impl Write, message: &impl Serialize) -> Result<()> {
    let body = serde_json::to_vec(message)?;
    if body.len() > MAX_MESSAGE {
        bail!("the message is too large");
    }
    let mut bytes = u32::try_from(body.len())?.to_be_bytes().to_vec();
    bytes.extend(body);
    stream.write_all(&bytes)?;
    Ok(stream.flush()?)
}

pub fn receive<T: DeserializeOwned>(stream: &mut impl Read) -> Result<T> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = u64::from(u32::from_be_bytes(length));
    if length > MAX_MESSAGE as u64 {
        bail!("the message is too large");
    }
    // Grows with what arrives, so a false length costs no memory.
    let mut body = Vec::new();
    stream.take(length).read_to_end(&mut body)?;
    serde_json::from_slice(&body)
        .ok()
        .context("the message is not valid")
}

// ------------------------------------------------------------------- connection

/// Accepts one certificate only: the one whose fingerprint was in the join code.
#[derive(Debug)]
struct Pinned {
    fingerprint: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if fingerprint(certificate) == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    // These prove that the server also holds the key of that certificate.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, certificate, signature, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signature, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub fn exchange(address: &str, fingerprint: &str, request: &Request) -> Result<Reply> {
    let run = || -> Result<Reply> {
        let pinned = Pinned {
            fingerprint: fingerprint.to_string(),
            provider: provider(),
        };
        let config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(pinned))
            .with_no_client_auth();
        let connection = ClientConnection::new(Arc::new(config), ServerName::try_from("awas")?)?;
        let mut stream = StreamOwned::new(connection, Timed::new(connect(address)?));
        send(&mut stream, request)?;
        receive(&mut stream)
    };
    run().map_err(|error| {
        let io = error.downcast_ref::<io::Error>();
        let inner = io.and_then(io::Error::get_ref);
        let tls = inner.and_then(|e| e.downcast_ref::<rustls::Error>());
        if matches!(tls, Some(rustls::Error::InvalidCertificate(_))) {
            return anyhow!("{address} is not the main server that made the join code");
        }
        match io.map(io::Error::kind) {
            Some(ErrorKind::ConnectionRefused) => {
                anyhow!("{address} refused the connection. Is `awas watch` running there?")
            }
            Some(ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                anyhow!("{address} did not answer in time. Is a firewall in the way?")
            }
            Some(_) => anyhow!("{address}: the connection broke"),
            None => error.context(address.to_string()),
        }
    })
}

fn connect(address: &str) -> Result<TcpStream> {
    let found = address
        .to_socket_addrs()
        .ok()
        .context("the host was not found")?;
    let mut last = None;
    for target in found {
        match TcpStream::connect_timeout(&target, TIMEOUT / 2) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(last.map_or_else(|| anyhow!("the host was not found"), Into::into))
}

// ------------------------------------------------------------------- agent side

/// Delivers findings. They wait in the database until the main server has them.
pub struct Sender {
    link: Link,
    state: LinkState,
    settings: String,
    last_try: i64,
    failures: u32,
    retry_at: i64,
}

impl Sender {
    pub fn new(link: Link, settings: &Settings) -> Self {
        Self {
            link,
            state: LinkState::default(),
            settings: settings.id.clone(),
            last_try: 0,
            failures: 0,
            retry_at: 0,
        }
    }

    pub fn address(&self) -> &str {
        &self.link.address
    }

    /// Sends what waits. Returns new settings, if the main server has any.
    pub fn deliver(
        &mut self,
        store: &mut Store,
        sources: &BTreeMap<String, Health>,
        now: i64,
    ) -> Result<Option<Settings>> {
        store.trim_queue(MAX_WAITING)?;
        let mut settings = None;
        // Bounded, so a long backlog cannot keep the agent from reading its logs.
        for _ in 0..10 {
            let (signals, waiting) = store.queue(BATCH)?;
            if now < self.retry_at || (signals.is_empty() && now - self.last_try < REPORT_EVERY) {
                break;
            }
            let more = waiting > signals.len() as u64;
            let sent = signals.last().map_or(0, |(seq, _)| *seq);
            let request = Request::Report(Report {
                token: self.link.token.clone(),
                settings: self.settings.clone(),
                info: AgentInfo {
                    version: env!("CARGO_PKG_VERSION").into(),
                    clock: chrono::Utc::now().timestamp(),
                    waiting: waiting - signals.len() as u64,
                    sources: sources.clone(),
                },
                signals,
            });
            self.last_try = now;
            let reply = match exchange(&self.link.address, &self.link.fingerprint, &request) {
                Ok(Reply::Accepted { last, settings }) => Ok((last, settings)),
                Ok(Reply::Refused { reason }) => Err(anyhow!("{}: {reason}", self.link.address)),
                Ok(Reply::Joined { .. }) => Err(anyhow!("unexpected answer")),
                Err(error) => Err(error),
            };
            match reply {
                Ok((last, new)) => {
                    if self.state.error.take().is_some() {
                        eprintln!("{}: connected again", self.link.address);
                    }
                    self.state.last_contact = now;
                    self.failures = 0;
                    // Never more than was sent, whatever the other side says.
                    let state = serde_json::to_string(&self.state)?;
                    store.save_all(&Save {
                        delivered: last.min(sent),
                        meta: &[("link_state", state)],
                        ..Save::default()
                    })?;
                    if let Some(new) = new {
                        self.settings.clone_from(&new.id);
                        settings = Some(new);
                    }
                }
                Err(error) => {
                    self.failures += 1;
                    self.retry_at = now + (5 << self.failures.min(4)).min(60);
                    let text = format!("{error:#}");
                    if self.state.error.as_ref() != Some(&text) {
                        eprintln!("{text}; findings are kept and sent later");
                    }
                    self.state.error = Some(text);
                    store.set_meta("link_state", &self.state)?;
                    break;
                }
            }
            if !more {
                break;
            }
        }
        Ok(settings)
    }
}

/// Joins equal findings of one round, so a flood stays small on its way.
pub fn merge(signals: Vec<Signal>) -> Vec<Signal> {
    let mut merged: Vec<Signal> = Vec::new();
    let mut places: HashMap<(String, String, Option<String>), usize> = HashMap::new();
    for signal in signals {
        let reason = signal.floor.as_ref().map(|(_, reason)| reason.clone());
        let key = (signal.source.clone(), signal.rule.to_string(), reason);
        if let Some(before) = places.get(&key).and_then(|place| merged.get_mut(*place)) {
            let (count, answered, weight) = (before.count, before.answered, before.weight);
            let on_app = before.on_app;
            let floor = before.floor.take();
            *before = signal;
            before.count += count;
            before.answered += answered;
            before.on_app += on_app;
            before.weight += weight;
            if floor.as_ref().map(|f| f.0) > before.floor.as_ref().map(|f| f.0) {
                before.floor = floor;
            }
        } else {
            places.insert(key, merged.len());
            merged.push(signal);
        }
    }
    merged
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn join_codes_survive_copying() {
        let code = JoinCode {
            address: "awas.example.com:7676".into(),
            fingerprint: random(32).unwrap(),
            secret: random(16).unwrap(),
        };
        let text = code.print();
        let read = JoinCode::read(&format!(" {text}\n")).unwrap();
        assert_eq!((read.address, read.secret), (code.address, code.secret));
        assert!(text.len() < 120, "{}", text.len());
        for bad in ["", "awas1-", "awas1-AAAA", &text[6..], &text[..60]] {
            assert!(JoinCode::read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn false_lengths_are_refused() {
        assert!(receive::<Reply>(&mut &[0xff, 0xff, 0xff, 0xff, b'{'][..]).is_err());
        assert!(receive::<Reply>(&mut &[0, 0, 1, 0, b'{'][..]).is_err());
    }
}
