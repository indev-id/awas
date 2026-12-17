//! Turns records into signals. Keeps the short memory needed to see patterns over time, such
//! as a login that succeeds after many failures.

use crate::net::{Allowlist, is_private, source_key};
use crate::parse::Record;
use crate::parse::auth::{AuthEvent, AuthRecord};
use crate::parse::db::{DbEvent, DbRecord, address};
use crate::parse::web::WebRecord;
use crate::rules::{Rules, url_path};
use crate::text::{request, sample};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::LazyLock;

const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;
/// Failures in an hour after which a success is suspicious. People mistype a few times.
const SUSPICIOUS_FAILURES: usize = 10;
const SPRAY_USERS: usize = 5;
const DISTRIBUTED_SOURCES: usize = 10;
const BURST_PATHS: usize = 20;
const LOGIN_WINDOW: i64 = 300;
/// Requests to one script before it looks used rather than probed.
const SHELL_USES: u32 = 3;
/// Logins in an hour after which an address is shared by many people, such as an office.
const SHARED_LOGINS: usize = 3;
const MAX_SCRIPTS: usize = 1_000;
/// The largest difference between two time zones is 26 hours.
const ZONES: i64 = 26 * HOUR;
/// Most addresses remembered at once, so a flood cannot fill the memory.
const MAX_SOURCES: usize = 20_000;

/// One suspicious thing, to be scored by the engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Signal {
    pub ts: i64,
    /// Who is scored: an address, `account:<name>` or `user:<name>`.
    pub source: String,
    pub rule: Cow<'static, str>,
    pub weight: f64,
    /// Minimum score from now on, with the reason, when there is evidence of success.
    pub floor: Option<(f64, String)>,
    pub target: String,
    pub sample: String,
    /// Where it happened. Empty when awas watches one server only.
    #[serde(default)]
    pub server: String,
    /// How many equal findings this stands for.
    #[serde(default = "one")]
    pub count: u64,
    /// How many of them the web server answered in a way that may mean success.
    #[serde(default)]
    pub answered: u64,
    /// How many of them attacked the input of a page that exists.
    #[serde(default)]
    pub on_app: u64,
}

fn one() -> u64 {
    1
}

impl Signal {
    pub fn new(ts: i64, source: String, rule: impl Into<Cow<'static, str>>) -> Self {
        Self {
            ts,
            source,
            rule: rule.into(),
            weight: 1.0,
            floor: None,
            target: String::new(),
            sample: String::new(),
            server: String::new(),
            count: 1,
            answered: 0,
            on_app: 0,
        }
    }

    /// The text with the server's name in front, when there are several servers.
    pub fn on_server(&self, text: &str) -> String {
        if self.server.is_empty() {
            text.to_string()
        } else {
            format!("{}: {text}", self.server)
        }
    }

    fn weight(mut self, weight: f64) -> Self {
        self.weight = weight;
        self
    }

    fn floor(mut self, score: f64, reason: impl Into<String>) -> Self {
        self.floor = Some((score, reason.into()));
        self
    }

    fn target(mut self, target: impl Into<String>) -> Self {
        self.target = target.into();
        self
    }

    fn sample(mut self, sample: impl Into<String>) -> Self {
        self.sample = sample.into();
        self
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct SourceState {
    last: i64,
    ssh_failures: VecDeque<i64>,
    ssh_users: BTreeSet<u64>,
    sprayed: bool,
    invalid_pending: bool,
    login_failures: VecDeque<i64>,
    /// Logins that worked.
    #[serde(default)]
    logins: VecDeque<i64>,
    misses: VecDeque<(i64, u64)>,
    #[serde(default)]
    db_failures: VecDeque<i64>,
    /// A connection that may log the same failure again.
    #[serde(default)]
    db_connection: Option<u64>,
    /// When awas last heard of it, by its own clock. Logs can be in another time zone.
    #[serde(default)]
    seen: i64,
    attacked_web: bool,
    shells: BTreeMap<String, u32>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Compromise {
    ts: i64,
    source: String,
    user: String,
}

/// Saved with the incidents, so a restart does not forget an attack in progress.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Detector {
    learning_since: Option<i64>,
    known_logins: BTreeMap<String, BTreeSet<String>>,
    known_sudo: BTreeSet<String>,
    sources: BTreeMap<String, SourceState>,
    accounts: BTreeMap<String, BTreeMap<String, i64>>,
    compromises: Vec<Compromise>,
    /// Sizes of the home page. Many sites answer every unknown path with it.
    home: VecDeque<u64>,
    /// Sizes of answers to probes, and up to three paths that had it.
    probes: VecDeque<(u64, Vec<u64>)>,
    /// Scripts in upload folders: who used it first and when, and whether others did too.
    scripts: BTreeMap<u64, (u64, i64, bool)>,
    #[serde(skip)]
    now: i64,
}

#[expect(clippy::unwrap_used, reason = "constant pattern")]
static LOGIN_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)/(?:wp-login\.php|xmlrpc\.php|log[_-]?in|sign[_-]?in|sessions?|authenticate)/?$",
    )
    .unwrap()
});

/// Attacks on what an app does with its input.
const INJECTIONS: [&str; 6] = [
    "web.sqli",
    "web.nosqli",
    "web.xss",
    "web.traversal",
    "web.cmdi",
    "web.ssrf",
];

/// Large pages often differ by a few bytes, such as a token or their own address. Small answers
/// must have the same size, because most leaked files are small.
fn same_page(a: u64, b: u64) -> bool {
    a == b || (a.min(b) >= 4_000 && a.abs_diff(b) <= a / 100)
}

impl Detector {
    /// Sets the clock. Without it, as in `awas scan`, nothing is forgotten.
    pub fn at(&mut self, now: i64) {
        self.now = now;
    }

    pub fn observe(
        &mut self,
        record: &Record,
        rules: &Rules,
        allow: &Allowlist,
        learning_hours: i64,
    ) -> Vec<Signal> {
        match record {
            Record::Web(r) if !allow.contains(r.ip) => self.web(r, rules, learning_hours),
            Record::Auth(r) => self.auth(r, allow, learning_hours),
            Record::Db(r) => self.database(r, allow),
            _ => Vec::new(),
        }
    }

    fn source(&mut self, key: &str, ts: i64) -> &mut SourceState {
        if self.sources.len() >= MAX_SOURCES && !self.sources.contains_key(key) {
            self.sources.retain(|_, s| s.last > ts - HOUR);
            if self.sources.len() >= MAX_SOURCES {
                let mut times: Vec<i64> = self.sources.values().map(|s| s.last).collect();
                times.sort_unstable();
                let middle = times[times.len() / 2];
                self.sources.retain(|_, s| s.last > middle);
            }
        }
        let state = self.sources.entry(key.to_string()).or_default();
        state.last = state.last.max(ts);
        state.seen = self.now;
        state
    }

    /// Forgets what is too old to matter. Called before saving.
    pub fn prune(&mut self, now: i64) {
        self.sources
            .retain(|_, s| s.last.max(s.seen) > now - 2 * HOUR);
        self.compromises.retain(|c| c.ts > now - DAY - ZONES);
        self.accounts.retain(|_, ips| {
            ips.retain(|_, ts| *ts > now - HOUR - ZONES);
            !ips.is_empty()
        });
    }

    fn web(&mut self, r: &WebRecord, rules: &Rules, learning_hours: i64) -> Vec<Signal> {
        let key = source_key(r.ip);
        let path = url_path(&r.target);
        let since = *self.learning_since.get_or_insert(r.ts);
        let who = hash(&key);
        // Without a query, because a visitor could choose the size with it.
        if r.ok() && r.method == "GET" && matches!(r.target.as_str(), "/" | "/index.html") {
            if !self.home.contains(&r.bytes) {
                self.home.push_back(r.bytes);
            }
            if self.home.len() > 16 {
                self.home.pop_front();
            }
        }
        let matched = rules.match_web(r);
        let answered =
            r.ok() && (matched.is_empty() || r.method != "GET" || !self.is_usual_page(r, &path));
        let login = r.method == "POST" && LOGIN_PATH.is_match(&path);
        let missed = matches!(r.status, 403 | 404 | 410);
        if matched.is_empty() && !login && !missed {
            return Vec::new(); // Ordinary traffic costs no memory.
        }

        // Most sites ignore parameters they don't know, so an answer to an attack inside one says
        // nothing. Only an attack on the path itself can find something.
        let in_path: BTreeSet<String> = if !matched.is_empty() {
            let only_path = WebRecord {
                target: r.target.split('?').next().unwrap_or_default().to_string(),
                referer: String::new(),
                ua: String::new(),
                ..r.clone()
            };
            let found = rules.match_web(&only_path);
            found.iter().map(|rule| rule.id.clone()).collect()
        } else {
            BTreeSet::new()
        };

        let script = matched.iter().any(|rule| rule.id == "web.webshell") && answered;
        let known_script = script && self.is_known_script(&path, who, r.ts);
        let learned = r.ts >= since + learning_hours * HOUR;
        let state = self.source(&key, r.ts);
        let mut signals = Vec::new();
        // Cleaning costs time, so only for lines that are reported.
        let reported = !matched.is_empty() || login;
        let (shown, shown_path) = if reported {
            (
                format!(
                    "{} {} -> {}",
                    sample(&r.method),
                    request(&r.target),
                    r.status
                ),
                request(r.target.split('?').next().unwrap_or_default()),
            )
        } else {
            Default::default()
        };
        for rule in &matched {
            let mut signal = Signal::new(r.ts, key.clone(), rule.id.clone())
                .weight(if answered { 2.0 } else { 1.0 })
                .target(shown_path.clone())
                .sample(if rule.id == "web.scanner-ua" {
                    format!("{shown} ({})", sample(&r.ua))
                } else {
                    shown.clone()
                });
            signal.answered = u64::from(answered && in_path.contains(&rule.id));
            // Scanners try long lists of paths on everybody. Who works on the input of a page has
            // found one. Redirects, 403, 404 and a proxy's errors come for any address, and so do
            // a 400 for a strange path and the usual page.
            let exists = if in_path.contains(&rule.id) {
                answered || matches!(r.status, 422 | 500)
            } else {
                r.target.contains('?') && (r.ok() || matches!(r.status, 400 | 401 | 422 | 500))
            };
            let on_app = exists && INJECTIONS.contains(&rule.id.as_str());
            signal.on_app = u64::from(on_app);
            if rule.id == "web.webshell" {
                if answered && (state.shells.len() < 10 || state.shells.contains_key(&shown_path)) {
                    let uses = state.shells.entry(shown_path.clone()).or_default();
                    *uses += 1;
                    // Sites have harmless scripts there too, such as thumb.php.
                    if *uses >= SHELL_USES && state.attacked_web {
                        let score = if known_script { 55.0 } else { 90.0 };
                        signal = signal.floor(score, format!("{shown_path} keeps answering, after exploit attempts from the same source"));
                    } else if *uses >= SHELL_USES && learned && !known_script {
                        signal =
                            signal.floor(55.0, format!("{shown_path} is new and keeps answering"));
                    }
                }
            } else {
                state.attacked_web |= rule.points >= 5.0;
                if rule.exposure_floor > 0.0 && answered && r.bytes > 0 {
                    signal = signal.floor(
                        rule.exposure_floor,
                        format!("{shown_path} answered {} with {} bytes", r.status, r.bytes),
                    );
                }
            }
            signals.push(signal);
        }

        if missed {
            state.misses.push_back((r.ts, hash(&path)));
            while state.misses.len() > 200
                || state.misses.front().is_some_and(|(ts, _)| *ts < r.ts - 60)
            {
                state.misses.pop_front();
            }
            let distinct: BTreeSet<u64> = state.misses.iter().map(|(_, h)| *h).collect();
            if distinct.len() >= BURST_PATHS {
                state.misses.clear();
                signals.push(
                    Signal::new(r.ts, key.clone(), "web.scan-burst").sample(format!(
                        "{BURST_PATHS} different missing pages within a minute"
                    )),
                );
            }
        }

        if login {
            trim(&mut state.login_failures, r.ts - LOGIN_WINDOW);
            trim(&mut state.logins, r.ts - HOUR);
            let lower = path.to_lowercase();
            // WordPress answers a wrong password with 200 and a right one with a redirect.
            let failed = matches!(r.status, 400 | 401 | 403 | 422 | 429)
                || (r.status == 200
                    && (lower.ends_with("wp-login.php") || lower.ends_with("xmlrpc.php")));
            let failures = state.login_failures.len();
            if failed {
                push(&mut state.login_failures, r.ts);
                if failures + 1 >= SUSPICIOUS_FAILURES {
                    signals.push(
                        Signal::new(r.ts, key, "web.login-bruteforce")
                            .target(shown_path)
                            .sample(shown),
                    );
                }
            } else if r.status < 400 {
                let shared = state.logins.len() >= SHARED_LOGINS;
                push(&mut state.logins, r.ts);
                // Where many people log in, somebody always does after the failures of others.
                if failures >= SUSPICIOUS_FAILURES && !shared {
                    state.login_failures.clear();
                    let reason =
                        format!("a login succeeded after {failures} failures in 5 minutes");
                    let signal = Signal::new(r.ts, key, "web.login-after-failures")
                        .floor(60.0, reason)
                        .target(shown_path)
                        .sample(shown);
                    signals.push(signal);
                }
            }
        }
        signals
    }

    /// Whether this is the page that the site answers unknown paths with. It has the
    /// size of the home page, or two other probes got the same size.
    fn is_usual_page(&mut self, r: &WebRecord, path: &str) -> bool {
        if self.home.iter().any(|size| same_page(*size, r.bytes)) {
            return true;
        }
        let path = hash(path);
        let Some((_, paths)) = self
            .probes
            .iter_mut()
            .find(|(size, _)| same_page(*size, r.bytes))
        else {
            self.probes.push_back((r.bytes, vec![path]));
            if self.probes.len() > 64 {
                self.probes.pop_front();
            }
            return false;
        };
        if paths.iter().filter(|p| **p != path).count() >= 2 {
            return true;
        }
        if !paths.contains(&path) {
            paths.push(path);
        }
        false
    }

    /// Whether somebody else used this script before, or it has been there for a day.
    fn is_known_script(&mut self, path: &str, who: u64, ts: i64) -> bool {
        let path = hash(path);
        if self.scripts.len() >= MAX_SCRIPTS && !self.scripts.contains_key(&path) {
            return true;
        }
        let (first, since, shared) = self.scripts.entry(path).or_insert((who, ts, false));
        *shared |= *first != who || ts - *since >= DAY;
        *shared
    }

    fn auth(&mut self, r: &AuthRecord, allow: &Allowlist, learning_hours: i64) -> Vec<Signal> {
        let ts = r.ts;
        let since = *self.learning_since.get_or_insert(ts);
        let learned = ts >= since + learning_hours * HOUR;
        match &r.event {
            AuthEvent::SshInvalidUser { ip, .. }
            | AuthEvent::SshFailed { ip, .. }
            | AuthEvent::SshGaveUp { ip, .. }
            | AuthEvent::SshAccepted { ip, .. }
                if allow.contains(*ip) =>
            {
                Vec::new()
            }
            AuthEvent::SshInvalidUser { ip, user } => {
                let key = source_key(*ip);
                self.source(&key, ts).invalid_pending = true;
                self.ssh_failed(ts, key, user, true, 1)
            }
            AuthEvent::SshFailed {
                ip,
                user,
                invalid,
                times,
            } => {
                let key = source_key(*ip);
                let state = self.source(&key, ts);
                let mut times = *times;
                if *invalid && std::mem::take(&mut state.invalid_pending) {
                    times -= 1; // Already counted at the "Invalid user" line.
                }
                self.ssh_failed(ts, key, user, *invalid, times)
            }
            AuthEvent::SshGaveUp { ip, user } => {
                let key = source_key(*ip);
                let recent = self
                    .source(&key, ts)
                    .ssh_failures
                    .back()
                    .is_some_and(|t| *t > ts - 60);
                self.ssh_failed(ts, key, user, false, u32::from(!recent))
            }
            AuthEvent::SshAccepted { ip, user, method } => {
                self.ssh_accepted(ts, source_key(*ip), user, method, learned)
            }
            AuthEvent::SudoDenied { user, reason } => vec![
                Signal::new(ts, format!("user:{}", sample(user)), "host.sudo-denied")
                    .sample(sample(reason)),
            ],
            AuthEvent::SudoRan { user, command } => {
                let first = self.known_sudo.insert(user.clone());
                // Arguments can contain passwords in too many forms to recognise them all.
                let program = command.split_whitespace().next().unwrap_or_default();
                let shown = format!("sudo {} (arguments hidden)", sample(program));
                if let Some(c) = self
                    .compromises
                    .iter()
                    .find(|c| c.user == *user && within_day(c, ts))
                {
                    return vec![
                        Signal::new(ts, c.source.clone(), "host.post-compromise")
                            .floor(
                                95.0,
                                format!("{} ran sudo after a suspicious login", sample(user)),
                            )
                            .sample(shown),
                    ];
                }
                if first && learned {
                    return vec![
                        Signal::new(ts, format!("user:{}", sample(user)), "host.first-sudo")
                            .sample(shown),
                    ];
                }
                Vec::new()
            }
            AuthEvent::UserCreated { user, uid } => {
                let name = sample(user);
                let detail = format!("new user {name} with UID {uid}");
                let mut signal =
                    Signal::new(ts, format!("user:{name}"), "host.new-user").sample(detail.clone());
                if *uid == 0 {
                    signal =
                        signal.floor(90.0, format!("{name} has UID 0, the same rights as root"));
                } else if *uid < 1_000 {
                    signal = signal.weight(0.2); // Packages create these.
                }
                let mut signals = vec![signal];
                if let Some(c) = self.compromises.iter().rfind(|c| within_day(c, ts)) {
                    signals.push(
                        Signal::new(ts, c.source.clone(), "host.post-compromise")
                            .floor(
                                95.0,
                                format!("user {name} was created after a suspicious login"),
                            )
                            .sample(detail),
                    );
                }
                signals
            }
        }
    }

    fn database(&mut self, r: &DbRecord, allow: &Allowlist) -> Vec<Signal> {
        let (ts, service) = (r.ts, r.service);
        // What has no address is scored under the name of the database.
        let unknown = || format!("account:{}", service.to_lowercase());
        let allowed = |ip: &Option<IpAddr>| ip.is_some_and(|ip| allow.contains(ip));
        match &r.event {
            DbEvent::LoginFailed { ip, .. } | DbEvent::Replica { ip, .. } if allowed(ip) => {
                Vec::new()
            }
            DbEvent::LoginWorked { ip, .. } | DbEvent::Probe { ip, .. } if allow.contains(*ip) => {
                Vec::new()
            }
            DbEvent::LoginFailed {
                ip,
                user,
                connection,
            } => {
                let shown = shown_user(user, true);
                let key = ip.map_or_else(
                    || format!("account:{}/{shown}", service.to_lowercase()),
                    source_key,
                );
                let state = self.source(&key, ts);
                if let Some((connection, first)) = connection {
                    let connection = hash(connection);
                    let again = state.db_connection.take() == Some(connection);
                    if again && !first {
                        return Vec::new();
                    }
                    state.db_connection = first.then_some(connection);
                }
                trim(&mut state.db_failures, ts - HOUR);
                push(&mut state.db_failures, ts);
                vec![
                    Signal::new(ts, key, "db.bruteforce")
                        .target(service)
                        .sample(format!("failed {service} login as {shown}")),
                ]
            }
            DbEvent::LoginWorked { ip, user } => {
                let key = source_key(*ip);
                // Apps log in all the time, so others cost no memory.
                let Some(state) = self.sources.get_mut(&key) else {
                    return Vec::new();
                };
                trim(&mut state.db_failures, ts - HOUR);
                let failures = state.db_failures.len();
                if failures < SUSPICIOUS_FAILURES {
                    return Vec::new();
                }
                state.db_failures.clear();
                let shown = sample(user);
                let signal = Signal::new(ts, key.clone(), "db.success-after-failures")
                    .target(service)
                    .sample(format!("{service} login as {shown}"));
                // In your own network, this is usually an app whose password was corrected.
                if is_private(*ip) {
                    return vec![signal.weight(0.2)];
                }
                self.compromises.push(Compromise {
                    ts,
                    source: key,
                    user: String::new(),
                });
                let reason = format!(
                    "{shown} logged in to {service} after {failures} failures within an hour"
                );
                vec![signal.floor(90.0, reason)]
            }
            DbEvent::Probe { ip, what } => vec![
                Signal::new(ts, source_key(*ip), "db.probe")
                    .target(service)
                    .sample(*what),
            ],
            DbEvent::Replica { ip, main } => {
                let key = ip.map_or_else(unknown, source_key);
                let shown = sample(main);
                let text = format!("{service} was told to copy everything from {shown}");
                let signal = Signal::new(ts, key, "db.takeover")
                    .target(service)
                    .sample(text.clone());
                // Replicas of your own, for example by Sentinel, are in your own network.
                match address(main) {
                    Some(ip) if is_private(ip) => vec![signal.weight(0.3)],
                    Some(_) => vec![signal.floor(90.0, text)],
                    None => vec![signal.floor(55.0, text)],
                }
            }
            DbEvent::Module { path, worked } => {
                let path = sample(path);
                let signal = Signal::new(ts, unknown(), "db.takeover").target(service);
                if *worked {
                    let text = format!("{service} loaded code from {path}");
                    vec![signal.sample(text.clone()).floor(90.0, text)]
                } else {
                    vec![signal.sample(format!("{service} tried to load code from {path}"))]
                }
            }
            DbEvent::Dropped { name } => {
                let text = format!("{service} database {} was deleted", sample(name));
                let mut signals = vec![
                    Signal::new(ts, unknown(), "db.dropped")
                        .target(service)
                        .sample(text.clone()),
                ];
                let after = |c: &&Compromise| within_day(c, ts) && c.user.is_empty();
                if let Some(c) = self.compromises.iter().rfind(after) {
                    signals.push(
                        Signal::new(ts, c.source.clone(), "host.post-compromise")
                            .floor(95.0, format!("{text} after a suspicious login"))
                            .sample(text),
                    );
                }
                signals
            }
            DbEvent::NoPassword => vec![
                Signal::new(ts, unknown(), "db.no-password")
                    .target(service)
                    .sample(format!("{service} accepts everybody without a password")),
            ],
        }
    }

    fn ssh_failed(
        &mut self,
        ts: i64,
        key: String,
        user: &str,
        invalid: bool,
        times: u32,
    ) -> Vec<Signal> {
        if times == 0 {
            return Vec::new();
        }
        let shown = shown_user(user, invalid);
        let state = self.source(&key, ts);
        trim(&mut state.ssh_failures, ts - HOUR);
        if state.ssh_failures.is_empty() {
            state.ssh_users.clear();
            state.sprayed = false;
        }
        for _ in 0..times.min(64) {
            push(&mut state.ssh_failures, ts);
        }
        let mut signals = vec![
            Signal::new(ts, key.clone(), "ssh.bruteforce")
                .weight(f64::from(times))
                .target(shown.clone())
                .sample(format!("failed SSH login as {shown}")),
        ];
        if state.ssh_users.len() < SPRAY_USERS {
            state.ssh_users.insert(hash(user));
        }
        if state.ssh_users.len() >= SPRAY_USERS && !state.sprayed {
            state.sprayed = true;
            signals.push(Signal::new(ts, key.clone(), "ssh.spray").sample(format!(
                "at least {SPRAY_USERS} different usernames within an hour"
            )));
        }
        // Only real accounts: a name that does not exist cannot be broken into.
        if !invalid {
            let sources = self.accounts.entry(user.to_string()).or_default();
            sources.retain(|_, seen| *seen > ts - HOUR);
            sources.insert(key, ts);
            if sources.len() >= DISTRIBUTED_SOURCES {
                let count = sources.len();
                sources.clear();
                signals.push(
                    Signal::new(ts, format!("account:{}", sample(user)), "ssh.distributed")
                        .target(shown.clone())
                        .sample(format!("{count} addresses tried {shown} within an hour")),
                );
            }
        }
        signals
    }

    fn ssh_accepted(
        &mut self,
        ts: i64,
        key: String,
        user: &str,
        method: &str,
        learned: bool,
    ) -> Vec<Signal> {
        let shown = sample(user);
        let by_key = method == "publickey" || method == "hostbased";
        let text = format!("SSH login as {shown} with {}", sample(method));
        let mut signals = Vec::new();
        let state = self.source(&key, ts);
        trim(&mut state.ssh_failures, ts - HOUR);
        let failures = state.ssh_failures.len();
        if failures >= SUSPICIOUS_FAILURES {
            state.ssh_failures.clear();
            let mut signal = Signal::new(ts, key.clone(), "ssh.success-after-failures")
                .target(shown.clone())
                .sample(text.clone());
            // A guessed password explains this. A key cannot be guessed, so that is weaker.
            if !by_key {
                signal = signal.floor(
                    90.0,
                    format!(
                        "{shown} logged in with a {} after {}{failures} failures within an hour",
                        sample(method),
                        if failures >= 64 { "at least " } else { "" }
                    ),
                );
                self.compromises.push(Compromise {
                    ts,
                    source: key.clone(),
                    user: user.to_string(),
                });
                if self.compromises.len() > 1_000 {
                    self.compromises.remove(0);
                }
            }
            signals.push(signal);
        }
        if user == "root" && !by_key {
            signals.push(
                Signal::new(ts, key.clone(), "ssh.root-password")
                    .target("root")
                    .sample(text.clone()),
            );
        }
        let known = self.known_logins.entry(user.to_string()).or_default();
        let had_others = !known.is_empty();
        if known.len() < 1_000 && known.insert(key.clone()) && had_others && learned {
            signals.push(
                Signal::new(ts, key, "ssh.new-address")
                    .target(shown)
                    .sample(text),
            );
        }
        signals
    }
}

fn within_day(c: &Compromise, ts: i64) -> bool {
    c.ts <= ts && c.ts > ts - DAY
}

fn trim(times: &mut VecDeque<i64>, oldest: i64) {
    while times.front().is_some_and(|ts| *ts < oldest) {
        times.pop_front();
    }
}

fn push(times: &mut VecDeque<i64>, ts: i64) {
    if times.len() >= 64 {
        times.pop_front();
    }
    times.push_back(ts);
}

fn hash(text: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}

/// People sometimes type their password as the user name, so unknown names are not stored.
fn shown_user(user: &str, invalid: bool) -> String {
    const COMMON: [&str; 25] = [
        "sa",
        "root",
        "admin",
        "administrator",
        "user",
        "test",
        "guest",
        "ubuntu",
        "debian",
        "centos",
        "ec2-user",
        "pi",
        "git",
        "oracle",
        "postgres",
        "mysql",
        "ftp",
        "ftpuser",
        "www",
        "nginx",
        "jenkins",
        "deploy",
        "hadoop",
        "tomcat",
        "support",
    ];
    if !invalid || COMMON.contains(&user) {
        sample(user)
    } else {
        "an unknown user".into()
    }
}
