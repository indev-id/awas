//! Turns records into signals. Keeps the short memory needed to see patterns over time, such
//! as a login that succeeds after many failures.

use crate::net::{Allowlist, source_key};
use crate::parse::Record;
use crate::parse::auth::{AuthEvent, AuthRecord};
use crate::parse::web::WebRecord;
use crate::rules::{Rules, url_path};
use crate::text::{request, sample};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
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
    /// How many of them the web server answered with content.
    #[serde(default)]
    pub answered: u64,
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
    misses: VecDeque<(i64, u64)>,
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
    home_sizes: VecDeque<u64>,
}

#[expect(clippy::unwrap_used, reason = "constant pattern")]
static LOGIN_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)/(?:wp-login\.php|xmlrpc\.php|log[_-]?in|sign[_-]?in|sessions?|oauth/token|auth/token|token|authenticate)/?$",
    )
    .unwrap()
});

impl Detector {
    pub fn observe(
        &mut self,
        record: &Record,
        rules: &Rules,
        allow: &Allowlist,
        learning_hours: i64,
    ) -> Vec<Signal> {
        match record {
            Record::Web(r) if !allow.contains(r.ip) => self.web(r, rules),
            Record::Auth(r) => self.auth(r, allow, learning_hours),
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
        state
    }

    /// Forgets what is too old to matter. Called before saving.
    pub fn prune(&mut self, now: i64) {
        self.sources.retain(|_, s| s.last > now - 2 * HOUR);
        self.compromises.retain(|c| c.ts > now - DAY);
        self.accounts.retain(|_, ips| {
            ips.retain(|_, ts| *ts > now - HOUR);
            !ips.is_empty()
        });
    }

    fn web(&mut self, r: &WebRecord, rules: &Rules) -> Vec<Signal> {
        let key = source_key(r.ip);
        let path = url_path(&r.target);
        if r.ok() && r.method == "GET" && matches!(path.as_str(), "/" | "/index.html") {
            if !self.home_sizes.contains(&r.bytes) {
                self.home_sizes.push_back(r.bytes);
            }
            if self.home_sizes.len() > 16 {
                self.home_sizes.pop_front();
            }
        }
        let home_page = self
            .home_sizes
            .iter()
            .any(|size| size.abs_diff(r.bytes) <= 64);
        let answered = r.ok() && !home_page;
        let matched = rules.match_web(r);
        let login = r.method == "POST" && LOGIN_PATH.is_match(&path);
        let missed = matches!(r.status, 403 | 404 | 410);
        if matched.is_empty() && !login && !missed {
            return Vec::new(); // Ordinary traffic costs no memory.
        }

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
            signal.answered = u64::from(answered);
            if rule.id == "web.webshell" {
                if answered && (state.shells.len() < 10 || state.shells.contains_key(&shown_path)) {
                    let uses = state.shells.entry(shown_path.clone()).or_default();
                    *uses += 1;
                    if *uses >= SHELL_USES {
                        signal = if state.attacked_web {
                            signal.floor(90.0, format!("{shown_path} answered {uses} times after exploit attempts from the same source"))
                        } else {
                            signal.floor(55.0, format!("{shown_path} answered {uses} times"))
                        };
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
            } else if r.status < 400 && failures >= SUSPICIOUS_FAILURES {
                state.login_failures.clear();
                signals.push(
                    Signal::new(r.ts, key, "web.login-after-failures")
                        .floor(
                            60.0,
                            format!("a login succeeded after {failures} failures in 5 minutes"),
                        )
                        .target(shown_path)
                        .sample(shown),
                );
            }
        }
        signals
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
                let shown = sample(command);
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
                            .sample(format!("sudo {shown}")),
                    ];
                }
                if first && learned {
                    return vec![
                        Signal::new(ts, format!("user:{}", sample(user)), "host.first-sudo")
                            .sample(format!("sudo {shown}")),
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
        let state = self.sources.entry(key.clone()).or_default();
        state.last = state.last.max(ts);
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
    const COMMON: [&str; 24] = [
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
