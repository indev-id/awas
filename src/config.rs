//! The configuration file, `awas.yaml`.

use crate::ai::AiConfig;
use crate::engine::Level;
use crate::ignore::IgnoreRule;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_yaml_ng::Value;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub const SYSTEM_CONFIG: &str = "/etc/awas/awas.yaml";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Name shown in alerts.
    pub server: String,
    pub data_dir: PathBuf,
    /// Seconds between checks.
    pub interval: u64,
    /// Points halve after this long without new events.
    pub half_life_minutes: f64,
    /// New addresses and first-time sudo are only learned, not reported, during this time.
    pub learning_hours: i64,
    pub retention_days: i64,
    /// When incidents take more than this, the least serious and oldest are deleted before
    /// `retention_days`.
    pub max_database_mb: i64,
    /// An incident without new activity for this long is resolved.
    pub resolve_after_hours: i64,
    /// Addresses and ranges that are never scored.
    pub allowlist: Vec<String>,
    /// Findings that are not scored. More can be added with `awas ignore add`.
    pub ignore: Vec<IgnoreRule>,
    pub rules_dir: Option<PathBuf>,
    pub sources: Vec<Source>,
    pub alerts: Alerts,
    pub notifications: Vec<Channel>,
    pub ai: AiConfig,
    /// Set on a main server that accepts findings from other servers.
    pub agents: Option<AgentsConfig>,
    /// `${NAME}` references without a value.
    #[serde(skip)]
    pub missing_env: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: hostname(),
            data_dir: PathBuf::from(".awas"),
            interval: 5,
            half_life_minutes: 60.0,
            learning_hours: 24,
            retention_days: 30,
            max_database_mb: 100,
            resolve_after_hours: 24,
            allowlist: Vec::new(),
            ignore: Vec::new(),
            rules_dir: None,
            sources: Vec::new(),
            alerts: Alerts::default(),
            notifications: Vec::new(),
            ai: AiConfig::default(),
            agents: None,
            missing_env: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum Source {
    /// sshd, sudo and useradd messages: auth.log or secure.
    Ssh {
        path: String,
    },
    /// Access logs of web servers and proxies. The path may contain `*`.
    Web {
        path: String,
    },
    /// Logs of Redis, MongoDB, PostgreSQL, MySQL or MariaDB.
    Database {
        path: String,
    },
    Journald {},
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Alerts {
    pub min_level: Level,
    /// Per channel. Critical alerts are always sent.
    pub max_per_hour: usize,
    /// Local hour of the daily summary; leave out for none.
    pub digest_hour: Option<u32>,
    /// Requested every minute while awas works, so an uptime service notices when it stops.
    pub ping_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsConfig {
    /// Where agents reach this server. The port is the one of `listen`, unless given.
    pub address: String,
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// An agent that stays silent for this long causes an alert.
    #[serde(default = "default_silent")]
    pub silent_after_minutes: i64,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 7676))
}

fn default_silent() -> i64 {
    5
}

impl AgentsConfig {
    pub fn public_address(&self) -> String {
        let bare_ipv6 = self.address.parse::<std::net::Ipv6Addr>().is_ok();
        if bare_ipv6 {
            format!("[{}]:{}", self.address, self.listen.port())
        } else if self.address.ends_with(']') || !self.address.contains(':') {
            format!("{}:{}", self.address, self.listen.port())
        } else {
            self.address.clone()
        }
    }

    fn check(&self) -> Result<()> {
        if self.address.is_empty() || self.address.contains('/') {
            bail!("agents: address must be a host name or an IP address, without https://");
        }
        if self.silent_after_minutes < 2 {
            bail!("agents: silent_after_minutes must be at least 2");
        }
        Ok(())
    }
}

impl Default for Alerts {
    fn default() -> Self {
        Self {
            min_level: Level::High,
            max_per_hour: 20,
            digest_hour: None,
            ping_url: None,
        }
    }
}

// No `Debug`: these hold secrets.
#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum Channel {
    Slack {
        webhook_url: String,
    },
    Telegram {
        bot_token: String,
        chat_id: ChatId,
    },
    Webhook {
        url: String,
        bearer_token: Option<String>,
    },
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum ChatId {
    Number(i64),
    Text(String),
}

impl std::fmt::Display for ChatId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Number(n) => write!(f, "{n}"),
            Self::Text(t) => f.write_str(t),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let mut config = Self::parse(&text).with_context(|| path.display().to_string())?;
        let base = path.parent().unwrap_or(Path::new("."));
        config.data_dir = base.join(&config.data_dir);
        config.rules_dir = config.rules_dir.map(|dir| base.join(dir));
        Ok(config)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut value: Value = serde_yaml_ng::from_str(text)?;
        let mut missing = Vec::new();
        // After parsing, so a value can never change the structure of the file.
        expand(&mut value, &mut missing);
        let mut config: Self = serde_yaml_ng::from_value(value)?;
        config.missing_env = missing;
        if config.interval == 0 {
            bail!("interval must be at least 1 second");
        }
        if config.half_life_minutes.is_nan() || config.half_life_minutes <= 0.0 {
            bail!("half_life_minutes must be more than 0");
        }
        if !(1..=24 * 90).contains(&config.resolve_after_hours) {
            bail!("resolve_after_hours must be between 1 and 2160");
        }
        if !(10..=1_000_000).contains(&config.max_database_mb) {
            bail!("max_database_mb must be between 10 and 1000000");
        }
        if config.retention_days < 1 {
            bail!("retention_days must be at least 1");
        }
        if config.alerts.digest_hour.is_some_and(|h| h > 23) {
            bail!("digest_hour must be between 0 and 23");
        }
        crate::net::Allowlist::new(&config.allowlist)?;
        crate::ignore::Ignores::new(&config.ignore, &[])?;
        config.ai.check()?;
        if let Some(agents) = &config.agents {
            agents.check()?;
        }
        if let Some(url) = &config.alerts.ping_url
            && !url.starts_with("${")
        {
            crate::http::check_url(url, false).context("alerts.ping_url")?;
        }
        for channel in &config.notifications {
            if let Channel::Slack { webhook_url: url } = channel
                && !url.starts_with("https://")
                && !url.starts_with("${")
            {
                bail!("slack: webhook_url must start with https://");
            }
        }
        Ok(config)
    }

    pub fn database(&self) -> PathBuf {
        self.data_dir.join("awas.db")
    }
}

fn expand(value: &mut Value, missing: &mut Vec<String>) {
    match value {
        Value::String(text) => {
            let mut out = String::new();
            let mut rest = text.as_str();
            while let Some(start) = rest.find("${") {
                let Some(len) = rest[start..].find('}') else {
                    break;
                };
                let name = &rest[start + 2..start + len];
                out.push_str(&rest[..start]);
                match std::env::var(name) {
                    Ok(found) if !found.is_empty() => out.push_str(&found),
                    _ => {
                        missing.push(name.to_string());
                        out.push_str(&rest[start..=start + len]);
                    }
                }
                rest = &rest[start + len + 1..];
            }
            out.push_str(rest);
            *text = out;
        }
        Value::Sequence(items) => items.iter_mut().for_each(|v| expand(v, missing)),
        Value::Mapping(map) => map.values_mut().for_each(|v| expand(v, missing)),
        _ => {}
    }
}

pub fn hostname() -> String {
    let from_file = || std::fs::read_to_string("/etc/hostname").ok();
    let from_command = || {
        let output = std::process::Command::new("hostname").output().ok()?;
        String::from_utf8(output.stdout).ok()
    };
    from_file()
        .or_else(from_command)
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "this server".into())
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_full_file() {
        let config = Config::parse(
            "server: web-1\nsources:\n  - {type: ssh, path: /var/log/auth.log}\n  - type: journald\nalerts: {min_level: medium}\nnotifications:\n  - {type: telegram, bot_token: '${AWAS_TEST_UNSET}', chat_id: -100123}\n",
        )
        .unwrap();
        assert_eq!(config.alerts.min_level, Level::Medium);
        assert_eq!(config.missing_env, ["AWAS_TEST_UNSET"]);
        assert_eq!(config.sources.len(), 2);
    }

    #[test]
    fn rejects_mistakes() {
        for text in [
            "sorces: []",
            "interval: 0",
            "allowlist: [office]",
            "sources: [{type: ftp}]",
        ] {
            assert!(Config::parse(text).is_err(), "{text}");
        }
    }
}
