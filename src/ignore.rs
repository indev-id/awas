//! Findings that are not scored: an uptime monitor, a scanner you hired, a path that only looks odd.
//!
//! Rules come from `ignore:` in awas.yaml, and from `awas ignore add`, which a running awas picks
//! up within seconds. Every value given must match. A value is a list of patterns, and one of them
//! must match: `*` stands for anything, `re:` starts a regular expression, and an address or range
//! matches the attacker's address.

use crate::detect::Signal;
use crate::engine::Incident;
use crate::net::{Allowlist, parse_ip};
use anyhow::{Context, Result, bail};
use chrono::{Local, NaiveDate, TimeZone};
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

/// One ignore rule, as written in awas.yaml or stored by `awas ignore add`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IgnoreRule {
    /// Given by awas to rules added on the command line.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// Why it is safe to ignore. Needed, so that others know later.
    pub why: String,
    #[serde(
        default,
        deserialize_with = "one_or_many",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub source: Vec<String>,
    #[serde(
        default,
        deserialize_with = "one_or_many",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub rule: Vec<String>,
    #[serde(
        default,
        deserialize_with = "one_or_many",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub target: Vec<String>,
    #[serde(
        default,
        deserialize_with = "one_or_many",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub sample: Vec<String>,
    #[serde(
        default,
        deserialize_with = "one_or_many",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub server: Vec<String>,
    /// A date such as `2027-01-31`, which is the last day, or a Unix time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
}

fn one_or_many<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(one) => vec![one],
        OneOrMany::Many(many) => many,
    })
}

/// How often a rule ignored something, as saved by the running awas.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Hits {
    pub findings: u64,
    /// Findings with evidence that something worked. These deserve a second look.
    pub evidence: u64,
    pub last: i64,
}

enum Pattern {
    Glob(glob::Pattern),
    Regex(Regex),
    Range(Allowlist),
}

impl Pattern {
    fn new(text: &str, addresses: bool) -> Result<Self> {
        if let Some(expression) = text.strip_prefix("re:") {
            let regex = Regex::new(expression)
                .with_context(|| format!("'{text}' is not a valid regular expression"))?;
            return Ok(Self::Regex(regex));
        }
        let address = text.split_once('/').map_or(text, |(a, _)| a);
        if addresses && parse_ip(address).is_some() {
            let range = Allowlist::new(&[text.to_string()])
                .map_err(|_| anyhow::anyhow!("'{text}' is not an IP address or range"))?;
            return Ok(Self::Range(range));
        }
        let glob =
            glob::Pattern::new(text).with_context(|| format!("'{text}' is not a pattern"))?;
        Ok(Self::Glob(glob))
    }

    fn matches(&self, value: &str) -> bool {
        match self {
            Self::Glob(glob) => glob.matches(value),
            Self::Regex(regex) => regex.is_match(value),
            Self::Range(range) => {
                parse_ip(value.trim_end_matches("/64")).is_some_and(|ip| range.contains(ip))
            }
        }
    }

    /// `*`, `re:.*` or `0.0.0.0/0` match anything.
    fn is_everything(&self) -> bool {
        let all = |values: &[&str]| values.iter().all(|value| self.matches(value));
        match self {
            Self::Range(_) => all(&["0.0.0.1", "255.255.255.254"]) || all(&["::1", "ffff:ffff::1"]),
            _ => all(&["", "x", "/a/b", "1.2.3.4", "::1", "account:x"]),
        }
    }
}

/// A list of patterns. Empty means it was not given, and does not limit anything.
struct Field(Vec<Pattern>);

impl Field {
    fn new(name: &str, values: &[String], addresses: bool) -> Result<Self> {
        let patterns = values
            .iter()
            .map(|v| Pattern::new(v.trim(), addresses).with_context(|| format!("ignore: {name}")))
            .collect::<Result<_>>()?;
        Ok(Self(patterns))
    }

    fn given(&self) -> bool {
        !self.0.is_empty()
    }

    fn matches(&self, value: &str) -> bool {
        self.0.is_empty() || self.0.iter().any(|p| p.matches(value))
    }

    fn matches_any<'a>(&self, mut values: impl Iterator<Item = &'a str>) -> bool {
        self.0.is_empty() || values.any(|v| self.matches(v))
    }
}

struct Compiled {
    id: String,
    source: Field,
    rule: Field,
    target: Field,
    sample: Field,
    server: Field,
    until: Option<i64>,
}

impl Compiled {
    fn new(id: String, rule: &IgnoreRule) -> Result<Self> {
        let name = id.clone();
        let context = || format!("ignore rule '{name}'");
        if rule.why.trim().is_empty() {
            bail!("{}: 'why' is needed, so that others know later", context());
        }
        let compiled = Self {
            source: Field::new("source", &rule.source, true).with_context(context)?,
            rule: Field::new("rule", &rule.rule, false).with_context(context)?,
            target: Field::new("target", &rule.target, false).with_context(context)?,
            sample: Field::new("sample", &rule.sample, false).with_context(context)?,
            server: Field::new("server", &rule.server, false).with_context(context)?,
            until: rule
                .until
                .as_deref()
                .map(parse_until)
                .transpose()
                .with_context(context)?,
            id,
        };
        let fields = compiled.fields();
        if !fields.iter().any(|f| f.given()) {
            bail!(
                "{}: give at least one of source, rule, target, sample or server",
                context()
            );
        }
        if fields
            .iter()
            .filter(|f| f.given())
            .all(|f| f.0.iter().all(Pattern::is_everything))
        {
            bail!("{}: this would ignore every attack", context());
        }
        Ok(compiled)
    }

    fn fields(&self) -> [&Field; 5] {
        [
            &self.source,
            &self.rule,
            &self.target,
            &self.sample,
            &self.server,
        ]
    }

    fn active(&self, now: i64) -> bool {
        self.until.is_none_or(|until| now < until)
    }

    fn matches(&self, signal: &Signal) -> bool {
        self.source.matches(&signal.source)
            && self.rule.matches(&signal.rule)
            && self.target.matches(&signal.target)
            && self.sample.matches(&signal.sample)
            && self.server.matches(&signal.server)
    }

    /// Whether any finding of the incident would have been ignored. Only a guess: an incident keeps
    /// one sample per rule, and its targets and servers without knowing which finding they belong to.
    fn matches_incident(&self, incident: &Incident) -> bool {
        self.source.matches(&incident.source)
            && self
                .target
                .matches_any(incident.targets.iter().map(String::as_str))
            && self
                .server
                .matches_any(incident.servers.iter().map(String::as_str).chain([""]))
            && incident
                .rules
                .iter()
                .any(|(id, hit)| self.rule.matches(id) && self.sample.matches(&hit.sample))
    }
}

/// `2027-01-31` lasts until the end of that day, here. A number is a Unix time.
pub fn parse_until(text: &str) -> Result<i64> {
    let text = text.trim();
    if let Ok(time) = text.parse::<i64>() {
        return Ok(time);
    }
    let day = NaiveDate::parse_from_str(text, "%Y-%m-%d")
        .with_context(|| format!("until: '{text}' is not a date such as 2027-01-31"))?;
    let next = day.succ_opt().context("until: date too far")?;
    let midnight = next.and_hms_opt(0, 0, 0).context("until: bad date")?;
    Local
        .from_local_datetime(&midnight)
        .earliest()
        .map(|t| t.timestamp())
        .context("until: bad date")
}

/// `30m`, `12h`, `7d` or `2w`, in seconds.
pub fn parse_duration(text: &str) -> Result<i64> {
    let text = text.trim();
    let split = text.len().saturating_sub(1);
    let (number, unit) = text.split_at(split);
    let number: i64 = number
        .parse()
        .ok()
        .filter(|n| *n > 0)
        .with_context(|| format!("'{text}' is not a duration such as 12h, 7d or 2w"))?;
    let seconds = match unit {
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        _ => bail!("'{text}' is not a duration such as 12h, 7d or 2w"),
    };
    number
        .checked_mul(seconds)
        .context("that duration is too long")
}

/// The rules of awas.yaml and those added on the command line.
#[derive(Default)]
pub struct Ignores {
    added: Vec<IgnoreRule>,
    rules: Vec<Compiled>,
    pub hits: BTreeMap<String, Hits>,
}

impl Ignores {
    pub fn new(config: &[IgnoreRule], added: &[IgnoreRule]) -> Result<Self> {
        let mut rules = Vec::new();
        for (i, rule) in config.iter().enumerate() {
            rules.push(Compiled::new(config_id(i), rule)?);
        }
        for rule in added {
            rules.push(Compiled::new(rule.id.clone(), rule)?);
        }
        Ok(Self {
            added: added.to_vec(),
            rules,
            hits: BTreeMap::new(),
        })
    }

    /// Takes the rules added on the command line, when they changed. A broken rule is left out.
    pub fn update(&mut self, config: &[IgnoreRule], added: &[IgnoreRule]) -> Vec<String> {
        if added == self.added.as_slice() {
            return Vec::new();
        }
        let mut problems = Vec::new();
        let mut rules: Vec<Compiled> = config
            .iter()
            .enumerate()
            .filter_map(|(i, rule)| Compiled::new(config_id(i), rule).ok())
            .collect();
        for rule in added {
            match Compiled::new(rule.id.clone(), rule) {
                Ok(compiled) => rules.push(compiled),
                Err(error) => problems.push(format!("{error:#}")),
            }
        }
        self.rules = rules;
        self.added = added.to_vec();
        self.forget_removed();
        problems
    }

    /// Counts of rules that are gone, so they don't pile up.
    pub fn forget_removed(&mut self) {
        let rules = &self.rules;
        self.hits.retain(|id, _| rules.iter().any(|r| r.id == *id));
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Whether a finding is ignored. Counts it for `awas ignore list`.
    pub fn ignores(&mut self, signal: &Signal, now: i64) -> bool {
        let Some(rule) = self
            .rules
            .iter()
            .find(|r| r.active(now) && r.matches(signal))
        else {
            return false;
        };
        let hits = self.hits.entry(rule.id.clone()).or_default();
        hits.findings += signal.count;
        if signal.floor.is_some() {
            hits.evidence += signal.count;
        }
        hits.last = hits.last.max(signal.ts);
        true
    }

    /// Recent incidents that a new rule would have touched.
    pub fn preview<'a>(rule: &IgnoreRule, incidents: &'a [Incident]) -> Result<Vec<&'a Incident>> {
        let compiled = Compiled::new(rule.id.clone(), rule)?;
        Ok(incidents
            .iter()
            .filter(|i| compiled.matches_incident(i))
            .collect())
    }
}

pub fn config_id(index: usize) -> String {
    format!("config-{}", index + 1)
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    fn signal(source: &str, rule: &'static str, target: &str) -> Signal {
        Signal {
            ts: 100,
            source: source.into(),
            rule: Cow::Borrowed(rule),
            weight: 1.0,
            floor: None,
            target: target.into(),
            sample: format!("GET {target} HTTP/1.1"),
            server: "web-1".into(),
            count: 1,
            answered: 0,
            on_app: 0,
        }
    }

    fn rule(yaml: &str) -> IgnoreRule {
        serde_yaml_ng::from_str(yaml).unwrap()
    }

    #[test]
    fn every_given_value_must_match() {
        let health = rule("why: uptime monitor\nsource: 203.0.113.0/24\ntarget: /health*");
        let mut ignores = Ignores::new(&[health], &[]).unwrap();
        assert!(ignores.ignores(&signal("203.0.113.9", "web.scanner-ua", "/health/db"), 0));
        assert!(!ignores.ignores(&signal("203.0.113.9", "web.scanner-ua", "/admin"), 0));
        assert!(!ignores.ignores(&signal("198.51.100.1", "web.scanner-ua", "/health"), 0));
        assert_eq!(ignores.hits["config-1"].findings, 1);
    }

    #[test]
    fn lists_globs_and_expressions() {
        let added = rule(
            "id: i1\nwhy: our scanner\nrule: [web.sqli, 'web.x*']\nsample: 're:(?i)nessus'\nserver: web-*",
        );
        let mut ignores = Ignores::new(&[], &[added]).unwrap();
        let mut found = signal("198.51.100.1", "web.xss", "/a");
        found.sample = "GET /a HTTP/1.1 Nessus".into();
        assert!(ignores.ignores(&found, 0));
        found.server = "db-1".into();
        assert!(!ignores.ignores(&found, 0));
        let mut found = signal("198.51.100.1", "web.sqli", "/a");
        assert!(!ignores.ignores(&found, 0), "no Nessus in the sample");
        found.sample.push_str(" NESSUS");
        assert!(ignores.ignores(&found, 0));
    }

    #[test]
    fn accounts_and_ipv6() {
        let rules = [
            rule("why: deploy bot\nsource: account:deploy*"),
            rule("why: office\nsource: '2001:db8::/32'"),
        ];
        let mut ignores = Ignores::new(&rules, &[]).unwrap();
        assert!(ignores.ignores(
            &signal("account:deploy@web-1", "ssh.bruteforce", "deploy"),
            0
        ));
        assert!(ignores.ignores(&signal("2001:db8:1:2::/64", "web.scanner-ua", "/"), 0));
        assert!(!ignores.ignores(&signal("2001:db9::/64", "web.scanner-ua", "/"), 0));
    }

    #[test]
    fn expires() {
        let old = rule("id: i1\nwhy: test\nrule: web.scanner-ua\nuntil: '1000'");
        let mut ignores = Ignores::new(&[], &[old]).unwrap();
        assert!(ignores.ignores(&signal("198.51.100.1", "web.scanner-ua", "/"), 999));
        assert!(!ignores.ignores(&signal("198.51.100.1", "web.scanner-ua", "/"), 1000));
        assert!(parse_until("2027-01-31").unwrap() > parse_until("2027-01-30").unwrap());
        assert_eq!(parse_duration("2w").unwrap(), 14 * 86_400);
        assert!(parse_duration("7").is_err() && parse_duration("0d").is_err());
    }

    #[test]
    fn refuses_rules_that_hide_everything() {
        for yaml in [
            "why: x\nrule: '*'",
            "why: x\nsource: 0.0.0.0/0\ntarget: 're:.*'",
            "why: x",
            "why: ''\nrule: web.sqli",
            "why: x\nsample: 're:('",
            "why: x\nsource: 1.2.3.4/40",
            "why: x\nrule: web.sqli\nuntil: tomorrow",
        ] {
            assert!(Ignores::new(&[rule(yaml)], &[]).is_err(), "{yaml}");
        }
        // One field may match everything when another limits it.
        assert!(Ignores::new(&[rule("why: x\nrule: '*'\nserver: web-9")], &[]).is_ok());
    }

    #[test]
    fn evidence_is_counted() {
        let mut ignores = Ignores::new(&[rule("why: x\nrule: ssh.*")], &[]).unwrap();
        let mut worked = signal("198.51.100.1", "ssh.success-after-failures", "root");
        worked.floor = Some((80.0, "a password worked".into()));
        assert!(ignores.ignores(&worked, 0));
        assert_eq!(ignores.hits["config-1"].evidence, 1);
    }

    #[test]
    fn changes_are_picked_up() {
        let mut ignores = Ignores::new(&[], &[]).unwrap();
        let found = signal("198.51.100.1", "web.scanner-ua", "/");
        assert!(!ignores.ignores(&found, 0));
        let added = [rule("id: i1\nwhy: x\nsource: 198.51.100.1")];
        assert!(ignores.update(&[], &added).is_empty());
        assert!(ignores.ignores(&found, 0));
        assert!(ignores.update(&[], &[]).is_empty());
        assert!(!ignores.ignores(&found, 0));
    }
}
