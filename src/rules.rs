//! Rules: text patterns, and the points and advice for everything awas can detect.

use crate::parse::web::WebRecord;
use crate::text::decode;
use anyhow::{Context, Result, bail};
use regex::{RegexSet, RegexSetBuilder};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

const DEFAULT: &str = include_str!("../rules/default.yaml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Field {
    Url,
    Path,
    Ua,
    Referer,
}

const FIELDS: [Field; 4] = [Field::Url, Field::Path, Field::Ua, Field::Referer];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub title: String,
    /// MITRE ATT&CK technique.
    #[serde(default)]
    pub attack: String,
    /// OWASP Top 10 category.
    #[serde(default)]
    pub owasp: String,
    pub points: f64,
    pub cap: f64,
    #[serde(default)]
    pub exposure_floor: f64,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub status: Vec<u16>,
    #[serde(default)]
    pub patterns: Vec<String>,
    #[serde(default)]
    pub advice: String,
    #[serde(default)]
    pub matches: Vec<String>,
    #[serde(default)]
    pub benign: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    rules: Vec<Rule>,
}

/// All patterns that look at one field, compiled together so a line is read once.
struct FieldSet {
    field: Field,
    set: RegexSet,
    owners: Vec<String>,
}

pub struct Rules {
    by_id: BTreeMap<String, Rule>,
    sets: Vec<FieldSet>,
}

impl Rules {
    pub fn load(dir: Option<&Path>) -> Result<Self> {
        Self::with(&files(dir)?)
    }

    /// The built-in rules plus custom ones, given as file name and content.
    pub fn with(files: &[(String, String)]) -> Result<Self> {
        let mut by_id = BTreeMap::new();
        add(&mut by_id, DEFAULT).context("built-in rules")?;
        for (name, text) in files {
            add(&mut by_id, text).with_context(|| name.clone())?;
        }
        let mut sets = Vec::new();
        for field in FIELDS {
            let mut patterns = Vec::new();
            let mut owners = Vec::new();
            for rule in by_id.values().filter(|r| r.fields.contains(&field)) {
                for pattern in &rule.patterns {
                    patterns.push(pattern.as_str());
                    owners.push(rule.id.clone());
                }
            }
            let set = RegexSetBuilder::new(&patterns)
                .size_limit(50 << 20)
                .build()
                .context("a rule pattern is not valid")?;
            sets.push(FieldSet { field, set, owners });
        }
        Ok(Self { by_id, sets })
    }

    pub fn get(&self, id: &str) -> Option<&Rule> {
        self.by_id.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Rule> {
        self.by_id.values()
    }

    /// The rules a request matches, each at most once.
    pub fn match_web(&self, record: &WebRecord) -> Vec<&Rule> {
        let url = decode(&record.target);
        let path = url_path(&record.target);
        let ua = decode(&record.ua);
        let referer = decode(&record.referer);
        let mut ids: Vec<&str> = Vec::new();
        for set in &self.sets {
            let text = match set.field {
                Field::Url => &url,
                Field::Path => &path,
                Field::Ua => &ua,
                Field::Referer => &referer,
            };
            for index in set.set.matches(text) {
                let id = set.owners[index].as_str();
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        ids.into_iter()
            .filter_map(|id| self.by_id.get(id))
            .filter(|r| r.status.is_empty() || r.status.contains(&record.status))
            .collect()
    }

    /// Checks every sample. Returns the number of samples and the failures.
    pub fn test(&self) -> (usize, Vec<String>) {
        let mut failures = Vec::new();
        let mut count = 0;
        for rule in self.by_id.values() {
            if !rule.patterns.is_empty() && (rule.matches.is_empty() || rule.benign.is_empty()) {
                failures.push(format!(
                    "{}: needs both `matches` and `benign` samples",
                    rule.id
                ));
            }
            let samples = rule.matches.iter().map(|s| (s, true));
            for (sample, expected) in samples.chain(rule.benign.iter().map(|s| (s, false))) {
                count += 1;
                let record = sample_record(rule, sample);
                let hit = self.match_web(&record).iter().any(|r| r.id == rule.id);
                if hit != expected {
                    let verb = if expected {
                        "should match"
                    } else {
                        "should not match"
                    };
                    failures.push(format!("{}: {verb}: {sample}", rule.id));
                }
            }
        }
        (count, failures)
    }
}

/// The decoded path, without the query.
pub fn url_path(target: &str) -> String {
    decode(target.split(['?', '#']).next().unwrap_or_default())
}

fn sample_record(rule: &Rule, sample: &str) -> WebRecord {
    let mut record = WebRecord {
        ts: 0,
        ip: std::net::IpAddr::from([192, 0, 2, 1]),
        method: "GET".into(),
        target: "/".into(),
        status: rule.status.first().copied().unwrap_or(200),
        bytes: 1,
        referer: String::new(),
        ua: String::new(),
    };
    match rule.fields.first() {
        Some(Field::Ua) => record.ua = sample.into(),
        Some(Field::Referer) => record.referer = sample.into(),
        _ => record.target = sample.into(),
    }
    record
}

/// The files in `rules_dir`, in the order in which they count.
pub fn files(dir: Option<&Path>) -> Result<Vec<(String, String)>> {
    let Some(dir) = dir else {
        return Ok(Vec::new());
    };
    let entries = std::fs::read_dir(dir)
        .with_context(|| format!("cannot read rules_dir {}", dir.display()))?;
    let mut paths = entries.map(|e| Ok(e?.path())).collect::<Result<Vec<_>>>()?;
    paths.retain(|p| p.extension().is_some_and(|e| e == "yaml" || e == "yml"));
    paths.sort();
    let read = |path: std::path::PathBuf| {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        Ok((path.display().to_string(), text))
    };
    paths.into_iter().map(read).collect()
}

fn add(by_id: &mut BTreeMap<String, Rule>, text: &str) -> Result<()> {
    let file: RuleFile = serde_yaml_ng::from_str(text)?;
    for rule in file.rules {
        if !(rule.points >= 0.0 && rule.cap >= 0.0 && rule.cap <= 100.0) {
            bail!("{}: points and cap must be between 0 and 100", rule.id);
        }
        if rule.patterns.is_empty() != rule.fields.is_empty() {
            bail!("{}: `patterns` and `fields` belong together", rule.id);
        }
        by_id.insert(rule.id.clone(), rule);
    }
    Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn built_in_samples_pass() {
        let (count, failures) = Rules::load(None).unwrap().test();
        assert!(count > 80, "only {count} samples");
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
