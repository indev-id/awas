//! The SQLite database: incidents, read positions and the detector's memory.

use crate::detect::Signal;
use crate::engine::{Incident, Level, Resolution};
use crate::link::AgentInfo;
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

/// What to save in one step.
#[derive(Default)]
pub struct Save<'a> {
    pub incidents: &'a [Incident],
    pub meta: &'a [(&'a str, String)],
    /// New findings for the main server.
    pub queue: &'a [Signal],
    /// Findings up to this number have reached the main server.
    pub delivered: i64,
    /// Messages from agents up to this number are scored.
    pub scored: i64,
}

/// An agent, as the main server knows it.
pub struct Agent {
    pub name: String,
    /// `None` until it has joined.
    pub last_seen: Option<i64>,
    /// Whether an alert said that it went silent.
    pub silent: bool,
    pub info: AgentInfo,
}

pub enum Received {
    /// Everything up to this number is saved.
    Until(i64),
    Busy,
    Unknown,
}

/// Bytes of unscored findings per agent, so a hacked one cannot fill the disk.
const MAX_PENDING: i64 = 4 << 20;
/// Bytes of findings scored at once.
const MAX_INBOX: usize = 4 << 20;
/// Incidents kept. The least serious and oldest go first.
const MAX_INCIDENTS: i64 = 50_000;

pub struct Store {
    db: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("cannot create {}", dir.display()))?;
        }
        let db =
            Connection::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Self::prepare(db)
    }

    pub fn in_memory() -> Result<Self> {
        Self::prepare(Connection::open_in_memory()?)
    }

    fn prepare(db: Connection) -> Result<Self> {
        db.busy_timeout(Duration::from_secs(5))?;
        // Only takes effect for a new database; `compact_from_now_on` converts an old one.
        db.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL;
             CREATE TABLE IF NOT EXISTS incidents (
                 id INTEGER PRIMARY KEY, last_seen INTEGER NOT NULL,
                 level TEXT NOT NULL, data TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS incidents_last_seen ON incidents (last_seen);
             CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS queue (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT, evidence INTEGER NOT NULL,
                 data TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS inbox (
                 id INTEGER PRIMARY KEY AUTOINCREMENT, agent TEXT NOT NULL, data TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS agents (
                 name TEXT PRIMARY KEY, code TEXT, code_until INTEGER, token TEXT,
                 last_seq INTEGER NOT NULL DEFAULT 0, last_seen INTEGER,
                 silent INTEGER NOT NULL DEFAULT 0, info TEXT NOT NULL DEFAULT '{}');
             CREATE TABLE IF NOT EXISTS resolutions (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT, incident INTEGER NOT NULL UNIQUE,
                 at INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '');",
        )?;
        Ok(Self { db })
    }

    /// For `status` and friends, which must not create anything.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).with_context(
            || {
                format!(
                    "cannot open {}. Has `awas watch` run, and may you read it?",
                    path.display()
                )
            },
        )?;
        db.busy_timeout(Duration::from_secs(5))?;
        Ok(Self { db })
    }

    /// Saves everything or nothing, so a crash cannot count a line twice or skip one.
    pub fn save(&mut self, incidents: &[Incident], meta: &[(&str, String)]) -> Result<()> {
        self.save_all(&Save {
            incidents,
            meta,
            ..Save::default()
        })
    }

    pub fn save_all(&mut self, save: &Save) -> Result<()> {
        let (incidents, meta) = (save.incidents, save.meta);
        let tx = self.db.transaction()?;
        for incident in incidents {
            tx.prepare_cached("INSERT OR REPLACE INTO incidents (id, last_seen, level, data) VALUES (?1, ?2, ?3, ?4)")?
                .execute(params![incident.id, incident.last_seen, incident.level.name(), serde_json::to_string(incident)?])?;
        }
        for (key, value) in meta {
            tx.prepare_cached("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)")?
                .execute(params![key, value])?;
        }
        for signal in save.queue {
            tx.prepare_cached("INSERT INTO queue (evidence, data) VALUES (?1, ?2)")?
                .execute(params![
                    signal.floor.is_some(),
                    serde_json::to_string(signal)?
                ])?;
        }
        if save.delivered > 0 {
            tx.execute("DELETE FROM queue WHERE seq <= ?1", [save.delivered])?;
        }
        if save.scored > 0 {
            tx.execute("DELETE FROM inbox WHERE id <= ?1", [save.scored])?;
        }
        tx.commit()?;
        Ok(())
    }

    // ------------------------------------------------------------- on an agent

    /// The oldest waiting findings, and how many wait in total.
    pub fn queue(&self, limit: usize) -> Result<(Vec<(i64, Signal)>, u64)> {
        let mut query = self
            .db
            .prepare_cached("SELECT seq, data FROM queue ORDER BY seq LIMIT ?1")?;
        let rows = query.query_map([i64::try_from(limit)?], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut signals = Vec::new();
        for row in rows {
            let (seq, data) = row?;
            signals.push((seq, serde_json::from_str(&data)?));
        }
        let waiting: i64 = if signals.is_empty() {
            0
        } else {
            self.db
                .query_row("SELECT COUNT(*) FROM queue", [], |r| r.get(0))?
        };
        Ok((signals, u64::try_from(waiting)?))
    }

    /// Drops the oldest findings above `max`; those with evidence go last.
    pub fn trim_queue(&self, max: usize) -> Result<()> {
        let count: i64 = self
            .db
            .query_row("SELECT COUNT(*) FROM queue", [], |r| r.get(0))?;
        let over = count - i64::try_from(max)?;
        if over > 0 {
            self.db.execute(
                "DELETE FROM queue WHERE seq IN (SELECT seq FROM queue ORDER BY evidence, seq LIMIT ?1)",
                [over],
            )?;
        }
        Ok(())
    }

    pub fn leave(&mut self) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute(
            "DELETE FROM meta WHERE key IN ('link', 'link_state', 'settings')",
            [],
        )?;
        tx.execute("DELETE FROM queue", [])?;
        Ok(tx.commit()?)
    }

    // ------------------------------------------------------ on the main server

    pub fn invite(&self, name: &str, code: &str, until: i64) -> Result<()> {
        self.db.execute(
            "INSERT INTO agents (name, code, code_until) VALUES (?1, ?2, ?3)
             ON CONFLICT (name) DO UPDATE SET code = ?2, code_until = ?3",
            params![name, code, until],
        )?;
        Ok(())
    }

    /// Uses up a join code. Returns the agent's name.
    pub fn join(&mut self, code: &str, token: &str, now: i64) -> Result<Option<String>> {
        let name = self.db.query_row(
            "UPDATE agents SET token = ?2, code = NULL, last_seq = 0, last_seen = ?3
             WHERE code = ?1 AND code_until > ?3 RETURNING name",
            params![code, token, now],
            |row| row.get(0),
        );
        Ok(name.optional()?)
    }

    /// Saves what an agent sent. Findings that came before are skipped, because an agent sends
    /// them again when it missed the answer.
    pub fn receive(
        &mut self,
        token: &str,
        info: &AgentInfo,
        signals: Vec<(i64, Signal)>,
        clean: impl Fn(&str, Signal) -> Option<Signal>,
        now: i64,
    ) -> Result<Received> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let agent: Option<(String, i64)> = tx
            .query_row(
                "SELECT name, last_seq FROM agents WHERE token = ?1",
                [token],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((name, mut last)) = agent else {
            return Ok(Received::Unknown);
        };
        let pending: i64 = tx.query_row(
            "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM inbox WHERE agent = ?1",
            [&name],
            |r| r.get(0),
        )?;
        let busy = pending >= MAX_PENDING && !signals.is_empty();
        if !busy {
            let mut new = Vec::new();
            for (seq, signal) in signals {
                if seq > last {
                    last = seq;
                    new.extend(clean(&name, signal));
                }
            }
            if !new.is_empty() {
                tx.execute(
                    "INSERT INTO inbox (agent, data) VALUES (?1, ?2)",
                    params![name, serde_json::to_string(&new)?],
                )?;
            }
        }
        tx.execute(
            "UPDATE agents SET last_seq = ?2, last_seen = ?3, info = ?4 WHERE name = ?1",
            params![name, last, now, serde_json::to_string(info)?],
        )?;
        tx.commit()?;
        Ok(if busy {
            Received::Busy
        } else {
            Received::Until(last)
        })
    }

    /// Findings from agents that are not scored yet, and the number of the last message.
    /// `after` is the last one that was scored already.
    pub fn inbox(&self, after: i64) -> Result<(Vec<Signal>, i64)> {
        let mut query = self
            .db
            .prepare_cached("SELECT id, data FROM inbox WHERE id > ?1 ORDER BY id LIMIT 200")?;
        let rows = query.query_map([after], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })?;
        let (mut signals, mut last, mut size) = (Vec::new(), after, 0);
        for row in rows {
            let (id, data) = row?;
            signals.extend(serde_json::from_str::<Vec<Signal>>(&data)?);
            last = id;
            size += data.len();
            if size >= MAX_INBOX {
                break;
            }
        }
        Ok((signals, last))
    }

    pub fn agents(&self) -> Result<Vec<Agent>> {
        // A database from before agents existed, opened only for reading.
        if !self.db.table_exists(None, "agents")? {
            return Ok(Vec::new());
        }
        let mut query = self.db.prepare(
            "SELECT name, CASE WHEN token IS NULL THEN NULL ELSE last_seen END, silent, info
             FROM agents ORDER BY name",
        )?;
        let rows = query.query_map([], |row| {
            Ok(Agent {
                name: row.get(0)?,
                last_seen: row.get(1)?,
                silent: row.get(2)?,
                info: serde_json::from_str(&row.get::<_, String>(3)?).unwrap_or_default(),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn set_silent(&self, name: &str, silent: bool) -> Result<()> {
        self.db.execute(
            "UPDATE agents SET silent = ?2 WHERE name = ?1",
            params![name, silent],
        )?;
        Ok(())
    }

    pub fn remove_agent(&self, name: &str) -> Result<bool> {
        Ok(self
            .db
            .execute("DELETE FROM agents WHERE name = ?1", [name])?
            > 0)
    }

    // -------------------------------------------------------------------------

    pub fn incidents_since(&self, since: i64) -> Result<Vec<Incident>> {
        let mut query = self
            .db
            .prepare("SELECT data FROM incidents WHERE last_seen >= ?1")?;
        let rows = query.query_map([since], |row| row.get::<_, String>(0))?;
        rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
    }

    pub fn incident(&self, id: i64) -> Result<Option<Incident>> {
        let data: Option<String> = self
            .db
            .query_row("SELECT data FROM incidents WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        Ok(data.map(|d| serde_json::from_str(&d)).transpose()?)
    }

    pub fn next_id(&self) -> Result<i64> {
        let last: i64 =
            self.db
                .query_row("SELECT COALESCE(MAX(id), 0) FROM incidents", [], |r| {
                    r.get(0)
                })?;
        // Expired incidents must not give their number to a new one.
        let saved: i64 = self.meta("next_id")?.unwrap_or(1);
        Ok(saved.max(last + 1))
    }

    pub fn meta<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let value: Option<String> = self
            .db
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .optional()?;
        value
            .map(|v| serde_json::from_str(&v).with_context(|| format!("damaged value '{key}'")))
            .transpose()
    }

    pub fn set_meta<T: Serialize>(&mut self, key: &str, value: &T) -> Result<()> {
        self.save(&[], &[(key, serde_json::to_string(value)?)])
    }

    /// Keeps a value that is already there.
    pub fn set_meta_once<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        self.db.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)",
            params![key, serde_json::to_string(value)?],
        )?;
        Ok(())
    }

    /// Deletes old incidents. Those of level low go after a week, because there can be very many.
    /// Marks an incident as resolved by hand. A running awas closes it with `resolved_after`.
    pub fn resolve(&self, id: i64, at: i64, note: &str) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO resolutions (incident, at, note) VALUES (?1, ?2, ?3)",
            params![id, at, note],
        )?;
        Ok(())
    }

    /// Whether it was resolved by hand.
    pub fn reopen(&self, id: i64) -> Result<bool> {
        let deleted = self
            .db
            .execute("DELETE FROM resolutions WHERE incident = ?1", [id])?;
        Ok(deleted > 0)
    }

    /// Incidents resolved by hand. Empty for a database of an older version, opened read-only.
    pub fn resolutions(&self) -> Result<BTreeMap<i64, Resolution>> {
        let Ok(mut query) = self
            .db
            .prepare("SELECT incident, at, note FROM resolutions")
        else {
            return Ok(BTreeMap::new());
        };
        let rows = query.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                Resolution {
                    at: row.get(1)?,
                    note: row.get(2)?,
                },
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Incidents resolved by hand since `seq`, and the last seq.
    pub fn resolved_after(&self, seq: i64) -> Result<(Vec<i64>, i64)> {
        let mut query = self
            .db
            .prepare("SELECT seq, incident FROM resolutions WHERE seq > ?1 ORDER BY seq")?;
        let rows = query.query_map([seq], |row| Ok((row.get::<_, i64>(0)?, row.get(1)?)))?;
        let mut last = seq;
        let mut ids = Vec::new();
        for row in rows {
            let (seq, id) = row?;
            last = seq;
            ids.push(id);
        }
        Ok((ids, last))
    }

    /// Bytes in use, and bytes of the file. Deleted rows leave free space in the file until `tidy`.
    pub fn size(&self) -> Result<(i64, i64)> {
        let get = |pragma: &str| self.db.query_row(pragma, [], |r| r.get::<_, i64>(0));
        let pages = get("PRAGMA page_count")?;
        let free = get("PRAGMA freelist_count")?;
        let page = get("PRAGMA page_size")?;
        Ok(((pages - free) * page, pages * page))
    }

    /// Bytes of incidents, which `max_database_mb` limits. Findings waiting to be sent or scored
    /// have their own limits.
    pub fn incident_bytes(&self) -> Result<i64> {
        Ok(self.db.query_row(
            "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM incidents",
            [],
            |r| r.get(0),
        )?)
    }

    /// Lets `tidy` give free space back to the disk. Converts a database of an older version once,
    /// which rewrites it. Returns whether that happened.
    pub fn compact_from_now_on(&self) -> Result<bool> {
        let mode: i64 = self.db.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
        if mode == 2 {
            return Ok(false);
        }
        self.db
            .execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")?;
        Ok(true)
    }

    /// Deletes old incidents, keeps incidents below `max_bytes`, and gives the free space back
    /// to the disk. Returns how many incidents were deleted only for space.
    pub fn tidy(&self, now: i64, days: i64, max_bytes: i64) -> Result<usize> {
        self.expire(now, days)?;
        let mut deleted = 0;
        // Each round deletes a tenth, the least serious and oldest first.
        for _ in 0..20 {
            if self.incident_bytes()? <= max_bytes {
                break;
            }
            let count: i64 = self
                .db
                .query_row("SELECT COUNT(*) FROM incidents", [], |r| r.get(0))?;
            if count == 0 {
                break;
            }
            deleted += self.db.execute(
                "DELETE FROM incidents WHERE id IN (SELECT id FROM incidents ORDER BY
                 CASE level WHEN 'low' THEN 0 WHEN 'medium' THEN 1 WHEN 'high' THEN 2 ELSE 3 END,
                 last_seen LIMIT ?1)",
                [(count / 10).max(100)],
            )?;
        }
        self.db.execute(
            "DELETE FROM resolutions WHERE incident NOT IN (SELECT id FROM incidents)",
            [],
        )?;
        // Frees one page per step, so it has to run to its end.
        let mut vacuum = self.db.prepare("PRAGMA incremental_vacuum")?;
        let mut steps = vacuum.query([])?;
        while steps.next()?.is_some() {}
        Ok(deleted)
    }

    fn expire(&self, now: i64, days: i64) -> Result<()> {
        let day = 86_400;
        self.db.execute(
            "DELETE FROM incidents WHERE last_seen < ?1 OR (level = 'low' AND last_seen < ?2)",
            [now - days * day, now - days.min(7) * day],
        )?;
        let count: i64 = self
            .db
            .query_row("SELECT COUNT(*) FROM incidents", [], |r| r.get(0))?;
        if count > MAX_INCIDENTS {
            self.db.execute(
                "DELETE FROM incidents WHERE id IN (SELECT id FROM incidents ORDER BY
                 CASE level WHEN 'low' THEN 0 WHEN 'medium' THEN 1 WHEN 'high' THEN 2 ELSE 3 END,
                 last_seen LIMIT ?1)",
                [count - MAX_INCIDENTS],
            )?;
        }
        self.db.execute(
            "DELETE FROM resolutions WHERE incident NOT IN (SELECT id FROM incidents)",
            [],
        )?;
        Ok(())
    }
}

/// Number of incidents per level, critical first.
pub fn count_levels(incidents: &[Incident]) -> Vec<(Level, usize)> {
    Level::ALL
        .iter()
        .map(|level| {
            (
                *level,
                incidents.iter().filter(|i| i.level == *level).count(),
            )
        })
        .collect()
}
