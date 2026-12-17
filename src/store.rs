//! The SQLite database: incidents, read positions and the detector's memory.

use crate::engine::{Incident, Level};
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::Path;
use std::time::Duration;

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
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS incidents (
                 id INTEGER PRIMARY KEY, last_seen INTEGER NOT NULL,
                 level TEXT NOT NULL, data TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS incidents_last_seen ON incidents (last_seen);
             CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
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
        let tx = self.db.transaction()?;
        for incident in incidents {
            tx.prepare_cached("INSERT OR REPLACE INTO incidents (id, last_seen, level, data) VALUES (?1, ?2, ?3, ?4)")?
                .execute(params![incident.id, incident.last_seen, incident.level.name(), serde_json::to_string(incident)?])?;
        }
        for (key, value) in meta {
            tx.prepare_cached("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)")?
                .execute(params![key, value])?;
        }
        tx.commit()?;
        Ok(())
    }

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

    pub fn expire(&self, before: i64) -> Result<usize> {
        Ok(self
            .db
            .execute("DELETE FROM incidents WHERE last_seen < ?1", [before])?)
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
