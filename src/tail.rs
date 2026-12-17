//! Follows a log file across rotation, truncation and restarts.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{File, Metadata};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Read at most this much at once, so a huge log cannot fill the memory.
const CHUNK: u64 = 4 << 20;
/// Longer lines are cut.
pub const MAX_LINE: usize = 16 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Position {
    pub inode: u64,
    pub offset: u64,
}

pub struct Tail {
    path: PathBuf,
    file: Option<(File, Position)>,
    resume: Option<Position>,
    /// Start at the end: the file was there before awas.
    from_end: bool,
    replaced_once: bool,
    skipping: bool,
}

pub struct Batch {
    pub lines: Vec<String>,
    /// There is more to read right now.
    pub more: bool,
}

impl Tail {
    pub fn new(path: PathBuf, resume: Option<Position>, from_end: bool) -> Self {
        Self {
            path,
            file: None,
            resume,
            from_end,
            replaced_once: false,
            skipping: false,
        }
    }

    pub fn position(&self) -> Option<Position> {
        self.file.as_ref().map(|(_, p)| *p).or(self.resume)
    }

    pub fn poll(&mut self) -> Result<Batch> {
        self.open()?;
        let (file, position) = self.file.as_mut().context("no open file")?;
        if file.metadata()?.len() < position.offset {
            position.offset = 0; // Truncated in place (copytruncate).
            self.skipping = false;
        }
        file.seek(SeekFrom::Start(position.offset))?;
        let mut buffer = Vec::new();
        file.by_ref().take(CHUNK).read_to_end(&mut buffer)?;
        let full = buffer.len() as u64 == CHUNK;

        let mut lines = Vec::new();
        match buffer.iter().rposition(|b| *b == b'\n') {
            Some(end) => {
                for (i, line) in buffer[..end].split(|b| *b == b'\n').enumerate() {
                    if !(i == 0 && self.skipping) {
                        lines.push(to_text(line));
                    }
                }
                self.skipping = false;
                position.offset += end as u64 + 1;
            }
            None if full => {
                // One line larger than the buffer: not a log line, skip it.
                self.skipping = true;
                position.offset += buffer.len() as u64;
            }
            None => {} // Half a line; the rest comes later.
        }

        let mut more = full;
        if !full && self.was_replaced()? {
            // The server may still write to the old file for a moment after rotation, so
            // look at it once more before moving on.
            if self.replaced_once {
                self.file = None;
                self.replaced_once = false;
                self.skipping = false;
                more = true;
            } else {
                self.replaced_once = true;
            }
        }
        Ok(Batch { lines, more })
    }

    fn open(&mut self) -> Result<()> {
        if self.file.is_some() {
            return Ok(());
        }
        let cannot = || format!("cannot read {}", self.path.display());
        if let Some(saved) = self.resume {
            // The file may have been rotated while awas was not running.
            let mut rotated = self.path.clone().into_os_string();
            rotated.push(".1");
            for path in [self.path.as_path(), Path::new(&rotated)] {
                if let Ok(file) = File::open(path)
                    && inode(&file.metadata()?) == saved.inode
                {
                    self.file = Some((file, saved));
                    self.resume = None;
                    self.from_end = false; // The next file is new, so read all of it.
                    return Ok(());
                }
            }
        }
        let file = File::open(&self.path).with_context(cannot)?;
        let metadata = file.metadata()?;
        let offset = if self.from_end && self.resume.is_none() {
            metadata.len()
        } else {
            0
        };
        self.file = Some((
            file,
            Position {
                inode: inode(&metadata),
                offset,
            },
        ));
        self.resume = None;
        self.from_end = false;
        Ok(())
    }

    fn was_replaced(&self) -> Result<bool> {
        let Some((_, position)) = &self.file else {
            return Ok(false);
        };
        match std::fs::metadata(&self.path) {
            Ok(metadata) => Ok(inode(&metadata) != position.inode),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false), // Not created yet.
            Err(e) => Err(e.into()),
        }
    }
}

pub fn to_text(line: &[u8]) -> String {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    String::from_utf8_lossy(&line[..line.len().min(MAX_LINE)]).into_owned()
}

#[cfg(unix)]
fn inode(metadata: &Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(metadata)
}

#[cfg(not(unix))]
fn inode(_: &Metadata) -> u64 {
    0
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Write;

    fn append(path: &Path, text: &str) {
        File::options()
            .create(true)
            .append(true)
            .open(path)
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }

    fn drain(tail: &mut Tail) -> Vec<String> {
        let mut all = Vec::new();
        for _ in 0..4 {
            all.extend(tail.poll().unwrap().lines);
        }
        all
    }

    #[test]
    fn follows_rotation_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("a.log");
        append(&log, "old\n");
        let mut tail = Tail::new(log.clone(), None, true);
        assert!(drain(&mut tail).is_empty());
        append(&log, "one\ntw");
        assert_eq!(drain(&mut tail), ["one"]);
        append(&log, "o\nlast\n");
        std::fs::rename(&log, dir.path().join("a.log.1")).unwrap();
        append(&log, "three\n");
        assert_eq!(drain(&mut tail), ["two", "last", "three"]);
        File::create(&log).unwrap();
        append(&log, "4\n");
        assert_eq!(drain(&mut tail), ["4"]);
    }

    #[test]
    fn resumes_after_rotation_while_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("a.log");
        append(&log, "one\n");
        let mut tail = Tail::new(log.clone(), None, false);
        assert_eq!(drain(&mut tail), ["one"]);
        let saved = tail.position();
        drop(tail);
        append(&log, "two\n");
        std::fs::rename(&log, dir.path().join("a.log.1")).unwrap();
        append(&log, "three\n");
        let mut tail = Tail::new(log, saved, true);
        assert_eq!(drain(&mut tail), ["two", "three"]);
    }
}
