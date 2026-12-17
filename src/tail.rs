//! Follows a log file across rotation, truncation and restarts.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, Metadata};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Read at most this much at once, so a huge log cannot fill the memory.
const CHUNK: u64 = 1 << 20;
/// Longer lines are cut.
pub const MAX_LINE: usize = 16 << 10;
/// How long to remember a file that nobody reads any more.
const FORGET: i64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Position {
    pub inode: u64,
    pub offset: u64,
}

/// How far each file was read. It belongs to the file and not to its name, because rotation
/// gives a file another name, and that one may match a `*` too.
#[derive(Debug, Default)]
pub struct Offsets(HashMap<(PathBuf, u64), (u64, i64)>);

impl Offsets {
    fn key(path: &Path, inode: u64) -> (PathBuf, u64) {
        (path.parent().unwrap_or(path).to_path_buf(), inode)
    }

    fn get(&self, path: &Path, inode: u64) -> Option<u64> {
        self.0
            .get(&Self::key(path, inode))
            .map(|(offset, _)| *offset)
    }

    fn set(&mut self, path: &Path, inode: u64, offset: u64, now: i64) {
        self.0.insert(Self::key(path, inode), (offset, now));
    }

    /// Where awas stopped last time, also for a file that has another name now.
    pub fn resume(&mut self, positions: &BTreeMap<String, Position>, now: i64) {
        for (name, at) in positions {
            self.set(Path::new(name), at.inode, at.offset, now);
        }
    }

    pub fn forget(&mut self, now: i64) {
        self.0.retain(|_, (_, used)| now - *used < FORGET);
    }
}

pub struct Tail {
    path: PathBuf,
    file: Option<(File, u64)>,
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
    /// There is no file with this name at the moment.
    pub missing: bool,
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

    pub fn position(&self, offsets: &Offsets) -> Option<Position> {
        let Some((_, inode)) = &self.file else {
            return self.resume;
        };
        offsets.get(&self.path, *inode).map(|offset| Position {
            inode: *inode,
            offset,
        })
    }

    pub fn poll(&mut self, offsets: &mut Offsets, now: i64) -> Result<Batch> {
        self.open(offsets, now)?;
        let (file, inode) = self.file.as_mut().context("no open file")?;
        let inode = *inode;
        let mut offset = offsets.get(&self.path, inode).unwrap_or(0);
        if file.metadata()?.len() < offset {
            offset = 0; // Truncated in place (copytruncate).
            self.skipping = false;
        }
        file.seek(SeekFrom::Start(offset))?;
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
                offset += end as u64 + 1;
            }
            None if full => {
                // One line larger than the buffer: not a log line, skip it.
                self.skipping = true;
                offset += buffer.len() as u64;
            }
            None => {} // Half a line; the rest comes later.
        }
        offsets.set(&self.path, inode, offset, now);

        let current = match std::fs::metadata(&self.path) {
            Ok(metadata) => Some(inode_of(&metadata, &self.path)),
            Err(e) if e.kind() == ErrorKind::NotFound => None, // Not created yet.
            Err(e) => return Err(e.into()),
        };
        let mut more = full;
        if !full && current.is_some_and(|current| current != inode) {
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
        Ok(Batch {
            lines,
            more,
            missing: current.is_none(),
        })
    }

    fn open(&mut self, offsets: &mut Offsets, now: i64) -> Result<()> {
        if self.file.is_some() {
            return Ok(());
        }
        if let Some(saved) = self.resume
            && let Some(file) = self.find(saved)
        {
            // Another name of the same file may have been read already.
            if offsets.get(&self.path, saved.inode).is_none() {
                offsets.set(&self.path, saved.inode, saved.offset, now);
            }
            self.file = Some((file, saved.inode));
        } else {
            let file = File::open(&self.path)
                .with_context(|| format!("cannot read {}", self.path.display()))?;
            let metadata = file.metadata()?;
            let inode = inode_of(&metadata, &self.path);
            let known = offsets
                .get(&self.path, inode)
                .filter(|offset| *offset <= metadata.len());
            let start = if self.from_end && self.resume.is_none() {
                metadata.len()
            } else {
                0
            };
            offsets.set(&self.path, inode, known.unwrap_or(start), now);
            self.file = Some((file, inode));
        }
        self.resume = None;
        self.from_end = false; // The next file is new, so read all of it.
        Ok(())
    }

    /// The file awas was reading when it stopped. It may have another name since.
    fn find(&self, saved: Position) -> Option<File> {
        let fits = |path: &Path| {
            let metadata = std::fs::metadata(path).ok()?;
            (metadata.is_file()
                && inode_of(&metadata, path) == saved.inode
                && metadata.len() >= saved.offset)
                .then(|| File::open(path).ok())?
        };
        fits(&self.path).or_else(|| {
            let others = std::fs::read_dir(self.path.parent()?).ok()?;
            others.flatten().find_map(|other| fits(&other.path()))
        })
    }
}

pub fn to_text(line: &[u8]) -> String {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    String::from_utf8_lossy(&line[..line.len().min(MAX_LINE)]).into_owned()
}

#[cfg(unix)]
fn inode_of(metadata: &Metadata, _: &Path) -> u64 {
    std::os::unix::fs::MetadataExt::ino(metadata)
}

#[cfg(not(unix))]
fn inode_of(_: &Metadata, path: &Path) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    path.hash(&mut hasher);
    hasher.finish()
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

    fn drain(tail: &mut Tail, offsets: &mut Offsets) -> Vec<String> {
        let mut all = Vec::new();
        for _ in 0..4 {
            all.extend(tail.poll(offsets, 0).unwrap().lines);
        }
        all
    }

    #[test]
    fn follows_rotation_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let mut offsets = Offsets::default();
        let log = dir.path().join("a.log");
        append(&log, "old\n");
        let mut tail = Tail::new(log.clone(), None, true);
        assert!(drain(&mut tail, &mut offsets).is_empty());
        append(&log, "one\ntw");
        assert_eq!(drain(&mut tail, &mut offsets), ["one"]);
        append(&log, "o\nlast\n");
        std::fs::rename(&log, dir.path().join("a.log.1")).unwrap();
        append(&log, "three\n");
        assert_eq!(drain(&mut tail, &mut offsets), ["two", "last", "three"]);
        File::create(&log).unwrap();
        append(&log, "4\n");
        assert_eq!(drain(&mut tail, &mut offsets), ["4"]);
    }

    #[test]
    fn resumes_after_rotation_while_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let mut offsets = Offsets::default();
        let log = dir.path().join("a.log");
        append(&log, "one\n");
        let mut tail = Tail::new(log.clone(), None, false);
        assert_eq!(drain(&mut tail, &mut offsets), ["one"]);
        let saved = tail.position(&offsets);
        drop(tail);
        append(&log, "two\n");
        std::fs::rename(&log, dir.path().join("a.log-20261217")).unwrap();
        append(&log, "three\n");
        let mut offsets = Offsets::default();
        let mut tail = Tail::new(log, saved, true);
        assert_eq!(drain(&mut tail, &mut offsets), ["two", "three"]);
    }
}
