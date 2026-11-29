//! Segment naming, discovery, scanning, recovery, and the session directory.
//!
//! A session directory holds `events-%06d.jsonl` segments starting at
//! `000001`. This module owns the on-disk facts those files imply: which
//! segments exist, how many events and bytes the last one holds, the last
//! `seq`, whether the tail is torn, and how to create the tree privately.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use rsia_core::StorageError;
use rsia_protocol::{Event, ParsedEvent, SessionId};

use crate::paths::LayoutError;
use crate::paths::fs::{PlatformFs, sync_dir};

/// The event count at which the next write opens a new segment.
pub const SEGMENT_MAX_EVENTS: u64 = 8192;
/// The byte count at which the next write opens a new segment.
pub const SEGMENT_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// When a segment rolls over. Production uses [`SegmentPolicy::default`];
/// tests shrink the thresholds so the boundary is reachable cheaply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentPolicy {
    pub max_events: u64,
    pub max_bytes: u64,
}

impl Default for SegmentPolicy {
    fn default() -> Self {
        Self {
            max_events: SEGMENT_MAX_EVENTS,
            max_bytes: SEGMENT_MAX_BYTES,
        }
    }
}

/// What the last complete line of a segment implies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Scanned {
    pub events: u64,
    pub bytes: u64,
    pub last_seq: u64,
    pub torn: bool,
}

/// One session's paths under the sessions root.
pub(super) struct SessionLayout<'a> {
    pub root: &'a Path,
    pub session: SessionId,
}

impl SessionLayout<'_> {
    pub fn dir(&self) -> PathBuf {
        self.root.join(self.session.to_string())
    }

    pub fn segment(&self, number: u32) -> PathBuf {
        self.dir().join(format!("events-{number:06}.jsonl"))
    }

    pub fn lock_path(&self) -> PathBuf {
        self.dir().join("events.lock")
    }

    /// Create the sessions root and the session directory, `0700` on Unix.
    pub fn ensure(&self) -> Result<(), StorageError> {
        let mut created_root = false;
        if !self.root.is_dir() {
            fs::create_dir_all(self.root).map_err(|error| io_error(self.root, error))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::Permissions::from_mode(crate::paths::ROOT_DIR_MODE);
                fs::set_permissions(self.root, mode).map_err(|error| io_error(self.root, error))?;
            }
            created_root = true;
        }
        if created_root
            && let Some(parent) = self.root.parent()
            && parent.is_dir()
        {
            sync_dir(parent).map_err(|error| io_error(parent, error))?;
        }
        let created = !self.dir().is_dir();
        PlatformFs::create_dir_private(&self.dir()).map_err(layout_error)?;
        if created {
            sync_dir(self.root).map_err(|error| io_error(self.root, error))?;
        }
        Ok(())
    }

    /// Segment numbers present, ascending.
    pub fn discover(&self) -> Result<Vec<u32>, StorageError> {
        let entries = match fs::read_dir(self.dir()) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(io_error(&self.dir(), error)),
        };
        let mut numbers = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| io_error(&self.dir(), error))?;
            if let Some(name) = entry.file_name().to_str()
                && let Some(number) = parse_segment_number(name)
            {
                numbers.push(number);
            }
        }
        numbers.sort_unstable();
        numbers.dedup();
        Ok(numbers)
    }

    /// Fill a missing segment with no bytes through the atomic writer.
    pub fn create_segment(&self, number: u32) -> Result<(), StorageError> {
        PlatformFs::write_atomic(&self.segment(number), b"").map_err(layout_error)
    }

    /// The segment's length in bytes.
    pub fn len(&self, number: u32) -> Result<u64, StorageError> {
        fs::metadata(self.segment(number))
            .map(|metadata| metadata.len())
            .map_err(|error| io_error(&self.segment(number), error))
    }

    /// Truncate an incomplete final line, if there is one.
    ///
    /// Returns whether anything was removed. This is the primitive feature 25
    /// runs at startup; `append` refuses a torn tail rather than truncating it
    /// silently.
    pub fn truncate_torn_tail(&self) -> Result<bool, StorageError> {
        let segments = self.discover()?;
        let Some(&last) = segments.last() else {
            return Ok(false);
        };
        let path = self.segment(last);
        let len = self.len(last)?;
        if len == 0 {
            return Ok(false);
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|error| io_error(&path, error))?;
        let keep = last_complete_line_end(&mut file, len)
            .map_err(|error| io_error(&path, error))?
            .unwrap_or(0);
        if keep == len {
            return Ok(false);
        }
        file.set_len(keep).map_err(|error| io_error(&path, error))?;
        file.sync_all().map_err(|error| io_error(&path, error))?;
        Ok(true)
    }

    /// Walk one segment, deriving its event count, last `seq` and torn tail.
    pub fn scan(&self, number: u32) -> Result<Scanned, StorageError> {
        let path = self.segment(number);
        let bytes = self.len(number)?;
        let file = fs::File::open(&path).map_err(|error| io_error(&path, error))?;
        let mut reader = BufReader::new(file);
        let mut buffer = Vec::new();
        let mut events = 0u64;
        let mut last_seq = 0u64;
        let mut line_number = 0u64;
        let mut torn = false;
        loop {
            buffer.clear();
            let read = reader
                .read_until(b'\n', &mut buffer)
                .map_err(|error| io_error(&path, error))?;
            if read == 0 {
                break;
            }
            line_number += 1;
            if buffer.last() != Some(&b'\n') {
                torn = true;
                break;
            }
            let text = std::str::from_utf8(&buffer).map_err(|_| StorageError::CorruptLine {
                path: path.clone(),
                line: line_number,
            })?;
            match Event::parse(text) {
                Ok(ParsedEvent::Known(event)) => {
                    last_seq = event.seq;
                    events += 1;
                }
                Ok(ParsedEvent::Unknown(unknown)) => {
                    if let Some(seq) = unknown.raw.get("seq").and_then(|value| value.as_u64()) {
                        last_seq = seq;
                    }
                    events += 1;
                }
                Err(_) => {
                    return Err(StorageError::CorruptLine {
                        path,
                        line: line_number,
                    });
                }
            }
        }
        Ok(Scanned {
            events,
            bytes,
            last_seq,
            torn,
        })
    }
}

/// The number of bytes that end at the last `\n`, or `None` if there is none.
fn last_complete_line_end(file: &mut fs::File, len: u64) -> io::Result<Option<u64>> {
    const CHUNK: u64 = 64 * 1024;
    let mut end = len;
    while end > 0 {
        let start = end.saturating_sub(CHUNK);
        file.seek(SeekFrom::Start(start))?;
        let mut chunk = vec![0u8; (end - start) as usize];
        file.read_exact(&mut chunk)?;
        if let Some(index) = chunk.iter().rposition(|byte| *byte == b'\n') {
            return Ok(Some(start + index as u64 + 1));
        }
        end = start;
    }
    Ok(None)
}

/// Whether the next line starts a new segment.
pub(super) fn should_switch(policy: SegmentPolicy, events: u64, bytes: u64, line_len: u64) -> bool {
    let count_reached = events >= policy.max_events;
    let bytes_reached = bytes > 0 && bytes.saturating_add(line_len) > policy.max_bytes;
    count_reached || bytes_reached
}

/// Parse `events-000001.jsonl` into its number; other names are not segments.
pub(crate) fn parse_segment_number(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("events-")?.strip_suffix(".jsonl")?;
    if digits.len() < 6 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Map an I/O failure at `path` to the storage contract.
pub(super) fn io_error(path: &Path, error: io::Error) -> StorageError {
    match error.kind() {
        io::ErrorKind::StorageFull => StorageError::StorageFull {
            path: path.to_path_buf(),
        },
        io::ErrorKind::PermissionDenied => StorageError::PermissionDenied {
            path: path.to_path_buf(),
        },
        _ => StorageError::Io {
            path: path.to_path_buf(),
            detail: error.to_string(),
        },
    }
}

/// Map a layout failure to the storage contract.
pub(super) fn layout_error(error: LayoutError) -> StorageError {
    match error {
        LayoutError::PermissionDenied { path } => StorageError::PermissionDenied { path },
        LayoutError::Io { path, detail } => StorageError::Io { path, detail },
        LayoutError::PathIsNotDirectory { path } => StorageError::Io {
            path,
            detail: "path is not a directory".to_owned(),
        },
        other => StorageError::Io {
            path: PathBuf::new(),
            detail: other.to_string(),
        },
    }
}

#[cfg(test)]
#[path = "segment_tests.rs"]
mod tests;
