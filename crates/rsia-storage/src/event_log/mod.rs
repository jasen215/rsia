//! The segmented JSONL event log (spec 20).
//!
//! One session owns one directory under the sessions root. Events are
//! appended one JSON object per line, fsynced before `append` returns, and
//! rolled into a new `events-%06d.jsonl` segment at 8192 events or 32 MiB.
//! SQLite indexing is feature 21; this module only owns the file layer.
//!
//! Writers are serialized per session: an in-process mutex and condvar (see
//! [`lock`]) and an advisory file lock on `events.lock` (see [`append`]) make
//! two threads and two processes agree on the next `seq`. Readers take no
//! lock; a line being written is reported as a torn tail, never returned.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

use rsia_core::{EventStore, StorageError};
use rsia_protocol::{Event, SessionId};

mod append;
mod lock;
mod read;
mod segment;

pub use segment::{SEGMENT_MAX_BYTES, SEGMENT_MAX_EVENTS, SegmentPolicy};

/// A byte offset of one event line within one segment file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLocation {
    /// The segment file the event line lives in.
    pub path: PathBuf,
    /// The byte offset where the line starts.
    pub offset: u64,
}

/// A known event paired with the place its line occupies on disk.
#[derive(Debug, Clone, PartialEq)]
pub struct LocatedEvent {
    /// The decoded event.
    pub event: Event,
    /// Where the event's line starts in its segment.
    pub location: LogLocation,
}

/// What one read returned, with each event's on-disk location attached.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplayPage {
    /// Known events with `seq >= from`, in log order, at most `limit`.
    pub entries: Vec<LocatedEvent>,
    /// Unknown variants encountered inside the requested window.
    pub skipped_unknown: usize,
    /// The segment whose final line was incomplete, if any.
    pub torn_path: Option<PathBuf>,
}

/// A sink the append path reports each durable event and its location to.
///
/// A failure to record one event does not fail the append; the writer is
/// instead asked to rebuild the index from the log.
pub trait EventIndex: Send + Sync + std::fmt::Debug {
    /// Record `event` at `location`, after the line is on disk.
    fn index_event(&self, event: &Event, location: &LogLocation) -> Result<(), StorageError>;
}

/// What one read returned beyond the events themselves.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ReadResult {
    /// Known events with `seq >= from`, in log order, at most `limit`.
    pub events: Vec<Event>,
    /// Unknown variants encountered inside the requested window.
    pub skipped_unknown: usize,
    /// The last line of the last segment is incomplete.
    pub torn_tail: bool,
}

/// The per-session write state, refreshed from the file when it changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CachedSegment {
    pub segment: u32,
    pub bytes: u64,
    pub events: u64,
    pub last_seq: u64,
}

/// A JSONL event log rooted at one sessions directory.
#[derive(Debug)]
pub struct JsonlEventStore {
    pub(super) sessions_root: PathBuf,
    pub(super) policy: SegmentPolicy,
    pub(super) locked: Mutex<HashSet<SessionId>>,
    pub(super) condvar: Condvar,
    pub(super) state: Mutex<HashMap<SessionId, CachedSegment>>,
    pub(super) index: Option<Arc<dyn EventIndex>>,
}

impl JsonlEventStore {
    /// A store over `sessions_root`, with the spec's segment policy.
    ///
    /// No I/O happens here; the tree is created by the first append.
    pub fn open(sessions_root: impl Into<PathBuf>) -> Self {
        Self::open_with_policy(sessions_root, SegmentPolicy::default())
    }

    /// A store with explicit thresholds, for tests and future configuration.
    pub fn open_with_policy(sessions_root: impl Into<PathBuf>, policy: SegmentPolicy) -> Self {
        Self {
            sessions_root: sessions_root.into(),
            policy,
            locked: Mutex::new(HashSet::new()),
            condvar: Condvar::new(),
            state: Mutex::new(HashMap::new()),
            index: None,
        }
    }

    /// Attach an [`EventIndex`] that every append reports durable events to.
    pub fn with_index(mut self, index: Arc<dyn EventIndex>) -> Self {
        self.index = Some(index);
        self
    }

    /// The root this store writes under.
    pub fn sessions_root(&self) -> &Path {
        &self.sessions_root
    }

    /// The sessions present under the root, in sorted order.
    ///
    /// A missing root means no sessions. Only directory entries whose name
    /// parses as a [`SessionId`] are kept; files and other names are skipped.
    /// Any other I/O failure maps to [`StorageError::Io`] at the root.
    pub fn sessions_on_disk(&self) -> Result<Vec<SessionId>, StorageError> {
        let root = self.sessions_root();
        let entries = match fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(segment::io_error(root, error)),
        };
        let mut sessions = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| segment::io_error(root, error))?;
            let is_dir = entry
                .file_type()
                .map_err(|error| segment::io_error(root, error))?
                .is_dir();
            if !is_dir {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(session) = SessionId::parse(&name) else {
                continue;
            };
            sessions.push(session);
        }
        sessions.sort();
        Ok(sessions)
    }

    /// Truncate an incomplete final line so appends can resume.
    ///
    /// Takes the session write lock, truncates the last segment to its last
    /// complete line, and drops the cached state so the next append rescans.
    pub fn truncate_torn_tail(&self, session: SessionId) -> Result<bool, StorageError> {
        let layout = self.layout(session);
        let _process = self.lock_session(session)?;
        if !layout.dir().is_dir() {
            return Ok(false);
        }
        let lock_file = lock::open_lock_file(&layout)?;
        let _unlock = lock::Unlock(lock_file);
        let truncated = layout.truncate_torn_tail()?;
        if truncated {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&session);
        }
        Ok(truncated)
    }

    fn layout(&self, session: SessionId) -> segment::SessionLayout<'_> {
        segment::SessionLayout {
            root: &self.sessions_root,
            session,
        }
    }
}

impl EventStore for JsonlEventStore {
    fn append(&self, event: Event) -> Result<u64, StorageError> {
        Self::append(self, event)
    }

    fn read_from(
        &self,
        session: SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        Ok(self.read_page(session, seq, limit)?.events)
    }
}
