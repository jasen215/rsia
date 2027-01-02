//! Builders shared by the `fs.read` and `fs.list` tool tests (spec 49).

use std::sync::{Arc, Mutex};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::fs::{
    ExternalReadEvent, ExternalReadSink, FileChangeSink, FsReadArgs, FsRoots, FsToolConfig,
    LeaseError, NoopExternalReadSink, ReadRecord, ReadRecordStore, ReadStoreError, SinkError,
    WriteLease, WriteLocks,
};

use rsia_core::tools::output::default_policy;
use rsia_core::tools::policy::PolicyClock;
use rsia_extension::CallCtx;
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_protocol::{RootMode, SessionId, Timestamp, WorkspaceId};

/// An in-memory [`ReadRecordStore`] keyed by session and canonical path.
#[derive(Default)]
pub struct MemoryStore {
    /// Every stored record, in upsert order.
    pub rows: Mutex<Vec<ReadRecord>>,
}

impl ReadRecordStore for MemoryStore {
    fn get(&self, session: SessionId, path: &str) -> Result<Option<ReadRecord>, ReadStoreError> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.session_id == session && r.canonical_path == path)
            .cloned())
    }

    fn upsert(&self, record: &ReadRecord) -> Result<(), ReadStoreError> {
        let mut rows = self.rows.lock().unwrap();
        rows.retain(|r| {
            !(r.session_id == record.session_id && r.canonical_path == record.canonical_path)
        });
        rows.push(record.clone());
        Ok(())
    }

    fn delete(&self, session: SessionId, path: &str) -> Result<(), ReadStoreError> {
        self.rows
            .lock()
            .unwrap()
            .retain(|r| !(r.session_id == session && r.canonical_path == path));
        Ok(())
    }

    fn delete_others(
        &self,
        workspace: WorkspaceId,
        path: &str,
        keep: SessionId,
    ) -> Result<Vec<SessionId>, ReadStoreError> {
        let mut removed = Vec::new();
        self.rows.lock().unwrap().retain(|r| {
            let matches =
                r.workspace_id == workspace && r.canonical_path == path && r.session_id != keep;
            if matches {
                removed.push(r.session_id);
            }
            !matches
        });
        Ok(removed)
    }
}

/// A [`WriteLease`] that records attempts and returns a configured conflict.
#[derive(Default)]
pub struct RecordingLease {
    /// Every attempted acquisition, in call order.
    pub attempts: Mutex<Vec<(WorkspaceId, Option<String>, SessionId)>>,
    /// The failure returned to every caller, or `None` to allow.
    pub failure: Mutex<Option<LeaseError>>,
}

impl RecordingLease {
    /// A lease that allows every acquisition.
    #[must_use]
    pub fn permissive() -> Self {
        Self::default()
    }

    /// A lease that refuses with the given holder and expiry.
    #[must_use]
    pub fn denying(holder: Option<SessionId>, expires_at: Option<Timestamp>) -> Self {
        Self {
            attempts: Mutex::new(Vec::new()),
            failure: Mutex::new(Some(LeaseError::Busy {
                holder_session_id: holder,
                expires_at,
            })),
        }
    }

    /// A lease whose backend cannot answer.
    #[must_use]
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self {
            attempts: Mutex::new(Vec::new()),
            failure: Mutex::new(Some(LeaseError::Unavailable {
                detail: detail.into(),
            })),
        }
    }

    /// The acquisitions attempted so far.
    #[must_use]
    pub fn acquired(&self) -> Vec<(WorkspaceId, Option<String>, SessionId)> {
        self.attempts.lock().unwrap().clone()
    }
}

impl WriteLease for RecordingLease {
    fn acquire(
        &self,
        workspace: WorkspaceId,
        checkout_root: Option<&str>,
        session: SessionId,
    ) -> Result<(), LeaseError> {
        self.attempts
            .lock()
            .unwrap()
            .push((workspace, checkout_root.map(str::to_owned), session));
        match self.failure.lock().unwrap().clone() {
            Some(failure) => Err(failure),
            None => Ok(()),
        }
    }
}

/// A [`FileChangeSink`] that records every notification.
#[derive(Default)]
pub struct RecordingSink {
    /// Every `(session, canonical path)` pair, in call order.
    pub changes: Mutex<Vec<(SessionId, String)>>,
    /// When set, every call fails with this detail.
    pub fail: Mutex<Option<String>>,
}

impl RecordingSink {
    /// Makes every notification fail with `detail`.
    pub fn fail_with(&self, detail: impl Into<String>) {
        *self.fail.lock().unwrap() = Some(detail.into());
    }

    /// The notifications recorded so far.
    #[must_use]
    pub fn changes(&self) -> Vec<(SessionId, String)> {
        self.changes.lock().unwrap().clone()
    }
}

impl FileChangeSink for RecordingSink {
    fn file_changed(&self, session: SessionId, canonical_path: &str) -> Result<(), SinkError> {
        if let Some(detail) = self.fail.lock().unwrap().clone() {
            return Err(SinkError { detail });
        }
        self.changes
            .lock()
            .unwrap()
            .push((session, canonical_path.to_owned()));
        Ok(())
    }
}

/// A clock whose `now` never moves.
pub struct FixedClock;

impl PolicyClock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(42)
    }

    fn sleep_until(&self, _d: Timestamp) -> rsia_extension::SeamFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// A tool configuration rooted at `root` with an in-memory store.
pub fn config(root: &std::path::Path, store: Arc<MemoryStore>) -> FsToolConfig {
    config_with(root, store)
}

/// A tool configuration rooted at `root` with any read-record store.
pub fn config_with(root: &std::path::Path, store: Arc<dyn ReadRecordStore>) -> FsToolConfig {
    FsToolConfig {
        roots: FsRoots::new(vec![WorkspaceRoot {
            path: root.to_path_buf(),
            mode: RootMode::Rw,
            primary: true,
        }]),
        cwd: root.to_path_buf(),
        session_id: SessionId::new(),
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        store,
        clock: Arc::new(FixedClock),
        redaction: default_policy(SourceKind::FileRead, RedactionMode::Mask),
        lease: Arc::new(RecordingLease::permissive()),
        notifier: Arc::new(RecordingSink::default()),
        write_locks: Arc::new(WriteLocks::new()),
        missing_baseline_is_stale: false,
        full_disk_read: false,
        external_read_audit: Arc::new(NoopExternalReadSink),
    }
}

/// A sink that records every external read event.
#[derive(Default)]
pub struct RecordingExternalReadSink {
    events: Mutex<Vec<ExternalReadEvent>>,
}

impl RecordingExternalReadSink {
    /// The recorded events, in call order.
    pub fn events(&self) -> Vec<ExternalReadEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl ExternalReadSink for RecordingExternalReadSink {
    fn record(&self, event: ExternalReadEvent) {
        self.events.lock().unwrap().push(event);
    }
}

/// A full-disk configuration rooted at `root` with a custom external audit sink.
pub fn config_full_disk(
    root: &std::path::Path,
    store: Arc<dyn ReadRecordStore>,
    sink: Arc<dyn ExternalReadSink>,
) -> FsToolConfig {
    FsToolConfig {
        full_disk_read: true,
        external_read_audit: sink,
        ..config_with(root, store)
    }
}

/// A whole-file `fs.read` request for `path`.
pub fn call(path: &str) -> FsReadArgs {
    FsReadArgs {
        path: path.into(),
        start_line: None,
        end_line: None,
        reason: None,
    }
}

/// A call context borrowing `limits` and `cancel`.
pub fn ctx<'a>(
    limits: &'a rsia_extension::Limits,
    cancel: &'a rsia_extension::CancelToken,
) -> CallCtx<'a> {
    CallCtx::new(None, None, limits, cancel)
}

/// The canonical path string the store keys on.
pub fn canonical(root: &std::path::Path, name: &str) -> String {
    std::fs::canonicalize(root.join(name))
        .unwrap()
        .to_string_lossy()
        .into_owned()
}
