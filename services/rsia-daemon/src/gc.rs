//! Offline blob garbage collection.
//!
//! The sweep lives in the library because it needs the data root layout and the
//! lock that keeps another process from writing while blobs are removed. It
//! runs in whichever `rsia` process invokes it (`rsia daemon gc`, or the dev
//! `rsia-daemon gc` binary).

use rsia_core::StorageError;
use rsia_storage::DataPaths;
use rsia_storage::blob::{GcReport, collect_referenced_blobs, sweep_blobs};
use rsia_storage::paths::{LockError, acquire_lock};

/// Why one offline sweep could not run.
#[derive(Debug, thiserror::Error)]
pub enum GcError {
    /// Another process holds the daemon lock.
    #[error("the daemon is running; stop it before collecting garbage")]
    DaemonRunning,
    /// The lock file could not be read or written.
    #[error(transparent)]
    Lock(#[from] LockError),
    /// The blob store or a manifest could not be read.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl GcError {
    /// The process exit code for this failure.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::DaemonRunning | Self::Lock(_) => 6,
            Self::Storage(_) => 1,
        }
    }
}

/// Render the sweep result as the single JSON line both binaries print.
#[must_use]
pub fn render(report: &GcReport) -> String {
    serde_json::to_string(report).expect("the report serializes")
}

/// Collect the reference set and delete every unreferenced blob.
///
/// # Errors
///
/// Returns [`GcError::DaemonRunning`] when the daemon lock is held, and a
/// storage or lock failure otherwise.
pub fn run(paths: &DataPaths, dry_run: bool) -> Result<GcReport, GcError> {
    let _guard = match acquire_lock(paths) {
        Ok(guard) => guard,
        Err(LockError::Held { .. }) => return Err(GcError::DaemonRunning),
        Err(error) => return Err(GcError::Lock(error)),
    };
    let referenced = collect_referenced_blobs(paths)?;
    Ok(sweep_blobs(paths, &referenced, dry_run)?)
}
