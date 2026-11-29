//! The read-baseline gate and the post-write baseline record (spec 50 §4).
//!
//! A write may only replace a file whose current version this session has
//! already read completely, unredacted, and without loss. After a successful
//! write the same session owns a fresh, complete baseline for the new version.

use rsia_protocol::{SessionId, Timestamp, WorkspaceId};
use tracing::warn;

use super::hash::line_count;
use crate::tools::fs::error::FsError;
use crate::tools::fs::store::ReadRecordStore;
use crate::tools::fs::types::{ReadCoverage, ReadRecord};

/// The coverage object every successful write leaves behind.
const COVERAGE_VERSION: u32 = 1;

/// Checks that `session` holds a read record for `canonical_path` whose hash
/// matches `current_hash` and whose coverage can authorize an overwrite.
///
/// The order is fixed so a changed file reports [`FsError::StaleRead`] even
/// when the stale record was also incomplete:
///
/// 1. a store failure fails closed as [`FsError::FileNotRead`];
/// 2. a missing record is [`FsError::FileNotRead`];
/// 3. a hash mismatch is [`FsError::StaleRead`];
/// 4. incomplete, redacted, or lossy coverage is
///    [`FsError::ReadIncomplete`].
///
/// # Errors
///
/// Returns one of the failures above; otherwise `Ok(())`.
pub fn require_write_baseline(
    store: &dyn ReadRecordStore,
    session: SessionId,
    canonical_path: &str,
    current_hash: &str,
) -> Result<(), FsError> {
    let record = match store.get(session, canonical_path) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return Err(FsError::FileNotRead {
                path: canonical_path.to_owned(),
            });
        }
        Err(error) => {
            warn!(
                path = canonical_path,
                ?error,
                "failed to load the write baseline; failing closed"
            );
            return Err(FsError::FileNotRead {
                path: canonical_path.to_owned(),
            });
        }
    };

    if record.content_hash != current_hash {
        return Err(FsError::StaleRead {
            path: canonical_path.to_owned(),
            current_hash: Some(current_hash.to_owned()),
        });
    }

    let coverage = &record.coverage;
    if !coverage.complete || coverage.redacted || coverage.lossy {
        return Err(FsError::ReadIncomplete {
            path: canonical_path.to_owned(),
            ranges: coverage.ranges.clone(),
            total_lines: coverage.total_lines,
            redacted: coverage.redacted,
            lossy: coverage.lossy,
        });
    }

    Ok(())
}

/// Builds the record that makes `content_hash` the session's new baseline.
///
/// A successful write shows the session the whole file, so the record is
/// always complete, unredacted, and lossless. An empty file has no line
/// ranges; every other file is covered by `[(1, total_lines)]`.
#[must_use]
pub fn write_baseline_record(
    session: SessionId,
    workspace: WorkspaceId,
    canonical_path: &str,
    content_hash: &str,
    bytes: &[u8],
    read_at: Timestamp,
) -> ReadRecord {
    let total_lines = line_count(bytes);
    let ranges = if total_lines == 0 {
        Vec::new()
    } else {
        vec![(1, total_lines)]
    };
    ReadRecord {
        session_id: session,
        workspace_id: workspace,
        canonical_path: canonical_path.to_owned(),
        content_hash: content_hash.to_owned(),
        coverage: ReadCoverage {
            version: COVERAGE_VERSION,
            ranges,
            total_lines,
            file_bytes: bytes.len() as u64,
            complete: true,
            redacted: false,
            lossy: false,
        },
        read_at,
    }
}
