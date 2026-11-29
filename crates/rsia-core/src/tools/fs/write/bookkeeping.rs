//! Post-write bookkeeping: the writer's fresh baseline and cross-session
//! invalidation (spec 50 §4.1).
//!
//! A successful write is the authoritative result. Rebuilding the writer's
//! read record, deleting other sessions' records, and appending `file.changed`
//! all happen after the commit, and any failure only warns: it downgrades
//! `baseline_updated` instead of turning the write into an error.

use tracing::warn;

use super::baseline::write_baseline_record;
use super::lease::FileChangeSink;
use crate::tools::fs::store::FsToolConfig;

/// Rebuilds the writer's baseline and invalidates every other session.
///
/// The record always describes the bytes just committed: complete, unredacted,
/// and lossless, so the writer may edit the file again without rereading.
/// `changed = false` updates only the writer's record; other sessions keep
/// their records and no `file.changed` event is sent.
///
/// Returns `false` when the record could not be upserted, another session's
/// record could not be deleted, or a `file_changed` notification failed. The
/// caller keeps the write's success in that case; only the baseline flag is
/// downgraded, which makes the next write fail closed.
pub fn update_after_write(
    config: &FsToolConfig,
    canonical_path: &str,
    bytes: &[u8],
    content_hash: &str,
    changed: bool,
) -> bool {
    let record = write_baseline_record(
        config.session_id,
        config.workspace_id.clone(),
        canonical_path,
        content_hash,
        bytes,
        config.clock.now(),
    );
    if let Err(error) = config.store.upsert(&record) {
        warn!(
            path = canonical_path,
            ?error,
            "failed to rebuild the write baseline"
        );
        return false;
    }
    if !changed {
        return true;
    }

    let invalidated = match config.store.delete_others(
        config.workspace_id.clone(),
        canonical_path,
        config.session_id,
    ) {
        Ok(invalidated) => invalidated,
        Err(error) => {
            warn!(
                path = canonical_path,
                ?error,
                "failed to invalidate other sessions' read records"
            );
            return false;
        }
    };

    let mut notified_all = true;
    for session in invalidated {
        if !notify(config.notifier.as_ref(), session, canonical_path) {
            notified_all = false;
        }
    }
    notified_all
}

/// Sends one `file.changed` notification, warning on failure.
fn notify(sink: &dyn FileChangeSink, session: rsia_protocol::SessionId, path: &str) -> bool {
    if let Err(error) = sink.file_changed(session, path) {
        warn!(
            path,
            session = %session,
            ?error,
            "failed to append the file.changed event"
        );
        return false;
    }
    true
}
