//! Execution of `fs.write`: validate, resolve, gate on the read baseline,
//! commit atomically, then rebuild the writer's read record (spec 50 §4).
//!
//! The order is fixed: the content ceiling and the mutually exclusive flags
//! come before any path work, `create_only` and `force_write` target checks
//! come before the lease, the lease comes before parent creation, and the
//! per-file lock covers the stamp, hash, baseline check, commit, and
//! bookkeeping.

use std::io::ErrorKind;

use rsia_extension::tool::output::{
    CaptureEdge, CaptureFacts, DigestScope, OutputLimits, Retention, SourceKind,
};
use rsia_extension::{CallCtx, ToolError, ToolResult};
use rsia_protocol::ToolCallId;

use super::error::FsError;
use super::platform::FileStamp;
use super::read::digest_current;
use super::store::FsToolConfig;
use super::types::{FsWriteArgs, MAX_WRITE_BYTES, WriteOperation, WriteOutcome};
use super::write::{
    CommitRequest, NoCommitHooks, commit, hash_bytes, require_write_baseline, update_after_write,
};
use crate::tools::output::{effective_max_bytes, process};

/// Body budget `fs.write` claims before the caller's budget tightens it.
pub const FS_WRITE_MAX_OUTPUT_BYTES: usize = 8 * 1024;

/// Runs one `fs.write` call.
///
/// # Errors
///
/// Returns [`ToolError::Cancelled`] when the cancel token fires before the
/// commit. Every other failure becomes an error [`ToolResult`] so its
/// structured code reaches the model. [`ToolError::InternalError`] is returned
/// only when output processing rejects the write's own facts.
pub fn execute_fs_write(
    config: &FsToolConfig,
    call_id: ToolCallId,
    args: &FsWriteArgs,
    ctx: &CallCtx<'_>,
) -> Result<ToolResult, ToolError> {
    let bytes = args.content.as_bytes();
    if bytes.len() > MAX_WRITE_BYTES {
        return Ok(FsError::invalid_params_with_details(
            "content",
            format!("must be at most {MAX_WRITE_BYTES} bytes"),
            serde_json::json!({ "max_bytes": MAX_WRITE_BYTES }),
        )
        .into_tool_result(call_id));
    }

    let create_only = args.create_only == Some(true);
    let force_write = args.force_write == Some(true);
    if create_only && force_write {
        return Ok(
            FsError::invalid_params("force_write", "must not be combined with create_only")
                .into_tool_result(call_id),
        );
    }

    let target = match config.roots.resolve_write(&config.cwd, &args.path) {
        Ok(target) => target,
        Err(error) => return Ok(error.into_tool_result(call_id)),
    };
    let canonical_path = target.canonical.to_string_lossy().into_owned();

    if create_only && target.exists {
        return Ok(FsError::AlreadyExists {
            path: canonical_path,
        }
        .into_tool_result(call_id));
    }
    if force_write && !target.exists {
        return Ok(
            FsError::invalid_params("force_write", "requires an existing target")
                .into_tool_result(call_id),
        );
    }

    let checkout_root = crate::git::checkout_key(&target.canonical);

    if let Some(failure) = acquire_write_lease(config, checkout_root.as_deref(), call_id) {
        return Ok(failure);
    }

    if let Err(error) = config.roots.ensure_parent_dirs(&target) {
        return Ok(error.into_tool_result(call_id));
    }

    let lock = config.write_locks.handle(&target.canonical);
    let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

    let stamp = if target.exists {
        match FileStamp::from_path(&target.canonical) {
            Ok(stamp) => Some(stamp),
            Err(error) => {
                return Ok(stamp_failure(&canonical_path, &error).into_tool_result(call_id));
            }
        }
    } else {
        None
    };

    let new_hash = hash_bytes(bytes);
    let mut current = None;
    if target.exists {
        match digest_current(&target.canonical) {
            Ok(hash) => {
                if !force_write
                    && let Err(error) = require_write_baseline(
                        config.store.as_ref(),
                        config.session_id,
                        &canonical_path,
                        &hash,
                    )
                {
                    return Ok(config.write_baseline_error(error).into_tool_result(call_id));
                }
                current = Some(hash);
            }
            // `force_write` skips the read gate, so an unreadable old file
            // only costs `old_hash`; the commit still proceeds.
            Err(_) if force_write => {}
            Err(error) => {
                return Ok(digest_failure(&canonical_path, error).into_tool_result(call_id));
            }
        }
    }

    if ctx.cancel.is_cancelled() {
        return Err(ToolError::Cancelled);
    }

    let committed = match commit(
        CommitRequest {
            target: &target,
            bytes,
            new_hash: &new_hash,
            current_hash: current.as_deref(),
            stamp,
        },
        &NoCommitHooks,
    ) {
        Ok(committed) => committed,
        Err(error) => return Ok(error.into_tool_result(call_id)),
    };

    let changed = committed.operation != WriteOperation::Unchanged;
    let baseline_updated = update_after_write(config, &canonical_path, bytes, &new_hash, changed);
    let written = WriteOutcome {
        path: canonical_path,
        operation: committed.operation,
        old_hash: current,
        new_hash,
        bytes_written: committed.bytes_written,
        changed,
        baseline_updated,
        durability_degraded: committed.durability_degraded,
    };

    render_outcome(config, call_id, &written, FS_WRITE_MAX_OUTPUT_BYTES, ctx)
}

/// Acquires the checkout-scoped write lease, returning the failure the model
/// sees when another session holds it or the store is unavailable, and `None`
/// when the caller may proceed. `fs.write` and `fs.edit` differ only in where
/// the call sits in their fixed ordering.
pub(super) fn acquire_write_lease(
    config: &FsToolConfig,
    checkout_root: Option<&str>,
    call_id: ToolCallId,
) -> Option<ToolResult> {
    let Err(error) = config.lease.acquire(
        config.workspace_id.clone(),
        checkout_root,
        config.session_id,
    ) else {
        return None;
    };
    Some(FsError::from_lease(error, checkout_root).into_tool_result(call_id))
}

/// Renders one write-family [`WriteOutcome`] through spec 46.
///
/// `body_limit` is the tool's own body budget before the caller's limit
/// tightens it. `fs.write` and `fs.edit` differ only in that value.
///
/// # Errors
///
/// Returns [`ToolError::InternalError`] when the outcome cannot be serialized
/// or output processing rejects the facts built here.
pub(super) fn render_outcome(
    config: &FsToolConfig,
    call_id: ToolCallId,
    written: &WriteOutcome,
    body_limit: usize,
    ctx: &CallCtx<'_>,
) -> Result<ToolResult, ToolError> {
    let body = serde_json::to_vec(written).map_err(|_| ToolError::InternalError)?;
    let capture = CaptureFacts {
        bytes_seen: body.len(),
        bytes_seen_exact: true,
        capture_truncated: false,
        edge: CaptureEdge::Whole,
        digest: hash_bytes(&body),
        digest_partial: false,
        digest_scope: DigestScope::CapturedStream,
        selection: None,
    };
    let max_bytes = effective_max_bytes(body_limit, ctx.limits.max_output_bytes);
    let limits = OutputLimits {
        max_bytes,
        max_capture_bytes: body.len().max(max_bytes),
        max_lines: None,
        retention: Retention::Head,
        lines: None,
    };
    let mut policy = config.redaction.clone();
    policy.source = SourceKind::Structured;
    let processed =
        process(&body, &capture, &limits, &policy).map_err(|_| ToolError::InternalError)?;
    Ok(ToolResult::new(call_id, processed.text, false).with_output_meta(processed.meta))
}

/// Maps a non-force pre-write digest failure to the failure the model sees.
///
/// Spec 50 §3.3 says a digest whose stamps differ across the one retry is
/// [`FsError::StaleRead`], not a read failure. A target that vanished between
/// resolution and the digest is also stale. Every other error is unchanged.
fn digest_failure(path: &str, error: FsError) -> FsError {
    match error {
        FsError::NotFound { .. } | FsError::ReadUnstable { .. } => FsError::StaleRead {
            path: path.to_owned(),
            current_hash: None,
        },
        error => error,
    }
}

/// Maps a failed pre-write stamp to the failure the model sees.
///
/// The target existed when it was resolved, so a missing path now means it
/// vanished: that is [`FsError::StaleRead`] with no current hash.
fn stamp_failure(path: &str, error: &std::io::Error) -> FsError {
    match error.kind() {
        ErrorKind::NotFound | ErrorKind::NotADirectory => FsError::StaleRead {
            path: path.to_owned(),
            current_hash: None,
        },
        ErrorKind::PermissionDenied => FsError::Forbidden {
            path: path.to_owned(),
        },
        _ => FsError::Io {
            path: path.to_owned(),
            detail: error.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::digest_failure;
    use crate::tools::fs::FsError;

    const PATH: &str = "/ws/a.txt";

    #[test]
    fn a_still_unstable_digest_is_reported_as_stale() {
        let mapped = digest_failure(PATH, FsError::ReadUnstable { path: PATH.into() });

        assert_eq!(
            mapped,
            FsError::StaleRead {
                path: PATH.into(),
                current_hash: None,
            }
        );
    }

    #[test]
    fn a_vanished_target_is_reported_as_stale() {
        let mapped = digest_failure(PATH, FsError::NotFound { path: PATH.into() });

        assert_eq!(
            mapped,
            FsError::StaleRead {
                path: PATH.into(),
                current_hash: None,
            }
        );
    }

    #[test]
    fn other_digest_failures_pass_through_unchanged() {
        let original = FsError::Forbidden {
            path: "a.txt".into(),
        };

        let mapped = digest_failure(PATH, original.clone());

        assert_eq!(mapped, original);
    }
}
