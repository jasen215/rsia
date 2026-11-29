//! Execution of `fs.edit`: validate, resolve, read once, gate on the read
//! baseline, replace exactly, commit atomically, then rebuild the editor's read
//! record (spec 50 §3.2, §3.4, §4).
//!
//! The order is fixed: the `new` ceiling and the `old` checks come before any
//! path work, a missing target is `NotFound_` before the lease, and the
//! per-file lock covers the one whole-file read, the baseline check, matching,
//! the commit, and the bookkeeping. The hash and the matched bytes come from
//! that same read, so a second read can never authorize a stale match.
//!
//! The edit path never asks for approval and has no `force_write`.

use rsia_extension::{CallCtx, ToolError, ToolResult};
use rsia_protocol::ToolCallId;

use super::error::FsError;
use super::store::FsToolConfig;
use super::types::{
    FsEditArgs, MAX_EDIT_FILE_BYTES, MAX_WRITE_BYTES, WriteOperation, WriteOutcome,
};
use super::write::{
    CommitRequest, NoCommitHooks, apply_edit, commit, read_whole_file_hashed,
    require_write_baseline, update_after_write,
};
use super::write_tool::{acquire_write_lease, render_outcome};

/// Body budget `fs.edit` claims before the caller's budget tightens it.
pub const FS_EDIT_MAX_OUTPUT_BYTES: usize = 8 * 1024;

/// Runs one `fs.edit` call.
///
/// # Errors
///
/// Returns [`ToolError::Cancelled`] when the cancel token fires before the
/// commit. Every other failure becomes an error [`ToolResult`] so its
/// structured code reaches the model. [`ToolError::InternalError`] is returned
/// only when output processing rejects the edit's own facts.
pub fn execute_fs_edit(
    config: &FsToolConfig,
    call_id: ToolCallId,
    args: &FsEditArgs,
    ctx: &CallCtx<'_>,
) -> Result<ToolResult, ToolError> {
    if args.new.len() > MAX_WRITE_BYTES {
        return Ok(FsError::invalid_params_with_details(
            "new",
            format!("must be at most {MAX_WRITE_BYTES} bytes"),
            serde_json::json!({ "max_bytes": MAX_WRITE_BYTES }),
        )
        .into_tool_result(call_id));
    }
    if args.old.is_empty() {
        return Ok(FsError::invalid_params("old", "must not be empty").into_tool_result(call_id));
    }
    if args.old == args.new {
        return Ok(FsError::invalid_params("old", "must differ from new").into_tool_result(call_id));
    }

    let target = match config.roots.resolve_write(&config.cwd, &args.path) {
        Ok(target) => target,
        Err(error) => return Ok(error.into_tool_result(call_id)),
    };

    if !target.exists {
        return Ok(FsError::NotFound {
            path: args.path.clone(),
        }
        .into_tool_result(call_id));
    }

    let canonical_path = target.canonical.to_string_lossy().into_owned();

    let checkout_root = crate::git::checkout_key(&target.canonical);

    if let Some(failure) = acquire_write_lease(config, checkout_root.as_deref(), call_id) {
        return Ok(failure);
    }

    let lock = config.write_locks.handle(&target.canonical);
    let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

    if ctx.cancel.is_cancelled() {
        return Err(ToolError::Cancelled);
    }

    let whole = match read_whole_file_hashed(&target.canonical, MAX_EDIT_FILE_BYTES as u64) {
        Ok(whole) => whole,
        // The target existed at resolution, so a whole-file read that now
        // finds nothing means it vanished inside the critical section. That is
        // the same race `fs.write` reports as `StaleRead`, not a missing
        // argument path.
        Err(FsError::NotFound { .. }) => {
            return Ok(FsError::StaleRead {
                path: canonical_path,
                current_hash: None,
            }
            .into_tool_result(call_id));
        }
        Err(error) => return Ok(error.into_tool_result(call_id)),
    };

    if let Err(error) = require_write_baseline(
        config.store.as_ref(),
        config.session_id,
        &canonical_path,
        &whole.hash,
    ) {
        return Ok(config.write_baseline_error(error).into_tool_result(call_id));
    }

    let edited = match apply_edit(
        &whole.bytes,
        &args.old,
        &args.new,
        args.replace_all.unwrap_or(false),
    ) {
        Ok(edited) => edited,
        Err(error) => return Ok(error.into_tool_result(call_id)),
    };

    if ctx.cancel.is_cancelled() {
        return Err(ToolError::Cancelled);
    }

    let committed = match commit(
        CommitRequest {
            target: &target,
            bytes: &edited.bytes,
            new_hash: &edited.new_hash,
            current_hash: Some(&whole.hash),
            stamp: Some(whole.stamp),
        },
        &NoCommitHooks,
    ) {
        Ok(committed) => committed,
        Err(error) => return Ok(error.into_tool_result(call_id)),
    };

    let changed = committed.operation != WriteOperation::Unchanged;
    let baseline_updated = update_after_write(
        config,
        &canonical_path,
        &edited.bytes,
        &edited.new_hash,
        changed,
    );
    let written = WriteOutcome {
        path: canonical_path,
        operation: committed.operation,
        old_hash: Some(whole.hash),
        new_hash: edited.new_hash,
        bytes_written: committed.bytes_written,
        changed,
        baseline_updated,
        durability_degraded: committed.durability_degraded,
    };

    render_outcome(config, call_id, &written, FS_EDIT_MAX_OUTPUT_BYTES, ctx)
}
