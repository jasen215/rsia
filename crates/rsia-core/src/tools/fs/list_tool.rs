//! Execution of `fs.list`: one traversal, one processed body, no read record.
//!
//! The tool resolves the directory against the frozen roots, lists it, and
//! hands the serialized text to spec 46 output processing. Listing never
//! writes `file_reads`, so it never creates a write baseline (spec 49 §3.7).

use rsia_extension::tool::output::{OutputLimits, Retention, SourceKind};
use rsia_extension::{CallCtx, ToolError, ToolResult};
use rsia_protocol::ToolCallId;

use super::error::FsError;
use super::list::{ListRequest, list_directory};
use super::store::FsToolConfig;
use super::types::{DEFAULT_LIST_DEPTH, DEFAULT_MAX_CAPTURE_BYTES, FsListArgs, MAX_LIST_DEPTH};
use crate::tools::output::{effective_max_bytes, process};

/// Body budget `fs.list` claims before the caller's budget tightens it.
pub const FS_LIST_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Runs one `fs.list` call and returns the processed listing.
///
/// # Errors
///
/// Returns [`ToolError::Cancelled`] when the cancel token fires. Every other
/// failure becomes an error [`ToolResult`] so its structured code reaches the
/// model. [`ToolError::InternalError`] is returned only when output processing
/// rejects the list's own facts.
pub fn execute_fs_list(
    config: &FsToolConfig,
    call_id: ToolCallId,
    args: &FsListArgs,
    ctx: &CallCtx<'_>,
) -> Result<ToolResult, ToolError> {
    let depth = match list_depth(args.depth) {
        Ok(depth) => depth,
        Err(error) => return Ok(error.into_tool_result(call_id)),
    };
    if ctx.cancel.is_cancelled() {
        return Err(ToolError::Cancelled);
    }
    let input = args.path.as_deref().unwrap_or(".");
    let resolved = match config
        .roots
        .resolve_read(&config.cwd, input, config.full_disk_read)
    {
        Ok(resolved) => resolved,
        Err(error) => return Ok(error.into_tool_result(call_id)),
    };
    let external = config.full_disk_read && !config.roots.contains(&resolved.canonical);
    let request = ListRequest {
        root: resolved.canonical,
        depth,
        include_hidden: args.include_hidden.unwrap_or(false),
        max_capture_bytes: DEFAULT_MAX_CAPTURE_BYTES,
    };
    let output = match list_directory(&request) {
        Ok(output) => output,
        Err(error) => return Ok(error.into_tool_result(call_id)),
    };

    let limits = OutputLimits {
        max_bytes: effective_max_bytes(FS_LIST_MAX_OUTPUT_BYTES, ctx.limits.max_output_bytes)
            .min(DEFAULT_MAX_CAPTURE_BYTES),
        max_capture_bytes: DEFAULT_MAX_CAPTURE_BYTES,
        max_lines: None,
        retention: Retention::Head,
        lines: None,
    };
    let mut policy = config.redaction.clone();
    policy.source = SourceKind::Structured;
    let processed = process(output.text.as_bytes(), &output.capture, &limits, &policy)
        .map_err(|_| ToolError::InternalError)?;
    if external {
        config.audit_external_read(request.root.to_string_lossy().into_owned());
    }
    Ok(ToolResult::new(call_id, processed.text, false).with_output_meta(processed.meta))
}

/// Validates and defaults `depth`.
fn list_depth(value: Option<u8>) -> Result<u8, FsError> {
    let depth = value.unwrap_or(DEFAULT_LIST_DEPTH);
    if !(1..=MAX_LIST_DEPTH).contains(&depth) {
        return Err(FsError::invalid_params(
            "depth",
            format!("must be between 1 and {MAX_LIST_DEPTH}"),
        ));
    }
    Ok(depth)
}
