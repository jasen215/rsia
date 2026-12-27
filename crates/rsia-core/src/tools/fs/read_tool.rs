//! Execution of `fs.read`: one read, one processed body, one read record.
//!
//! The tool resolves the path against the frozen roots, reads the file once,
//! and stores what the model was shown so spec 50's write gate can tell which
//! bytes were visible. A store failure only logs a warning: it never changes
//! the content the model receives (spec 49 §3).

use rsia_extension::tool::output::{
    DEFAULT_MAX_LINES, LinePaging, OutputLimits, Retention, SourceKind,
};
use rsia_extension::{CallCtx, ToolError, ToolResult};
use rsia_protocol::ToolCallId;
use tracing::warn;

use super::coverage::merge_coverage;
use super::error::FsError;
use super::read::{ReadOutcome, ReadRequest, read_file_beneath, read_file_beneath_nofollow};
use super::secret::is_secret_file;
use super::store::FsToolConfig;
use super::types::{CoverageInput, DEFAULT_MAX_CAPTURE_BYTES, FsReadArgs, ReadRecord};
use crate::tools::output::{effective_max_bytes, process};

/// Body budget `fs.read` claims before the caller's budget tightens it.
pub const FS_READ_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Runs one `fs.read` call and records what the model saw.
///
/// # Errors
///
/// Returns [`ToolError::Cancelled`] when the cancel token fires. Every other
/// failure becomes an error [`ToolResult`] so its structured code reaches the
/// model. [`ToolError::InternalError`] is returned only when output processing
/// rejects the read's own facts.
pub fn execute_fs_read(
    config: &FsToolConfig,
    call_id: ToolCallId,
    args: &FsReadArgs,
    ctx: &CallCtx<'_>,
) -> Result<ToolResult, ToolError> {
    let capture = DEFAULT_MAX_CAPTURE_BYTES;
    let resolved = match config
        .roots
        .resolve_read(&config.cwd, &args.path, config.full_disk_read)
    {
        Ok(resolved) => resolved,
        Err(error) => return Ok(error.into_tool_result(call_id)),
    };
    let owning = config.roots.root_and_relative(&resolved.canonical);
    let external = owning.is_none();
    let canonical_path = resolved.canonical.to_string_lossy().into_owned();
    let start_line = args.start_line.unwrap_or(1);
    let page_end = start_line.saturating_add((DEFAULT_MAX_LINES - 1) as u32);
    let end_line = Some(args.end_line.unwrap_or(u32::MAX).min(page_end));
    let range_requested = args.start_line.is_some() || args.end_line.is_some();
    let in_secret_file = is_secret_file(&resolved.canonical);
    let request = ReadRequest {
        path: resolved.canonical,
        start_line: args.start_line,
        end_line,
        range_requested,
        max_capture_bytes: capture,
    };
    let outcome = match read_resolved(owning, &request, ctx.cancel) {
        Ok(outcome) => outcome,
        Err(FsError::Cancelled) => return Err(ToolError::Cancelled),
        Err(error) => return Ok(error.into_tool_result(call_id)),
    };

    if let Some(binary) = outcome.binary {
        let summary = format!(
            "Binary file: {}\nSize: {} bytes\nType: {}\nSHA-256: {}\n",
            args.path, outcome.file_bytes, binary.media_type, outcome.content_hash
        );
        persist_binary(config, &canonical_path, &outcome);
        if external {
            config.audit_external_read(canonical_path);
        }
        return Ok(ToolResult::new(call_id, summary, false));
    }

    let limits = OutputLimits {
        max_bytes: effective_max_bytes(FS_READ_MAX_OUTPUT_BYTES, ctx.limits.max_output_bytes),
        max_capture_bytes: DEFAULT_MAX_CAPTURE_BYTES,
        max_lines: Some(DEFAULT_MAX_LINES),
        retention: Retention::Head,
        lines: Some(LinePaging {
            total_lines: outcome.total_lines,
        }),
    };
    let mut policy = config.redaction.clone();
    policy.source = if in_secret_file {
        SourceKind::SecretFile
    } else {
        SourceKind::FileRead
    };
    let processed = process(&outcome.raw, &outcome.capture, &limits, &policy)
        .map_err(|_| ToolError::InternalError)?;

    persist_text(config, &canonical_path, &outcome, &processed.meta);
    if external {
        config.audit_external_read(canonical_path);
    }
    Ok(ToolResult::new(call_id, processed.text, false).with_output_meta(processed.meta))
}

/// Reads an already-resolved path through the root that owns it.
///
/// An external path (only reachable under the full-disk view) uses its
/// canonical parent directory as a temporary capability root. That root
/// narrows the race between `canonicalize` and `open` to the final component,
/// at the cost that one call may read anything in that parent directory (wider
/// than a single-file root). It is not added to `EffectiveRoots`, writes
/// nothing to disk, and enables `O_NOFOLLOW` only for this path.
fn read_resolved(
    owning: Option<(&std::path::Path, std::path::PathBuf)>,
    request: &ReadRequest,
    cancel: &rsia_extension::CancelToken,
) -> Result<ReadOutcome, FsError> {
    match owning {
        Some((root, relative)) => read_file_beneath(root, &relative, request, cancel),
        None => {
            let (Some(parent), Some(name)) = (request.path.parent(), request.path.file_name())
            else {
                return Err(FsError::invalid_params(
                    "path",
                    "must name a file below a directory",
                ));
            };
            read_file_beneath_nofollow(parent, std::path::Path::new(name), request, cancel)
        }
    }
}

/// Records a binary read: no ranges, never complete.
fn persist_binary(config: &FsToolConfig, canonical_path: &str, outcome: &ReadOutcome) {
    let input = CoverageInput {
        content_hash: &outcome.content_hash,
        total_lines: outcome.total_lines,
        file_bytes: outcome.file_bytes,
        contribution: None,
        contributes: false,
        qualifying: false,
        whole: outcome.selection.is_none(),
        redacted: false,
        lossy: false,
        binary: true,
    };
    let record = ReadRecord {
        session_id: config.session_id,
        workspace_id: config.workspace_id.clone(),
        canonical_path: canonical_path.to_owned(),
        content_hash: input.content_hash.to_owned(),
        coverage: merge_coverage(None, &input),
        read_at: config.clock.now(),
    };
    write_record(config, canonical_path, record);
}

/// Records a text read with only unredacted, lossless complete lines contributing.
fn persist_text(
    config: &FsToolConfig,
    canonical_path: &str,
    outcome: &ReadOutcome,
    meta: &rsia_extension::ToolOutputMeta,
) {
    let redacted = !meta.redactions.is_empty();
    let lossy = meta.lossy;
    let qualifying = !meta.truncated && !redacted && !lossy;
    let contributes = !redacted && !lossy;
    let contribution = if !contributes {
        None
    } else if !meta.truncated {
        match outcome.selection {
            None => (outcome.total_lines > 0).then_some((1, outcome.total_lines)),
            Some(selection) => Some((selection.start_line, selection.end_line)),
        }
    } else if meta.lines_kept > 0 {
        let start = outcome
            .selection
            .map_or(1, |selection| selection.start_line);
        Some((start, start.saturating_add(meta.lines_kept - 1)))
    } else {
        None
    };
    let input = CoverageInput {
        content_hash: &outcome.content_hash,
        total_lines: outcome.total_lines,
        file_bytes: outcome.file_bytes,
        contribution,
        contributes,
        qualifying,
        whole: outcome.selection.is_none(),
        redacted,
        lossy,
        binary: false,
    };
    persist(config, canonical_path, input);
}

/// Merges this read into the stored coverage and upserts the record.
///
/// A lookup, upsert, or cleanup failure is logged and swallowed: it never
/// changes the content the model already received. A failed upsert deletes the
/// row so an older, broader coverage cannot linger.
fn persist(config: &FsToolConfig, canonical_path: &str, input: CoverageInput<'_>) {
    let previous = match config.store.get(config.session_id, canonical_path) {
        Ok(previous) => previous,
        Err(error) => {
            warn!(
                path = canonical_path,
                ?error,
                "failed to load the previous read record"
            );
            None
        }
    };
    let record = ReadRecord {
        session_id: config.session_id,
        workspace_id: config.workspace_id.clone(),
        canonical_path: canonical_path.to_owned(),
        content_hash: input.content_hash.to_owned(),
        coverage: merge_coverage(previous.as_ref(), &input),
        read_at: config.clock.now(),
    };
    write_record(config, canonical_path, record);
}

/// Upserts one record and removes a stale row when the upsert fails.
fn write_record(config: &FsToolConfig, canonical_path: &str, record: ReadRecord) {
    if let Err(error) = config.store.upsert(&record) {
        warn!(
            path = canonical_path,
            ?error,
            "failed to store the read record"
        );
        // The previous row may still describe a broader, older coverage. A
        // failed upsert must not leave that permissive baseline in place.
        if let Err(delete_error) = config.store.delete(config.session_id, canonical_path) {
            warn!(
                path = canonical_path,
                ?delete_error,
                "failed to remove the stale read record"
            );
        }
    }
}
