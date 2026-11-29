//! The `fs.write` policy hook: the `force_write` approval and its summary
//! (spec 50 §4).
//!
//! A normal write needs no approval because the read-record gate already
//! proves the session saw the current file. `force_write` skips that gate, so
//! the hook asks the approver first and reports what would be replaced: the
//! size from a `stat` and the hash from the session's read record. The old
//! file is never opened or read here.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use rsia_extension::ToolCall;
use rsia_protocol::SessionId;

use crate::context::turn_context::TurnContext;
use crate::tools::fs::path::FsRoots;
use crate::tools::fs::store::{FsToolConfig, ReadRecordStore};
use crate::tools::fs::types::FsWriteArgs;
use crate::tools::policy::hook::{Access, PathCheck, ToolPolicyHook};
use crate::tools::policy::types::{ApprovalNeed, ApprovalReason};

use super::hash::{hash_bytes, line_count};

/// The approval code a force write reports.
const FORCE_WRITE_CODE: &str = "force_write";

/// The placeholder for an old-file fact the hook could not observe.
const MISSING: &str = "-";

/// The `fs.write` policy: `force_write` requires a non-rememberable approval.
pub struct FsWritePolicyHook {
    roots: FsRoots,
    cwd: PathBuf,
    session_id: SessionId,
    store: Arc<dyn ReadRecordStore>,
}

impl FsWritePolicyHook {
    /// Copies the frozen resolution and read-record facts out of `config`.
    ///
    /// The hook lives for the whole turn, so it holds its own clones instead of
    /// borrowing the per-call configuration.
    #[must_use]
    pub fn from_config(config: &FsToolConfig) -> Self {
        Self {
            roots: config.roots.clone(),
            cwd: config.cwd.clone(),
            session_id: config.session_id,
            store: Arc::clone(&config.store),
        }
    }

    /// The one-line summary of what a force write would replace.
    fn summary(&self, args: &FsWriteArgs) -> String {
        summary_for(
            &self.roots,
            &self.cwd,
            self.session_id,
            self.store.as_ref(),
            args,
        )
    }
}

impl ToolPolicyHook for FsWritePolicyHook {
    fn approval_need(&self, call: &ToolCall, _ctx: &TurnContext) -> ApprovalNeed {
        // A malformed call is the executor's `InvalidParams`; the hook never
        // fails, so it declares nothing and lets the tool reject it.
        let Ok(args) = serde_json::from_value::<FsWriteArgs>(call.args.clone()) else {
            return ApprovalNeed::NotRequired;
        };
        if args.force_write != Some(true) {
            return ApprovalNeed::NotRequired;
        }
        let reason = ApprovalReason::new(FORCE_WRITE_CODE, self.summary(&args))
            .expect("\"force_write\" is a valid approval code");
        ApprovalNeed::Required {
            reason,
            rememberable: false,
        }
    }

    fn path_checks(&self, call: &ToolCall, _ctx: &TurnContext) -> Vec<PathCheck> {
        match serde_json::from_value::<FsWriteArgs>(call.args.clone()) {
            Ok(args) => vec![PathCheck {
                path: args.path,
                access: Access::Write,
                escalated: false,
            }],
            Err(_) => Vec::new(),
        }
    }
}

/// The one-line summary of what `args` would replace, without the content.
///
/// The target is resolved and `stat`ed best effort. The old hash comes from
/// the session's read record for the canonical path, never from the file, so
/// the summary costs no extra read even for a large target.
#[must_use]
pub fn force_write_summary(config: &FsToolConfig, args: &FsWriteArgs) -> String {
    summary_for(
        &config.roots,
        &config.cwd,
        config.session_id,
        config.store.as_ref(),
        args,
    )
}

fn summary_for(
    roots: &FsRoots,
    cwd: &std::path::Path,
    session_id: SessionId,
    store: &dyn ReadRecordStore,
    args: &FsWriteArgs,
) -> String {
    let target = roots.resolve_write(cwd, &args.path).ok();
    let path = target
        .as_ref()
        .map_or_else(|| args.path.clone(), |target| rendered(&target.canonical));

    let old_size = target
        .as_ref()
        .and_then(|target| fs::metadata(&target.canonical).ok())
        .map_or_else(|| MISSING.to_owned(), |metadata| metadata.len().to_string());

    let old_hash = target.as_ref().map_or_else(
        || MISSING.to_owned(),
        |_| match store.get(session_id, &path) {
            Ok(Some(record)) => record.content_hash,
            Ok(None) => MISSING.to_owned(),
            Err(error) => {
                tracing::warn!(
                    path = %path,
                    ?error,
                    "failed to load the read record for the force_write summary"
                );
                MISSING.to_owned()
            }
        },
    );

    let content = args.content.as_bytes();
    format!(
        "force write {path}: old_size={old_size} old_hash={old_hash} new_size={} new_hash={} changed_lines={}",
        content.len(),
        hash_bytes(content),
        line_count(content),
    )
}

fn rendered(path: &std::path::Path) -> String {
    path.to_string_lossy().into_owned()
}
