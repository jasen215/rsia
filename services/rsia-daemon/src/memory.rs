//! The workspace memory file store (spec 128 §3.1, §4.3, spec 34.2).
//!
//! One `workspaces/<workspace_id>/MEMORY.md` per listed workspace. Reads parse
//! the snapshot; writes re-read under a per-workspace mutex, apply the pure
//! contract, and land through [`PlatformFs::write_atomic`], so a failed rename
//! leaves the old file whole and no temporary file behind. The file is the only
//! authority in v0.1: nothing is replayed from the event log.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_core::memory::{
    MAX_MEMORY_FILE_BYTES, MEMORY_FILE_NAME, MemoryRejected, MemoryWriteArgs, MemoryWriteOutput,
    apply_memory_write, memory_rejection_json, memory_write_output, parse_snapshot,
};
use rsia_core::tools::parse_args;
use rsia_extension::{CallCtx, MemorySnapshot, ToolCall, ToolError, ToolResult};
use rsia_protocol::WorkspaceId;
use rsia_storage::paths::PlatformFs;
use thiserror::Error;

use crate::keyed_lock::KeyedLock;
use crate::sync::lock;

/// Why a memory file could not be turned into a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MemoryLoadError {
    /// The file could not be read.
    #[error("memory file {path} is unreadable: {detail}")]
    Io {
        /// The file path.
        path: PathBuf,
        /// The operating-system message.
        detail: String,
    },
    /// The file is larger than [`MAX_MEMORY_FILE_BYTES`].
    #[error("memory file {path} is {bytes} bytes, over the {MAX_MEMORY_FILE_BYTES} byte limit")]
    TooLarge {
        /// The file path.
        path: PathBuf,
        /// The observed length.
        bytes: u64,
    },
    /// The file is not UTF-8.
    #[error("memory file {path} is not UTF-8")]
    NotUtf8 {
        /// The file path.
        path: PathBuf,
    },
}

/// Reads and writes one workspace's `MEMORY.md` under a per-workspace lock.
pub struct MemoryStore {
    workspaces_dir: PathBuf,
    locks: KeyedLock<WorkspaceId>,
}

impl MemoryStore {
    /// A store over `<root>/workspaces`.
    #[must_use]
    pub fn new(workspaces_dir: PathBuf) -> Self {
        Self {
            workspaces_dir,
            locks: KeyedLock::new(),
        }
    }

    /// The file one workspace's memory lives in.
    #[must_use]
    pub fn path(&self, workspace: WorkspaceId) -> PathBuf {
        self.workspaces_dir
            .join(workspace.to_string())
            .join(MEMORY_FILE_NAME)
    }

    /// Loads one workspace's snapshot.
    ///
    /// A missing file is an empty snapshot and never creates anything.
    ///
    /// # Errors
    ///
    /// Returns [`MemoryLoadError`] when the file exists but cannot be read, is
    /// larger than the ceiling, or is not UTF-8.
    pub fn load(&self, workspace: WorkspaceId) -> Result<Arc<MemorySnapshot>, MemoryLoadError> {
        let path = self.path(workspace);
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Arc::new(MemorySnapshot::default()));
            }
            Err(error) => {
                return Err(MemoryLoadError::Io {
                    path,
                    detail: error.to_string(),
                });
            }
        };
        if metadata.len() > MAX_MEMORY_FILE_BYTES as u64 {
            return Err(MemoryLoadError::TooLarge {
                path,
                bytes: metadata.len(),
            });
        }
        let bytes = fs::read(&path).map_err(|error| MemoryLoadError::Io {
            path: path.clone(),
            detail: error.to_string(),
        })?;
        let text = String::from_utf8(bytes).map_err(|_error| MemoryLoadError::NotUtf8 { path })?;
        Ok(Arc::new(parse_snapshot(&text)))
    }

    /// Applies one action to one workspace's memory file.
    ///
    /// The file is re-read under the per-workspace lock, so a manual edit or a
    /// concurrent write is never lost.
    ///
    /// # Errors
    ///
    /// Returns a [`MemoryRejected`] tool-level rejection when the action is
    /// invalid, the file cannot be read, or the atomic write fails.
    pub fn write(
        &self,
        workspace: WorkspaceId,
        args: &MemoryWriteArgs,
        limit: usize,
    ) -> Result<MemoryWriteOutput, MemoryRejected> {
        let slot = self.locks.slot(workspace.clone());
        let outcome = {
            let _guard = lock(&slot);
            self.write_locked(workspace.clone(), args, limit)
        };
        // Release our handle before pruning, so the idle check sees no holder.
        drop(slot);
        self.locks.prune(workspace);
        outcome
    }

    /// The body of [`Self::write`], already holding the per-workspace lock.
    fn write_locked(
        &self,
        workspace: WorkspaceId,
        args: &MemoryWriteArgs,
        limit: usize,
    ) -> Result<MemoryWriteOutput, MemoryRejected> {
        let path = self.path(workspace.clone());
        let snapshot = match self.load(workspace.clone()) {
            Ok(snapshot) => snapshot,
            Err(error) => return Err(MemoryRejected::io(error)),
        };
        let plan = apply_memory_write(&snapshot.entries, args, limit)?;
        if !plan.changed {
            return Ok(memory_write_output(plan, limit));
        }
        self.ensure_workspace_dir(&path)
            .map_err(MemoryRejected::io)?;
        let bytes = encode_entries(&plan.entries);
        PlatformFs::write_atomic(&path, &bytes).map_err(MemoryRejected::io)?;
        Ok(memory_write_output(plan, limit))
    }

    /// Creates `<workspaces>` and `<workspaces>/<workspace>` privately when
    /// missing.
    fn ensure_workspace_dir(&self, path: &Path) -> Result<(), String> {
        let parent = path
            .parent()
            .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
        if let Some(grandparent) = parent.parent() {
            PlatformFs::create_dir_private(grandparent)
                .map_err(|error| format!("cannot create the workspaces directory: {error}"))?;
        }
        PlatformFs::create_dir_private(parent)
            .map_err(|error| format!("cannot create the workspace directory: {error}"))
    }
}

/// The exact file body: one line feed per entry, nothing when the list is empty.
fn encode_entries(entries: &[String]) -> Vec<u8> {
    let mut bytes =
        Vec::with_capacity(entries.iter().map(String::len).sum::<usize>() + entries.len());
    for entry in entries {
        bytes.extend_from_slice(entry.as_bytes());
        bytes.push(b'\n');
    }
    bytes
}

/// The per-turn adapter from one `memory_write` call to the store.
pub struct MemoryTool {
    store: Arc<MemoryStore>,
    /// The workspace the frozen turn scope permits memory access to.
    ///
    /// The scope is decided once at turn start (spec 37.2); this layer only
    /// consumes the resulting permission. `None` means the turn has no memory
    /// at all, so every call is forbidden.
    workspace: Option<WorkspaceId>,
    write_limit: usize,
    log: Arc<crate::log::DaemonLog>,
}

impl MemoryTool {
    /// A tool bound to one workspace scope, and the turn's write limit.
    #[must_use]
    pub fn new(
        store: Arc<MemoryStore>,
        workspace: Option<WorkspaceId>,
        write_limit: usize,
        log: Arc<crate::log::DaemonLog>,
    ) -> Self {
        Self {
            store,
            workspace,
            write_limit,
            log,
        }
    }

    /// Runs one validated `memory_write` call.
    ///
    /// A rejection is a normal tool result with `is_error = true`; only argument
    /// decoding can fail the call itself.
    ///
    /// # Errors
    ///
    /// Returns `InvalidParams` when the arguments do not match the schema.
    pub fn execute(&self, call: ToolCall, ctx: &CallCtx<'_>) -> Result<ToolResult, ToolError> {
        let Some(workspace) = self.workspace.clone() else {
            return Ok(ToolResult::new(
                call.id,
                memory_rejection_json(&MemoryRejected::forbidden()),
                true,
            ));
        };
        if ctx.turn_id.is_none() {
            return Ok(ToolResult::new(
                call.id,
                memory_rejection_json(&MemoryRejected::forbidden()),
                true,
            ));
        }
        let args: MemoryWriteArgs = parse_args(call.args)?;
        match self.store.write(workspace.clone(), &args, self.write_limit) {
            Ok(output) => {
                self.log.line(&format!(
                    "memory.write workspace_id={} action={:?} changed={} entry_count={} tokens_used={}",
                    workspace,
                    args.action,
                    output.changed,
                    output.entry_count,
                    output.tokens_used
                ));
                let json =
                    serde_json::to_string(&output).map_err(|_error| ToolError::InternalError)?;
                Ok(ToolResult::new(call.id, json, false))
            }
            Err(rejected) => Ok(ToolResult::new(
                call.id,
                memory_rejection_json(&rejected),
                true,
            )),
        }
    }
}
