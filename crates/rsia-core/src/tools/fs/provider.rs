//! The compiled-in `fs_read`, `fs_list`, `fs_write`, and `fs_edit` provider
//! (specs 49 and 50).
//!
//! All four specs are builtin and share the kernel's default 30 second and
//! 64 KiB budgets. `fs_read` and `fs_list` require [`Capability::FsRead`];
//! `fs_write` and `fs_edit` require [`Capability::FsWrite`]. The schemas use
//! only the spec 44 subset: numeric ranges the subset cannot express live in
//! the property descriptions.

use std::sync::OnceLock;

use rsia_extension::{
    CallCtx, Capability, SeamFuture, ToolCall, ToolError, ToolId, ToolProvider, ToolQuery,
    ToolResult, ToolSource, ToolSpec,
};

use crate::permissions::EffectiveRoots;
use crate::tools::parse_args;

use super::edit_tool::execute_fs_edit;
use super::list_tool::execute_fs_list;
use super::path::FsRoots;
use super::read_tool::execute_fs_read;
use super::store::FsToolConfig;
use super::types::{FsEditArgs, FsListArgs, FsReadArgs, FsWriteArgs, MAX_WRITE_BYTES};
use super::write_tool::execute_fs_write;

/// The outside-workspace note every `fs` tool description ends with (spec 301 §2.1).
const OUTSIDE_WORKSPACE_NOTE: &str = "Paths outside the workspace roots are allowed when the \
operator's rules permit them; if a call is refused, the refusal carries the next step.";
/// The `path` property description shared by the three single-file tools.
const FS_PATH_DESCRIPTION: &str = "Relative to the session cwd or absolute.";
/// The `fs.list` `path` property description.
const FS_LIST_PATH_DESCRIPTION: &str = "Relative to the session cwd or absolute; default \
\".\".";
/// The optional `reason` property description shared by all four `fs` tools.
const FS_REASON_DESCRIPTION: &str = "One sentence for the approver only: shown on the \
approval card, never used in any decision, at most 256 bytes, in the language of the current \
user request.";

/// Internal identifier of `fs.read`.
pub const FS_READ_ID: &str = "fs.read";
/// Wire name of `fs.read`.
pub const FS_READ_NAME: &str = "fs_read";
/// Internal identifier of `fs.list`.
pub const FS_LIST_ID: &str = "fs.list";
/// Wire name of `fs.list`.
pub const FS_LIST_NAME: &str = "fs_list";
/// Internal identifier of `fs.write`.
pub const FS_WRITE_ID: &str = "fs.write";
/// Wire name of `fs.write`.
pub const FS_WRITE_NAME: &str = "fs_write";
/// Internal identifier of `fs.edit`.
pub const FS_EDIT_ID: &str = "fs.edit";
/// Wire name of `fs.edit`.
pub const FS_EDIT_NAME: &str = "fs_edit";

/// Per-call wall-clock budget for every `fs` tool, in milliseconds.
const TOOL_TIMEOUT_MS: u64 = 30_000;
/// Per-call output ceiling for every `fs` tool, in bytes.
const TOOL_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Builds the `fs.read` spec.
#[must_use]
pub fn fs_read_spec() -> ToolSpec {
    fs_specs()[0].clone()
}

/// Builds the `fs.list` spec.
#[must_use]
pub fn fs_list_spec() -> ToolSpec {
    fs_specs()[1].clone()
}

/// Builds the `fs.write` spec.
#[must_use]
pub fn fs_write_spec() -> ToolSpec {
    fs_specs()[2].clone()
}

/// Builds the `fs.edit` spec.
#[must_use]
pub fn fs_edit_spec() -> ToolSpec {
    fs_specs()[3].clone()
}

/// Builds all `fs` tool specs in registration order: read, list, write, edit.
#[must_use]
pub fn fs_tool_specs() -> Vec<ToolSpec> {
    fs_specs().to_vec()
}

/// Applies the policy fields every `fs` spec shares.
fn configured(mut spec: ToolSpec, capability: Capability) -> ToolSpec {
    spec.capabilities = vec![capability];
    spec.timeout_ms = TOOL_TIMEOUT_MS;
    spec.max_output_bytes = TOOL_MAX_OUTPUT_BYTES;
    spec
}

fn fs_specs() -> &'static [ToolSpec; 4] {
    static SPECS: OnceLock<[ToolSpec; 4]> = OnceLock::new();
    SPECS.get_or_init(|| {
        [
            configured(
                ToolSpec::new(
                    ToolId::new(FS_READ_ID).expect("static fs.read id"),
                    FS_READ_NAME,
                    format!(
                        "Read a file and report its contents, binary or text. Returns at most \
                         2000 lines or about 64 KiB of body, whichever is hit first. Normal pages \
                         end on line boundaries. Use start_line and end_line to read a range; \
                         a longer range is clamped to one page. When a page is truncated by the \
                         limits, the response gives the next start_line when one is known. If \
                         one line alone exceeds the byte budget, the response shows its prefix \
                         and names the next line; use shell_exec to read the rest of that line. \
                         {OUTSIDE_WORKSPACE_NOTE}"
                    ),
                    serde_json::json!({
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": FS_PATH_DESCRIPTION
                            },
                            "start_line": {
                                "type": "integer",
                                "description": "1-based first line, inclusive."
                            },
                            "end_line": {
                                "type": "integer",
                                "description": "1-based last line, inclusive."
                            },
                            "reason": {
                                "type": "string",
                                "description": FS_REASON_DESCRIPTION
                            }
                        },
                        "required": ["path"],
                        "additionalProperties": false
                    }),
                    ToolSource::Builtin,
                ),
                Capability::FsRead,
            ),
            configured(
                ToolSpec::new(
                    ToolId::new(FS_LIST_ID).expect("static fs.list id"),
                    FS_LIST_NAME,
                    format!(
                        "List a directory tree. Use depth to bound the traversal and include_hidden \
                         to show dot names. {OUTSIDE_WORKSPACE_NOTE}"
                    ),
                    serde_json::json!({
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": FS_LIST_PATH_DESCRIPTION
                            },
                            "depth": {
                                "type": "integer",
                                "description": "Traversal depth, 1 to 4; default 1."
                            },
                            "include_hidden": {
                                "type": "boolean",
                                "description": "Include dot names; default false."
                            },
                            "reason": {
                                "type": "string",
                                "description": FS_REASON_DESCRIPTION
                            }
                        },
                        "additionalProperties": false
                    }),
                    ToolSource::Builtin,
                ),
                Capability::FsRead,
            ),
            configured(
                ToolSpec::new(
                    ToolId::new(FS_WRITE_ID).expect("static fs.write id"),
                    FS_WRITE_NAME,
                    format!(
                        "Write a complete file, creating it or replacing its contents. Read the \
                         file first unless create_only or force_write applies. {OUTSIDE_WORKSPACE_NOTE}"
                    ),
                    serde_json::json!({
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": FS_PATH_DESCRIPTION
                            },
                            "content": {
                                "type": "string",
                                "description": format!(
                                    "The complete new UTF-8 content, at most {MAX_WRITE_BYTES} bytes."
                                )
                            },
                            "create_only": {
                                "type": "boolean",
                                "description": "Refuse to overwrite an existing target; default false."
                            },
                            "force_write": {
                                "type": "boolean",
                                "description": "Skip the read-record gate for an existing target; default false."
                            },
                            "reason": {
                                "type": "string",
                                "description": FS_REASON_DESCRIPTION
                            }
                        },
                        "required": ["path", "content"],
                        "additionalProperties": false
                    }),
                    ToolSource::Builtin,
                ),
                Capability::FsWrite,
            ),
            configured(
                ToolSpec::new(
                    ToolId::new(FS_EDIT_ID).expect("static fs.edit id"),
                    FS_EDIT_NAME,
                    format!(
                        "Replace an exact text block in a file. Read the file first; the old \
                         text must match exactly once unless replace_all is true. \
                         {OUTSIDE_WORKSPACE_NOTE}"
                    ),
                    serde_json::json!({
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": FS_PATH_DESCRIPTION
                            },
                            "old": {
                                "type": "string",
                                "description": "The exact text to replace; must not be empty."
                            },
                            "new": {
                                "type": "string",
                                "description": format!(
                                    "The replacement text, at most {MAX_WRITE_BYTES} bytes."
                                )
                            },
                            "replace_all": {
                                "type": "boolean",
                                "description": "Replace every non-overlapping match; default false."
                            },
                            "reason": {
                                "type": "string",
                                "description": FS_REASON_DESCRIPTION
                            }
                        },
                        "required": ["path", "old", "new"],
                        "additionalProperties": false
                    }),
                    ToolSource::Builtin,
                ),
                Capability::FsWrite,
            ),
        ]
    })
}

/// Owns the `fs` tool configuration for one turn.
///
/// The daemon builds one [`FsToolConfig`] per turn; the provider borrows it
/// for every invocation. The kernel owns registration, filtering, ordering,
/// and timeout enforcement.
pub struct FsToolProvider {
    config: FsToolConfig,
}

impl FsToolProvider {
    /// Wraps a per-turn [`FsToolConfig`].
    #[must_use]
    pub fn new(config: FsToolConfig) -> Self {
        Self { config }
    }

    /// Runs one call with the roots the gate computed for this invocation.
    ///
    /// A call with no external or one-shot root uses the turn's frozen config
    /// unchanged; otherwise the config is cloned and its root set replaced.
    pub fn invoke_with_roots<'a>(
        &'a self,
        call: ToolCall,
        ctx: &'a CallCtx<'_>,
        roots: &EffectiveRoots,
    ) -> SeamFuture<'a, Result<ToolResult, ToolError>> {
        let mounts = roots.mounts();
        let config = (!mounts.is_empty()).then(|| {
            let mut config = self.config.clone();
            config.roots = FsRoots::new_with_external(roots.workspace.clone(), &mounts);
            config
        });
        let limits = *ctx.limits;
        let cancel = ctx.cancel.clone();
        let turn_id = ctx.turn_id;
        let tool_call_id = ctx.tool_call_id;
        Box::pin(async move {
            let ctx = CallCtx::new(turn_id, tool_call_id, &limits, &cancel);
            match &config {
                Some(config) => dispatch(config, call, &ctx),
                None => dispatch(&self.config, call, &ctx),
            }
        })
    }
}

fn dispatch(
    config: &FsToolConfig,
    call: ToolCall,
    ctx: &CallCtx<'_>,
) -> Result<ToolResult, ToolError> {
    let id = call.id;
    let tool_id = call.tool_id;
    let args = call.args;
    match tool_id.as_str() {
        FS_READ_ID => {
            reject_removed_read_params(&args)?;
            let parsed: FsReadArgs = parse_args(args)?;
            execute_fs_read(config, id, &parsed, ctx)
        }
        FS_LIST_ID => {
            let parsed: FsListArgs = parse_args(args)?;
            execute_fs_list(config, id, &parsed, ctx)
        }
        FS_WRITE_ID => {
            let parsed: FsWriteArgs = parse_args(args)?;
            execute_fs_write(config, id, &parsed, ctx)
        }
        FS_EDIT_ID => {
            let parsed: FsEditArgs = parse_args(args)?;
            execute_fs_edit(config, id, &parsed, ctx)
        }
        _ => Err(ToolError::ToolNotFound),
    }
}

/// Rejects the retired `max_capture_bytes` argument before deserialization so
/// the model gets the migration hint instead of a generic unknown-field error.
fn reject_removed_read_params(args: &serde_json::Value) -> Result<(), ToolError> {
    if args
        .as_object()
        .is_some_and(|object| object.contains_key("max_capture_bytes"))
    {
        return Err(ToolError::InvalidParams {
            field: "args".into(),
            message: "max_capture_bytes is no longer a model-facing parameter; use start_line and end_line".into(),
        });
    }
    Ok(())
}

impl ToolProvider for FsToolProvider {
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        fs_tool_specs()
    }

    fn invoke(
        &self,
        call: ToolCall,
        ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        // Dispatch runs on the first poll, not during `invoke`, so building
        // the future does no filesystem work. The blocking scan observes
        // cancellation through `ctx.cancel` between chunks; the token cannot
        // preempt a syscall that is already blocked in the kernel. `Limits` and
        // `CancelToken` are copied so the future need not borrow `ctx`, whose
        // lifetime the trait signature does not tie to `&self`.
        let limits = *ctx.limits;
        let cancel = ctx.cancel.clone();
        let turn_id = ctx.turn_id;
        let tool_call_id = ctx.tool_call_id;
        Box::pin(async move {
            let ctx = CallCtx::new(turn_id, tool_call_id, &limits, &cancel);
            dispatch(&self.config, call, &ctx)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use rsia_protocol::RootMode;

    use crate::domain::WorkspaceRoot;
    use crate::permissions::{EffectiveRoots, OneShotRoot};
    use crate::tools::fs::FsRoots;

    #[test]
    fn fs_provider_one_shot_ro_roots_allow_read_without_writable_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = fs::canonicalize(dir.path()).expect("canonical base");
        let ws = base.join("workspace");
        let skill = base.join("data/skills/demo");
        fs::create_dir_all(&ws).expect("workspace");
        fs::create_dir_all(skill.join("scripts")).expect("skill dir");
        let script = skill.join("scripts/run.sh");
        fs::write(&script, b"#!/bin/sh\necho ok\n").expect("script");

        let effective = EffectiveRoots {
            workspace: vec![WorkspaceRoot {
                path: ws.clone(),
                mode: RootMode::Rw,
                primary: true,
            }],
            external: Vec::new(),
            one_shot: Vec::new(),
        }
        .with_one_shot(&[OneShotRoot {
            path: skill.clone(),
            mode: RootMode::Ro,
        }]);

        let roots = FsRoots::new_with_external(effective.workspace.clone(), &effective.mounts());
        let resolved = roots
            .resolve(&ws, &script.to_string_lossy())
            .expect("RO one-shot skill root is readable");
        assert_eq!(resolved.canonical, fs::canonicalize(&script).unwrap());
        assert!(
            roots.resolve_write(&ws, &skill.to_string_lossy()).is_err(),
            "RO one-shot skill root must not become writable"
        );
    }
}
