//! Group-scope and audit wiring for one turn's tooling (spec 110.2 §3.3).
//!
//! The audit line is written at the runtime's single terminal-outcome site,
//! so every requested call is recorded exactly once: resolved calls through
//! [`TurnToolExecutor::audit_call`](rsia_runtime::TurnToolExecutor::audit_call)
//! and unresolved or skipped calls through `audit_unresolved`. The log is best
//! effort: a line that cannot be written is a dropped diagnostic, never a
//! reason to roll back a call that already ran.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::policy::{ApprovalRoute, GroupToolScope};
use rsia_core::tools::shell::capture::sha256_hex;
use rsia_extension::{Capability, ToolCall, ToolId};
use rsia_protocol::SessionId;

use crate::turn::tooling::{ToolingDeps, TurnTooling};
use crate::turn::tooling_hooks::{GroupAuditFacts, audit_line, audit_line_named};

/// How many hex characters of a path digest the audit line carries.
const PATH_HASH_CHARS: usize = 16;

/// How many characters of an unresolved tool name the audit line keeps.
const TOOL_NAME_CHARS: usize = 64;

impl TurnTooling {
    /// The frozen group scope this turn runs with, `None` for a client turn.
    #[must_use]
    pub fn group_scope(&self) -> Option<&GroupToolScope> {
        self.group_scope.as_ref()
    }

    /// The facts this turn's group tool calls are audited with.
    #[must_use]
    pub fn group_audit(&self) -> Option<&GroupAuditFacts> {
        self.group_audit.as_ref()
    }

    /// Logs one `channel.tool` line for a resolved call's terminal outcome.
    pub(crate) fn audit_group_call(&self, call: &ToolCall, result: &str) {
        let Some(facts) = self.group_audit.as_ref() else {
            return;
        };
        let Some(spec) = self
            .specs
            .iter()
            .find(|spec| spec.id == call.tool_id)
            .or_else(|| self.registered_specs.get(&call.tool_id))
        else {
            return;
        };
        let path_hash = path_argument_hash(&call.args);
        self.log
            .info(&audit_line(facts, &spec.id, path_hash.as_deref(), result));
    }

    /// Logs one `channel.tool` line for a requested call the runtime never
    /// resolved or executed.
    ///
    /// A name that still resolves is reported by its frozen id; an unknown
    /// name is sanitized, because it came from model output.
    pub(crate) fn audit_unresolved(&self, name: &str, result: &str) {
        let Some(facts) = self.group_audit.as_ref() else {
            return;
        };
        let tool = match self.resolve(name) {
            Ok(id) => id.as_str().to_owned(),
            Err(_) => sanitized_tool_name(name),
        };
        self.log.info(&audit_line_named(facts, &tool, None, result));
    }
}

/// The digest prefix of a call's `path` argument, if it names one.
///
/// The argument is normalized first so equivalent spellings hash alike. Only
/// the digest reaches the log; the path itself never does.
fn path_argument_hash(args: &serde_json::Value) -> Option<String> {
    let raw = args.get("path")?.as_str()?;
    let normalized = normalize_logged_path(raw);
    Some(
        sha256_hex(normalized.as_bytes())
            .chars()
            .take(PATH_HASH_CHARS)
            .collect(),
    )
}

/// `raw` with `.` components and repeated separators removed.
fn normalize_logged_path(raw: &str) -> String {
    let mut normalized = PathBuf::new();
    for component in Path::new(raw.trim()).components() {
        if matches!(component, Component::CurDir) {
            continue;
        }
        normalized.push(component.as_os_str());
    }
    if normalized.as_os_str().is_empty() {
        ".".to_string()
    } else {
        normalized.to_string_lossy().into_owned()
    }
}

/// A model-supplied tool name reduced to log-safe characters.
fn sanitized_tool_name(name: &str) -> String {
    let sanitized: String = name
        .trim()
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-' | ':') {
                character
            } else {
                '_'
            }
        })
        .take(TOOL_NAME_CHARS)
        .collect();
    if sanitized.is_empty() {
        "-".to_string()
    } else {
        sanitized
    }
}

/// The capabilities the frozen group scope grants, or the session preset's when
/// the turn is client-origin.
pub(super) fn capabilities(deps: &ToolingDeps<'_>) -> Vec<Capability> {
    deps.group_scope.map_or_else(
        || deps.capabilities.to_vec(),
        |scope| scope.capabilities.clone(),
    )
}

/// The ids the turn may expose, `None` when every visible id is allowed.
pub(super) fn allowed_tool_ids(deps: &ToolingDeps<'_>) -> Option<BTreeSet<ToolId>> {
    let ids = match deps.group_scope {
        Some(scope) => scope.allowed_tools.clone(),
        None => deps.allowed_tool_ids.clone(),
    };
    ids.map(|ids| ids.into_iter().collect())
}

/// The ids the frozen group scope removes from every visible set.
pub(super) fn excluded_tool_ids(deps: &ToolingDeps<'_>) -> BTreeSet<ToolId> {
    let mut excluded: BTreeSet<ToolId> = deps
        .group_scope
        .map(|scope| scope.excluded_tools.iter().cloned().collect())
        .unwrap_or_default();
    excluded.extend(deps.excluded_tool_ids.iter().cloned());
    excluded
}

/// The turn's working directory, pinned by the scope when its posture says so.
pub(super) fn cwd(scope: Option<&GroupToolScope>, fallback: &str) -> PathBuf {
    scope
        .and_then(|scope| scope.cwd.clone())
        .unwrap_or_else(|| PathBuf::from(fallback))
}

/// The roots the turn's tools may reach.
pub(super) fn roots(
    scope: Option<&GroupToolScope>,
    fallback: &[WorkspaceRoot],
) -> Vec<WorkspaceRoot> {
    scope.map_or_else(|| fallback.to_vec(), |scope| scope.roots.clone())
}

/// The approval route: a channel turn reaches its conversation, a client turn
/// reaches its approver when one is registered.
pub(super) fn approval_route(deps: &ToolingDeps<'_>, session: SessionId) -> ApprovalRoute {
    match deps.approval_key {
        Some(key) => ApprovalRoute::channel(key),
        None if deps.approvals.router().has_approver(session) => ApprovalRoute::Connection,
        None => ApprovalRoute::Unavailable,
    }
}
