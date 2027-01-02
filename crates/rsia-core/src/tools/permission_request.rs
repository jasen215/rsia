//! The `permission.request` builtin tool (spec 305).
//!
//! The tool itself grants nothing: it asks the approver to cover a bounded
//! batch of existing paths. Everything that decides whether a path may be
//! requested lives in the daemon hook (`policy_error`, `path_checks`,
//! `approval_context`), which reuses the rule-creation validation
//! (`PermissionService::add_dir_root`) and the gate's path guard. This module
//! only carries the frozen wire shape, the schema, the stored-form suggestion
//! helpers, and the pure output rendering.

use std::path::Path;

use rsia_extension::{Capability, ToolId, ToolSource, ToolSpec};
use rsia_protocol::ApprovalGrantScope;
use serde::{Deserialize, Serialize};

use crate::permissions::{PathAccess, PermissionMatcher, PermissionScope, render_matcher};
use crate::tools::policy::ApprovalSuggestion;

/// Internal identifier of `permission.request`.
pub const PERMISSION_REQUEST_ID: &str = "permission.request";
/// Wire name of `permission.request`.
pub const PERMISSION_REQUEST_NAME: &str = "permission_request";
/// Most entries one request may carry (spec 305 §3.1).
///
/// The schema subset has no `maxItems`, so the bound is enforced by the hook
/// before any approval card is built.
pub const MAX_PERMISSION_REQUEST_ENTRIES: usize = 8;

/// The model-visible description (spec 305 §3.1).
const DESCRIPTION: &str = "Ask the user once to authorize a batch of existing paths outside \
the workspace. Each entry names a path and whether it is for reading or writing; the user \
decides on one card: allow this answer only, allow every listed path for this session, or \
deny. The tool never grants access by itself: an entry the current rules already allow \
returns already_granted without a prompt. Use it before a task that needs several paths \
outside the workspace instead of triggering one prompt per path. Between 1 and 8 entries; a \
path must exist, and every path must be a file or directory you can already name. Requesting \
a directory covers everything under it; to write a new file, request its parent directory. \
This tool only asks about filesystem paths, not commands or network access.";

/// The optional `reason` property description (spec 305 §3.1, 301.1).
const REASON_DESCRIPTION: &str = "One sentence for the approver only: shown on the approval \
card, never used in any decision, at most 256 bytes, in the language of the current user \
request.";

/// The `path` property description.
const PATH_DESCRIPTION: &str = "Relative to the session cwd or absolute; must exist.";

/// Which access a requested entry asks for (spec 305 §3.1).
///
/// Two variants only: `"both"` is not a value and fails at parse time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionRequestAccess {
    /// Read access to the path.
    Read,
    /// Write access to the path.
    Write,
}

impl PermissionRequestAccess {
    /// Whether this entry asks for write access.
    #[must_use]
    pub const fn is_write(self) -> bool {
        matches!(self, Self::Write)
    }

    /// The rule-layer access this entry maps to.
    #[must_use]
    pub const fn path_access(self) -> PathAccess {
        match self {
            Self::Read => PathAccess::Read,
            Self::Write => PathAccess::Write,
        }
    }
}

/// One requested path and its access (spec 305 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionRequestEntry {
    /// The existing path, relative to the session cwd or absolute.
    pub path: String,
    /// The access the caller asks for.
    pub access: PermissionRequestAccess,
}

/// The `permission.request` arguments (spec 305 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionRequestArgs {
    /// One optional sentence shown to the approver only.
    #[serde(default)]
    pub reason: Option<String>,
    /// Between 1 and [`MAX_PERMISSION_REQUEST_ENTRIES`] entries.
    pub entries: Vec<PermissionRequestEntry>,
}

/// One approved entry in the tool result (spec 305 §2.1 item 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PermissionRequestRoot {
    /// The entry path resolved against the session cwd.
    pub path: String,
    /// The access the entry asked for.
    pub access: PermissionRequestAccess,
    /// The stored-form root the approval covers (`add_dir_root`).
    pub mount_root: String,
}

/// The `permission.request` tool result (spec 305 §2.1 item 5).
///
/// `roots` only reports what this answer covered; it is not a grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PermissionRequestOutput {
    /// `already_granted`, `granted`, or `acknowledged`.
    pub status: &'static str,
    /// `session` when a session grant was recorded; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<&'static str>,
    /// Every entry's resolved path and stored-form mount root.
    pub roots: Vec<PermissionRequestRoot>,
}

/// Renders the tool result from the approval scope the gate attached.
///
/// `None` means the rule layer already covered every entry, so nothing was
/// asked. `Some(Once)` acknowledges this answer without granting anything, so
/// it carries no `scope`. `Project` and `User` are unreachable for this tool
/// (`rememberable=false` rejects them) and map to `acknowledged`; the inbound
/// `Unknown` fallback does the same, since it grants nothing.
#[must_use]
pub fn render_output(
    approval: Option<ApprovalGrantScope>,
    roots: Vec<PermissionRequestRoot>,
) -> PermissionRequestOutput {
    let (status, scope) = match approval {
        None => ("already_granted", None),
        Some(ApprovalGrantScope::Session) => ("granted", Some("session")),
        Some(
            ApprovalGrantScope::Once
            | ApprovalGrantScope::Project
            | ApprovalGrantScope::User
            | ApprovalGrantScope::Unknown,
        ) => ("acknowledged", None),
    };
    PermissionRequestOutput {
        status,
        scope,
        roots,
    }
}

/// Builds the stored-form approval suggestion for one mount root.
///
/// The summary is `render_matcher` (`read <path>` / `write <path>`), not
/// `suggestion_summary` (`always allow … (this project)`); the matcher is
/// already the stored form, so the gate's `stored_suggestion` keeps it as is.
#[must_use]
pub fn entry_suggestion(mount_root: &Path, access: PermissionRequestAccess) -> ApprovalSuggestion {
    let matcher = PermissionMatcher::Path {
        path: mount_root.to_path_buf(),
        access: access.path_access(),
    };
    ApprovalSuggestion {
        scope: PermissionScope::Project,
        summary: render_matcher(&matcher),
        matcher,
    }
}

/// The `ApprovalReason.summary` carrying every entry for the approver.
///
/// One line, `"<n> path(s): <list>"`, with the entry summaries joined by
/// `; ` so a channel card that renders only `action`/`target`/`summary`
/// still shows every path (spec 305 §3.2.8).
#[must_use]
pub fn request_summary(suggestions: &[ApprovalSuggestion]) -> String {
    let joined = suggestions
        .iter()
        .map(|suggestion| suggestion.summary.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    format!("{} path(s): {joined}", suggestions.len())
}

/// Builds the `permission.request` tool spec (spec 305 §3.1).
///
/// The capability is `FsRead`: the tool has no filesystem effect of its own,
/// and a `write` entry is refused before any prompt when the session runs in
/// `SandboxMode::ReadOnly`.
#[must_use]
pub fn permission_request_spec() -> ToolSpec {
    let schema = serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["entries"],
        "properties": {
            "reason": {
                "type": "string",
                "description": REASON_DESCRIPTION
            },
            "entries": {
                "type": "array",
                "description": format!(
                    "1 to {MAX_PERMISSION_REQUEST_ENTRIES} paths, each with read or write access."
                ),
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["path", "access"],
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": PATH_DESCRIPTION
                        },
                        "access": {
                            "type": "string",
                            "enum": ["read", "write"]
                        }
                    }
                }
            }
        }
    });
    let mut spec = ToolSpec::new(
        ToolId::new(PERMISSION_REQUEST_ID).expect("the permission.request id is non-empty"),
        PERMISSION_REQUEST_NAME,
        DESCRIPTION,
        schema,
        ToolSource::Builtin,
    );
    spec.capabilities = vec![Capability::FsRead];
    spec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_schema_uses_only_the_allowed_subset_and_parses() {
        let spec = permission_request_spec();
        crate::tools::validate_tool_schema(&spec).expect("the permission.request schema is valid");
        assert_eq!(spec.id.as_str(), PERMISSION_REQUEST_ID);
        assert_eq!(spec.name, PERMISSION_REQUEST_NAME);
        assert_eq!(spec.capabilities, vec![Capability::FsRead]);
        assert_eq!(spec.source, ToolSource::Builtin);
    }

    #[test]
    fn both_is_rejected_at_parse_time() {
        let value = serde_json::json!({"entries": [{"path": "/a", "access": "both"}]});
        assert!(serde_json::from_value::<PermissionRequestArgs>(value).is_err());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let top = serde_json::json!({"entries": [], "scope": "session"});
        assert!(serde_json::from_value::<PermissionRequestArgs>(top).is_err());
        let entry = serde_json::json!({"entries": [{"path": "/a", "access": "read", "x": 1}]});
        assert!(serde_json::from_value::<PermissionRequestArgs>(entry).is_err());
    }

    #[test]
    fn an_empty_entries_list_parses_for_the_hook_count_check() {
        let value = serde_json::json!({"entries": []});
        let args: PermissionRequestArgs = serde_json::from_value(value).expect("parses");
        assert!(args.entries.is_empty());
        assert_eq!(args.reason, None);
    }

    #[test]
    fn output_status_follows_the_approval_scope() {
        let roots = vec![PermissionRequestRoot {
            path: "/ext/a".to_owned(),
            access: PermissionRequestAccess::Read,
            mount_root: "/ext/a".to_owned(),
        }];
        let json = |approval| serde_json::to_value(render_output(approval, roots.clone())).unwrap();
        assert_eq!(json(None)["status"], "already_granted");
        assert!(json(None).get("scope").is_none());
        assert_eq!(json(Some(ApprovalGrantScope::Session))["scope"], "session");
        assert_eq!(json(Some(ApprovalGrantScope::Session))["status"], "granted");
        assert_eq!(
            json(Some(ApprovalGrantScope::Once))["status"],
            "acknowledged"
        );
        assert!(json(Some(ApprovalGrantScope::Once)).get("scope").is_none());
        assert_eq!(
            json(Some(ApprovalGrantScope::Project))["status"],
            "acknowledged"
        );
        assert_eq!(
            json(Some(ApprovalGrantScope::User))["status"],
            "acknowledged"
        );
        assert_eq!(json(None)["roots"][0]["access"], "read");
    }

    #[test]
    fn the_request_summary_lists_every_entry_in_stored_form() {
        let suggestions = vec![
            entry_suggestion(Path::new("/ext/a"), PermissionRequestAccess::Read),
            entry_suggestion(Path::new("/ext/b"), PermissionRequestAccess::Write),
        ];
        assert_eq!(
            request_summary(&suggestions),
            "2 path(s): read /ext/a; write /ext/b"
        );
        assert!(!suggestions[0].summary.contains("always allow"));
    }
}
