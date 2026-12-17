//! The read-only `skill_manage` tool contract (spec 46).
//!
//! `skill_manage` is the model-facing wire name of the builtin whose internal
//! [`ToolId`] stays `skill.manage`. It loads a skill body by name or lists the
//! available skills from the frozen snapshot. It never reads disk and never
//! truncates output: the body budget and output ceiling belong to feature 46
//! and the kernel.

use rsia_extension::snapshot::SkillSource;
use serde::{Deserialize, Serialize};

use rsia_extension::snapshot::{SkillScope, SkillSnapshot};
use rsia_extension::{Capability, ToolError, ToolId, ToolSource, ToolSpec};

/// The stable internal id of the skill tool. It never reaches a provider.
pub const SKILL_MANAGE_ID: &str = "skill.manage";
/// The model-facing wire name of the skill tool.
pub const SKILL_MANAGE_NAME: &str = "skill_manage";

/// What `skill_manage` is asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillAction {
    Read,
    List,
}

/// The arguments `skill_manage` accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillManageArgs {
    pub action: SkillAction,
    pub name: Option<String>,
}

/// One entry in a `list` result, without the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkillSummary {
    pub name: String,
    pub description: String,
    pub scope: SkillScope,
}

/// The result of a `skill_manage` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkillManageOutput {
    pub name: Option<String>,
    pub description: Option<String>,
    pub scope: Option<SkillScope>,
    pub body: Option<String>,
    /// Canonical directory for trusted sources, used to locate relative resources.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
    pub skills: Vec<SkillSummary>,
}

/// The frozen `skill_manage` contract.
#[must_use]
pub fn skill_manage_spec() -> ToolSpec {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "action": { "type": "string", "enum": ["read", "list"] },
            "name": { "type": "string" }
        },
        "required": ["action"],
        "additionalProperties": false
    });
    let mut spec = ToolSpec::new(
        ToolId::new(SKILL_MANAGE_ID).expect("the skill tool id is non-empty"),
        SKILL_MANAGE_NAME,
        "Load a skill body by name, or list the available skills. On read, dir is the canonical directory for locating skill-relative scripts and resources.",
        schema,
        ToolSource::Builtin,
    );
    spec.capabilities = vec![Capability::FsRead];
    spec.max_output_bytes = 65_536;
    spec
}

/// Runs one `skill_manage` action against the frozen snapshot.
///
/// # Errors
///
/// Returns `ToolError::InvalidParams` for malformed arguments and
/// `ToolError::ToolNotFound` when `read` names an unknown skill.
pub fn execute_skill_manage(
    args: &SkillManageArgs,
    snapshot: &SkillSnapshot,
) -> Result<SkillManageOutput, ToolError> {
    match args.action {
        SkillAction::Read => {
            let name = args
                .name
                .as_deref()
                .filter(|name| !name.is_empty())
                .ok_or_else(|| ToolError::InvalidParams {
                    field: "name".to_string(),
                    message: "read requires a non-empty name".to_string(),
                })?;
            let entry = snapshot
                .entries
                .iter()
                .find(|entry| entry.name == name)
                .ok_or(ToolError::ToolNotFound)?;
            Ok(SkillManageOutput {
                name: Some(entry.name.clone()),
                description: Some(entry.description.clone()),
                scope: Some(entry.scope),
                body: Some(entry.body.clone()),
                skills: Vec::new(),
                dir: match entry.source {
                    SkillSource::Global | SkillSource::Central => entry
                        .canonical_dir
                        .as_ref()
                        .map(|path| path.to_string_lossy().into_owned()),
                    SkillSource::ProjectRoot => None,
                },
            })
        }
        SkillAction::List => {
            if args.name.is_some() {
                return Err(ToolError::InvalidParams {
                    field: "name".to_string(),
                    message: "list does not accept a name".to_string(),
                });
            }
            let mut skills: Vec<SkillSummary> = snapshot
                .entries
                .iter()
                .map(|entry| SkillSummary {
                    name: entry.name.clone(),
                    description: entry.description.clone(),
                    scope: entry.scope,
                })
                .collect();
            skills.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(SkillManageOutput {
                name: None,
                description: None,
                scope: None,
                body: None,
                skills,
                dir: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_extension::snapshot::{SkillEntry, SkillSnapshot, SkillSource};

    #[test]
    fn read_discloses_dir_only_for_trusted_sources() {
        for source in [
            SkillSource::Global,
            SkillSource::Central,
            SkillSource::ProjectRoot,
        ] {
            let mut snap = snapshot_with("foo", "d", "body");
            snap.entries[0].source = source;
            snap.entries[0].canonical_dir = Some(std::path::PathBuf::from("/trusted/foo"));
            let output = execute_skill_manage(
                &SkillManageArgs {
                    action: SkillAction::Read,
                    name: Some("foo".into()),
                },
                &snap,
            )
            .unwrap();
            let dir = if source == SkillSource::ProjectRoot {
                None
            } else {
                Some("/trusted/foo".to_string())
            };
            assert_eq!(output.dir, dir);
        }
        let snap = snapshot_with("foo", "d", "body");
        let output = execute_skill_manage(
            &SkillManageArgs {
                action: SkillAction::Read,
                name: Some("foo".into()),
            },
            &snap,
        )
        .unwrap();
        assert_eq!(output.dir, None);
    }

    #[test]
    fn list_json_has_no_dir_and_read_omits_absent_dir() {
        let snap = snapshot_with("foo", "d", "body");
        let list = execute_skill_manage(
            &SkillManageArgs {
                action: SkillAction::List,
                name: None,
            },
            &snap,
        )
        .unwrap();
        let json = serde_json::to_value(list).unwrap();
        let keys: std::collections::BTreeSet<_> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            ["body", "description", "name", "scope", "skills"]
                .into_iter()
                .collect()
        );
        assert_eq!(json["skills"][0].as_object().unwrap().len(), 3);
        let read = execute_skill_manage(
            &SkillManageArgs {
                action: SkillAction::Read,
                name: Some("foo".into()),
            },
            &snap,
        )
        .unwrap();
        assert!(serde_json::to_value(read).unwrap().get("dir").is_none());
    }

    fn snapshot_with(name: &str, description: &str, body: &str) -> SkillSnapshot {
        SkillSnapshot {
            entries: vec![SkillEntry {
                name: name.to_string(),
                description: description.to_string(),
                scope: SkillScope::Global,
                source: SkillSource::Global,
                body: body.to_string(),
                canonical_dir: None,
            }],
            ..SkillSnapshot::default()
        }
    }

    #[test]
    fn read_returns_body_and_list_hides_it() {
        let snap = snapshot_with("foo", "desc", "body");
        let read = execute_skill_manage(
            &SkillManageArgs {
                action: SkillAction::Read,
                name: Some("foo".into()),
            },
            &snap,
        )
        .unwrap();
        assert_eq!(read.body.as_deref(), Some("body"));
        let list = execute_skill_manage(
            &SkillManageArgs {
                action: SkillAction::List,
                name: None,
            },
            &snap,
        )
        .unwrap();
        assert!(list.body.is_none());
        assert_eq!(list.skills[0].name, "foo");
    }

    #[test]
    fn invalid_arguments_are_rejected() {
        let snap = snapshot_with("foo", "desc", "body");
        assert!(matches!(
            execute_skill_manage(
                &SkillManageArgs {
                    action: SkillAction::Read,
                    name: None,
                },
                &snap
            ),
            Err(ToolError::InvalidParams { .. })
        ));
        assert!(matches!(
            execute_skill_manage(
                &SkillManageArgs {
                    action: SkillAction::List,
                    name: Some("foo".into()),
                },
                &snap
            ),
            Err(ToolError::InvalidParams { .. })
        ));
        assert!(matches!(
            execute_skill_manage(
                &SkillManageArgs {
                    action: SkillAction::Read,
                    name: Some("bar".into()),
                },
                &snap
            ),
            Err(ToolError::ToolNotFound)
        ));
    }

    #[test]
    fn spec_pins_the_frozen_contract() {
        let spec = skill_manage_spec();
        assert_eq!(spec.name, "skill_manage");
        assert_eq!(spec.id.as_str(), "skill.manage");
        assert_ne!(spec.id.as_str(), spec.name);
        assert_eq!(
            spec.description,
            "Load a skill body by name, or list the available skills. On read, dir is the canonical directory for locating skill-relative scripts and resources."
        );
        assert_eq!(
            spec.schema,
            serde_json::json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["read", "list"] },
                    "name": { "type": "string" }
                },
                "required": ["action"],
                "additionalProperties": false
            })
        );
        assert_eq!(spec.capabilities, vec![Capability::FsRead]);
        assert_eq!(spec.max_output_bytes, 65_536);
        assert_eq!(spec.timeout_ms, 30_000);
        assert_eq!(spec.source, ToolSource::Builtin);
    }

    #[test]
    fn serde_rejects_unknown_action_and_extra_fields() {
        assert!(serde_json::from_str::<SkillManageArgs>(r#"{"action":"install"}"#).is_err());
        assert!(
            serde_json::from_str::<SkillManageArgs>(r#"{"action":"read","name":"foo","extra":1}"#)
                .is_err()
        );
        let args: SkillManageArgs =
            serde_json::from_str(r#"{"action":"read","name":"foo"}"#).unwrap();
        assert_eq!(args.action, SkillAction::Read);
        assert_eq!(args.name.as_deref(), Some("foo"));
    }
}
