//! The frozen skill and prompt-input hashes (spec 37 rules 13 and 15).
//!
//! Both hashes are installation independent: they consume logical paths,
//! catalog-visible skill fields, and content digests, never an absolute path or
//! an `RSIA_HOME` location, so moving the same installation keeps the bytes.

use rsia_extension::{InstructionFile, InstructionScope, SkillEntry, SkillScope, SkillSnapshot};
use rsia_protocol::{BlobRef, PromptMode, WorkspaceId};

use crate::context::budget::ContextBudget;
use crate::context::canonical::{CanonicalEncoder, blob_of};
use crate::context::skills::fold_description;
use crate::context::turn_context::GroupScopeRecord;

/// Domain separator for the prompt-input hash.
const PROMPT_INPUTS_PREFIX: &str = "rsia.prompt-inputs/v1";
/// Tag for a visible catalog entry in the skill hash.
const SKILL_ENTRY_TAG: &str = "e";
/// Tag for the subagent protocol version in the prompt-input hash.
const SUBAGENT_PROTOCOL_TAG: &str = "sp";
/// Tag for the group scope record in the prompt-input hash.
const GROUP_SCOPE_TAG: &str = "gs";
/// Tag for the memory-selection record in the prompt-input hash.
const MEMORY_SCOPE_TAG: &str = "ms";

/// The four `System`-segment token caps that enter `prompt_inputs_hash`.
///
/// They are frozen with the turn (spec 37 rule 18): a `config.apply` during the
/// turn changes neither the rendered bytes nor the hash of the current turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemCaps {
    /// Safety preamble plus base prompt.
    pub base_prompt: usize,
    /// The agent instruction files.
    pub agent_instructions: usize,
    /// The preset instruction text.
    pub preset_instructions: usize,
    /// The frozen skill catalog.
    pub skill_catalog: usize,
}

impl SystemCaps {
    /// The four caps a resolved [`ContextBudget`] applies to the `System` channel.
    #[must_use]
    pub fn from_budget(budget: &ContextBudget) -> Self {
        Self {
            base_prompt: budget.base_prompt,
            agent_instructions: budget.agent_instructions,
            preset_instructions: budget.preset_instructions,
            skill_catalog: budget.skill_catalog,
        }
    }
}

/// Every input the `System` channel renders from, plus the content-selection
/// facts the hash must cover, in hash order.
#[derive(Debug, Clone)]
pub struct PromptInputs<'a> {
    /// How much of the assembled context the prompt carries.
    pub prompt_mode: PromptMode,
    /// The safety preamble version, a code constant.
    pub safety_version: &'a str,
    /// The base prompt text; its digest, not its bytes, enters the hash.
    pub base_prompt: &'a str,
    /// The preset prompt hash from the session binding.
    pub preset_prompt_hash: BlobRef,
    /// The catalog-only skill hash for this turn.
    pub skill_snapshot_hash: BlobRef,
    /// Whether the global skill directory was read.
    pub skills_include_global: bool,
    /// Whether `skill.manage` is in the frozen tool set.
    pub skill_tool_visible: bool,
    /// The four `System`-segment token caps frozen for this turn.
    pub caps: SystemCaps,
    /// The instruction files actually selected for this turn.
    pub files: &'a [InstructionFile],
    /// The subagent protocol version, `None` for a parent turn.
    ///
    /// Encoded only when present, so a parent `prompt_inputs_hash` keeps its
    /// byte stream (spec 87.1 §3.6).
    pub subagent_protocol_version: Option<&'a str>,
    /// The group tool scope, `None` for a client-origin turn.
    ///
    /// Encoded only when present, so a client `prompt_inputs_hash` keeps its
    /// byte stream (spec 110.2 §3.3).
    pub group_scope: Option<&'a GroupScopeRecord>,
    /// The workspace whose memory this turn selected, `None` for no memory.
    ///
    /// Encoded only when present so every pre-37.2 `None` input keeps its bytes.
    pub memory_scope: Option<&'a WorkspaceId>,
}

/// The hash of the skill catalog's visible fields.
///
/// Only `name`, the folded `description`, and `scope` of each catalog entry
/// enter the hash. The `source`, the body, and the `skipped` diagnostics
/// (including `Shadowed` skips) never do: editing a `SKILL.md` body must not
/// drift the system prompt (spec 37 rule 13), and the same content discovered
/// at another source keeps the hash.
///
/// Entries sort by `(name, scope order, folded description)`. The scanner
/// yields at most one visible entry per `(name, scope)`, but a snapshot can be
/// built by hand, so the sort stays total over every hashed field: two entries
/// that differ only in `description` hash in a stable order, and dropping
/// `source` as a tiebreak cannot make the digest order-dependent.
#[must_use]
pub fn skill_snapshot_hash(snapshot: &SkillSnapshot) -> BlobRef {
    let mut entries: Vec<&SkillEntry> = snapshot.entries.iter().collect();
    entries.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| scope_order(left.scope).cmp(&scope_order(right.scope)))
            .then_with(|| {
                fold_description(&left.description).cmp(&fold_description(&right.description))
            })
    });

    let mut encoder = CanonicalEncoder::new();
    for entry in entries {
        encoder.string(SKILL_ENTRY_TAG);
        encoder.string(&entry.name);
        encoder.string(&fold_description(&entry.description));
        encoder.string(entry.scope.as_str());
    }
    encoder.finish("")
}

/// The canonical digest of every input the `System` channel renders from.
///
/// Files are sorted by `(scope order, logical path)` and contribute only their
/// scope, logical path, and content digest, so two installations holding the
/// same files hash identically. Skipped paths never enter: they are diagnostics
/// (spec 37 rule 15).
#[must_use]
pub fn prompt_inputs_hash(input: &PromptInputs<'_>) -> BlobRef {
    let mut files: Vec<&InstructionFile> = input.files.iter().collect();
    files.sort_by(|left, right| {
        file_scope_order(left.scope)
            .cmp(&file_scope_order(right.scope))
            .then_with(|| {
                left.logical_path
                    .as_bytes()
                    .cmp(right.logical_path.as_bytes())
            })
    });

    let mut encoder = CanonicalEncoder::new();
    encoder.string(input.prompt_mode.as_str());
    encoder.string(input.safety_version);
    encoder.blob(&blob_of(input.base_prompt.as_bytes()));
    encoder.blob(&input.preset_prompt_hash);
    encoder.blob(&input.skill_snapshot_hash);
    encoder.bool(input.skills_include_global);
    encoder.bool(input.skill_tool_visible);
    encoder.u64(input.caps.base_prompt as u64);
    encoder.u64(input.caps.agent_instructions as u64);
    encoder.u64(input.caps.preset_instructions as u64);
    encoder.u64(input.caps.skill_catalog as u64);
    encoder.u64(files.len() as u64);
    for file in files {
        encoder.string(file.scope.as_str());
        encoder.string(&file.logical_path);
        encoder.blob(&blob_of(file.content.as_bytes()));
    }
    if let Some(version) = input.subagent_protocol_version {
        encoder.string(SUBAGENT_PROTOCOL_TAG);
        encoder.string(version);
    }
    if let Some(group) = input.group_scope {
        encoder.string(GROUP_SCOPE_TAG);
        encoder.string(group.profile.as_str());
        encoder.u64(group.roots.len() as u64);
        for root in &group.roots {
            encoder.string(root);
        }
        match &group.cwd {
            None => encoder.bool(false),
            Some(cwd) => {
                encoder.bool(true);
                encoder.string(cwd);
            }
        }
    }
    if let Some(scope) = input.memory_scope {
        // Spec 37.2 AC-4 requires a `None` -> `Some` selection change to move
        // the hash. The memory content itself stays Snapshot-channel and its
        // own change is visible in `snapshot_hash`.
        encoder.string(MEMORY_SCOPE_TAG);
        encoder.string(scope.as_str());
    }
    encoder.finish(PROMPT_INPUTS_PREFIX)
}

/// The declared order of instruction scopes: `User < Workspace < Chain`.
const fn file_scope_order(scope: InstructionScope) -> u8 {
    match scope {
        InstructionScope::User => 0,
        InstructionScope::Workspace => 1,
        InstructionScope::Chain => 2,
    }
}

/// The declared order of skill scopes: `Global < Workspace`.
const fn scope_order(scope: SkillScope) -> u8 {
    match scope {
        SkillScope::Global => 0,
        SkillScope::Workspace => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::canonical::blob_of;
    use rsia_extension::SkillSource;

    /// Append a length-prefixed string, spelled out here so the expected bytes
    /// do not depend on the encoder under test.
    fn lp(buffer: &mut Vec<u8>, text: &str) {
        buffer.extend_from_slice(&(text.len() as u64).to_le_bytes());
        buffer.extend_from_slice(text.as_bytes());
    }

    fn expected(prefix: &str, buffer: &[u8]) -> BlobRef {
        blob_of(&[prefix.as_bytes(), buffer].concat())
    }

    #[test]
    fn skill_hash_bytes_are_tag_name_folded_description_and_scope() {
        let snapshot = SkillSnapshot {
            entries: vec![
                SkillEntry {
                    name: "b".to_string(),
                    description: "d".to_string(),
                    scope: SkillScope::Global,
                    source: SkillSource::Global,
                    body: "ignored".to_string(),
                    canonical_dir: None,
                },
                SkillEntry {
                    name: "a".to_string(),
                    description: "x\ny".to_string(),
                    scope: SkillScope::Workspace,
                    source: SkillSource::ProjectRoot,
                    body: "ignored".to_string(),
                    canonical_dir: None,
                },
            ],
            ..SkillSnapshot::default()
        };

        let mut buffer = Vec::new();
        for (tag, name, description, scope) in
            [("e", "a", "x y", "workspace"), ("e", "b", "d", "global")]
        {
            lp(&mut buffer, tag);
            lp(&mut buffer, name);
            lp(&mut buffer, description);
            lp(&mut buffer, scope);
        }
        assert_eq!(skill_snapshot_hash(&snapshot), expected("", &buffer));
    }

    #[test]
    fn prompt_hash_bytes_follow_the_declared_field_order() {
        let input = PromptInputs {
            prompt_mode: PromptMode::Minimal,
            safety_version: "v1",
            base_prompt: "base",
            preset_prompt_hash: blob_of(b"preset"),
            skill_snapshot_hash: blob_of(b"skills"),
            skills_include_global: false,
            skill_tool_visible: true,
            caps: SystemCaps {
                base_prompt: 1,
                agent_instructions: 2,
                preset_instructions: 3,
                skill_catalog: 4,
            },
            files: &[InstructionFile {
                path: "/ignored/AGENTS.md".to_string(),
                logical_path: "AGENTS.md".to_string(),
                content: "body".to_string(),
                scope: InstructionScope::User,
            }],
            subagent_protocol_version: None,
            group_scope: None,
            memory_scope: None,
        };

        let mut buffer = Vec::new();
        lp(&mut buffer, "minimal");
        lp(&mut buffer, "v1");
        lp(&mut buffer, blob_of(b"base").as_str());
        lp(&mut buffer, blob_of(b"preset").as_str());
        lp(&mut buffer, blob_of(b"skills").as_str());
        buffer.push(b'f');
        buffer.push(b't');
        for cap in [1_u64, 2, 3, 4, 1] {
            buffer.extend_from_slice(&cap.to_le_bytes());
        }
        lp(&mut buffer, "user");
        lp(&mut buffer, "AGENTS.md");
        lp(&mut buffer, blob_of(b"body").as_str());

        assert_eq!(
            prompt_inputs_hash(&input),
            expected(PROMPT_INPUTS_PREFIX, &buffer)
        );
    }

    #[test]
    fn the_group_prompt_record_encoding_is_frozen() {
        let group = GroupScopeRecord {
            profile: rsia_protocol::GroupToolProfile::ReadOnly,
            capabilities: vec![rsia_extension::Capability::FsRead],
            allowed_tools: None,
            excluded_tools: Vec::new(),
            roots: vec!["ro:(shared)".to_string(), "rw:(primary)".to_string()],
            cwd: Some("(shared)".to_string()),
        };
        let input = PromptInputs {
            prompt_mode: PromptMode::Minimal,
            safety_version: "v1",
            base_prompt: "base",
            preset_prompt_hash: blob_of(b"preset"),
            skill_snapshot_hash: blob_of(b"skills"),
            skills_include_global: false,
            skill_tool_visible: true,
            caps: SystemCaps {
                base_prompt: 1,
                agent_instructions: 2,
                preset_instructions: 3,
                skill_catalog: 4,
            },
            files: &[],
            subagent_protocol_version: None,
            group_scope: Some(&group),
            memory_scope: None,
        };

        let mut buffer = Vec::new();
        lp(&mut buffer, "minimal");
        lp(&mut buffer, "v1");
        lp(&mut buffer, blob_of(b"base").as_str());
        lp(&mut buffer, blob_of(b"preset").as_str());
        lp(&mut buffer, blob_of(b"skills").as_str());
        buffer.push(b'f');
        buffer.push(b't');
        for cap in [1_u64, 2, 3, 4, 0] {
            buffer.extend_from_slice(&cap.to_le_bytes());
        }
        lp(&mut buffer, "gs");
        lp(&mut buffer, "read_only");
        buffer.extend_from_slice(&2_u64.to_le_bytes());
        lp(&mut buffer, "ro:(shared)");
        lp(&mut buffer, "rw:(primary)");
        buffer.push(b't');
        lp(&mut buffer, "(shared)");

        assert_eq!(
            prompt_inputs_hash(&input),
            expected(PROMPT_INPUTS_PREFIX, &buffer)
        );
    }

    #[test]
    fn the_memory_selection_record_encoding_is_frozen() {
        let workspace = WorkspaceId::parse("article").expect("a valid workspace id");
        let input = PromptInputs {
            prompt_mode: PromptMode::Minimal,
            safety_version: "v1",
            base_prompt: "base",
            preset_prompt_hash: blob_of(b"preset"),
            skill_snapshot_hash: blob_of(b"skills"),
            skills_include_global: false,
            skill_tool_visible: true,
            caps: SystemCaps {
                base_prompt: 1,
                agent_instructions: 2,
                preset_instructions: 3,
                skill_catalog: 4,
            },
            files: &[],
            subagent_protocol_version: None,
            group_scope: None,
            memory_scope: Some(&workspace),
        };

        let mut buffer = Vec::new();
        lp(&mut buffer, "minimal");
        lp(&mut buffer, "v1");
        lp(&mut buffer, blob_of(b"base").as_str());
        lp(&mut buffer, blob_of(b"preset").as_str());
        lp(&mut buffer, blob_of(b"skills").as_str());
        buffer.push(b'f');
        buffer.push(b't');
        for cap in [1_u64, 2, 3, 4, 0] {
            buffer.extend_from_slice(&cap.to_le_bytes());
        }
        lp(&mut buffer, "ms");
        lp(&mut buffer, "article");

        assert_eq!(
            prompt_inputs_hash(&input),
            expected(PROMPT_INPUTS_PREFIX, &buffer)
        );
    }

    #[test]
    fn a_protocol_version_appends_one_tagged_field() {
        let files: &[InstructionFile] = &[];
        let input = PromptInputs {
            prompt_mode: PromptMode::Composed,
            safety_version: "v1",
            base_prompt: "base",
            preset_prompt_hash: blob_of(b"preset"),
            skill_snapshot_hash: blob_of(b"skills"),
            skills_include_global: true,
            skill_tool_visible: false,
            caps: SystemCaps {
                base_prompt: 1,
                agent_instructions: 2,
                preset_instructions: 3,
                skill_catalog: 4,
            },
            files,
            subagent_protocol_version: None,
            group_scope: None,
            memory_scope: None,
        };
        let parent = prompt_inputs_hash(&input);

        let mut buffer = Vec::new();
        lp(&mut buffer, "composed");
        lp(&mut buffer, "v1");
        lp(&mut buffer, blob_of(b"base").as_str());
        lp(&mut buffer, blob_of(b"preset").as_str());
        lp(&mut buffer, blob_of(b"skills").as_str());
        buffer.push(b't');
        buffer.push(b'f');
        for cap in [1_u64, 2, 3, 4, 0] {
            buffer.extend_from_slice(&cap.to_le_bytes());
        }
        assert_eq!(parent, expected(PROMPT_INPUTS_PREFIX, &buffer));

        lp(&mut buffer, "sp");
        lp(&mut buffer, "rsia.subagent-protocol/v1");
        let subagent = PromptInputs {
            subagent_protocol_version: Some("rsia.subagent-protocol/v1"),
            group_scope: None,
            ..input
        };
        assert_eq!(
            prompt_inputs_hash(&subagent),
            expected(PROMPT_INPUTS_PREFIX, &buffer)
        );
        assert_ne!(prompt_inputs_hash(&subagent), parent);

        let next_version = PromptInputs {
            subagent_protocol_version: Some("rsia.subagent-protocol/v2"),
            group_scope: None,
            ..subagent.clone()
        };
        assert_ne!(
            prompt_inputs_hash(&next_version),
            prompt_inputs_hash(&subagent)
        );
    }

    #[test]
    fn files_sort_by_scope_then_logical_path() {
        let files = [
            InstructionFile {
                path: "/c".to_string(),
                logical_path: "a".to_string(),
                content: "c".to_string(),
                scope: InstructionScope::Chain,
            },
            InstructionFile {
                path: "/a".to_string(),
                logical_path: "b".to_string(),
                content: "a".to_string(),
                scope: InstructionScope::Workspace,
            },
            InstructionFile {
                path: "/b".to_string(),
                logical_path: "a".to_string(),
                content: "b".to_string(),
                scope: InstructionScope::Workspace,
            },
        ];
        let mut sorted = files.clone();
        sorted.sort_by(|left, right| {
            file_scope_order(left.scope)
                .cmp(&file_scope_order(right.scope))
                .then_with(|| {
                    left.logical_path
                        .as_bytes()
                        .cmp(right.logical_path.as_bytes())
                })
        });
        assert_eq!(
            sorted
                .iter()
                .map(|file| file.content.as_str())
                .collect::<Vec<_>>(),
            ["b", "a", "c"]
        );
    }
}
