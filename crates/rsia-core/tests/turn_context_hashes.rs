#![allow(dead_code, unused_imports)]
//! p37 acceptance sweep for the three frozen hashes (spec 37 rules 13, 15, 16).
//!
//! The tests pin three properties: only catalog-visible skill fields enter the
//! skill hash, the tool hash depends on the visible set and the order it is
//! sent in, and the prompt-input hash is installation independent,
//! order stable, and sensitive to every documented input.

use rsia_core::context::budget::ContextBudget;
use rsia_core::context::turn_context::{
    BASE_PROMPT, GroupScopeRecord, PromptInputs, SystemCaps, prompt_inputs_hash,
    skill_snapshot_hash, skill_tool_visible, tool_policy_hash, tool_policy_hash_with_group,
};
use rsia_extension::{
    Capability, InstructionFile, InstructionScope, SkillEntry, SkillScope, SkillSkip,
    SkillSkipReason, SkillSnapshot, SkillSource, ToolId, ToolSource, ToolSpec,
};
use rsia_protocol::{BlobRef, GroupToolProfile, PromptMode, WorkspaceId};

/// SHA-256 of the empty input, used as a fixed stand-in blob.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// A second fixed blob, distinct from `EMPTY_SHA256`.
const OTHER_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn blob(hex: &str) -> BlobRef {
    BlobRef::parse(hex).unwrap()
}

fn tool(id: &str, name: &str, schema: serde_json::Value) -> ToolSpec {
    ToolSpec::new(
        ToolId::new(id).unwrap(),
        name,
        "description",
        schema,
        ToolSource::Builtin,
    )
}

fn file(scope: InstructionScope, logical: &str, content: &str) -> InstructionFile {
    InstructionFile {
        path: format!("/abs/{logical}"),
        logical_path: logical.to_string(),
        content: content.to_string(),
        scope,
    }
}

fn fixture() -> PromptInputs<'static> {
    PromptInputs {
        prompt_mode: PromptMode::Composed,
        safety_version: "rsia.safety/v1",
        base_prompt: "base",
        preset_prompt_hash: blob(EMPTY_SHA256),
        skill_snapshot_hash: blob(EMPTY_SHA256),
        skills_include_global: true,
        skill_tool_visible: true,
        caps: SystemCaps {
            base_prompt: 8000,
            agent_instructions: 8000,
            preset_instructions: 4000,
            skill_catalog: 2000,
        },
        files: &[],
        subagent_protocol_version: None,
        group_scope: None,
        memory_scope: None,
    }
}

fn entry(name: &str, description: &str, scope: SkillScope, body: &str) -> SkillEntry {
    SkillEntry {
        name: name.to_string(),
        description: description.to_string(),
        scope,
        source: match scope {
            SkillScope::Global => SkillSource::Global,
            SkillScope::Workspace => SkillSource::Central,
        },
        body: body.to_string(),
        canonical_dir: None,
    }
}

#[test]
fn skill_hash_covers_catalog_fields_only() {
    let base = SkillSnapshot {
        entries: vec![entry("a", "x\ny", SkillScope::Global, "one")],
        ..SkillSnapshot::default()
    };
    let body_changed = SkillSnapshot {
        entries: vec![entry("a", "x\ny", SkillScope::Global, "two")],
        ..base.clone()
    };
    let described = SkillSnapshot {
        entries: vec![entry("a", "x z", SkillScope::Global, "one")],
        ..base.clone()
    };
    assert_eq!(
        skill_snapshot_hash(&base),
        skill_snapshot_hash(&body_changed)
    );
    assert_ne!(skill_snapshot_hash(&base), skill_snapshot_hash(&described));
}

#[test]
fn skill_hash_folds_descriptions_and_ignores_entry_order() {
    let folded = SkillSnapshot {
        entries: vec![
            entry("a", "line1\nline2", SkillScope::Global, ""),
            entry("b", "other", SkillScope::Global, ""),
        ],
        ..SkillSnapshot::default()
    };
    let folded_again = SkillSnapshot {
        entries: vec![
            entry("b", "other", SkillScope::Global, ""),
            entry("a", "line1 line2", SkillScope::Global, ""),
        ],
        ..folded.clone()
    };
    assert_eq!(
        skill_snapshot_hash(&folded),
        skill_snapshot_hash(&folded_again)
    );

    let crlf = SkillSnapshot {
        entries: vec![entry("a", "line1\r\nline2", SkillScope::Global, "")],
        ..SkillSnapshot::default()
    };
    let lf = SkillSnapshot {
        entries: vec![entry("a", "line1\nline2", SkillScope::Global, "")],
        ..SkillSnapshot::default()
    };
    assert_eq!(skill_snapshot_hash(&crlf), skill_snapshot_hash(&lf));
}

#[test]
fn skill_hash_ignores_source_and_skipped_records() {
    let central = SkillSnapshot {
        entries: vec![entry("a", "d", SkillScope::Workspace, "")],
        ..SkillSnapshot::default()
    };
    let mut project_entry = entry("a", "d", SkillScope::Workspace, "");
    project_entry.source = SkillSource::ProjectRoot;
    let project = SkillSnapshot {
        entries: vec![project_entry],
        ..SkillSnapshot::default()
    };
    assert_eq!(
        skill_snapshot_hash(&central),
        skill_snapshot_hash(&project),
        "the same content at another source keeps the hash"
    );

    let shadowing = SkillSnapshot {
        entries: central.entries.clone(),
        skipped: vec![SkillSkip {
            path: "dup/SKILL.md".into(),
            reason: SkillSkipReason::Shadowed,
        }],
        ..SkillSnapshot::default()
    };
    assert_eq!(
        skill_snapshot_hash(&central),
        skill_snapshot_hash(&shadowing),
        "shadowed skips do not enter the hash"
    );

    let global = SkillSnapshot {
        entries: vec![entry("a", "d", SkillScope::Global, "")],
        ..SkillSnapshot::default()
    };
    assert_ne!(
        skill_snapshot_hash(&central),
        skill_snapshot_hash(&global),
        "scope remains a catalog-visible field"
    );
}

#[test]
fn tool_hash_follows_the_sent_order() {
    let a = tool("a", "Alpha", serde_json::json!({"b": 1, "a": 2}));
    let b = tool("b", "Beta", serde_json::json!({"type": "object"}));
    assert_ne!(
        tool_policy_hash(&[a.clone(), b.clone()]),
        tool_policy_hash(&[b.clone(), a.clone()]),
        "the provider order is part of the tool policy"
    );
    assert_ne!(
        tool_policy_hash(std::slice::from_ref(&a)),
        tool_policy_hash(&[a, b]),
        "a longer visible set must not hash like the shorter one"
    );
}

#[test]
fn tool_hash_ignores_schema_key_order_but_not_schema_content() {
    let ordered = tool("a", "Alpha", serde_json::json!({"a": 1, "b": 2}));
    let reordered = tool("a", "Alpha", serde_json::json!({"b": 2, "a": 1}));
    let changed = tool("a", "Alpha", serde_json::json!({"a": 1, "b": 3}));
    assert_eq!(
        tool_policy_hash(std::slice::from_ref(&ordered)),
        tool_policy_hash(&[reordered])
    );
    assert_ne!(tool_policy_hash(&[ordered]), tool_policy_hash(&[changed]));
}

#[test]
fn tool_hash_covers_name_and_description() {
    let base = tool("a", "Alpha", serde_json::json!({"type": "object"}));
    let mut renamed = base.clone();
    renamed.name = "Alpine".to_string();
    let mut redescribed = base.clone();
    redescribed.description = "other".to_string();
    assert_ne!(
        tool_policy_hash(std::slice::from_ref(&base)),
        tool_policy_hash(&[renamed])
    );
    assert_ne!(tool_policy_hash(&[base]), tool_policy_hash(&[redescribed]));
}

#[test]
fn prompt_hash_is_installation_independent_and_order_stable() {
    let a = PromptInputs {
        files: &[
            file(InstructionScope::Chain, "sub/AGENTS.md", "sub"),
            file(InstructionScope::Workspace, "workspaces/x/SOUL.md", "soul"),
        ],
        ..fixture()
    };
    let b = PromptInputs {
        files: &[
            file(InstructionScope::Chain, "sub/AGENTS.md", "sub"),
            file(InstructionScope::Workspace, "workspaces/x/SOUL.md", "soul"),
        ],
        ..fixture()
    };
    assert_eq!(prompt_inputs_hash(&a), prompt_inputs_hash(&b));

    let reordered = PromptInputs {
        files: &[a.files[1].clone(), a.files[0].clone()],
        ..fixture()
    };
    assert_eq!(prompt_inputs_hash(&a), prompt_inputs_hash(&reordered));

    let mut changed_path = a.files[1].clone();
    changed_path.path = "/different/install/workspaces/x/SOUL.md".into();
    let changed = PromptInputs {
        files: &[a.files[0].clone(), changed_path],
        ..fixture()
    };
    assert_eq!(prompt_inputs_hash(&a), prompt_inputs_hash(&changed));

    let mut changed_content = a.files[1].clone();
    changed_content.content = "different".into();
    let changed = PromptInputs {
        files: &[a.files[0].clone(), changed_content],
        ..fixture()
    };
    assert_ne!(prompt_inputs_hash(&a), prompt_inputs_hash(&changed));
}

#[test]
fn prompt_hash_covers_logical_path_and_scope() {
    let base = [file(InstructionScope::User, "AGENTS.md", "body")];
    let moved = [file(InstructionScope::User, "sub/AGENTS.md", "body")];
    let rescoped = [file(InstructionScope::Chain, "AGENTS.md", "body")];
    let base_hash = prompt_inputs_hash(&PromptInputs {
        files: &base,
        ..fixture()
    });
    for files in [&moved, &rescoped] {
        let hash = prompt_inputs_hash(&PromptInputs { files, ..fixture() });
        assert_ne!(base_hash, hash);
    }
}

#[test]
fn prompt_hash_does_not_depend_on_absolute_instruction_paths() {
    let mut first = file(
        InstructionScope::Workspace,
        "workspaces/w/AGENTS.md",
        "body",
    );
    first.path = "/one/install/workspaces/w/AGENTS.md".into();
    let mut second = first.clone();
    second.path = "/another/home/workspaces/w/AGENTS.md".into();
    let left = [first];
    let right = [second];
    assert_eq!(
        prompt_inputs_hash(&PromptInputs {
            files: &left,
            ..fixture()
        }),
        prompt_inputs_hash(&PromptInputs {
            files: &right,
            ..fixture()
        })
    );
}

#[test]
fn every_prompt_input_participates_in_the_hash() {
    let base = prompt_inputs_hash(&fixture());
    let caps = fixture().caps;
    let one_file = [file(InstructionScope::User, "USER.md", "body")];
    let variants = [
        PromptInputs {
            prompt_mode: PromptMode::Minimal,
            ..fixture()
        },
        PromptInputs {
            safety_version: "rsia.safety/v2",
            ..fixture()
        },
        PromptInputs {
            base_prompt: "base ",
            ..fixture()
        },
        PromptInputs {
            preset_prompt_hash: blob(OTHER_SHA256),
            ..fixture()
        },
        PromptInputs {
            skill_snapshot_hash: blob(OTHER_SHA256),
            ..fixture()
        },
        PromptInputs {
            skills_include_global: false,
            ..fixture()
        },
        PromptInputs {
            skill_tool_visible: false,
            ..fixture()
        },
        PromptInputs {
            caps: SystemCaps {
                base_prompt: 8001,
                ..caps
            },
            ..fixture()
        },
        PromptInputs {
            caps: SystemCaps {
                agent_instructions: 8001,
                ..caps
            },
            ..fixture()
        },
        PromptInputs {
            caps: SystemCaps {
                preset_instructions: 4001,
                ..caps
            },
            ..fixture()
        },
        PromptInputs {
            caps: SystemCaps {
                skill_catalog: 2001,
                ..caps
            },
            ..fixture()
        },
        PromptInputs {
            files: &one_file,
            ..fixture()
        },
    ];
    for (index, variant) in variants.iter().enumerate() {
        assert_ne!(
            base,
            prompt_inputs_hash(variant),
            "variant {index} did not change the hash"
        );
    }
}

#[test]
fn changing_one_base_prompt_byte_changes_the_prompt_inputs_hash() {
    let original = prompt_inputs_hash(&PromptInputs {
        base_prompt: BASE_PROMPT,
        ..fixture()
    });
    let mut mutated = BASE_PROMPT.to_string();
    let last = mutated.pop().expect("the base prompt is non-empty");
    assert_eq!(
        last.len_utf8(),
        1,
        "the base prompt is ASCII, so one character is one byte"
    );
    mutated.push(if last == 'x' { 'y' } else { 'x' });
    let changed = prompt_inputs_hash(&PromptInputs {
        base_prompt: &mutated,
        ..fixture()
    });
    assert_ne!(original, changed);
}

#[test]
fn skill_visibility_is_derived_from_the_frozen_tools() {
    assert!(skill_tool_visible(&[tool(
        "skill.manage",
        "skill.manage",
        serde_json::json!({"type":"object"})
    )]));
    assert!(skill_tool_visible(&[
        tool("fs.read", "fs.read", serde_json::json!({"type":"object"})),
        tool(
            "skill.manage",
            "skill.manage",
            serde_json::json!({"type":"object"})
        ),
    ]));
    assert!(!skill_tool_visible(&[tool(
        "fs.read",
        "fs.read",
        serde_json::json!({"type":"object"})
    )]));
    assert!(!skill_tool_visible(&[tool(
        "skill.manage.extra",
        "skill.manage.extra",
        serde_json::json!({"type":"object"})
    )]));
}

#[test]
fn system_caps_follow_the_context_budget() {
    let budget = ContextBudget {
        base_prompt: 1,
        agent_instructions: 2,
        preset_instructions: 3,
        skill_catalog: 4,
        ..ContextBudget::default()
    };
    assert_eq!(
        SystemCaps::from_budget(&budget),
        SystemCaps {
            base_prompt: 1,
            agent_instructions: 2,
            preset_instructions: 3,
            skill_catalog: 4,
        }
    );
}

fn group_record(profile: GroupToolProfile) -> GroupScopeRecord {
    GroupScopeRecord {
        profile,
        capabilities: vec![Capability::FsRead],
        allowed_tools: Some(vec![
            ToolId::new("fs.list").unwrap(),
            ToolId::new("fs.read").unwrap(),
        ]),
        excluded_tools: vec![
            ToolId::new("session.search").unwrap(),
            ToolId::new("memory.write").unwrap(),
        ],
        roots: vec!["/work/shared".to_string()],
        cwd: Some("/work/shared".to_string()),
    }
}

#[test]
fn a_client_turn_appends_no_group_bytes_to_either_hash() {
    let tools = [tool("a", "a.name", serde_json::json!({"type": "object"}))];
    assert_eq!(
        tool_policy_hash(&tools),
        tool_policy_hash_with_group(&tools, None)
    );
    let client = fixture();
    let explicit_none = PromptInputs {
        group_scope: None,
        ..fixture()
    };
    assert_eq!(
        prompt_inputs_hash(&client),
        prompt_inputs_hash(&explicit_none)
    );
}

#[test]
fn selecting_a_memory_workspace_changes_the_prompt_inputs_hash() {
    let workspace = WorkspaceId::parse("article").unwrap();
    let other = WorkspaceId::parse("other").unwrap();
    let none = PromptInputs {
        memory_scope: None,
        ..fixture()
    };
    let some = PromptInputs {
        memory_scope: Some(&workspace),
        ..fixture()
    };
    let again = PromptInputs {
        memory_scope: Some(&workspace),
        ..fixture()
    };

    assert_ne!(prompt_inputs_hash(&none), prompt_inputs_hash(&some));
    assert_eq!(prompt_inputs_hash(&some), prompt_inputs_hash(&again));
    assert_ne!(
        prompt_inputs_hash(&PromptInputs {
            memory_scope: Some(&workspace),
            ..fixture()
        }),
        prompt_inputs_hash(&PromptInputs {
            memory_scope: Some(&other),
            ..fixture()
        })
    );
}

#[test]
fn changing_the_group_profile_changes_both_hashes() {
    let tools = [tool("a", "a.name", serde_json::json!({"type": "object"}))];
    let inherit = group_record(GroupToolProfile::Inherit);
    let read_only = group_record(GroupToolProfile::ReadOnly);

    assert_ne!(
        tool_policy_hash_with_group(&tools, Some(&inherit)),
        tool_policy_hash_with_group(&tools, Some(&read_only))
    );

    let inherit_input = PromptInputs {
        group_scope: Some(&inherit),
        ..fixture()
    };
    let read_only_input = PromptInputs {
        group_scope: Some(&read_only),
        ..fixture()
    };
    assert_ne!(
        prompt_inputs_hash(&inherit_input),
        prompt_inputs_hash(&read_only_input)
    );
}

#[test]
fn the_group_tool_hash_sorts_the_allow_and_exclude_sets() {
    let tools = [tool("a", "a.name", serde_json::json!({"type": "object"}))];
    let mut reordered = group_record(GroupToolProfile::ReadOnly);
    reordered.allowed_tools = Some(vec![
        ToolId::new("fs.read").unwrap(),
        ToolId::new("fs.list").unwrap(),
    ]);
    reordered.excluded_tools = vec![
        ToolId::new("memory.write").unwrap(),
        ToolId::new("session.search").unwrap(),
    ];
    assert_eq!(
        tool_policy_hash_with_group(&tools, Some(&group_record(GroupToolProfile::ReadOnly))),
        tool_policy_hash_with_group(&tools, Some(&reordered))
    );
}
