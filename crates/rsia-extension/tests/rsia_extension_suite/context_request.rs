//! `ContextRequest` constructor defaults and the frozen snapshot types
//! (spec 34 §3, plan Task 2).

use std::sync::Arc;

use rsia_extension::ContextRequest;
use rsia_extension::snapshot::{
    InstructionFile, InstructionScope, InstructionSnapshot, RuntimeSnapshot, SkillEntry,
    SkillScope, SkillSkip, SkillSkipReason, SkillSnapshot, SkillSource,
};
use rsia_protocol::{PresetId, PromptMode, PromptRole, SessionId, TurnId, WorkspaceId};

#[cfg(test)]
mod provenance_tests {
    use super::{SkillEntry, SkillScope, SkillSource};

    #[test]
    fn canonical_dir_is_runtime_only() {
        let entry = SkillEntry {
            name: "example".into(),
            description: "d".into(),
            scope: SkillScope::Global,
            source: SkillSource::Global,
            body: "body".into(),
            canonical_dir: Some(std::path::PathBuf::from("/trusted/example")),
        };
        let mut value = serde_json::to_value(&entry).unwrap();
        assert!(value.get("canonical_dir").is_none());
        value.as_object_mut().unwrap().remove("canonical_dir");
        let decoded: SkillEntry = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(decoded.canonical_dir, None);
        value["canonical_dir"] = serde_json::json!("/untrusted/example");
        assert!(serde_json::from_value::<SkillEntry>(value).is_err());
    }
}

#[test]
fn request_defaults_and_overrides_are_explicit() {
    let mut req = ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        1,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/w",
    );
    assert!(req.include_runtime_context);
    assert!(req.include_policy_context);
    assert!(!req.skill_tool_visible);
    assert_eq!(req.prompt_mode, PromptMode::Composed);
    assert!(req.skills.include_global);
    req = req.with_flags(true, false, false, PromptMode::Minimal);
    assert!(req.skill_tool_visible);
    assert!(!req.include_runtime_context);
    assert_eq!(req.prompt_mode, PromptMode::Minimal);
}

#[test]
fn new_request_carries_empty_snapshots() {
    let req = ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        1,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/w",
    );

    assert!(req.instructions.files.is_empty());
    assert!(req.instructions.skipped.is_empty());
    assert!(req.skills.entries.is_empty());
    assert!(req.skills.skipped.is_empty());
    assert!(req.runtime.roots.is_empty());
    assert_eq!(req.runtime.date, "");
}

#[test]
fn with_snapshots_replaces_the_frozen_snapshots() {
    let req = ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        1,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/w",
    );

    let instructions = Arc::new(InstructionSnapshot {
        files: vec![InstructionFile {
            path: "AGENTS.md".into(),
            logical_path: "AGENTS.md".into(),
            content: "# rules".into(),
            scope: InstructionScope::Workspace,
        }],
        skipped: vec!["broken.md".into()],
    });
    let skills = Arc::new(SkillSnapshot {
        entries: vec![SkillEntry {
            name: "search".into(),
            description: "Search the web".into(),
            scope: SkillScope::Global,
            source: SkillSource::Global,
            body: "# search".into(),
            canonical_dir: None,
        }],
        skipped: vec![SkillSkip {
            path: "skills/bad/SKILL.md".into(),
            reason: SkillSkipReason::InvalidYaml,
        }],
        include_global: false,
    });
    let runtime = RuntimeSnapshot {
        date: "2026-10-31".into(),
        timezone: "Asia/Shanghai".into(),
        platform: "macos/aarch64".into(),
        provider: "openrouter".into(),
        model: "deepseek-v4".into(),
        rsia_version: "0.1.0".into(),
        roots: vec!["/abs/a (rw, primary)".into()],
    };

    let req = req.with_snapshots(
        Arc::clone(&instructions),
        Arc::clone(&skills),
        runtime.clone(),
    );

    assert_eq!(&*req.instructions, &*instructions);
    assert_eq!(&*req.skills, &*skills);
    assert_eq!(req.runtime, runtime);
    assert!(!req.skills.include_global);
}

#[test]
fn snapshot_defaults_are_empty_except_include_global() {
    let instructions = InstructionSnapshot::default();
    assert!(instructions.files.is_empty());
    assert!(instructions.skipped.is_empty());

    let skills = SkillSnapshot::default();
    assert!(skills.entries.is_empty());
    assert!(skills.skipped.is_empty());
    assert!(skills.include_global);

    let runtime = RuntimeSnapshot::default();
    assert!(runtime.roots.is_empty());
    assert_eq!(runtime.date, "");
    assert_eq!(runtime.platform, "");
}

#[test]
fn prompt_mode_serializes_snake_case() {
    assert_eq!(
        serde_json::to_string(&PromptMode::Composed).unwrap(),
        "\"composed\""
    );
    assert_eq!(
        serde_json::to_string(&PromptMode::Minimal).unwrap(),
        "\"minimal\""
    );
}

#[test]
fn snapshot_enums_serialize_snake_case() {
    assert_eq!(
        serde_json::to_string(&InstructionScope::Workspace).unwrap(),
        "\"workspace\""
    );
    assert_eq!(
        serde_json::to_string(&SkillScope::Workspace).unwrap(),
        "\"workspace\""
    );
    assert_eq!(SkillSource::ProjectRoot.as_str(), "project_root");
    assert_eq!(
        serde_json::to_string(&SkillSource::ProjectRoot).unwrap(),
        "\"project_root\""
    );
    assert_eq!(
        serde_json::to_string(&SkillSkipReason::DescriptionTooLong).unwrap(),
        "\"description_too_long\""
    );
    assert_eq!(
        serde_json::to_string(&SkillSkipReason::OutsideRoot).unwrap(),
        "\"outside_root\""
    );
}

#[test]
fn snapshot_round_trips_through_serde() {
    let snapshot = SkillSnapshot {
        entries: vec![SkillEntry {
            name: "search".into(),
            description: "Search".into(),
            scope: SkillScope::Workspace,
            source: SkillSource::Central,
            body: "body".into(),
            canonical_dir: None,
        }],
        skipped: vec![SkillSkip {
            path: "x".into(),
            reason: SkillSkipReason::TooLarge,
        }],
        include_global: true,
    };

    let json = serde_json::to_string(&snapshot).unwrap();
    let back: SkillSnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(back, snapshot);
}

#[test]
fn request_defaults_to_the_parent_role_and_with_role_overrides_it() {
    let req = ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        1,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/w",
    );
    assert_eq!(req.role, PromptRole::Parent);

    let subagent = req.with_role(PromptRole::Subagent);
    assert_eq!(subagent.role, PromptRole::Subagent);
    assert_eq!(subagent.prompt_mode, PromptMode::Composed);
    assert_eq!(PromptRole::Subagent.as_str(), "subagent");
    assert_eq!(
        serde_json::to_string(&PromptRole::Parent).unwrap(),
        "\"parent\""
    );
}

#[test]
fn request_without_a_serialized_role_reads_as_parent() {
    let req = ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        1,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/w",
    );
    let mut value = serde_json::to_value(&req).unwrap();
    value
        .as_object_mut()
        .expect("a request serializes to an object")
        .remove("role");

    let back: ContextRequest =
        serde_json::from_value(value).expect("an older request still deserializes");
    assert_eq!(back.role, PromptRole::Parent);
}

#[test]
fn a_request_carries_the_memory_snapshot() {
    let req = ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        0,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/w",
    );
    assert!(req.memory.is_empty(), "a new request starts with no memory");

    let snapshot = Arc::new(rsia_extension::MemorySnapshot {
        entries: vec!["alpha".into(), "beta".into()],
    });
    let req = req.with_memory(Arc::clone(&snapshot));
    assert_eq!(req.memory.body(), "alpha\nbeta");

    let encoded = serde_json::to_string(&req).expect("the request serializes");
    assert!(encoded.contains("\"memory\""), "{encoded}");
    let decoded: ContextRequest = serde_json::from_str(&encoded).expect("the request round-trips");
    assert_eq!(decoded.memory, snapshot);
}
