#![allow(dead_code, unused_imports)]
//! End-to-end coverage for the turn context store (spec 37 AC-4, AC-25, AC-30).
//!
//! A saved context is three artifacts: blobs, a payload file, and a row. These
//! tests save through the public `TurnContextStore` interface and read back
//! through it, so the assertions cover the whole durable path: every frozen
//! field, every hash, payload and blob presence, blob integrity, and orphan
//! hiding.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_core::config::PromptUpdate;
use rsia_core::context::budget::ContextBudget;
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
};
use rsia_core::context::turn_context::{
    FrozenPayload, ProviderConfigDigest, RuntimeFacts, TurnBuild, TurnContextInput,
    TurnContextStore, TurnContextStoreError, build_turn_context,
};
use rsia_core::domain::SessionBinding;
use rsia_extension::{
    InstructionFile, InstructionScope, InstructionSnapshot, SkillEntry, SkillScope, SkillSnapshot,
    SkillSource, ToolId, ToolSource, ToolSpec,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, Budget, PresetId, PromptMode, PromptRole, SandboxMode,
    SessionId, Timestamp, TurnContextId, TurnId, WorkspaceId,
};
use rsia_storage::SqliteTurnContextStore;
use rsia_storage::index::SqliteIndex;
use rsia_storage::paths::{DataPaths, Overrides, Platform, PlatformEnv, resolve_with};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const OTHER_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn blob(hex: &str) -> BlobRef {
    BlobRef::parse(hex).unwrap()
}

/// A `DataPaths` whose root is `<root>/rsia`, resolved through the real
/// resolver with an injected environment.
fn data_paths(root: &Path) -> DataPaths {
    let overrides = Overrides {
        root: Some(root.join("rsia")),
        socket: None,
    };
    let env = PlatformEnv {
        platform: Platform::Unix,
        home: Some(root.join("home")),
        local_app_data: None,
        rsia_home: None,
    };
    resolve_with(&overrides, &env).expect("resolve paths")
}

/// The fixed fixture every test builds: one instruction file and one skill,
/// both with non-empty bodies so the payload has real blobs.
fn build(session: SessionId, turn: TurnId) -> TurnBuild {
    let input = TurnContextInput {
        id: TurnContextId::new(),
        session_id: session,
        turn_id: turn,
        session: SessionBinding {
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            workspace_generation: 3,
            preset_id: PresetId::new(),
            preset_generation: 2,
            preset_prompt_hash: blob(OTHER_SHA256),
            security_profile: None,
        },
        cwd: "/work".to_string(),
        provider: "openai".to_string(),
        model: "gpt-test".to_string(),
        reasoning_effort: None,
        model_limits: ModelLimits::from_config(128_000, 4_096),
        effective_capabilities: rsia_core::config::EffectiveCapabilities::default(),
        model_calibration: Arc::new(ModelCalibrationCell::detached(ModelCalibration::default())),
        catalog_status: CatalogStatus::NotConfigured,
        prefix_tracker: Arc::new(rsia_core::context::prefix::PrefixTracker::detached()),
        prefix_route: "test|model".into(),
        wire_format: rsia_core::config::ReasoningFormat::OpenRouter,
        sandbox_mode: SandboxMode::WorkspaceWrite,
        workspace_trust: rsia_protocol::WorkspaceTrust::Trusted,
        local_operator: true,
        sandbox_facts: None,
        approval_policy: ApprovalPolicy::Ask,
        permission_preset: "standard".to_string(),
        config_generation: 7,
        prompt_update: PromptUpdate::InPlace,
        prompt_mode: PromptMode::Composed,
        prompt_role: PromptRole::Parent,
        tools: vec![ToolSpec::new(
            ToolId::new("skill.manage").unwrap(),
            "skill_manage",
            "Load a skill body by name.",
            serde_json::json!({"type": "object"}),
            ToolSource::Builtin,
        )],
        provider_config_digest: ProviderConfigDigest {
            compat: blob(EMPTY_SHA256),
            reasoning: blob(EMPTY_SHA256),
            timeouts: blob(EMPTY_SHA256),
            retry: blob(EMPTY_SHA256),
        },
        instructions: Arc::new(InstructionSnapshot {
            files: vec![InstructionFile {
                path: "/abs/workspaces/a/SOUL.md".into(),
                logical_path: "workspaces/a/SOUL.md".into(),
                content: "instructions".into(),
                scope: InstructionScope::Workspace,
            }],
            skipped: Vec::new(),
        }),
        skills: Arc::new(SkillSnapshot {
            entries: vec![SkillEntry {
                name: "lint".into(),
                description: "Run the linter".into(),
                scope: SkillScope::Global,
                source: SkillSource::Global,
                body: "skill body".into(),
                canonical_dir: None,
            }],
            skipped: Vec::new(),
            include_global: true,
        }),
        memory: Arc::new(rsia_extension::MemorySnapshot::default()),
        user: None,
        memory_scope: None,
        group_backlog: Vec::new(),
        group_paths: None,
        group_scope: None,
        runtime: RuntimeFacts {
            date: "2026-11-01".into(),
            timezone: "Asia/Shanghai".into(),
            platform: "macos/aarch64".into(),
            version: "0.1.0".into(),
            roots: Vec::new(),
        },
        context_budget: ContextBudget::default(),
        budget_limits: Budget::default(),
        plan_mode: false,
        route: None,
        created_at: Timestamp::from_millis(0),
    };
    build_turn_context(input).expect("build turn context")
}

/// A saved fixture: temp dir, paths, index, store, and the built context.
///
/// The temp dir is returned so the caller keeps it alive; dropping it deletes
/// the artifacts under test.
fn saved_with_index() -> (
    tempfile::TempDir,
    DataPaths,
    Arc<SqliteIndex>,
    SqliteTurnContextStore,
    TurnBuild,
) {
    let dir = tempfile::tempdir().unwrap();
    let paths = data_paths(dir.path());
    std::fs::create_dir_all(&paths.root).unwrap();
    let index = Arc::new(SqliteIndex::open(&paths.db).unwrap());
    let store = SqliteTurnContextStore::new(paths.clone(), Arc::clone(&index));
    let built = build(SessionId::new(), TurnId::new());
    store.save(&built).unwrap();
    (dir, paths, index, store, built)
}

/// A saved fixture without the index handle.
fn saved() -> (
    tempfile::TempDir,
    DataPaths,
    SqliteTurnContextStore,
    TurnBuild,
) {
    let (dir, paths, _index, store, built) = saved_with_index();
    (dir, paths, store, built)
}

/// The on-disk payload file of a built context.
fn payload_file(paths: &DataPaths, built: &TurnBuild) -> PathBuf {
    paths
        .sessions
        .join(built.context.session_id().to_string())
        .join("turn_contexts")
        .join(format!("{}.json", built.context.id()))
}

/// The first instruction blob's path, read from the payload file on disk.
fn frozen_blob_path(paths: &DataPaths, built: &TurnBuild) -> PathBuf {
    let raw = std::fs::read_to_string(payload_file(paths, built)).unwrap();
    let payload: FrozenPayload = serde_json::from_str(&raw).unwrap();
    let hash = payload.instructions[0].blob.as_str();
    paths.blobs.join(&hash[..2]).join(hash)
}

#[test]
fn save_then_latest_restores_every_field_and_hash() {
    let (_dir, _paths, store, built) = saved();
    let restored = store
        .latest(built.context.session_id())
        .unwrap()
        .expect("latest context");

    assert_eq!(*restored.context, *built.context);
    assert_eq!(
        restored.context.prompt_inputs_hash(),
        built.context.prompt_inputs_hash()
    );
    assert_eq!(
        restored.context.system_prompt_hash(),
        built.context.system_prompt_hash()
    );
    assert_eq!(
        restored.context.tool_policy_hash(),
        built.context.tool_policy_hash()
    );
    assert_eq!(
        restored.context.skill_snapshot_hash(),
        built.context.skill_snapshot_hash()
    );
    assert_eq!(restored.frozen.instructions, built.frozen.instructions);
    assert_eq!(restored.frozen.skills, built.frozen.skills);
    assert_eq!(restored.frozen.tools, built.frozen.tools);
    assert_eq!(
        restored.frozen.provider_config_digest,
        built.frozen.provider_config_digest
    );
}

#[test]
fn load_by_id_and_frozen_without_a_session_return_the_same_prompt() {
    let (_dir, _paths, store, built) = saved();
    let loaded = store
        .load(built.context.session_id(), built.context.id())
        .unwrap();
    assert_eq!(*loaded.context, *built.context);
    assert_eq!(loaded.frozen, built.frozen);

    let frozen = store.frozen(built.context.id()).unwrap();
    assert_eq!(frozen, *built.frozen);

    let other = store.load(built.context.session_id(), TurnContextId::new());
    assert!(matches!(other, Err(TurnContextStoreError::NotFound { .. })));
}

#[test]
fn deleting_the_payload_fails_not_found() {
    let (_dir, paths, store, built) = saved();
    std::fs::remove_file(payload_file(&paths, &built)).unwrap();
    assert!(matches!(
        store.latest(built.context.session_id()),
        Err(TurnContextStoreError::NotFound {
            what: "turn_context_payload",
            ..
        })
    ));
}

#[test]
fn deleting_a_blob_fails_not_found() {
    let (_dir, paths, store, built) = saved();
    std::fs::remove_file(frozen_blob_path(&paths, &built)).unwrap();
    assert!(matches!(
        store.latest(built.context.session_id()),
        Err(TurnContextStoreError::NotFound {
            what: "turn_context_blob",
            ..
        })
    ));
}

#[test]
fn a_tampered_blob_fails_with_blob_mismatch() {
    let (_dir, paths, store, built) = saved();
    std::fs::write(frozen_blob_path(&paths, &built), b"tampered").unwrap();
    assert!(matches!(
        store.latest(built.context.session_id()),
        Err(TurnContextStoreError::BlobMismatch { .. })
    ));
}

#[test]
fn orphan_rows_are_marked_and_do_not_block_latest() {
    let (_dir, _paths, index, store, built) = saved_with_index();
    // No turn.start event was written for this row.
    assert_eq!(store.mark_orphans().unwrap(), 1);
    assert!(store.latest(built.context.session_id()).unwrap().is_none());

    let orphan: i64 = index.with_connection(|conn| {
        conn.query_row(
            "SELECT orphan FROM turn_contexts WHERE id = ?1",
            [built.context.id().to_string()],
            |row| row.get(0),
        )
        .unwrap()
    });
    assert_eq!(orphan, 1);

    // A second sweep changes nothing.
    assert_eq!(store.mark_orphans().unwrap(), 0);
}

#[test]
fn the_stored_row_wraps_the_context_with_its_schema() {
    let (_dir, _paths, index, store, built) = saved_with_index();
    let raw: String = index.with_connection(|conn| {
        conn.query_row(
            "SELECT payload FROM turn_contexts WHERE id = ?1",
            [built.context.id().to_string()],
            |row| row.get(0),
        )
        .unwrap()
    });
    let document: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(document["schema"], "rsia.turn-context/v2");
    assert_eq!(
        document["context"]["id"],
        serde_json::json!(built.context.id().to_string())
    );

    // The wrapper decodes back into the same immutable context.
    let restored = store
        .load(built.context.session_id(), built.context.id())
        .unwrap();
    assert_eq!(*restored.context, *built.context);
}
