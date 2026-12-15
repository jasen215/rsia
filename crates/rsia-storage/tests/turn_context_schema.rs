#![allow(dead_code, unused_imports)]
//! Migration 0004 shapes `turn_contexts`, `events_index.turn_context_id`, and
//! the seeded permission presets, and the config generation reader.

use rsia_storage::index::SqliteIndex;

#[test]
fn migration_0004_creates_the_turn_context_row_and_keeps_old_data_safe() {
    let index = SqliteIndex::open_in_memory().unwrap();
    assert_eq!(
        index.schema_version().unwrap(),
        rsia_storage::SCHEMA_VERSION
    );
    index.with_connection(|conn| {
        let columns: Vec<String> = conn
            .prepare("PRAGMA table_info(turn_contexts)")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            columns,
            [
                "id",
                "session_id",
                "turn_id",
                "config_generation",
                "payload",
                "orphan",
                "created_at"
            ]
        );
        let count: i64 = conn
            .query_row("SELECT count(*) FROM permission_presets", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 3);
    });
}

#[test]
fn config_generation_defaults_to_zero_and_follows_publications() {
    let index = SqliteIndex::open_in_memory().unwrap();
    assert_eq!(index.config_generation().unwrap(), 0);
    index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO config_publications (generation) VALUES (7)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO config_publications (generation) VALUES (9)",
            [],
        )
        .unwrap();
    });
    assert_eq!(index.config_generation().unwrap(), 9);
}

#[test]
fn permission_presets_are_read_by_name() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let row = index.permission_preset("workspace-write").unwrap().unwrap();
    assert_eq!(row.sandbox, "workspace_write");
    assert_eq!(row.approval, "ask");
    assert!(index.permission_preset("missing").unwrap().is_none());
}

// ---------------------------------------------------------------------------
// Row schema v2: the context no longer carries `workspace_kind`, but a v1 row
// still reads.
// ---------------------------------------------------------------------------

use std::sync::Arc;

use rsia_core::config::PromptUpdate;
use rsia_core::context::budget::ContextBudget;
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimitSource, ModelLimits,
};
use rsia_core::context::turn_context::{
    ProviderConfigDigest, RuntimeFacts, TurnBuild, TurnContextInput, TurnContextStore,
    build_turn_context,
};
use rsia_core::domain::SessionBinding;
use rsia_extension::{InstructionSnapshot, SkillSnapshot};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, Budget, PresetId, PromptMode, PromptRole, SandboxMode,
    SessionId, Timestamp, TurnContextId, TurnId, WorkspaceId,
};
use rsia_storage::SqliteTurnContextStore;
use rsia_storage::paths::{DataPaths, Overrides, Platform, PlatformEnv, resolve_with};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn blob() -> BlobRef {
    BlobRef::parse(EMPTY_SHA256).unwrap()
}

fn data_paths(root: &std::path::Path) -> DataPaths {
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

/// A resolved-limit fixture with every field spelled out.
fn sample_limits(context_window: u32, model_max_output_tokens: u32) -> ModelLimits {
    ModelLimits {
        context_window,
        model_max_output_tokens,
        max_input_tokens: None,
        output_counts_in_window: true,
        turn_output_reservation: model_max_output_tokens,
        input_limit: context_window.saturating_sub(model_max_output_tokens),
        window_source: ModelLimitSource::Config,
        input_source: ModelLimitSource::Config,
        fallback: false,
    }
}

fn fixture_build() -> TurnBuild {
    fixture_build_with_limits(sample_limits(128_000, 4_096))
}

fn fixture_build_with_limits(model_limits: ModelLimits) -> TurnBuild {
    build_turn_context(TurnContextInput {
        id: TurnContextId::new(),
        session_id: SessionId::new(),
        turn_id: TurnId::new(),
        session: SessionBinding {
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            workspace_generation: 1,
            preset_id: PresetId::new(),
            preset_generation: 1,
            preset_prompt_hash: blob(),
            security_profile: None,
        },
        cwd: "/work".to_string(),
        provider: "test".to_string(),
        model: "test-model".to_string(),
        reasoning_effort: None,
        model_limits,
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
        config_generation: 1,
        prompt_update: PromptUpdate::InPlace,
        prompt_mode: PromptMode::Composed,
        prompt_role: PromptRole::Parent,
        tools: Vec::new(),
        provider_config_digest: ProviderConfigDigest {
            compat: blob(),
            reasoning: blob(),
            timeouts: blob(),
            retry: blob(),
        },
        instructions: Arc::new(InstructionSnapshot::default()),
        skills: Arc::new(SkillSnapshot::default()),
        memory: Arc::new(rsia_extension::MemorySnapshot::default()),
        user: None,
        memory_scope: Some(WorkspaceId::parse("workspace-a").unwrap()),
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
    })
    .expect("build turn context")
}

#[test]
fn the_row_schema_stays_v2_and_carries_resolved_limits() {
    let build = fixture_build_with_limits(sample_limits(131_072, 8192));
    assert_eq!(build.context.model_context_window(), 131_072);
    assert_eq!(build.context.model_max_output_tokens(), 8192);
    assert_eq!(
        rsia_core::context::turn_context::TURN_CONTEXT_ROW_SCHEMA,
        "rsia.turn-context/v2"
    );
}

/// A saved fixture: the temp dir keeps the artifacts alive, the index lets a
/// test rewrite the stored wrapper, and the build names the expected context.
fn saved() -> (
    tempfile::TempDir,
    Arc<SqliteIndex>,
    SqliteTurnContextStore,
    TurnBuild,
) {
    let dir = tempfile::tempdir().unwrap();
    let paths = data_paths(dir.path());
    std::fs::create_dir_all(&paths.root).unwrap();
    let index = Arc::new(SqliteIndex::open(&paths.db).unwrap());
    let store = SqliteTurnContextStore::new(paths, Arc::clone(&index));
    let build = fixture_build();
    store.save(&build).unwrap();
    (dir, index, store, build)
}

fn stored_payload(index: &SqliteIndex, build: &TurnBuild) -> String {
    index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT payload FROM turn_contexts WHERE id = ?1",
                [build.context.id().to_string()],
                |row| row.get(0),
            )
        })
        .unwrap()
}

fn replace_payload(index: &SqliteIndex, build: &TurnBuild, payload: &str) {
    index
        .with_connection(|conn| {
            conn.execute(
                "UPDATE turn_contexts SET payload = ?1 WHERE id = ?2",
                rusqlite::params![payload, build.context.id().to_string()],
            )
        })
        .unwrap();
}

#[test]
fn a_v1_row_with_workspace_kind_still_reads() {
    let (_dir, index, store, build) = saved();
    let mut v1: serde_json::Value = serde_json::from_str(&stored_payload(&index, &build)).unwrap();
    v1["schema"] = serde_json::json!("rsia.turn-context/v1");
    v1["context"]["workspace_kind"] = serde_json::json!("code");
    replace_payload(&index, &build, &serde_json::to_string(&v1).unwrap());

    let parsed = store
        .load(build.context.session_id(), build.context.id())
        .unwrap();
    assert_eq!(parsed.context.id(), build.context.id());
    assert_eq!(*parsed.context, *build.context);
}

#[test]
fn a_new_row_is_written_as_v2_without_workspace_kind() {
    let (_dir, index, _store, build) = saved();
    let value: serde_json::Value = serde_json::from_str(&stored_payload(&index, &build)).unwrap();
    assert_eq!(value["schema"], "rsia.turn-context/v2");
    assert!(value["context"].get("workspace_kind").is_none());
}

#[test]
fn a_v2_row_without_memory_scope_reads_none() {
    let (_dir, index, store, build) = saved();
    let mut value: serde_json::Value =
        serde_json::from_str(&stored_payload(&index, &build)).unwrap();
    value["context"]
        .as_object_mut()
        .unwrap()
        .remove("memory_scope");
    replace_payload(&index, &build, &serde_json::to_string(&value).unwrap());

    let parsed = store
        .load(build.context.session_id(), build.context.id())
        .unwrap();
    assert_eq!(parsed.context.memory_scope(), None);
}

#[test]
fn a_new_row_keeps_the_memory_scope() {
    let (_dir, index, store, build) = saved();
    let value: serde_json::Value = serde_json::from_str(&stored_payload(&index, &build)).unwrap();
    assert_eq!(value["schema"], "rsia.turn-context/v2");
    assert_eq!(
        value["context"]["memory_scope"],
        serde_json::json!("workspace-a")
    );

    let parsed = store
        .load(build.context.session_id(), build.context.id())
        .unwrap();
    let expected = WorkspaceId::parse("workspace-a").unwrap();
    assert_eq!(parsed.context.memory_scope(), Some(&expected));
}
