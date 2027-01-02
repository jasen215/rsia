#![allow(dead_code, unused_imports)]
//! p37 acceptance for the durable turn context (spec 37 AC-3, AC-5, AC-20,
//! AC-24).
//!
//! AC-4, AC-25, and AC-30 are covered by `turn_context_store.rs`
//! (`save_then_latest_restores_every_field_and_hash`,
//! `deleting_the_payload_fails_not_found`, `deleting_a_blob_fails_not_found`,
//! `a_tampered_blob_fails_with_blob_mismatch`,
//! `orphan_rows_are_marked_and_do_not_block_latest`). This file adds the
//! attribution, row-failure, frozen-body, and frozen-tool checks.

use std::path::Path;
use std::sync::Arc;

use rsia_core::config::PromptUpdate;
use rsia_core::context::budget::ContextBudget;
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
};
use rsia_core::context::turn_context::{
    FrozenPrompt, ProviderConfigDigest, RuntimeFacts, TurnBuild, TurnContextInput,
    TurnContextStore, TurnContextStoreError, build_turn_context, tool_policy_hash,
};
use rsia_core::domain::SessionBinding;
use rsia_extension::{
    InstructionFile, InstructionScope, InstructionSnapshot, SkillEntry, SkillScope, SkillSnapshot,
    SkillSource, ToolId, ToolSource, ToolSpec,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, Budget, Event, EventId, MessageId, PresetId, PromptMode,
    PromptRole, SandboxMode, SessionEvent, SessionId, Timestamp, TurnContextId, TurnId,
    WorkspaceId,
};
use rsia_storage::index::SqliteIndex;
use rsia_storage::paths::{DataPaths, Overrides, Platform, PlatformEnv, resolve_with};
use rsia_storage::{EventIndex, JsonlEventStore, SqliteTurnContextStore};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const OTHER_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn blob(hex: &str) -> BlobRef {
    BlobRef::parse(hex).unwrap()
}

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

/// The same fixed fixture `turn_context_store.rs` uses: one instruction file
/// and one skill, both with non-empty bodies so the payload has real blobs.
fn build(session: SessionId, turn: TurnId, created_at: i64) -> TurnBuild {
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
        created_at: Timestamp::from_millis(created_at),
    };
    build_turn_context(input).expect("build turn context")
}

struct Fixture {
    _dir: tempfile::TempDir,
    paths: DataPaths,
    index: Arc<SqliteIndex>,
    store: SqliteTurnContextStore,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = data_paths(dir.path());
        std::fs::create_dir_all(&paths.root).unwrap();
        let index = Arc::new(SqliteIndex::open(&paths.db).unwrap());
        let store = SqliteTurnContextStore::new(paths.clone(), Arc::clone(&index));
        Self {
            _dir: dir,
            paths,
            index,
            store,
        }
    }

    /// The root instruction file the daemon would rescan.
    fn root_instruction_file(&self) -> std::path::PathBuf {
        self.paths.root.join("AGENTS.md")
    }

    /// A global `SKILL.md` the daemon would rescan.
    fn skill_file(&self, name: &str) -> std::path::PathBuf {
        self.paths.skills.join(name).join("SKILL.md")
    }
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn every_event_of_a_turn_carries_the_row_id() {
    let fixture = Fixture::new();
    let built = build(SessionId::new(), TurnId::new(), 0);
    fixture.store.save(&built).unwrap();
    let session = built.context.session_id();
    let context_id = built.context.id();

    // AC-3: the event envelope carries the id of the persisted row.
    let index: Arc<dyn EventIndex> = Arc::clone(&fixture.index) as Arc<dyn EventIndex>;
    let log = JsonlEventStore::open(&fixture.paths.sessions).with_index(index);
    for seq in 1..=2_u64 {
        let event = Event::new(
            EventId::new(),
            session,
            seq,
            SessionEvent::TurnStart {
                turn_id: built.context.turn_id(),
                input_message_id: MessageId::new(),
            },
            None,
            None,
            Timestamp::from_millis(seq as i64),
        )
        .unwrap()
        .with_turn_context(context_id);
        log.append(event).unwrap();
    }

    let ids: Vec<String> = fixture
        .index
        .with_connection(|conn| {
            conn.prepare(
                "SELECT turn_context_id FROM events_index \
                 WHERE session_id = ?1 ORDER BY seq",
            )?
            .query_map([session.to_string()], |row| row.get::<_, Option<String>>(0))?
            .collect::<Result<Vec<_>, _>>()
        })
        .unwrap()
        .into_iter()
        .map(|id| id.expect("every event carries a turn context id"))
        .collect();
    assert_eq!(ids, vec![context_id.to_string(), context_id.to_string()]);

    let row_id: String = fixture
        .index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT id FROM turn_contexts WHERE id = ?1",
                [context_id.to_string()],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(row_id, context_id.to_string());
}

#[test]
fn a_row_write_failure_is_reported_and_leaves_the_payload_unstarted() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let built = build(session, TurnId::new(), 0);
    // AC-5: the second insert violates the row primary key, so the turn cannot
    // be reported as started even though its payload was already written.
    fixture.store.save(&built).unwrap();
    assert!(matches!(
        fixture.store.save(&built),
        Err(TurnContextStoreError::RowWriteFailed { .. })
    ));

    // The first row is still the only one, and it still restores.
    let rows: i64 = fixture
        .index
        .with_connection(|conn| {
            conn.query_row("SELECT count(*) FROM turn_contexts", [], |row| row.get(0))
        })
        .unwrap();
    assert_eq!(rows, 1);
    let restored = fixture.store.frozen(built.context.id()).unwrap();
    assert_eq!(restored, *built.frozen);
}

#[test]
fn editing_the_source_files_does_not_change_the_frozen_prompt() {
    let fixture = Fixture::new();
    let built = build(SessionId::new(), TurnId::new(), 0);
    fixture.store.save(&built).unwrap();
    let before = built.frozen.system_text(&built.context).unwrap();

    // AC-20: both source files change after the turn was saved.
    write(&fixture.root_instruction_file(), "rewritten instructions");
    write(&fixture.skill_file("lint"), "rewritten skill body");

    let frozen = fixture.store.frozen(built.context.id()).unwrap();
    assert_eq!(frozen.instructions.files[0].content, "instructions");
    assert_eq!(frozen.skills.entries[0].body, "skill body");
    let re_rendered = frozen.system_text(&built.context).unwrap();
    assert_eq!(re_rendered, before);
    assert!(!re_rendered.contains("rewritten"));
}

#[test]
fn the_payload_tools_are_the_frozen_tool_list_and_hash() {
    let fixture = Fixture::new();
    let built = build(SessionId::new(), TurnId::new(), 0);
    fixture.store.save(&built).unwrap();

    // AC-24: nothing re-resolves the tool table on read; the payload carries
    // the exact specs whose hash the row froze.
    let frozen = fixture.store.frozen(built.context.id()).unwrap();
    assert_eq!(frozen.tools, built.frozen.tools);
    assert_eq!(
        tool_policy_hash(&frozen.tools),
        *built.context.tool_policy_hash()
    );

    // The payload file itself stores the same list.
    let payload_path = fixture
        .paths
        .sessions
        .join(built.context.session_id().to_string())
        .join("turn_contexts")
        .join(format!("{}.json", built.context.id()));
    let payload: FrozenPrompt = FrozenPrompt::from_payload(
        &serde_json::from_str(&std::fs::read_to_string(&payload_path).unwrap()).unwrap(),
        &mut |blob: &BlobRef| {
            let hex = blob.as_str();
            Ok(std::fs::read(fixture.paths.blobs.join(&hex[..2]).join(hex)).unwrap())
        },
    )
    .unwrap();
    assert_eq!(payload.tools, built.frozen.tools);
}
