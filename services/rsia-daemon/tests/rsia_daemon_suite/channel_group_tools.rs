#![allow(dead_code, unused_imports)]
//! Group tool scope resolution and end-to-end group tool visibility
//! (spec 110.2 §3.3).
//!
//! The resolver tests drive the real index and filesystem: a frozen scope row,
//! a binding, and a shared directory. The end-to-end tests start real turns
//! through `TurnContextService` and compare the frozen tool table with a direct
//! turn's.

#![cfg(unix)]

use crate::support;
use rsia_protocol::RootMode;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::Arc;

use rsia_channel::ConversationKey;
use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::policy::GroupToolScope;
use rsia_daemon::channel::scope::GroupScopeResolver;
use rsia_daemon::turn_context::TurnStartOptions;
use rsia_extension::{Capability, ToolId};
use rsia_protocol::{
    BindingId, BindingStatus, BotId, ChannelId, ClientId, GroupToolProfile, MemoryInjection,
    PeerId, PromptRole, SessionId, TargetKind, ThreadId, Timestamp, TurnId,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{ChannelBindingRow, ChannelSessionScopeRow};
use rsia_storage::registry::{CreateSession, Registry};
use tempfile::TempDir;

use support::method_fixture::Fixture;

const NOW: i64 = 1_793_232_000_000;

fn workspace_roots(path: &std::path::Path) -> Vec<WorkspaceRoot> {
    vec![WorkspaceRoot {
        path: path.to_path_buf(),
        mode: RootMode::Rw,
        primary: true,
    }]
}

fn preset() -> Vec<Capability> {
    vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]
}

struct ScopeHarness {
    _root: TempDir,
    index: Arc<SqliteIndex>,
    root: PathBuf,
    session: SessionId,
}

impl ScopeHarness {
    fn new(
        frozen: GroupToolProfile,
        frozen_shared: Option<&str>,
        current: GroupToolProfile,
        current_shared: Option<&str>,
    ) -> Self {
        Self::with_kind(
            TargetKind::Group,
            frozen,
            frozen_shared,
            current,
            current_shared,
        )
    }

    fn with_kind(
        kind: TargetKind,
        frozen: GroupToolProfile,
        frozen_shared: Option<&str>,
        current: GroupToolProfile,
        current_shared: Option<&str>,
    ) -> Self {
        let kept = TempDir::new().expect("a temp workspace");
        let root = kept.path().to_path_buf();
        let index = Arc::new(SqliteIndex::open_in_memory().expect("an in-memory index"));
        let session = SessionId::new();
        let binding = ChannelBindingRow {
            binding_id: BindingId::new(),
            channel_id: ChannelId::new("feishu"),
            bot_id: BotId::new("pa"),
            target_kind: kind,
            target_id: PeerId::new("oc_group"),
            label: None,
            status: BindingStatus::Normal,
            memory_injection: MemoryInjection::On,
            tool_profile: current,
            shared_root: current_shared.map(str::to_string),
            paired_at: Timestamp::from_millis(NOW),
            updated_at: Timestamp::from_millis(NOW),
        };
        index.channel_insert_binding(&binding).expect("binding");
        let key = ConversationKey {
            channel_id: binding.channel_id.clone(),
            bot_id: binding.bot_id.clone(),
            target_kind: kind,
            target_id: binding.target_id.clone(),
            thread_id: None::<ThreadId>,
        };
        index
            .channel_insert_session_scope(&ChannelSessionScopeRow {
                session_id: session,
                binding_id: binding.binding_id,
                key,
                tool_profile: frozen,
                shared_root: frozen_shared.map(str::to_string),
                frozen_at: Timestamp::from_millis(NOW),
            })
            .expect("scope");
        Self {
            index,
            session,
            root,
            _root: kept,
        }
    }

    fn path(&self) -> &std::path::Path {
        &self.root
    }

    fn make_dir(&self, name: &str) -> PathBuf {
        let path = self.root.join(name);
        fs::create_dir_all(&path).expect("shared directory");
        path
    }

    fn resolve(&self, group_origin: bool) -> Option<GroupToolScope> {
        GroupScopeResolver::new(Arc::clone(&self.index), None)
            .resolve(
                self.session,
                group_origin,
                &preset(),
                workspace_roots(&self.root),
            )
            .expect("scope resolution")
    }
}

#[test]
fn a_frozen_inherit_scope_narrowed_by_a_read_only_binding_is_read_only() {
    let harness = ScopeHarness::new(
        GroupToolProfile::Inherit,
        None,
        GroupToolProfile::ReadOnly,
        Some("shared"),
    );
    harness.make_dir("shared");

    let scope = harness.resolve(true).expect("a group scope");
    assert_eq!(scope.profile, GroupToolProfile::ReadOnly);
    let allowed: Vec<String> = scope
        .allowed_tools
        .as_ref()
        .expect("read_only has an allow-list")
        .iter()
        .map(|id| id.as_str().to_string())
        .collect();
    assert_eq!(allowed, ["fs.read", "fs.list"]);
}

#[test]
fn a_frozen_read_only_scope_is_not_widened_by_an_inherit_binding() {
    let harness = ScopeHarness::new(
        GroupToolProfile::ReadOnly,
        Some("shared"),
        GroupToolProfile::Inherit,
        None,
    );
    harness.make_dir("shared");

    let scope = harness.resolve(true).expect("a group scope");
    assert_eq!(scope.profile, GroupToolProfile::ReadOnly);
    let shared = harness
        .path()
        .join("shared")
        .canonicalize()
        .expect("canonical");
    assert_eq!(scope.cwd.as_deref(), Some(shared.as_path()));
}

#[test]
fn a_changed_shared_root_closes_the_turn() {
    let harness = ScopeHarness::new(
        GroupToolProfile::ReadOnly,
        Some("first"),
        GroupToolProfile::ReadOnly,
        Some("second"),
    );
    harness.make_dir("first");
    harness.make_dir("second");

    let scope = harness.resolve(true).expect("a group scope");
    assert_eq!(scope.profile, GroupToolProfile::None);
    assert!(scope.capabilities.is_empty());
    assert_eq!(scope.allowed_tools, Some(Vec::new()));
}

#[test]
fn missing_shared_dir_closes_the_turn() {
    let harness = ScopeHarness::new(
        GroupToolProfile::ReadOnly,
        Some("missing"),
        GroupToolProfile::ReadOnly,
        Some("missing"),
    );

    let scope = harness.resolve(true).expect("a group scope");
    assert_eq!(scope.profile, GroupToolProfile::None);
}

#[test]
fn escaping_shared_symlink_closes_the_turn() {
    let harness = ScopeHarness::new(
        GroupToolProfile::ReadOnly,
        Some("escape"),
        GroupToolProfile::ReadOnly,
        Some("escape"),
    );
    let outside = TempDir::new().expect("an outside directory");
    symlink(outside.path(), harness.path().join("escape")).expect("symlink");

    let scope = harness.resolve(true).expect("a group scope");
    assert_eq!(scope.profile, GroupToolProfile::None);
}

#[test]
fn a_shared_root_equal_to_a_workspace_root_closes_the_turn() {
    let harness = ScopeHarness::new(
        GroupToolProfile::ReadOnly,
        Some("."),
        GroupToolProfile::ReadOnly,
        Some("."),
    );

    let scope = harness.resolve(true).expect("a group scope");
    assert_eq!(scope.profile, GroupToolProfile::None);
}

#[test]
fn a_closed_binding_closes_the_turn() {
    let harness = ScopeHarness::new(
        GroupToolProfile::Inherit,
        None,
        GroupToolProfile::Inherit,
        None,
    );
    harness
        .index
        .with_connection(|conn| {
            conn.execute("UPDATE channel_bindings SET status = 'frozen'", [])
                .map(|_| ())
        })
        .expect("close the binding");

    let scope = harness.resolve(true).expect("a group scope");
    assert_eq!(scope.profile, GroupToolProfile::None);
}

#[test]
fn a_group_turn_without_a_frozen_scope_fails_closed() {
    let harness = ScopeHarness::new(
        GroupToolProfile::Inherit,
        None,
        GroupToolProfile::Inherit,
        None,
    );
    let other = SessionId::new();

    let scope = GroupScopeResolver::new(Arc::clone(&harness.index), None)
        .resolve(other, true, &preset(), workspace_roots(harness.path()))
        .expect("scope resolution")
        .expect("a group scope");
    assert_eq!(scope.profile, GroupToolProfile::None);
}

#[test]
fn a_group_origin_turn_with_a_direct_scope_row_fails_closed() {
    let harness = ScopeHarness::with_kind(
        TargetKind::Direct,
        GroupToolProfile::Inherit,
        None,
        GroupToolProfile::Inherit,
        None,
    );

    let scope = harness.resolve(true).expect("a group scope");
    assert_eq!(scope.profile, GroupToolProfile::None);
    assert!(scope.allowed_tools == Some(Vec::new()));
}

#[test]
fn a_group_origin_turn_with_a_closed_direct_binding_fails_closed() {
    let harness = ScopeHarness::with_kind(
        TargetKind::Direct,
        GroupToolProfile::Inherit,
        None,
        GroupToolProfile::Inherit,
        None,
    );
    harness
        .index
        .with_connection(|conn| {
            conn.execute("UPDATE channel_bindings SET status = 'deleted'", [])
                .map(|_| ())
        })
        .expect("close the binding");

    let scope = harness.resolve(true).expect("a group scope");
    assert_eq!(scope.profile, GroupToolProfile::None);
}

#[test]
fn a_local_turn_without_a_frozen_scope_is_not_narrowed() {
    let harness = ScopeHarness::new(
        GroupToolProfile::Inherit,
        None,
        GroupToolProfile::Inherit,
        None,
    );
    let other = SessionId::new();

    let scope = GroupScopeResolver::new(Arc::clone(&harness.index), None)
        .resolve(other, false, &preset(), workspace_roots(harness.path()))
        .expect("scope resolution");
    assert!(scope.is_none());
}

// ---------------------------------------------------------------------------
// End-to-end: the frozen tool table a real group turn runs with.
// ---------------------------------------------------------------------------

fn insert_binding(
    fixture: &Fixture,
    kind: TargetKind,
    target: &str,
    profile: GroupToolProfile,
    shared: Option<&str>,
) -> BindingId {
    let binding = ChannelBindingRow {
        binding_id: BindingId::new(),
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::new("pa"),
        target_kind: kind,
        target_id: PeerId::new(target),
        label: None,
        status: BindingStatus::Normal,
        memory_injection: MemoryInjection::On,
        tool_profile: profile,
        shared_root: shared.map(str::to_string),
        paired_at: Timestamp::from_millis(NOW),
        updated_at: Timestamp::from_millis(NOW),
    };
    fixture
        .index
        .channel_insert_binding(&binding)
        .expect("binding");
    binding.binding_id
}

fn insert_scope(
    fixture: &Fixture,
    session: SessionId,
    binding: BindingId,
    kind: TargetKind,
    profile: GroupToolProfile,
    shared: Option<&str>,
) {
    fixture
        .index
        .channel_insert_session_scope(&ChannelSessionScopeRow {
            session_id: session,
            binding_id: binding,
            key: ConversationKey {
                channel_id: ChannelId::new("feishu"),
                bot_id: BotId::new("pa"),
                target_kind: kind,
                target_id: PeerId::new("oc_group"),
                thread_id: None,
            },
            tool_profile: profile,
            shared_root: shared.map(str::to_string),
            frozen_at: Timestamp::from_millis(NOW),
        })
        .expect("scope");
}

fn new_session(fixture: &Fixture) -> SessionId {
    fixture
        .registry
        .create_session(CreateSession {
            agent_id: fixture.agent.clone(),
            workspace_id: Some(fixture.workspace.clone()),
            cwd: None,
            workspace_generation: None,
            client_id: ClientId::new(),
            preset_id: None,
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "registry".into(),

            security_profile: None,
        })
        .expect("session")
        .session_id
}

fn tool_ids(started: &rsia_daemon::turn_context::TurnStart) -> Vec<String> {
    started
        .build
        .frozen
        .tools
        .iter()
        .map(|spec| spec.id.as_str().to_string())
        .collect()
}

fn start(
    fixture: &Fixture,
    session: SessionId,
    group_origin: bool,
) -> rsia_daemon::turn_context::TurnStart {
    fixture
        .runtime
        .context
        .start_with_options(
            session,
            TurnId::new(),
            TurnStartOptions {
                group_origin,
                ..TurnStartOptions::default()
            },
        )
        .expect("the turn starts")
}

fn primary_root(fixture: &Fixture) -> PathBuf {
    fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace")
        .primary_root
}

#[tokio::test]
async fn channel_group_tools_shrink_exactly_for_each_profile() {
    let fixture = Fixture::new(Vec::new());
    let direct = start(&fixture, fixture.session, false);
    let mut expected_inherit = tool_ids(&direct);
    drop(direct);

    // The three ids every non-`none` group turn removes. `session.search` is not
    // registered in this build, so only `memory.write` and `git.push` are
    // actually present.
    expected_inherit
        .retain(|id| id != "memory.write" && id != "session.search" && id != "git.push");

    let inherit_session = new_session(&fixture);
    let inherit_binding = insert_binding(
        &fixture,
        TargetKind::Group,
        "oc_inherit",
        GroupToolProfile::Inherit,
        None,
    );
    insert_scope(
        &fixture,
        inherit_session,
        inherit_binding,
        TargetKind::Group,
        GroupToolProfile::Inherit,
        None,
    );
    let inherit = start(&fixture, inherit_session, true);
    let inherit_ids = tool_ids(&inherit);
    assert_eq!(inherit_ids, expected_inherit);
    assert!(!inherit_ids.iter().any(|id| id == "memory.write"));
    assert!(!inherit_ids.iter().any(|id| id == "git.push"));
    assert_eq!(
        inherit.group_scope.as_ref().map(|scope| scope.profile),
        Some(GroupToolProfile::Inherit)
    );
    drop(inherit);

    let root = primary_root(&fixture);
    fs::create_dir_all(root.join("shared")).expect("the shared directory");
    let read_only_session = new_session(&fixture);
    let read_only_binding = insert_binding(
        &fixture,
        TargetKind::Group,
        "oc_read",
        GroupToolProfile::ReadOnly,
        Some("shared"),
    );
    insert_scope(
        &fixture,
        read_only_session,
        read_only_binding,
        TargetKind::Group,
        GroupToolProfile::ReadOnly,
        Some("shared"),
    );
    let read_only = start(&fixture, read_only_session, true);
    let read_only_ids = tool_ids(&read_only);
    assert_eq!(
        read_only_ids,
        ["fs.list".to_string(), "fs.read".to_string()]
    );
    let shared = root
        .join("shared")
        .canonicalize()
        .expect("canonical shared");
    assert_eq!(
        read_only.build.context.cwd(),
        shared.to_string_lossy(),
        "the read_only turn runs in the shared directory"
    );
    assert_eq!(
        read_only.build.frozen.runtime.roots,
        vec![format!("{} (ro, primary)", shared.display())],
        "the shared directory is the only runtime root"
    );
    drop(read_only);

    // A local attach has no channel origin, but the frozen group row still
    // pins the read-only posture.
    let local = start(&fixture, read_only_session, false);
    assert_eq!(
        tool_ids(&local),
        ["fs.list".to_string(), "fs.read".to_string()]
    );
    drop(local);

    let none_session = new_session(&fixture);
    let none_binding = insert_binding(
        &fixture,
        TargetKind::Group,
        "oc_none",
        GroupToolProfile::None,
        None,
    );
    insert_scope(
        &fixture,
        none_session,
        none_binding,
        TargetKind::Group,
        GroupToolProfile::None,
        None,
    );
    let none = start(&fixture, none_session, true);
    assert!(tool_ids(&none).is_empty());
}

#[tokio::test]
async fn a_dm_scope_row_does_not_narrow_the_turn() {
    let fixture = Fixture::new(Vec::new());
    let baseline = start(&fixture, fixture.session, false);
    let baseline_tools = tool_ids(&baseline);
    let baseline_prompt = baseline.build.context.prompt_inputs_hash().clone();
    let baseline_tool = baseline.build.context.tool_policy_hash().clone();
    assert!(baseline_tools.iter().any(|id| id == "memory.write"));
    drop(baseline);

    let dm_session = new_session(&fixture);
    let dm_binding = insert_binding(
        &fixture,
        TargetKind::Direct,
        "oc_dm",
        GroupToolProfile::Inherit,
        None,
    );
    insert_scope(
        &fixture,
        dm_session,
        dm_binding,
        TargetKind::Direct,
        GroupToolProfile::Inherit,
        None,
    );
    let dm = start(&fixture, dm_session, false);

    assert_eq!(tool_ids(&dm), baseline_tools);
    assert!(
        tool_ids(&dm).iter().any(|id| id == "memory.write"),
        "a DM turn keeps memory.write"
    );
    assert!(dm.group_scope.is_none(), "a DM turn has no group record");
    assert_eq!(dm.build.context.prompt_inputs_hash(), &baseline_prompt);
    assert_eq!(dm.build.context.tool_policy_hash(), &baseline_tool);
}

/// Creates a subagent child of `parent` with the default preset.
fn new_child(fixture: &Fixture, parent: SessionId) -> SessionId {
    fixture
        .registry
        .create_session(CreateSession {
            agent_id: fixture.agent.clone(),
            workspace_id: Some(fixture.workspace.clone()),
            cwd: None,
            workspace_generation: None,
            client_id: ClientId::new(),
            preset_id: None,
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: Some(parent),
            delegation_depth: 1,
            origin: "subagent".into(),

            security_profile: None,
        })
        .expect("child session")
        .session_id
}

#[tokio::test]
async fn a_read_only_parent_subagent_inherits_the_same_scope() {
    let fixture = Fixture::new(Vec::new());
    let root = primary_root(&fixture);
    fs::create_dir_all(root.join("shared")).expect("the shared directory");
    let parent_session = new_session(&fixture);
    let binding = insert_binding(
        &fixture,
        TargetKind::Group,
        "oc_parent",
        GroupToolProfile::ReadOnly,
        Some("shared"),
    );
    insert_scope(
        &fixture,
        parent_session,
        binding,
        TargetKind::Group,
        GroupToolProfile::ReadOnly,
        Some("shared"),
    );
    let parent = start(&fixture, parent_session, true);
    let parent_ids = tool_ids(&parent);
    assert_eq!(parent_ids, ["fs.list".to_string(), "fs.read".to_string()]);
    let inherited = parent.group_scope.clone().expect("the parent has a scope");

    let child = new_child(&fixture, parent_session);
    let started = fixture
        .runtime
        .context
        .start_with_options(
            child,
            TurnId::new(),
            TurnStartOptions {
                role: PromptRole::Subagent,
                allowed_tool_ids: Some(vec![
                    ToolId::new("fs.read").expect("a static tool id"),
                    ToolId::new("fs.list").expect("a static tool id"),
                ]),
                inherited_group_scope: Some(inherited),
                ..TurnStartOptions::default()
            },
        )
        .expect("the child starts");
    let child_ids: Vec<String> = tool_ids(&started)
        .into_iter()
        .filter(|id| id != "task.complete")
        .collect();
    assert_eq!(
        child_ids, parent_ids,
        "the child cannot widen the parent scope"
    );
    assert_eq!(
        started.group_scope.as_ref().map(|scope| scope.profile),
        Some(GroupToolProfile::ReadOnly),
        "the inherited scope is the child's scope"
    );
}

#[tokio::test]
async fn an_inherit_parent_subagent_keeps_the_delegated_allowlist() {
    let fixture = Fixture::new(Vec::new());
    let parent_session = new_session(&fixture);
    let binding = insert_binding(
        &fixture,
        TargetKind::Group,
        "oc_inherit_parent",
        GroupToolProfile::Inherit,
        None,
    );
    insert_scope(
        &fixture,
        parent_session,
        binding,
        TargetKind::Group,
        GroupToolProfile::Inherit,
        None,
    );
    let parent = start(&fixture, parent_session, true);
    let inherited = parent.group_scope.clone().expect("the parent has a scope");

    // Exactly what `subagent_child_tools` derives: the parent's visible set
    // minus the parent-only tools.
    let child_tools: Vec<ToolId> = tool_ids(&parent)
        .into_iter()
        .filter(|id| id != "task.delegate")
        .map(|id| ToolId::new(id).expect("a static tool id"))
        .collect();

    let child = new_child(&fixture, parent_session);
    let started = fixture
        .runtime
        .context
        .start_with_options(
            child,
            TurnId::new(),
            TurnStartOptions {
                role: PromptRole::Subagent,
                allowed_tool_ids: Some(child_tools.clone()),
                inherited_group_scope: Some(inherited),
                ..TurnStartOptions::default()
            },
        )
        .expect("the child starts");

    let child_ids = tool_ids(&started);
    let mut expected: Vec<String> = child_tools
        .iter()
        .map(|id| id.as_str().to_string())
        .collect();
    expected.push("task.complete".to_string());
    expected.sort();
    assert_eq!(
        child_ids, expected,
        "the child keeps only the delegated tools"
    );
    assert!(
        !child_ids.iter().any(|id| id == "task.delegate"),
        "a child never inherits the delegate arm"
    );
}

#[tokio::test]
async fn a_none_parent_subagent_inherits_no_tools() {
    let fixture = Fixture::new(Vec::new());
    let parent_session = new_session(&fixture);
    let binding = insert_binding(
        &fixture,
        TargetKind::Group,
        "oc_none_parent",
        GroupToolProfile::None,
        None,
    );
    insert_scope(
        &fixture,
        parent_session,
        binding,
        TargetKind::Group,
        GroupToolProfile::None,
        None,
    );
    let parent = start(&fixture, parent_session, true);
    assert!(tool_ids(&parent).is_empty());
    let inherited = parent.group_scope.clone().expect("the parent has a scope");

    let child = new_child(&fixture, parent_session);
    let started = fixture
        .runtime
        .context
        .start_with_options(
            child,
            TurnId::new(),
            TurnStartOptions {
                role: PromptRole::Subagent,
                inherited_group_scope: Some(inherited),
                ..TurnStartOptions::default()
            },
        )
        .expect("the child starts");

    assert_eq!(
        tool_ids(&started),
        ["task.complete".to_string()],
        "a none parent leaves a child only its completion tool"
    );
    assert_eq!(
        started.group_scope.as_ref().map(|scope| scope.profile),
        Some(GroupToolProfile::None)
    );
}
