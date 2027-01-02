#![allow(dead_code, unused_imports)]
//! The one audit line every group tool call produces (spec 110.2 §3.3).
//!
//! Each test runs a real turn through `run_turn` over a frozen read-only group
//! scope, so the assertions observe the line the daemon writes at the runtime's
//! single terminal-outcome site. No line may carry a body, a path, a raw peer
//! id, or a fabricated sender.

#![cfg(unix)]

use crate::support;
use rsia_protocol::RootMode;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_core::domain::{ResolvedWorkspace, SessionBinding, WorkspaceRoot};
use rsia_core::sandbox::{Platform, PlatformInfo, SandboxConfig, SandboxPaths, SandboxService};
use rsia_core::tools::fs::WriteLocks;
use rsia_core::tools::policy::{
    ApprovalNotice, ApprovalRoute, ApprovalRouter, ApprovalSender, GroupToolScope, RouteError,
};
use rsia_core::turn::Meter;
use rsia_daemon::approval::ApprovalHub;
use rsia_daemon::turn::{
    DaemonCompaction, DaemonEventSink, DaemonLogSink, DaemonNoticeSink, DaemonProvider,
    DaemonSessionStore, DaemonShellSessions, GroupAuditFacts, ToolingDeps, TurnTooling, audit_line,
    build_turn_tooling,
};
use rsia_daemon::{McpHost, MemoryStore, TodoWriteStore, WorkspaceLeases};
use rsia_extension::{Capability, ToolCall, ToolId};
use rsia_protocol::{
    ApprovalDecidedPayload, ApprovalRequestedPayload, Budget, GroupToolProfile, PeerId, ToolCallId,
};
use rsia_runtime::{TurnInput, TurnPorts, TurnToolExecutor, run_turn};
use rsia_testkit::ScriptedTurn;
use serde_json::json;
use support::turn_fixture::{TurnFixture, default_input, empty_deployment};
use tempfile::TempDir;

/// An approval sender that never routes a request.
#[derive(Debug, Default)]
struct QuietSender;

impl ApprovalSender for QuietSender {
    fn send_requested(
        &self,
        _notice: ApprovalNotice,
        _route: &ApprovalRoute,
        _payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError> {
        Ok(())
    }

    fn send_decided(
        &self,
        _notice: ApprovalNotice,
        _route: &ApprovalRoute,
        _payload: &ApprovalDecidedPayload,
    ) {
    }
}

/// Everything one audited turn needs, group-scoped or client-scoped.
struct Harness {
    fixture: TurnFixture,
    /// The workspace the group scope pins for this turn.
    _workspace_root: TempDir,
    workspace: PathBuf,
    generation: ResolvedWorkspace,
    binding: SessionBinding,
    sandbox: Arc<SandboxService>,
    sandbox_proxy: Arc<rsia_daemon::sandbox_proxy::SandboxProxyRegistry>,
    approvals: Arc<ApprovalHub>,
    todo: Arc<TodoWriteStore>,
    leases: Arc<WorkspaceLeases>,
    write_locks: Arc<WriteLocks>,
    permissions: Arc<rsia_daemon::PermissionService>,
    memory: Arc<MemoryStore>,
    mcp: Arc<McpHost>,
    scope: Option<GroupToolScope>,
    audit: Option<GroupAuditFacts>,
    approval_timeout_ms: u64,
}

impl Harness {
    /// A group turn whose one call reads the workspace's notes file.
    fn group() -> Self {
        Self::group_with(|workspace| vec![tool_turn(vec![read_call(workspace.join("notes.txt"))])])
    }

    /// A group turn with caller-chosen scripted turns.
    fn group_with(turns: impl FnOnce(&Path) -> Vec<ScriptedTurn>) -> Self {
        Self::new(true, 0, turns)
    }

    /// A group turn with an explicit frozen approval timeout.
    fn group_with_timeout(approval_timeout_ms: u64) -> Self {
        Self::new_with_timeout(true, 0, approval_timeout_ms, |workspace| {
            vec![tool_turn(vec![read_call(workspace.join("notes.txt"))])]
        })
    }

    /// A client turn with no group scope, no audit facts, and one call.
    fn client() -> Self {
        Self::new(false, 0, |workspace| {
            vec![tool_turn(vec![read_call(workspace.join("notes.txt"))])]
        })
    }

    fn new(
        group: bool,
        tool_calls_budget: u32,
        turns: impl FnOnce(&Path) -> Vec<ScriptedTurn>,
    ) -> Self {
        Self::new_with_timeout(group, tool_calls_budget, 60_000, turns)
    }

    fn new_with_timeout(
        group: bool,
        tool_calls_budget: u32,
        approval_timeout_ms: u64,
        turns: impl FnOnce(&Path) -> Vec<ScriptedTurn>,
    ) -> Self {
        let workspace_root = TempDir::new().expect("a workspace parent");
        let workspace = workspace_root.path().join("workspace");
        fs::create_dir_all(&workspace).expect("the workspace root is creatable");
        fs::write(workspace.join("notes.txt"), "the secret body\n").expect("a readable file");

        let turns = turns(&workspace);

        let mut input = default_input();
        input.budget_limits.tool_calls = tool_calls_budget;
        if group {
            // The read-only group scope exposes only these two tools, so the
            // frozen table must hold exactly them.
            input
                .tools
                .retain(|spec| matches!(spec.id.as_str(), "fs.read" | "fs.list"));
        }
        input.tools.sort_by(|left, right| left.id.cmp(&right.id));
        let fixture = TurnFixture::new_with_input(input, turns, "");
        let context = &fixture.build.context;

        let roots = vec![WorkspaceRoot {
            path: workspace.clone(),
            mode: RootMode::Ro,
            primary: true,
        }];
        let generation = ResolvedWorkspace {
            workspace_id: context.workspace_id(),
            generation: context.workspace_generation(),
            roots: roots.clone(),
        };
        let binding = SessionBinding {
            agent_id: context.agent_id(),
            workspace_id: context.workspace_id(),
            workspace_generation: context.workspace_generation(),
            preset_id: context.preset_id(),
            preset_generation: context.preset_generation(),
            preset_prompt_hash: context.preset_prompt_hash().clone(),
            security_profile: None,
        };
        let scope = group.then(|| GroupToolScope::read_only(&[Capability::FsRead], roots, None));
        let audit = scope.as_ref().map(|scope| GroupAuditFacts {
            profile: scope.profile,
            sender: Some(PeerId::new("ou_sender")),
            turn_id: context.turn_id(),
        });

        let data = fixture.temp.root().join("sandbox");
        let sandbox = Arc::new(SandboxService::for_test(
            SandboxConfig::default(),
            SandboxPaths {
                data_root: data.clone(),
                socket: data.join("run/rsia.sock"),
            },
            PlatformInfo {
                platform: Platform::Linux,
                kernel: None,
                os: "linux".into(),
                container: None,
            },
        ));
        let approvals = Arc::new(ApprovalHub::new(
            Arc::new(ApprovalRouter::new()),
            Arc::new(QuietSender),
        ));
        let todo = Arc::new(TodoWriteStore::new(
            Arc::clone(&fixture.store),
            Arc::clone(&fixture.writer),
        ));
        let leases = Arc::new(WorkspaceLeases::new(
            Arc::clone(&fixture.index),
            Arc::clone(&fixture.clock),
        ));
        let memory = Arc::new(MemoryStore::new(fixture.temp.root().join("workspaces")));
        let mcp = McpHost::inactive(Arc::clone(&fixture.log));
        let permission_data = fixture.temp.root().join("permission-data");
        let permissions = Arc::new(rsia_daemon::PermissionService::for_test(
            permission_data.clone(),
            permission_data.join("workspaces"),
        ));

        Self {
            fixture,
            _workspace_root: workspace_root,
            workspace,
            generation,
            binding,
            sandbox,
            sandbox_proxy: Arc::new(rsia_daemon::sandbox_proxy::SandboxProxyRegistry::new(
                Arc::new(rsia_core::sandbox::NoopAudit),
                Arc::clone(&permissions),
            )),
            approvals,
            todo,
            leases,
            write_locks: Arc::new(WriteLocks::new()),
            permissions,
            memory,
            mcp,
            scope,
            audit,
            approval_timeout_ms,
        }
    }

    async fn build(&self) -> TurnTooling {
        let fixture = &self.fixture;
        let meter: Arc<dyn Meter> = fixture.meter.clone();
        let goal_store = Arc::new(rsia_daemon::GoalStore::new(
            Arc::clone(&fixture.store) as Arc<dyn rsia_core::EventStore>,
            Arc::clone(&fixture.writer),
            Arc::clone(&fixture.clock),
            None,
        ));
        let deployment = empty_deployment();
        let shell_sessions = Arc::new(DaemonShellSessions::detached());
        build_turn_tooling(
            &fixture.build,
            &self.binding,
            &self.generation,
            ToolingDeps {
                index: &fixture.index,
                writer: &fixture.writer,
                todo_store: &self.todo,
                goal_store: &goal_store,
                shell_sessions: &shell_sessions,
                goal_turn: rsia_core::tools::goal::GoalToolFacts::default(),
                memory: &self.memory,
                sandbox: &self.sandbox,
                sandbox_proxy: &self.sandbox_proxy,
                deployment: &deployment,
                leases: &self.leases,
                lease_holder: fixture.build.context.session_id(),
                approval_root: fixture.build.context.session_id(),
                host_processes: None,
                approval_anchor: None,
                parent_tool_policy_hash: fixture.build.context.tool_policy_hash().clone(),
                write_locks: &self.write_locks,
                allowed_tool_ids: None,
                approvals: &self.approvals,
                meter,
                clock: Arc::clone(&fixture.clock),
                log: &fixture.log,
                capabilities: if self.scope.is_some() {
                    &[Capability::FsRead]
                } else {
                    &[
                        Capability::FsRead,
                        Capability::FsWrite,
                        Capability::CodeExecute,
                    ]
                },
                task: None,
                mcp: &self.mcp,
                cron: None,
                mcp_specs: &[],
                add_dirs: &[],
                permissions: &self.permissions,
                approval_denied: None,
                approval_timeout_ms: self.approval_timeout_ms,
                group_scope: self.scope.as_ref(),
                group_audit: self.audit.as_ref(),
                approval_key: None,
                client_env: None,
                cron_origin: false,
                excluded_tool_ids: &[],
                excluded_tool_prefixes: &[],
            },
        )
        .await
        .expect("the tooling builds")
    }

    /// Runs the one scripted turn with `tooling` as its executor.
    async fn run(&self, tooling: &TurnTooling) {
        let fixture = &self.fixture;
        let scrubber = rsia_provider::secret::SecretScrubber::new();
        let provider = DaemonProvider::new(fixture.provider.as_ref(), None);
        let events = DaemonEventSink::new(fixture.writer.as_ref());
        let session = DaemonSessionStore::new(
            fixture.store.as_ref(),
            fixture.index.as_ref(),
            fixture.log.as_ref(),
        );
        let notices = DaemonNoticeSink::new(
            fixture.notifier.as_ref(),
            &scrubber,
            fixture.session_warnings.as_ref(),
        );
        let log = DaemonLogSink::new(fixture.log.as_ref(), &scrubber);
        let compaction = DaemonCompaction::new(
            fixture.compaction.as_ref(),
            &session,
            fixture.meter.as_ref(),
            &provider,
            &fixture.abort,
            fixture.clock.as_ref(),
            fixture.ids.as_ref(),
            &log,
            &EmptyBlobReader,
        );
        let input = TurnInput {
            build: &fixture.build,
            input_message_id: fixture.input_message_id,
            abort: &fixture.abort,
            session_budget: Budget::default(),
            max_tool_rounds: 0,
            retry: rsia_core::config::RetryPolicy::default(),
        };
        let ports = TurnPorts {
            provider: &provider,
            tooling: Some(tooling),
            events: &events,
            notices: &notices,
            session: &session,
            meter: fixture.meter.as_ref(),
            session_meter: fixture.session_meter.as_ref(),
            clock: fixture.clock.as_ref(),
            ids: fixture.ids.as_ref(),
            log: &log,
            compaction: &compaction,
            blobs: &EmptyBlobReader,
            inputs: &rsia_runtime::NoTurnInputs,
        };
        run_turn(input, &ports).await.expect("the turn closes");
    }

    /// The log text after the daemon log's queue has drained.
    fn log_text(&self) -> String {
        self.fixture.log.flush();
        fs::read_to_string(self.fixture.log.path()).expect("the daemon log is readable")
    }
}

/// The one `channel.tool` line the log holds.
fn audit_line_of(text: &str) -> &str {
    let mut lines = text.lines().filter(|line| line.contains("channel.tool "));
    let line = lines.next().expect("one channel.tool line");
    assert!(lines.next().is_none(), "exactly one line per call");
    line
}

#[tokio::test]
async fn every_group_tool_call_logs_profile_tool_sender_turn_and_result() {
    let harness = Harness::group();
    let tooling = harness.build().await;
    harness.run(&tooling).await;

    let text = harness.log_text();
    let line = audit_line_of(&text);
    assert!(line.contains("profile=read_only"), "{line}");
    assert!(line.contains("tool=fs.read"), "{line}");
    assert!(line.contains("sender_hash="), "{line}");
    assert!(
        line.contains(&format!("turn={}", tooling.turn_id)),
        "{line}"
    );
    assert!(line.contains("result=ok"), "{line}");
    assert!(!line.contains("ou_sender"), "never the raw peer id: {line}");
    assert!(!line.contains("the secret body"), "never the body: {line}");
}

#[tokio::test]
async fn a_path_argument_is_logged_as_a_hash_not_a_path() {
    let harness = Harness::group();
    let path = harness.workspace.join("notes.txt");
    let tooling = harness.build().await;
    harness.run(&tooling).await;

    let text = harness.log_text();
    let line = audit_line_of(&text);
    let hash = line
        .split("path_hash=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect("the path argument is logged as a hash");
    assert_eq!(hash.len(), 16, "{line}");
    assert!(
        hash.chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase()),
        "lowercase hex: {hash}"
    );
    assert!(
        !line.contains(path.to_string_lossy().as_ref()),
        "never the path: {line}"
    );
    assert!(
        !line.contains('/'),
        "no path separator reaches the line: {line}"
    );
}

#[tokio::test]
async fn a_denied_call_is_logged_as_denied() {
    let harness = Harness::group_with(|workspace| {
        let outside = workspace
            .parent()
            .expect("the workspace has a parent")
            .join("outside.txt");
        fs::write(&outside, "outside\n").expect("the outside file is writable");
        vec![tool_turn(vec![read_call(outside)])]
    });
    let tooling = harness.build().await;
    harness.run(&tooling).await;

    let text = harness.log_text();
    let line = audit_line_of(&text);
    assert!(line.contains("result=denied"), "{line}");
    assert!(line.contains("tool=fs.read"), "{line}");
}

#[tokio::test]
async fn an_execution_error_is_logged_as_error() {
    let harness = Harness::group_with(|workspace| {
        vec![tool_turn(vec![read_call(workspace.join("missing.txt"))])]
    });
    let tooling = harness.build().await;
    harness.run(&tooling).await;

    let text = harness.log_text();
    let line = audit_line_of(&text);
    assert!(line.contains("result=error"), "{line}");
}

#[tokio::test]
async fn a_client_turn_writes_no_audit_line() {
    let harness = Harness::client();
    let tooling = harness.build().await;
    harness.run(&tooling).await;

    let text = harness.log_text();
    assert!(
        !text.contains("channel.tool"),
        "a client turn is not a group turn: {text}"
    );
}

#[test]
fn a_turn_without_a_sender_omits_the_sender_hash() {
    let facts = GroupAuditFacts {
        profile: GroupToolProfile::ReadOnly,
        sender: None,
        turn_id: rsia_protocol::TurnId::new(),
    };
    let line = audit_line(
        &facts,
        &ToolId::new("fs.read").expect("a static tool id"),
        None,
        "ok",
    );
    assert!(!line.contains("sender_hash"), "{line}");
    assert!(line.contains("result=ok"), "{line}");
}

#[tokio::test]
async fn the_parent_turn_scope_lives_on_the_tooling() {
    let harness = Harness::group();
    let tooling = harness.build().await;
    assert_eq!(
        tooling.group_scope().map(|scope| scope.profile),
        Some(GroupToolProfile::ReadOnly)
    );
    assert_eq!(
        tooling.group_audit().map(|facts| facts.turn_id),
        Some(harness.audit.as_ref().expect("audit facts").turn_id)
    );
    assert_eq!(
        tooling.group_audit().and_then(|facts| facts.sender.clone()),
        Some(PeerId::new("ou_sender"))
    );
}

#[tokio::test]
async fn the_frozen_policy_carries_the_channel_timeout() {
    let harness = Harness::group_with_timeout(300_000);
    let tooling = harness.build().await;
    assert_eq!(
        tooling.policy().approval_timeout_ms,
        300_000,
        "the group turn freezes the channel approval timeout in ToolPolicy"
    );
}

/// One scripted turn carrying exactly `calls`.
fn tool_turn(calls: Vec<ToolCall>) -> ScriptedTurn {
    ScriptedTurn::ToolCalls(calls)
}

/// An `fs.read` call for `path`.
fn read_call(path: PathBuf) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new("fs_read").expect("a static wire name"),
        json!({ "path": path }),
    )
}

/// Every `channel.tool` line, in order.
fn audit_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains("channel.tool "))
        .collect()
}

#[tokio::test]
async fn invalid_arguments_are_logged_as_error() {
    let harness = Harness::group_with(|_| {
        vec![tool_turn(vec![ToolCall::new(
            ToolCallId::new(),
            ToolId::new("fs_read").expect("a static wire name"),
            json!({}),
        )])]
    });
    let tooling = harness.build().await;
    harness.run(&tooling).await;

    let text = harness.log_text();
    let lines = audit_lines(&text);
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("tool=fs.read"), "{}", lines[0]);
    assert!(lines[0].contains("result=error"), "{}", lines[0]);
}

#[tokio::test]
async fn a_budget_denied_call_and_its_skipped_siblings_are_audited() {
    let harness = Harness::new(true, 1, |workspace| {
        let call = || read_call(workspace.join("notes.txt"));
        vec![tool_turn(vec![call(), call(), call()])]
    });
    let tooling = harness.build().await;
    harness.run(&tooling).await;

    let text = harness.log_text();
    let lines = audit_lines(&text);
    assert_eq!(lines.len(), 3, "{text}");
    assert!(lines[0].contains("result=ok"), "{}", lines[0]);
    assert!(lines[1].contains("result=denied"), "{}", lines[1]);
    assert!(lines[2].contains("result=denied"), "{}", lines[2]);
}

#[tokio::test]
async fn an_unknown_tool_is_audited_without_a_sender() {
    let harness = Harness::group_with(|_| {
        vec![tool_turn(vec![ToolCall::new(
            ToolCallId::new(),
            ToolId::new("no-such-tool").expect("a wire name"),
            json!({}),
        )])]
    });
    let mut harness = harness;
    if let Some(facts) = harness.audit.as_mut() {
        facts.sender = None;
    }
    let tooling = harness.build().await;
    harness.run(&tooling).await;

    let text = harness.log_text();
    let lines = audit_lines(&text);
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("tool=no-such-tool"), "{}", lines[0]);
    assert!(lines[0].contains("result=error"), "{}", lines[0]);
    assert!(!lines[0].contains("sender_hash"), "{}", lines[0]);
}

/// A blob port that never resolves, for tests that carry no attachments.
struct EmptyBlobReader;

impl rsia_runtime::BlobReader for EmptyBlobReader {
    fn read(&self, _blob: &rsia_protocol::BlobRef) -> Option<Vec<u8>> {
        None
    }
}
