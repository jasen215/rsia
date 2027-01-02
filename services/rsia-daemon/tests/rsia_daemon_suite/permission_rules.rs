#![allow(dead_code, unused_imports)]
#![cfg(unix)]
//! Project rule persistence, `approval.respond` scopes, one-shot mounts, and
//! the rule-management methods (spec 45.2 §3.6-§3.8).
//!
//! Most tests drive the real method fixture: a pending approval is registered
//! through the broker and answered through `ApprovalRespondHandler`, so the
//! assertions are about the files, notices, and outcomes a client would cause.
//! Three tests run a full scripted turn, because only the gate can show the
//! audit line, the one-shot mount reaching the fs tool, and a `Deny` rule
//! suppressing `approval.requested` entirely.

use rsia_protocol::RootMode;

use crate::support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rsia_core::permissions::{
    ClassifiedPath, OneShotRoot, PathAccess, PathClass, PermissionDecision, PermissionFacts,
    PermissionMatcher, PermissionScope, evaluate,
};
use rsia_core::sandbox::proxy::NetworkTarget;
use rsia_core::tools::policy::{
    ApprovalContext, ApprovalDenyReason, ApprovalNeed, ApprovalOutcome, ApprovalRequest,
    ApprovalRequestMeta, ApprovalSuggestion, PathCheck, PathDenySet, PermissionEvaluator,
    PolicyClock,
};
use rsia_core::turn::AbortCell;
use rsia_daemon::{
    ConnectionContext, Handler, PermissionService, RequestMeta, RulesListHandler,
    RulesRevokeHandler, SESSION_GRANT_LIMIT, SecurityStatusHandler, TurnPermissionEvaluator,
};
use rsia_extension::{SeamFuture, ToolCall, ToolId};
use rsia_protocol::{
    ApprovalAction, ApprovalDisplayView, ApprovalId, ApprovalKind, ApprovalPolicy, ErrorCode,
    ErrorObject, Notification, PermissionEffect, PermissionMatcherView, RulesAddParams,
    RulesListParams, SessionEvent, SessionId, Timestamp, ToolCallId, WorkspaceId,
};
use rsia_storage::registry::Registry as _;
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use support::method_fixture::{Fixture, pending_request, user_message};
use tokio::sync::mpsc::Receiver;
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// A clock that never reaches a deadline, so only the decision resolves.
struct FrozenClock;

impl PolicyClock for FrozenClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(1)
    }

    fn sleep_until(&self, _deadline: Timestamp) -> SeamFuture<'_, ()> {
        Box::pin(std::future::pending::<()>())
    }
}

fn command_suggestion(argv: &[&str]) -> ApprovalSuggestion {
    let argv: Vec<String> = argv.iter().map(|token| (*token).to_owned()).collect();
    ApprovalSuggestion {
        scope: PermissionScope::Project,
        matcher: PermissionMatcher::CommandPrefix { argv: argv.clone() },
        summary: format!("always allow {} (this project)", argv.join(" ")),
    }
}

/// The same command suggestion at the user layer.
fn user_command_suggestion(argv: &[&str]) -> ApprovalSuggestion {
    let suggestion = command_suggestion(argv);
    ApprovalSuggestion {
        scope: PermissionScope::User,
        summary: suggestion
            .summary
            .replace("(this project)", "(all workspaces)"),
        ..suggestion
    }
}

fn path_suggestion(path: &Path, access: PathAccess) -> ApprovalSuggestion {
    let verb = match access {
        PathAccess::Read => "read",
        PathAccess::Write => "write",
    };
    ApprovalSuggestion {
        scope: PermissionScope::Project,
        matcher: PermissionMatcher::Path {
            path: path.to_path_buf(),
            access,
        },
        summary: format!("always allow {verb} {} (this project)", path.display()),
    }
}

fn meta(suggestions: Vec<ApprovalSuggestion>) -> ApprovalRequestMeta {
    ApprovalRequestMeta {
        rememberable: !suggestions.is_empty(),
        rule_resolvable: !suggestions.is_empty(),
        session_rememberable: !suggestions.is_empty(),
        suggestions,
    }
}

fn project_permissions(fixture: &Fixture, workspace: WorkspaceId) -> PathBuf {
    fixture
        .paths
        .workspaces
        .join(workspace.to_string())
        .join("PERMISSIONS.toml")
}

/// Writes the project rule file verbatim, creating the workspace directory.
fn seed_project_file(fixture: &Fixture, body: &str) -> PathBuf {
    let path = project_permissions(fixture, fixture.workspace.clone());
    std::fs::create_dir_all(path.parent().expect("the workspace directory"))
        .expect("the project directory");
    std::fs::write(&path, body).expect("the rule file");
    path
}

async fn accepting_conn(fixture: &Fixture) -> ConnectionContext {
    let conn = fixture.conn();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the connection accepts approvals");
    conn
}

/// Register one real pending approval and spawn its wait.
async fn begin_pending(
    fixture: &Fixture,
    meta: ApprovalRequestMeta,
) -> (ApprovalId, JoinHandle<ApprovalOutcome>) {
    fixture
        .approvals
        .router()
        .register_approver(fixture.session, 1);
    let request = ApprovalRequest {
        meta,
        ..pending_request(fixture.session, fixture.agent.clone())
    };
    let broker = Arc::clone(fixture.approvals.broker());
    let clock = Arc::new(FrozenClock);
    let abort = Arc::new(AbortCell::new());
    let handle = tokio::spawn(async move {
        broker
            .request(request, clock.as_ref(), abort.as_ref())
            .await
            .into_parts()
            .0
    });
    let approval_id = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(view) = fixture
                .approvals
                .broker()
                .pending_views(fixture.session)
                .first()
            {
                return view.approval_id;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the approval registers");
    (approval_id, handle)
}

async fn respond(
    fixture: &Fixture,
    conn: &ConnectionContext,
    approval_id: ApprovalId,
    decision: &str,
    scope: Option<&str>,
    remember: bool,
) -> Result<Value, ErrorObject> {
    let mut params = json!({
        "approval_id": approval_id,
        "decision": decision,
    });
    if let Some(scope) = scope {
        params["scope"] = json!(scope);
    }
    if remember {
        params["remember"] = json!(true);
    }
    fixture
        .approval_respond_handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
}

/// Answers one pending approval with the explicit `grant` scope.
async fn respond_grant(
    fixture: &Fixture,
    conn: &ConnectionContext,
    approval_id: ApprovalId,
    grant: &str,
) -> Result<Value, ErrorObject> {
    fixture
        .approval_respond_handler()
        .handle(
            json!({
                "approval_id": approval_id,
                "decision": "allow",
                "grant": grant,
            }),
            &RequestMeta::default(),
            conn,
        )
        .await
}

fn command_facts<'a>(
    tool: &'a ToolId,
    hook: &'a ApprovalContext,
    command: &'a [String],
) -> PermissionFacts<'a> {
    PermissionFacts {
        tool_id: tool,
        approval_policy: ApprovalPolicy::Ask,
        always_ask: false,
        always_exempt: false,
        hook,
        command: Some(command),
        paths: &[],
        force_write: false,
        risk_kinds: &[],
        session_grants: &[],
        workspace_roots: &[],
        require_all_targets: false,
        full_disk_read: false,
    }
}

fn decide_command(fixture: &Fixture, argv: &[&str]) -> PermissionDecision {
    let tool = ToolId::new("shell.exec").expect("static tool id");
    let hook = ApprovalContext {
        need: ApprovalNeed::NotRequired,
        meta: ApprovalRequestMeta::default(),
        command: None,
        command_display: None,
    };
    let argv: Vec<String> = argv.iter().map(|token| (*token).to_owned()).collect();
    let evaluator = TurnPermissionEvaluator::new(
        Arc::clone(&fixture.runtime.permissions),
        fixture.workspace.clone(),
    );
    let facts = command_facts(&tool, &hook, &argv);
    evaluate(&facts, &evaluator.snapshot(), evaluator.defaults())
}

fn command_matcher(argv: &[&str]) -> PermissionMatcherView {
    PermissionMatcherView::CommandPrefix {
        argv: argv.iter().map(|token| (*token).to_owned()).collect(),
    }
}

fn add_rule(
    fixture: &Fixture,
    scope: rsia_protocol::PermissionScope,
    effect: PermissionEffect,
    matcher: PermissionMatcherView,
) -> rsia_protocol::PermissionRuleView {
    fixture
        .runtime
        .permissions
        .add(
            Some(fixture.workspace.clone()),
            RulesAddParams {
                scope,
                effect,
                matcher,
                note: None,
                expires_at: None,
            },
        )
        .map(|rule| fixture.runtime.permissions.rule_view(&rule, &[]))
        .expect("the rule is storable")
}

fn snapshot_has_command(fixture: &Fixture, argv: &[&str]) -> bool {
    let expected: Vec<String> = argv.iter().map(|token| (*token).to_owned()).collect();
    fixture
        .runtime
        .permissions
        .snapshot(Some(fixture.workspace.clone()))
        .project
        .iter()
        .any(|rule| matches!(&rule.matcher, PermissionMatcher::CommandPrefix { argv } if argv == &expected))
}

fn write_project_rule_file(fixture: &Fixture) -> PathBuf {
    let path = project_permissions(fixture, fixture.workspace.clone());
    std::fs::create_dir_all(&path).expect("a directory where the rule file belongs");
    path
}

async fn next_method(rx: &mut Receiver<Notification>, method: &str) -> Notification {
    timeout(Duration::from_secs(20), async {
        loop {
            let notice = rx.recv().await.expect("the connection stays open");
            if notice.method == method {
                return notice;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {method} notification within 20s"))
}

/// Drain notices until `method` arrives, returning everything seen.
async fn drain_until(rx: &mut Receiver<Notification>, method: &str) -> Vec<Notification> {
    let mut seen = Vec::new();
    timeout(Duration::from_secs(20), async {
        loop {
            let notice = rx.recv().await.expect("the connection stays open");
            let done = notice.method == method;
            seen.push(notice);
            if done {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {method} notification within 20s"));
    seen
}

fn tool_messages(fixture: &Fixture) -> Vec<rsia_protocol::SessionMessage> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message) if message.role == rsia_protocol::MessageRole::Tool => {
                Some(message)
            }
            _ => None,
        })
        .collect()
}

/// One scripted tool call followed by a closing text turn.
fn tool_turn(call: ToolCall) -> Vec<ScriptedTurn> {
    vec![
        ScriptedTurn::ToolCalls(vec![call]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]
}

/// Set `workspace_write = "ask"` and publish it, so a contained interpreter
/// still asks and the rule or cache has a prompt to answer.
async fn ask_for_every_workspace_write(fixture: &Fixture) {
    let config_file = fixture.paths.root.join("config.toml");
    let mut config = std::fs::read_to_string(&config_file).expect("the deployment document");
    config.push_str("\n[permissions]\nworkspace_write = \"ask\"\n");
    std::fs::write(&config_file, config).expect("the deployment document is writable");
    let handler = rsia_daemon::ConfigApplyHandler::new(fixture.shared(true));
    handler
        .handle(json!({}), &RequestMeta::default(), &fixture.conn())
        .await
        .expect("config.apply succeeds");
}

fn shell_call(argv: &[&str]) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new("shell_exec").expect("a non-empty tool id"),
        json!({ "argv": argv }),
    )
}

/// Start one scripted turn and return its approval id and suggestions.
async fn start_approval_turn(
    fixture: &mut Fixture,
    conn: &ConnectionContext,
    text: &str,
) -> (ApprovalId, Value) {
    let (params, _) = user_message(text);
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
        .expect("the turn starts");
    let requested = timeout(Duration::from_secs(10), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            match notice.method.as_str() {
                "approval.requested" => return notice,
                "turn.finished" => {
                    let tools = tool_messages(fixture);
                    panic!("the turn ended without asking: {tools:?}");
                }
                _ => {}
            }
        }
    })
    .await
    .expect("an approval request or a finished turn");
    let payload = requested.params["payload"].clone();
    let approval_id: ApprovalId =
        serde_json::from_value(payload["approval_id"].clone()).expect("an approval id");
    (approval_id, payload)
}

#[tokio::test]
async fn a_writes_the_project_rule_and_the_next_same_prefix_call_is_silent() {
    let mut fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let (approval_id, pending) =
        begin_pending(&fixture, meta(vec![command_suggestion(&["cargo", "test"])])).await;

    respond(
        &fixture,
        &conn,
        approval_id,
        "allow",
        Some("project"),
        false,
    )
    .await
    .expect("the scoped allow is accepted");
    assert!(
        matches!(
            pending.await.expect("the wait resolves"),
            ApprovalOutcome::Allowed { .. }
        ),
        "the approval is allowed"
    );

    let text = std::fs::read_to_string(project_permissions(&fixture, fixture.workspace.clone()))
        .expect("the project rule file is written");
    assert!(text.contains("schema = \"rsia.permissions/v1\""), "{text}");
    assert!(text.contains("id = \"prm_"), "{text}");
    assert!(text.contains("[rules.matcher]"), "{text}");
    assert!(text.contains("type = \"command_prefix\""), "{text}");
    assert!(text.contains("\"cargo\""), "{text}");
    assert!(text.contains("\"test\""), "{text}");
    assert!(snapshot_has_command(&fixture, &["cargo", "test"]));
    assert!(
        matches!(
            decide_command(&fixture, &["cargo", "test", "--release"]),
            PermissionDecision::AllowRule(_)
        ),
        "the rule answers the next same-prefix call without a prompt"
    );

    let notice = next_method(&mut fixture.inbound, "notice.appended").await;
    assert_eq!(notice.params["payload"]["kind"], "approval_rule");
    assert!(
        notice.params["payload"]["text"]
            .as_str()
            .is_some_and(|text| text.contains("rsia permissions revoke last")),
        "{}",
        notice.params
    );
}

#[tokio::test]
async fn o_writes_nothing_and_the_same_call_still_asks_next_time() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let (approval_id, pending) =
        begin_pending(&fixture, meta(vec![command_suggestion(&["cargo", "test"])])).await;

    respond(&fixture, &conn, approval_id, "allow", None, false)
        .await
        .expect("the one-shot allow is accepted");
    let outcome = pending.await.expect("the wait resolves");
    assert!(
        matches!(
            outcome,
            ApprovalOutcome::Allowed {
                ref grant,
            } if grant.one_shot.is_empty() && !grant.remember
        ),
        "got {outcome:?}"
    );
    assert!(!project_permissions(&fixture, fixture.workspace.clone()).exists());
    assert!(!snapshot_has_command(&fixture, &["cargo", "test"]));
    assert_ne!(
        decide_command(&fixture, &["cargo", "test"]),
        PermissionDecision::Allow,
        "no rule was written, so the next call has no persisted answer"
    );
}

#[tokio::test]
async fn an_external_path_o_gets_a_one_shot_mount_that_does_not_survive() {
    let fixture = Fixture::new(vec![]);
    let outside = tempfile::Builder::new()
        .prefix("rsia-outside-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "outside\n").expect("the external file");

    let conn = accepting_conn(&fixture).await;
    let (approval_id, pending) = begin_pending(
        &fixture,
        meta(vec![path_suggestion(&note, PathAccess::Read)]),
    )
    .await;
    respond(&fixture, &conn, approval_id, "allow", None, false)
        .await
        .expect("the one-shot allow is accepted");

    let outcome = pending.await.expect("the wait resolves");
    assert!(
        matches!(
            outcome,
            ApprovalOutcome::Allowed {
            ref grant,
            } if grant.one_shot
                == vec![OneShotRoot {
                    path: outside.path().to_path_buf(),
                    mode: RootMode::Ro,
                }]
        ),
        "got {outcome:?}"
    );
    assert!(!project_permissions(&fixture, fixture.workspace.clone()).exists());
}

#[tokio::test]
async fn project_rules_do_not_leak_to_another_workspace_but_user_rules_do() {
    let fixture = Fixture::new(vec![]);
    let other = WorkspaceId::parse("workspace-b").unwrap();
    let add = |scope, matcher| {
        fixture
            .runtime
            .permissions
            .add(
                Some(fixture.workspace.clone()),
                RulesAddParams {
                    scope,
                    effect: PermissionEffect::Allow,
                    matcher,
                    note: None,
                    expires_at: None,
                },
            )
            .expect("the rule is storable")
    };

    add(
        rsia_protocol::PermissionScope::Project,
        command_matcher(&["cargo", "test"]),
    );
    assert!(snapshot_has_command(&fixture, &["cargo", "test"]));
    assert!(
        fixture
            .runtime
            .permissions
            .snapshot(Some(other.clone()))
            .project
            .is_empty(),
        "a project rule is bound to its workspace id"
    );

    add(
        rsia_protocol::PermissionScope::User,
        command_matcher(&["cargo", "test"]),
    );
    assert!(
        fixture
            .runtime
            .permissions
            .snapshot(Some(other.clone()))
            .user
            .iter()
            .any(|rule| matches!(rule.matcher, PermissionMatcher::CommandPrefix { .. })),
        "a user rule is visible to every workspace"
    );
}

#[tokio::test]
async fn revoke_takes_effect_on_the_next_snapshot_only() {
    let fixture = Fixture::new(vec![]);
    let rule = add_rule(
        &fixture,
        rsia_protocol::PermissionScope::Project,
        PermissionEffect::Allow,
        command_matcher(&["cargo", "test"]),
    );
    assert!(snapshot_has_command(&fixture, &["cargo", "test"]));
    assert!(matches!(
        decide_command(&fixture, &["cargo", "test"]),
        PermissionDecision::AllowRule(_)
    ));

    let conn = accepting_conn(&fixture).await;
    let revoked = RulesRevokeHandler::new(Arc::clone(&fixture.runtime))
        .handle(json!({"rule_id": rule.id}), &RequestMeta::default(), &conn)
        .await
        .expect("revoke is served");
    assert_eq!(revoked["revoked"], 1);
    assert!(!snapshot_has_command(&fixture, &["cargo", "test"]));
    assert_ne!(
        decide_command(&fixture, &["cargo", "test"]),
        PermissionDecision::Allow
    );
}

#[tokio::test]
async fn revoke_last_removes_the_newest_rule_in_the_scope() {
    let fixture = Fixture::new(vec![]);
    add_rule(
        &fixture,
        rsia_protocol::PermissionScope::Project,
        PermissionEffect::Allow,
        command_matcher(&["cargo", "first"]),
    );
    std::thread::sleep(Duration::from_millis(2));
    add_rule(
        &fixture,
        rsia_protocol::PermissionScope::Project,
        PermissionEffect::Allow,
        command_matcher(&["cargo", "last"]),
    );

    let conn = accepting_conn(&fixture).await;
    let result = RulesRevokeHandler::new(Arc::clone(&fixture.runtime))
        .handle(json!({"scope": "project"}), &RequestMeta::default(), &conn)
        .await
        .expect("revoke last is served");
    assert_eq!(result["revoked"], 1);
    assert!(snapshot_has_command(&fixture, &["cargo", "first"]));
    assert!(!snapshot_has_command(&fixture, &["cargo", "last"]));
}

/// A named root lists only its own grants; no root lists the attached
/// workspace's, and a revoke drops exactly the named root.
#[tokio::test]
async fn session_grants_list_by_root_or_workspace_and_revoke_by_root() {
    let fixture = Fixture::new(vec![]);
    let other_root = SessionId::new();
    let other_workspace = WorkspaceId::parse("workspace-b").unwrap();
    let at = Timestamp::from_millis(5);
    fixture
        .runtime
        .permissions
        .add_session_grant(
            fixture.session,
            fixture.workspace.clone(),
            PathBuf::from("/work/a"),
            session_matcher(&["rtk", "python3"]),
            at,
        )
        .expect("the grant fits");
    fixture
        .runtime
        .permissions
        .add_session_grant(
            other_root,
            fixture.workspace.clone(),
            PathBuf::from("/work/b"),
            session_matcher(&["rtk", "grep"]),
            at,
        )
        .expect("the grant fits");
    fixture
        .runtime
        .permissions
        .add_session_grant(
            other_root,
            other_workspace,
            PathBuf::from("/work/c"),
            session_matcher(&["rtk", "sed"]),
            at,
        )
        .expect("the grant fits");

    let conn = accepting_conn(&fixture).await;
    let named = RulesListHandler::new(Arc::clone(&fixture.runtime))
        .handle(
            json!(RulesListParams {
                scope: None,
                session: Some(fixture.session),
            }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the list is served");
    let grants = named["session_grants"].as_array().expect("grant rows");
    assert_eq!(grants.len(), 1, "{named}");
    assert_eq!(grants[0]["session_id"], fixture.session.to_string());
    assert_eq!(grants[0]["summary"], "rtk python3", "{named}");
    assert_eq!(
        grants[0]["matcher"],
        json!({"type": "command_prefix", "argv": ["rtk", "python3"]})
    );

    let workspace_wide = RulesListHandler::new(Arc::clone(&fixture.runtime))
        .handle(
            json!(RulesListParams {
                scope: None,
                session: None,
            }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the list is served");
    assert_eq!(
        workspace_wide["session_grants"]
            .as_array()
            .expect("grant rows")
            .len(),
        2,
        "the attached workspace's grants span both roots: {workspace_wide}"
    );

    let revoked = RulesRevokeHandler::new(Arc::clone(&fixture.runtime))
        .handle(
            json!({
                "all": true,
                "session": fixture.session,
            }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the session revoke is served");
    assert_eq!(revoked["revoked"], 1, "{revoked}");
    assert!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .is_empty()
    );
    assert_eq!(
        fixture.runtime.permissions.session_grants(other_root).len(),
        2,
        "another root keeps its grants"
    );
}

#[tokio::test]
async fn a_read_only_rule_file_splits_the_failure_by_mount_need() {
    let mut fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    write_project_rule_file(&fixture);

    // A command rule needs no mount: the call is allowed once with a notice.
    let (approval_id, pending) =
        begin_pending(&fixture, meta(vec![command_suggestion(&["cargo", "test"])])).await;
    respond(
        &fixture,
        &conn,
        approval_id,
        "allow",
        Some("project"),
        false,
    )
    .await
    .expect("the allow is accepted");
    assert!(matches!(
        pending.await.expect("the wait resolves"),
        ApprovalOutcome::Allowed { .. }
    ));
    let notice = next_method(&mut fixture.inbound, "notice.appended").await;
    assert!(
        notice.params["payload"]["text"]
            .as_str()
            .is_some_and(|text| text.contains("could not save the rule")),
        "{}",
        notice.params
    );
    assert!(!snapshot_has_command(&fixture, &["cargo", "test"]));

    // A path rule needs a mount: without the file the call fails closed.
    let outside = tempfile::Builder::new()
        .prefix("rsia-outside-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "outside\n").expect("the external file");
    let (approval_id, pending) = begin_pending(
        &fixture,
        meta(vec![path_suggestion(&note, PathAccess::Read)]),
    )
    .await;
    respond(
        &fixture,
        &conn,
        approval_id,
        "allow",
        Some("project"),
        false,
    )
    .await
    .expect("the allow is accepted");
    assert_eq!(
        pending.await.expect("the wait resolves"),
        ApprovalOutcome::Denied(ApprovalDenyReason::RouteFailed)
    );
}

#[tokio::test]
async fn a_corrupt_project_file_does_not_block_startup_and_is_reported() {
    let fixture = Fixture::new(vec![]);
    seed_project_file(&fixture, "not toml");

    let conn = fixture.conn();
    let status = SecurityStatusHandler::new(fixture.shared(true))
        .handle(json!({}), &RequestMeta::default(), &conn)
        .await
        .expect("security.status is served");
    assert_eq!(status["permissions"]["errors"], 1, "{status}");
    assert_eq!(status["permissions"]["project_rules"], 0, "{status}");

    let snapshot = fixture
        .runtime
        .permissions
        .snapshot(Some(fixture.workspace.clone()));
    assert_eq!(snapshot.errors.len(), 1);
    assert!(snapshot.project.is_empty());
    let system_file = std::fs::canonicalize("/etc/hosts").expect("a system file exists");
    assert!(
        PathDenySet::from_environment(
            &fixture.paths.root,
            std::env::var_os("HOME").map(PathBuf::from).as_deref(),
        )
        .denies(&system_file),
        "the hardline deny set survives a corrupt rule file"
    );
}

#[tokio::test]
async fn a_deleted_path_rule_is_listed_inactive() {
    let fixture = Fixture::new(vec![]);
    // The rule target lives outside the data root: a path inside it is refused
    // by the hard line (spec 45.2 §3.7).
    let outside = tempfile::Builder::new()
        .prefix("rsia-inactive-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let gone = std::fs::canonicalize(outside.path())
        .expect("a canonical external directory")
        .join("gone-permission-dir");
    std::fs::create_dir_all(&gone).expect("the rule target exists");
    add_rule(
        &fixture,
        rsia_protocol::PermissionScope::Project,
        PermissionEffect::Allow,
        PermissionMatcherView::Path {
            path: gone.display().to_string(),
            access: rsia_protocol::PathAccess::Read,
        },
    );
    std::fs::remove_dir_all(&gone).expect("the rule target is removed");

    let conn = accepting_conn(&fixture).await;
    let listed = RulesListHandler::new(Arc::clone(&fixture.runtime))
        .handle(
            json!(RulesListParams {
                scope: Some(rsia_protocol::PermissionScope::Project),
                session: None,
            }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the list is served");
    let rules = listed["rules"].as_array().expect("a rule list");
    assert_eq!(rules.len(), 1, "{listed}");
    assert_eq!(rules[0]["active"], false, "{listed}");
}

#[tokio::test]
async fn the_rule_methods_add_and_list_a_project_rule() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let added = rsia_daemon::RulesAddHandler::new(Arc::clone(&fixture.runtime))
        .handle(
            json!(RulesAddParams {
                scope: rsia_protocol::PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: command_matcher(&["cargo", "method"]),
                note: None,
                expires_at: None,
            }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("approval.rules.add is served");
    assert_eq!(added["effect"], "allow", "{added}");
    assert_eq!(added["scope"], "project", "{added}");
    assert_eq!(added["active"], true, "{added}");
    assert_eq!(added["summary"], "cargo method", "{added}");
    assert!(
        added["id"]
            .as_str()
            .is_some_and(|id| id.starts_with("prm_"))
    );

    let listed = RulesListHandler::new(Arc::clone(&fixture.runtime))
        .handle(
            json!(RulesListParams {
                scope: None,
                session: None
            }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("approval.rules.list is served");
    assert_eq!(listed["rules"].as_array().expect("rules").len(), 1);
    assert_eq!(listed["rules"][0]["id"], added["id"]);
    assert!(listed["errors"].as_array().expect("errors").is_empty());
}

#[tokio::test]
async fn rtk_python3_is_refused_by_rules_add() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let error = rsia_daemon::RulesAddHandler::new(Arc::clone(&fixture.runtime))
        .handle(
            json!(RulesAddParams {
                scope: rsia_protocol::PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: command_matcher(&["rtk", "python3"]),
                note: None,
                expires_at: None,
            }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect_err("rtk python3 must not be storable");
    assert_eq!(error.code_enum(), ErrorCode::Forbidden);
    assert!(
        error.message.contains("python3 needs a payload"),
        "{}",
        error.message
    );
    assert!(!snapshot_has_command(&fixture, &["rtk", "python3"]));
    assert!(!project_permissions(&fixture, fixture.workspace.clone()).exists());
}

#[tokio::test]
async fn an_old_client_remember_true_still_uses_the_exact_argument_cache() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let (approval_id, pending) =
        begin_pending(&fixture, meta(vec![command_suggestion(&["cargo", "test"])])).await;

    respond(&fixture, &conn, approval_id, "allow", None, true)
        .await
        .expect("remember is accepted");
    let outcome = pending.await.expect("the wait resolves");
    assert!(
        matches!(
            outcome,
            ApprovalOutcome::Allowed {
                ref grant,
            } if grant.remember && grant.one_shot.is_empty()
        ),
        "got {outcome:?}"
    );
    assert!(!project_permissions(&fixture, fixture.workspace.clone()).exists());
    assert!(!snapshot_has_command(&fixture, &["cargo", "test"]));
}

#[tokio::test]
async fn external_remember_true_alone_returns_validation() {
    let fixture = Fixture::new(vec![]);
    let outside = tempfile::Builder::new()
        .prefix("rsia-outside-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "outside\n").expect("the external file");
    let conn = accepting_conn(&fixture).await;
    let (approval_id, pending) = begin_pending(
        &fixture,
        meta(vec![path_suggestion(&note, PathAccess::Read)]),
    )
    .await;

    let error = respond(&fixture, &conn, approval_id, "allow", None, true)
        .await
        .expect_err("an external path cannot use the session cache");
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
    assert_eq!(
        fixture.approvals.broker().pending_count(fixture.session),
        1,
        "the invalid answer leaves the approval pending"
    );
    respond(&fixture, &conn, approval_id, "deny", None, false)
        .await
        .expect("a denial cleans up");
    let _ = pending.await;
}

/// `grant=project` is the explicit durable grant: it writes the project rule.
#[tokio::test]
async fn grant_project_writes_the_project_rule() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let (approval_id, pending) =
        begin_pending(&fixture, meta(vec![command_suggestion(&["cargo", "test"])])).await;

    respond_grant(&fixture, &conn, approval_id, "project")
        .await
        .expect("the project grant is accepted");
    assert!(matches!(
        pending.await.expect("the wait resolves"),
        ApprovalOutcome::Allowed { .. }
    ));
    assert!(snapshot_has_command(&fixture, &["cargo", "test"]));
    let text = std::fs::read_to_string(project_permissions(&fixture, fixture.workspace.clone()))
        .expect("the project rule file is written");
    assert!(text.contains("type = \"command_prefix\""), "{text}");
    assert!(text.contains("\"cargo\""), "{text}");
    assert!(text.contains("\"test\""), "{text}");
}

/// Each explicit grant scope names itself in the `decided` audit line.
#[tokio::test]
async fn a_grant_response_audits_its_scope_label() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let cases = [
        ("once", command_suggestion(&["cargo", "once"])),
        ("project", command_suggestion(&["cargo", "project"])),
        ("user", user_command_suggestion(&["cargo", "user"])),
    ];
    for (grant, suggestion) in cases {
        let (approval_id, _pending) = begin_pending(&fixture, meta(vec![suggestion])).await;
        respond_grant(&fixture, &conn, approval_id, grant)
            .await
            .unwrap_or_else(|error| panic!("grant {grant} is accepted: {error:?}"));
    }
    let (approval_id, _pending) =
        begin_pending(&fixture, meta(vec![command_suggestion(&["cargo", "deny"])])).await;
    respond(&fixture, &conn, approval_id, "deny", None, false)
        .await
        .expect("the denial is accepted");

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    let decided: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("approval.audit event=decided"))
        .collect();
    assert_eq!(decided.len(), 4, "{log}");
    for grant in ["once", "project", "user"] {
        assert!(
            decided
                .iter()
                .any(|line| line.contains("decision=allow")
                    && line.contains(&format!("grant={grant}"))),
            "missing grant={grant}; log:\n{log}"
        );
    }
    assert!(
        decided
            .iter()
            .any(|line| line.contains("decision=deny") && line.contains("grant=-")),
        "a deny has no grant; log:\n{log}"
    );
}

/// `grant` may not be combined with the legacy `remember` or `scope` fields.
#[tokio::test]
async fn grant_with_remember_or_scope_returns_validation_and_leaves_it_pending() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    for extra in [
        json!({"grant": "once", "remember": true}),
        json!({"grant": "once", "scope": "project"}),
    ] {
        let (approval_id, _pending) =
            begin_pending(&fixture, meta(vec![command_suggestion(&["cargo", "test"])])).await;
        let mut params = json!({"approval_id": approval_id, "decision": "allow"});
        for (key, value) in extra.as_object().expect("an object") {
            params[key] = value.clone();
        }
        let error = fixture
            .approval_respond_handler()
            .handle(params, &RequestMeta::default(), &conn)
            .await
            .expect_err("mutually exclusive grant fields are refused");
        assert_eq!(error.code_enum(), ErrorCode::Validation_, "{extra}");
        assert_eq!(
            fixture.approvals.broker().pending_count(fixture.session),
            1,
            "the refused answer leaves the approval pending"
        );
        respond(&fixture, &conn, approval_id, "deny", None, false)
            .await
            .expect("a denial cleans up");
    }
}

/// A session grant needs a suggestion to record; otherwise it changes nothing.
#[tokio::test]
async fn session_grant_without_a_suggestion_is_validation_and_writes_nothing() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let (approval_id, _pending) = begin_pending(&fixture, meta(Vec::new())).await;

    let error = respond_grant(&fixture, &conn, approval_id, "session")
        .await
        .expect_err("a session grant needs a suggestion");
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
    assert_eq!(
        fixture.approvals.broker().pending_count(fixture.session),
        1,
        "the refused answer leaves the approval pending"
    );
    assert!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .is_empty(),
        "nothing was recorded"
    );
    respond(&fixture, &conn, approval_id, "deny", None, false)
        .await
        .expect("a denial cleans up");
}

#[tokio::test]
async fn remember_and_scope_together_return_validation() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let (approval_id, _pending) =
        begin_pending(&fixture, meta(vec![command_suggestion(&["cargo", "test"])])).await;

    let error = respond(&fixture, &conn, approval_id, "allow", Some("project"), true)
        .await
        .expect_err("remember and scope conflict");
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
}

#[tokio::test]
async fn scope_rejects_a_verdict_the_gate_refused_to_remember() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let mut meta = meta(vec![command_suggestion(&["cargo", "test"])]);
    meta.rememberable = false;
    let (approval_id, pending) = begin_pending(&fixture, meta).await;

    let error = respond(
        &fixture,
        &conn,
        approval_id,
        "allow",
        Some("project"),
        false,
    )
    .await
    .expect_err("a non-rememberable verdict cannot persist a rule");
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
    assert!(!project_permissions(&fixture, fixture.workspace.clone()).exists());
    assert_eq!(
        fixture.approvals.broker().pending_count(fixture.session),
        1,
        "the rejected answer leaves the approval pending"
    );
    respond(&fixture, &conn, approval_id, "deny", None, false)
        .await
        .expect("a denial cleans up");
    let _ = pending.await;
}

#[tokio::test]
async fn scope_requires_an_exact_suggestion_scope_match() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let (approval_id, pending) =
        begin_pending(&fixture, meta(vec![command_suggestion(&["cargo", "test"])])).await;

    let error = respond(&fixture, &conn, approval_id, "allow", Some("user"), false)
        .await
        .expect_err("a project suggestion cannot become a user rule");
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
    assert!(
        !fixture.paths.root.join("permissions.toml").exists(),
        "no user rule file was written"
    );
    respond(&fixture, &conn, approval_id, "deny", None, false)
        .await
        .expect("a denial cleans up");
    let _ = pending.await;
}

#[tokio::test]
async fn an_external_read_gets_a_one_shot_mount_and_audits_without_content() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-outside-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "top-secret-content\n").expect("the external file");
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("fs_read").expect("a non-empty tool id"),
        json!({"path": note.display().to_string()}),
    );
    let mut turns = tool_turn(call.clone());
    turns.extend(tool_turn(call));
    let mut fixture = Fixture::new(turns);
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("read outside");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the first turn starts");

    let requested = next_method(&mut fixture.inbound, "approval.requested").await;
    let payload = &requested.params["payload"];
    assert_eq!(payload["display"]["action"], "read_file", "{payload}");
    let canonical_note = std::fs::canonicalize(&note).expect("the canonical note path");
    assert_eq!(
        payload["display"]["target"],
        canonical_note.display().to_string(),
        "{payload}"
    );
    assert_eq!(payload["can_remember"], true, "{payload}");
    let suggestions = payload["suggestions"].as_array().expect("suggestions");
    assert_eq!(suggestions.len(), 1, "{payload}");
    assert_eq!(suggestions[0]["matcher"]["type"], "path", "{payload}");
    let approval_id: ApprovalId =
        serde_json::from_value(payload["approval_id"].clone()).expect("an approval id");

    respond(&fixture, &conn, approval_id, "allow", None, false)
        .await
        .expect("the one-shot allow is accepted");
    next_method(&mut fixture.inbound, "turn.finished").await;

    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1, "one tool result");
    assert!(!tools[0].is_error, "the one-shot mount let the read run");
    let text = tools[0]
        .content
        .iter()
        .filter_map(|block| match block {
            rsia_protocol::ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<String>();
    assert!(text.contains("top-secret-content"), "{text}");
    assert!(!project_permissions(&fixture, fixture.workspace.clone()).exists());

    // The same read in the next turn asks again: the mount did not survive.
    let (params, _) = user_message("read outside again");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the second turn starts");
    let again = next_method(&mut fixture.inbound, "approval.requested").await;
    let again_id: ApprovalId =
        serde_json::from_value(again.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond(&fixture, &conn, again_id, "deny", None, false)
        .await
        .expect("the second request is denied");
    next_method(&mut fixture.inbound, "turn.finished").await;

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    assert!(log.contains("approval.audit event=request"), "{log}");
    assert!(log.contains("approval.audit event=decided"), "{log}");
    assert!(log.contains("write=skipped"), "{log}");
    assert!(log.contains("one_shot="), "{log}");
    assert!(
        !log.contains("top-secret-content"),
        "the audit log never carries file content"
    );
}

#[tokio::test]
async fn a_on_an_external_read_stores_the_parent_and_the_next_read_is_silent() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-outside-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "persisted content\n").expect("the external file");
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("fs_read").expect("a non-empty tool id"),
        json!({"path": note.display().to_string()}),
    );
    let mut turns = tool_turn(call.clone());
    turns.extend(tool_turn(call));
    let mut fixture = Fixture::new(turns);
    let conn = accepting_conn(&fixture).await;

    let (approval_id, payload) = start_approval_turn(&mut fixture, &conn, "read outside").await;
    assert_eq!(payload["can_remember"], true, "{payload}");
    respond(
        &fixture,
        &conn,
        approval_id,
        "allow",
        Some("project"),
        false,
    )
    .await
    .expect("the scoped allow is accepted");
    next_method(&mut fixture.inbound, "turn.finished").await;

    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1);
    assert!(
        !tools[0].is_error,
        "the rule's mount is used for the call that wrote it"
    );
    let text = std::fs::read_to_string(project_permissions(&fixture, fixture.workspace.clone()))
        .expect("the project rule file");
    let parent = std::fs::canonicalize(outside.path()).expect("the canonical parent");
    assert!(
        text.contains(&format!("path = \"{}\"", parent.display())),
        "{text}"
    );
    assert!(text.contains("access = \"read\""), "{text}");

    let (params, _) = user_message("read it again");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the second turn starts");
    let notices = drain_until(&mut fixture.inbound, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "the persisted path rule answered the second read"
    );
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 2);
    assert!(!tools[1].is_error, "the rule-based mount read the file");
}

#[tokio::test]
async fn a_deny_rule_returns_forbidden_with_the_rule_id_and_sends_no_request() {
    let target = "denied.txt";
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("fs_write").expect("a non-empty tool id"),
        json!({"path": target, "content": "blocked\n"}),
    );
    let mut fixture = Fixture::new(tool_turn(call));
    let protected = fixture.write_target(target);
    let conn = accepting_conn(&fixture).await;

    let rule = add_rule(
        &fixture,
        rsia_protocol::PermissionScope::User,
        PermissionEffect::Deny,
        PermissionMatcherView::Tool {
            tool_id: "fs.write".to_owned(),
        },
    );
    let (params, _) = user_message("write it");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");

    // Drain every notice until the turn ends; a `Deny` rule must never ask.
    let notices = drain_until(&mut fixture.inbound, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "a deny rule must not send approval.requested"
    );

    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1);
    assert!(tools[0].is_error);
    let text = tools[0]
        .content
        .iter()
        .filter_map(|block| match block {
            rsia_protocol::ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<String>();
    assert!(text.contains("forbidden"), "{text}");
    assert!(text.contains(&rule.id.to_string()), "{text}");
    assert!(!protected.exists());
}

#[tokio::test]
async fn a_seeded_mcp_allow_rule_loads_and_still_allows() {
    // Spec 341 C1 refuses new MCP `allow` rules but keeps loading the ones
    // already on disk, so the fixture writes the file directly.
    let fixture = Fixture::new(vec![]);
    let tool_id = "mcp.codebase-memory.get_architecture";
    seed_project_file(
        &fixture,
        r#"schema = "rsia.permissions/v1"
revision = 1
updated_at = 0

[[rules]]
id = "prm_01M95ZPEAPY9Y3ZHJEFTSQPHYE"
effect = "allow"
scope = "project"
created_at = 0
created_by = "user"

[rules.matcher]
type = "tool"
tool_id = "mcp.codebase-memory.get_architecture"
"#,
    );

    let snapshot = fixture
        .runtime
        .permissions
        .snapshot(Some(fixture.workspace.clone()));
    assert!(snapshot.errors.is_empty(), "{:?}", snapshot.errors);
    assert_eq!(snapshot.project.len(), 1, "{snapshot:?}");
    let stored = &snapshot.project[0];
    assert_eq!(
        stored.matcher,
        PermissionMatcher::Tool {
            tool_id: ToolId::new(tool_id).expect("a non-empty tool id"),
        }
    );

    let evaluator = TurnPermissionEvaluator::new(
        Arc::clone(&fixture.runtime.permissions),
        fixture.workspace.clone(),
    );
    let tool = ToolId::new(tool_id).expect("a non-empty tool id");
    let hook = ApprovalContext {
        need: ApprovalNeed::NotRequired,
        meta: ApprovalRequestMeta::default(),
        command: None,
        command_display: None,
    };
    let facts = PermissionFacts {
        tool_id: &tool,
        approval_policy: ApprovalPolicy::Ask,
        always_ask: false,
        always_exempt: false,
        hook: &hook,
        command: None,
        paths: &[],
        force_write: false,
        risk_kinds: &[],
        session_grants: &[],
        workspace_roots: &[],
        require_all_targets: false,
        full_disk_read: false,
    };
    assert_eq!(
        evaluate(&facts, &evaluator.snapshot(), evaluator.defaults()),
        PermissionDecision::AllowRule(stored.id)
    );

    // The daemon renders a tool matcher as its exact id (spec 45.2 §3.6).
    let conn = accepting_conn(&fixture).await;
    let listed = RulesListHandler::new(Arc::clone(&fixture.runtime))
        .handle(
            json!(RulesListParams {
                scope: Some(rsia_protocol::PermissionScope::Project),
                session: None,
            }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("approval.rules.list is served");
    let rules = listed["rules"].as_array().expect("a rule list");
    assert_eq!(rules.len(), 1, "{listed}");
    assert_eq!(rules[0]["summary"], tool_id, "{listed}");
}

#[tokio::test]
async fn an_mcp_tool_rule_add_is_refused() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    for effect in [PermissionEffect::Allow, PermissionEffect::Ask] {
        for id in [
            "mcp.codebase-memory.search_code",
            "mcp__codebase-memory__search_code",
        ] {
            let error = rsia_daemon::RulesAddHandler::new(Arc::clone(&fixture.runtime))
                .handle(
                    json!(RulesAddParams {
                        scope: rsia_protocol::PermissionScope::Project,
                        effect,
                        matcher: PermissionMatcherView::Tool {
                            tool_id: id.to_owned(),
                        },
                        note: None,
                        expires_at: None,
                    }),
                    &RequestMeta::default(),
                    &conn,
                )
                .await
                .expect_err("an MCP allow or ask rule has no effect");
            assert_eq!(error.code_enum(), ErrorCode::Forbidden, "{id}");
            assert!(error.message.contains("deny"), "{id}: {}", error.message);
        }
    }
    assert!(!project_permissions(&fixture, fixture.workspace.clone()).exists());

    let tool_id = "mcp.codebase-memory.search_code";
    let stored = add_rule(
        &fixture,
        rsia_protocol::PermissionScope::Project,
        PermissionEffect::Deny,
        PermissionMatcherView::Tool {
            tool_id: tool_id.to_owned(),
        },
    );
    assert_eq!(
        stored.matcher,
        PermissionMatcherView::Tool {
            tool_id: tool_id.to_owned(),
        }
    );
    assert!(project_permissions(&fixture, fixture.workspace.clone()).exists());
}

#[tokio::test]
async fn a_writes_the_project_rule_so_the_next_shell_call_is_silent() {
    let call = shell_call(&["python", "script.py"]);
    let mut turns = tool_turn(call.clone());
    turns.extend(tool_turn(call));
    // `workspace_write = "ask"` keeps the interpreter a prompt under the
    // enforced file boundary, so the rule has something to remember.
    let mut fixture = Fixture::new(turns);
    ask_for_every_workspace_write(&fixture).await;
    let conn = accepting_conn(&fixture).await;

    let (approval_id, payload) = start_approval_turn(&mut fixture, &conn, "run the script").await;
    assert_eq!(payload["can_remember"], true, "{payload}");
    assert_eq!(
        payload["suggestions"][0]["matcher"]["argv"],
        json!(["python", "script.py"]),
        "{payload}"
    );
    respond(
        &fixture,
        &conn,
        approval_id,
        "allow",
        Some("project"),
        false,
    )
    .await
    .expect("the scoped allow is accepted");
    next_method(&mut fixture.inbound, "turn.finished").await;
    assert!(snapshot_has_command(&fixture, &["python", "script.py"]));

    // The same command in the next turn must not ask again.
    let (params, _) = user_message("run it again");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the second turn starts");
    let notices = drain_until(&mut fixture.inbound, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "the project rule answered the second shell call"
    );
}

#[tokio::test]
async fn an_old_client_remember_true_keeps_only_the_exact_arguments_silent() {
    let exact = shell_call(&["python", "script.py"]);
    let mut turns = tool_turn(exact.clone());
    turns.extend(tool_turn(exact.clone()));
    turns.extend(tool_turn(shell_call(&["python", "other.py"])));
    // See `a_writes_the_project_rule_so_the_next_shell_call_is_silent`: the
    // cache needs a prompt to answer.
    let mut fixture = Fixture::new(turns);
    ask_for_every_workspace_write(&fixture).await;
    let conn = accepting_conn(&fixture).await;

    let (approval_id, _) = start_approval_turn(&mut fixture, &conn, "run the script").await;
    respond(&fixture, &conn, approval_id, "allow", None, true)
        .await
        .expect("remember is accepted");
    next_method(&mut fixture.inbound, "turn.finished").await;
    assert!(!project_permissions(&fixture, fixture.workspace.clone()).exists());

    // The identical arguments hit the exact-argument cache.
    let (params, _) = user_message("run it again");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the second turn starts");
    let notices = drain_until(&mut fixture.inbound, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "the exact arguments were cached"
    );

    // A different argument set misses the cache and asks again.
    let (approval_id, _) = start_approval_turn(&mut fixture, &conn, "run the other script").await;
    respond(&fixture, &conn, approval_id, "deny", None, false)
        .await
        .expect("the different arguments ask again");
    next_method(&mut fixture.inbound, "turn.finished").await;
}

#[tokio::test]
async fn the_router_accepts_revoke_last_as_scope_plus_all_false() {
    let fixture = Fixture::new(vec![]);
    add_rule(
        &fixture,
        rsia_protocol::PermissionScope::Project,
        PermissionEffect::Allow,
        command_matcher(&["cargo", "first"]),
    );
    std::thread::sleep(Duration::from_millis(2));
    add_rule(
        &fixture,
        rsia_protocol::PermissionScope::Project,
        PermissionEffect::Allow,
        command_matcher(&["cargo", "last"]),
    );
    let conn = accepting_conn(&fixture).await;
    let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
    let result = router
        .dispatch(
            "approval.rules.revoke",
            json!({"scope": "project", "all": false}),
            &conn,
        )
        .await
        .expect("the router canonicalizes revoke last and serves it");
    assert_eq!(result["revoked"], 1);
    assert!(snapshot_has_command(&fixture, &["cargo", "first"]));
    assert!(!snapshot_has_command(&fixture, &["cargo", "last"]));
}

#[tokio::test]
async fn an_expired_rule_matches_nothing_and_lists_inactive() {
    let fixture = Fixture::new(vec![]);
    let stored = fixture
        .runtime
        .permissions
        .add(
            Some(fixture.workspace.clone()),
            RulesAddParams {
                scope: rsia_protocol::PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: command_matcher(&["cargo", "expired"]),
                note: None,
                expires_at: Some(Timestamp::from_millis(1)),
            },
        )
        .expect("an expiring rule is storable");
    assert_eq!(stored.expires_at, Some(Timestamp::from_millis(1)));

    let (_, rules) = fixture
        .runtime
        .permissions
        .list(Some(fixture.workspace.clone()), None, &[]);
    let view = rules
        .iter()
        .find(|rule| rule.id == stored.id)
        .expect("the expired rule is still listed");
    assert!(!view.active, "an expired rule is inactive");
    assert_ne!(
        decide_command(&fixture, &["cargo", "expired"]),
        PermissionDecision::Allow,
        "an expired allow must not match"
    );
}

#[tokio::test]
async fn an_unreadable_rule_file_broadcasts_one_permissions_state_change() {
    let mut fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    std::fs::write(
        fixture.paths.root.join("permissions.toml"),
        b"not a rule file",
    )
    .expect("a corrupt rule file");

    // The first snapshot sees the broken file and emits once.
    let _ = fixture
        .runtime
        .permissions
        .snapshot(Some(fixture.workspace.clone()));
    let first = next_method(&mut fixture.inbound, "security.state_changed").await;
    assert_eq!(first.params["payload"]["area"], "permissions");
    assert_eq!(first.params["payload"]["code"], "parse");

    // A second read of the same broken file is not a new failure.
    let _ = fixture
        .runtime
        .permissions
        .snapshot(Some(fixture.workspace.clone()));
    let again = timeout(Duration::from_millis(100), fixture.inbound.recv()).await;
    assert!(
        again.is_err(),
        "one broken file must not re-notify: {again:?}"
    );
    drop(conn);
}

#[tokio::test]
async fn an_ask_path_rule_mounts_the_target_once_for_o() {
    let fixture = Fixture::new(vec![]);
    let outside = tempfile::Builder::new()
        .prefix("rsia-ask-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let outside = std::fs::canonicalize(outside.path()).expect("a canonical external dir");
    let note = outside.join("note.txt");
    std::fs::write(&note, "outside\n").expect("the external file");
    add_rule(
        &fixture,
        rsia_protocol::PermissionScope::Project,
        PermissionEffect::Ask,
        PermissionMatcherView::Path {
            path: outside.display().to_string(),
            access: rsia_protocol::PathAccess::Read,
        },
    );

    let tool = ToolId::new("fs.read").expect("static tool id");
    let hook = ApprovalContext {
        need: ApprovalNeed::NotRequired,
        meta: ApprovalRequestMeta::default(),
        command: None,
        command_display: None,
    };
    let paths = vec![ClassifiedPath {
        check: PathCheck {
            path: note.display().to_string(),
            access: rsia_core::tools::policy::Access::Read,
            escalated: false,
        },
        canonical: note.clone(),
        class: PathClass::External,
    }];
    let facts = PermissionFacts {
        tool_id: &tool,
        approval_policy: ApprovalPolicy::Ask,
        always_ask: false,
        always_exempt: false,
        hook: &hook,
        command: None,
        paths: &paths,
        force_write: false,
        risk_kinds: &[],
        session_grants: &[],
        workspace_roots: &[],
        require_all_targets: false,
        full_disk_read: false,
    };
    let evaluator = TurnPermissionEvaluator::new(
        Arc::clone(&fixture.runtime.permissions),
        fixture.workspace.clone(),
    );
    let PermissionDecision::Ask(ask) =
        evaluate(&facts, &evaluator.snapshot(), evaluator.defaults())
    else {
        panic!("an ask rule must ask");
    };
    assert!(ask.rememberable, "`a` and `o` are offered");
    assert_eq!(ask.suggestions.len(), 1);

    let conn = accepting_conn(&fixture).await;
    let (approval_id, pending) = begin_pending(
        &fixture,
        ApprovalRequestMeta {
            rememberable: ask.rememberable,
            rule_resolvable: ask.rule_resolvable,
            session_rememberable: ask.session_grantable,
            suggestions: ask.suggestions,
        },
    )
    .await;
    respond(&fixture, &conn, approval_id, "allow", None, false)
        .await
        .expect("the one-shot allow is accepted");
    let outcome = pending.await.expect("the wait resolves");
    assert!(
        matches!(
            outcome,
            ApprovalOutcome::Allowed { ref grant }
                if grant.one_shot == vec![OneShotRoot { path: outside.clone(), mode: RootMode::Ro }]
        ),
        "got {outcome:?}"
    );
    // The project file exists because the `Ask` rule was written; `o` itself
    // added no `Allow` rule.
    assert!(!snapshot_has_command(&fixture, &["cargo", "never"]));
}

#[tokio::test]
async fn the_a_label_names_the_parent_directory_the_store_writes() {
    let fixture = Fixture::new(vec![]);
    let outside = tempfile::Builder::new()
        .prefix("rsia-label-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let outside = std::fs::canonicalize(outside.path()).expect("a canonical external dir");
    let note = outside.join("note.txt");
    std::fs::write(&note, "outside\n").expect("the external file");
    let suggestion = path_suggestion(&note, PathAccess::Read);
    assert!(
        suggestion.summary.contains("note.txt"),
        "the raw suggestion names the file"
    );

    let stored = fixture.runtime.permissions.stored_suggestion(&suggestion);
    let PermissionMatcher::Path { path, access } = &stored.matcher else {
        panic!("a path suggestion stays a path rule");
    };
    assert_eq!(*path, outside, "the stored rule names the parent directory");
    assert_eq!(*access, PathAccess::Read);
    assert_eq!(
        stored.summary,
        format!("always allow read {} (this project)", outside.display())
    );
}

#[tokio::test]
async fn a_write_rule_covering_a_workspace_instruction_file_uses_the_live_roots() {
    let fixture = Fixture::new(vec![]);
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves");
    let root = workspace.roots[0].path.clone();
    std::fs::create_dir_all(&root).expect("the workspace root exists");
    std::fs::write(root.join("WORKSPACE.md"), b"rules\n").expect("a workspace instruction file");
    let parent = root
        .parent()
        .expect("the workspace root has a parent")
        .to_path_buf();

    let request = RulesAddParams {
        scope: rsia_protocol::PermissionScope::Project,
        effect: PermissionEffect::Allow,
        matcher: PermissionMatcherView::Path {
            path: parent.display().to_string(),
            access: rsia_protocol::PathAccess::Write,
        },
        note: None,
        expires_at: None,
    };
    let error = fixture
        .runtime
        .permissions
        .add_in(
            Some(fixture.workspace.clone()),
            std::slice::from_ref(&root),
            request,
            None,
        )
        .expect_err("a write rule above the workspace covers WORKSPACE.md");
    assert!(
        matches!(error, rsia_daemon::PermError::Forbidden(_)),
        "{error:?}"
    );
}

/// A command matcher for the session-grant store tests.
fn session_matcher(argv: &[&str]) -> PermissionMatcher {
    PermissionMatcher::CommandPrefix {
        argv: argv.iter().map(|token| (*token).to_owned()).collect(),
    }
}

/// The in-memory session-grant store is per root and capped at 256.
#[test]
fn the_session_grant_store_is_in_memory_and_capped_at_256() {
    let data = tempfile::tempdir().expect("a data root");
    let service =
        PermissionService::for_test(data.path().join("data"), data.path().join("projects"));
    let root = SessionId::new();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let cwd = PathBuf::from("/work");
    let at = Timestamp::from_millis(1);
    for index in 0..SESSION_GRANT_LIMIT {
        let token = index.to_string();
        assert!(
            service
                .add_session_grant(
                    root,
                    workspace.clone(),
                    cwd.clone(),
                    session_matcher(&["rtk", "grep", &token]),
                    at,
                )
                .is_ok(),
            "grant {index} fits"
        );
    }
    let error = service
        .add_session_grant(
            root,
            workspace.clone(),
            cwd,
            session_matcher(&["rtk", "grep", "overflow"]),
            at,
        )
        .expect_err("the grant past the cap is refused");
    assert_eq!(
        error,
        rsia_daemon::SessionGrantLimit {
            approval_root: root,
        },
        "the limit names the full root"
    );
    assert!(
        service.status(None, &[]).session_grants
            <= u32::try_from(SESSION_GRANT_LIMIT).expect("the cap fits u32")
    );
}

#[test]
fn re_adding_an_equal_session_grant_returns_the_same_id() {
    let data = tempfile::tempdir().expect("a data root");
    let service =
        PermissionService::for_test(data.path().join("data"), data.path().join("projects"));
    let root = SessionId::new();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let cwd = PathBuf::from("/work");
    let at = Timestamp::from_millis(1);
    let first = service
        .add_session_grant(
            root,
            workspace.clone(),
            cwd.clone(),
            session_matcher(&["rtk", "grep"]),
            at,
        )
        .expect("the first grant fits");
    let second = service
        .add_session_grant(
            root,
            workspace.clone(),
            cwd,
            session_matcher(&["rtk", "grep"]),
            at,
        )
        .expect("an equal grant is idempotent");
    assert_eq!(first, second);
    assert_eq!(service.session_grants(root).len(), 1);
    assert_eq!(service.status(None, &[]).session_grants, 1);
    service.clear_session_grants(Some(root));
    assert!(service.session_grants(root).is_empty());
    assert_eq!(service.status(None, &[]).session_grants, 0);
}

/// One network target of the network session-grant bucket.
fn network_target(host: &str, port: u16) -> NetworkTarget {
    NetworkTarget {
        host: host.to_owned(),
        port,
    }
}

/// The network bucket has no cap and consumes no share of the grant limit
/// (spec 342 §3.2 C2, D8; AC-2).
#[test]
fn network_session_grants_are_unlimited_and_take_no_quota() {
    let data = tempfile::tempdir().expect("a data root");
    let service =
        PermissionService::for_test(data.path().join("data"), data.path().join("projects"));
    let root = SessionId::new();
    for index in 0..300u16 {
        service.add_network_session_grant(root, &network_target("example.com", 1000 + index));
    }
    for index in 0..300u16 {
        assert!(
            service.has_network_session_grant(root, &network_target("example.com", 1000 + index)),
            "target {index} is a member past the session grant limit"
        );
    }
    assert_eq!(
        service.status(None, &[]).session_grants,
        0,
        "network targets are not counted in the session grant gauge"
    );
    assert!(service.session_grants(root).is_empty());
    assert!(
        service.session_grant_has_capacity(root),
        "300 network targets leave the 256 entry grant limit untouched"
    );

    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    service
        .add_session_grant(
            root,
            workspace,
            PathBuf::from("/work"),
            session_matcher(&["rtk", "grep"]),
            Timestamp::from_millis(1),
        )
        .expect("the grant limit is still free");
    assert_eq!(service.status(None, &[]).session_grants, 1);
}

/// Network grants are bucketed by approval root and both clear shapes drop
/// them (spec 342 §3.2 C2, C4; AC-2, AC-4).
#[test]
fn network_session_grants_are_bucketed_and_cleared_by_root() {
    let data = tempfile::tempdir().expect("a data root");
    let service =
        PermissionService::for_test(data.path().join("data"), data.path().join("projects"));
    let first = SessionId::new();
    let second = SessionId::new();
    let target = network_target("example.com", 443);
    service.add_network_session_grant(first, &target);
    service.add_network_session_grant(second, &target);
    service.add_network_session_grant(first, &target);
    assert!(service.has_network_session_grant(first, &target));
    assert!(service.has_network_session_grant(second, &target));

    service.clear_session_grants(Some(first));
    assert!(
        !service.has_network_session_grant(first, &target),
        "clearing one root drops its own network grants"
    );
    assert!(
        service.has_network_session_grant(second, &target),
        "another root keeps its network grant"
    );

    service.add_network_session_grant(first, &target);
    service.clear_session_grants(None);
    assert!(!service.has_network_session_grant(first, &target));
    assert!(!service.has_network_session_grant(second, &target));
}

/// A network grant is invisible on both observability surfaces: it is not in
/// the grants `approval.rules.list` renders and not in the status gauge
/// (spec 342 §3.2, D3; AC-3).
#[test]
fn a_network_session_grant_stays_out_of_the_session_grant_listing() {
    let data = tempfile::tempdir().expect("a data root");
    let service =
        PermissionService::for_test(data.path().join("data"), data.path().join("projects"));
    let root = SessionId::new();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    service.add_network_session_grant(root, &network_target("example.com", 443));
    service.add_network_session_grant(root, &network_target("::1", 8443));
    assert!(service.session_grants(root).is_empty());
    assert!(
        service
            .session_grants_for_workspace(workspace.clone())
            .is_empty()
    );
    assert_eq!(service.status(None, &[]).session_grants, 0);

    service
        .add_session_grant(
            root,
            workspace,
            PathBuf::from("/work"),
            session_matcher(&["rtk", "grep"]),
            Timestamp::from_millis(1),
        )
        .expect("the grant fits");
    assert_eq!(
        service.session_grants(root).len(),
        1,
        "only the path and tool grants are listed"
    );
    assert_eq!(service.status(None, &[]).session_grants, 1);
}

/// A network answer names the same id in the decided line and the terminal
/// event, and carries the host on both (45.8 §3.2/§3.3; 45.5).
#[tokio::test]
async fn a_network_answer_line_names_the_id_key_and_host() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let mut request = pending_request(fixture.session, fixture.agent.clone());
    request.kind = ApprovalKind::Network;
    request.meta.session_rememberable = true;
    request.display = Some(ApprovalDisplayView {
        action: ApprovalAction::Network,
        target: "example.com".into(),
    });
    request.history.host = Some("example.com".into());
    let approval_id = request.approval_id;
    fixture
        .approvals
        .broker()
        .register(request)
        .expect("the pending table accepts a network request");

    respond_grant(&fixture, &conn, approval_id, "once")
        .await
        .expect("the network answer is accepted");

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    let decided = log
        .lines()
        .find(|line| line.contains("approval.audit event=decided"))
        .unwrap_or_else(|| panic!("a decided line:\n{log}"));
    assert!(
        decided.contains(&format!("approval={approval_id}")),
        "{decided}"
    );
    assert!(decided.contains("key=-"), "{decided}");
    assert!(decided.contains("host=example.com"), "{decided}");

    assert!(
        fixture
            .events()
            .iter()
            .all(|event| !matches!(event.event, SessionEvent::Approval { .. })),
        "the network approver owns both network events"
    );
}

/// A network approval that knows its port names it after the host on the
/// decided line (spec 309.3 §3.1 C4). The same fact feeds the terminal event,
/// so the line and the event name one `(host, port)`.
#[tokio::test]
async fn a_network_decided_line_carries_the_port_after_the_host() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let mut request = pending_request(fixture.session, fixture.agent.clone());
    request.kind = ApprovalKind::Network;
    request.meta.session_rememberable = true;
    request.history = rsia_core::tools::policy::ApprovalHistoryFacts::network(
        fixture.session,
        "example.com",
        443,
    );
    let approval_id = request.approval_id;
    fixture
        .approvals
        .broker()
        .register(request)
        .expect("the pending table accepts a network request");

    respond_grant(&fixture, &conn, approval_id, "once")
        .await
        .expect("the network answer is accepted");

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    let decided = log
        .lines()
        .find(|line| line.contains("approval.audit event=decided"))
        .unwrap_or_else(|| panic!("a decided line:\n{log}"));
    assert!(decided.contains("host=example.com port=443"), "{decided}");
}

/// An approval that carries no port writes exactly today's line.
#[tokio::test]
async fn a_network_decided_line_without_a_port_is_unchanged() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let mut request = pending_request(fixture.session, fixture.agent.clone());
    request.kind = ApprovalKind::Network;
    request.meta.session_rememberable = true;
    request.history.host = Some("example.com".into());
    let approval_id = request.approval_id;
    fixture
        .approvals
        .broker()
        .register(request)
        .expect("the pending table accepts a network request");

    respond_grant(&fixture, &conn, approval_id, "once")
        .await
        .expect("the network answer is accepted");

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    let decided = log
        .lines()
        .find(|line| line.contains("approval.audit event=decided"))
        .unwrap_or_else(|| panic!("a decided line:\n{log}"));
    assert!(decided.contains("host=example.com"), "{decided}");
    assert!(!decided.contains("port="), "{decided}");
}

/// The `s` answer on a card that carries a session-memory key stores the
/// narrow entry in the memory store: no matcher grant, no rule file, and the
/// entry answers only its own repository and subcommand.
/// Opens one approval whose card carries `key` and answers `s` (spec 314.1
/// §3.2, spec 302 §2.1 item 6).
async fn answer_session_on_key_card(
    fixture: &Fixture,
    conn: &ConnectionContext,
    cwd: PathBuf,
    key: rsia_core::permissions::SessionMemoryKey,
) -> ApprovalOutcome {
    fixture
        .approvals
        .router()
        .register_approver(fixture.session, 1);
    let request = ApprovalRequest {
        meta: ApprovalRequestMeta {
            session_rememberable: true,
            ..ApprovalRequestMeta::default()
        },
        cwd,
        session_key: Some(key),
        ..pending_request(fixture.session, fixture.agent.clone())
    };
    let broker = Arc::clone(fixture.approvals.broker());
    let clock = Arc::new(FrozenClock);
    let abort = Arc::new(AbortCell::new());
    let pending = tokio::spawn(async move {
        broker
            .request(request, clock.as_ref(), abort.as_ref())
            .await
            .into_parts()
            .0
    });
    let approval_id = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(view) = fixture
                .approvals
                .broker()
                .pending_views(fixture.session)
                .first()
            {
                return view.approval_id;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the approval registers");

    respond_grant(fixture, conn, approval_id, "session")
        .await
        .expect("the session answer is accepted");
    pending.await.expect("the wait resolves")
}

#[tokio::test]
async fn a_session_answer_on_a_git_card_records_session_memory() {
    use rsia_core::permissions::{GitNetworkSubcommand, SessionMemoryKey, ShellGitSessionKey};
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let repo = PathBuf::from("/work/repo");
    let key = SessionMemoryKey::ShellGit(ShellGitSessionKey {
        tool_id: ToolId::new("shell.exec").unwrap(),
        repo: repo.clone(),
        subcommand: GitNetworkSubcommand::Fetch,
    });
    assert!(matches!(
        answer_session_on_key_card(&fixture, &conn, repo.clone(), key.clone()).await,
        ApprovalOutcome::Allowed { .. }
    ));
    assert!(
        fixture
            .runtime
            .permissions
            .session_memory_grant(fixture.session, &key)
            .is_some(),
        "the memory entry is recorded"
    );
    assert!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .is_empty(),
        "no matcher grant is created for a memory card"
    );
    assert!(
        !snapshot_has_command(&fixture, &["git", "fetch"]),
        "no rule is written for a memory card"
    );
    // The entry is narrow: another repository and another subcommand miss it.
    let other_repo = SessionMemoryKey::ShellGit(ShellGitSessionKey {
        tool_id: ToolId::new("shell.exec").unwrap(),
        repo: PathBuf::from("/work/other"),
        subcommand: GitNetworkSubcommand::Fetch,
    });
    let other_subcommand = SessionMemoryKey::ShellGit(ShellGitSessionKey {
        tool_id: ToolId::new("shell.exec").unwrap(),
        repo: repo.clone(),
        subcommand: GitNetworkSubcommand::Pull,
    });
    assert!(
        fixture
            .runtime
            .permissions
            .session_memory_grant(fixture.session, &other_repo)
            .is_none()
    );
    assert!(
        fixture
            .runtime
            .permissions
            .session_memory_grant(fixture.session, &other_subcommand)
            .is_none()
    );
    // Another approval root does not see it either.
    assert!(
        fixture
            .runtime
            .permissions
            .session_memory_grant(SessionId::new(), &key)
            .is_none()
    );
}

/// AC-1 (daemon side): an answered `s` on a card with an exact-call key
/// records a session-memory entry and no matcher grant (spec 302 §2.1 item 6).
#[tokio::test]
async fn answering_s_on_an_unknown_program_card_records_a_memory_entry() {
    use rsia_core::permissions::{
        PathAccess, PathClass, SessionMemoryKey, ShellExactSessionKey, ShellExactTarget,
    };
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let exact = |argv: &[&str], cwd: &str, targets: Vec<ShellExactTarget>| {
        SessionMemoryKey::ShellExact(ShellExactSessionKey::new(
            ToolId::new("shell.exec").unwrap(),
            argv.iter().map(|word| (*word).to_owned()).collect(),
            PathBuf::from(cwd),
            targets,
        ))
    };
    let cwd = PathBuf::from("/work/repo");
    let key = exact(&["gh", "api", "repos/foo/bar"], "/work/repo", Vec::new());
    assert!(matches!(
        answer_session_on_key_card(&fixture, &conn, cwd.clone(), key.clone()).await,
        ApprovalOutcome::Allowed { .. }
    ));
    assert!(
        fixture
            .runtime
            .permissions
            .session_memory_grant(fixture.session, &key)
            .is_some(),
        "the exact-call memory entry is recorded"
    );
    assert!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .is_empty(),
        "no matcher grant is created for a memory card"
    );
    assert!(
        !snapshot_has_command(&fixture, &["gh", "api"]),
        "no rule is written for a memory card"
    );
    // The entry is narrow: another argv, cwd, or target misses it.
    let other_argv = exact(&["gh", "api", "repos/foo/baz"], "/work/repo", Vec::new());
    let other_cwd = exact(&["gh", "api", "repos/foo/bar"], "/work/other", Vec::new());
    let with_target = exact(
        &["gh", "api", "repos/foo/bar"],
        "/work/repo",
        vec![ShellExactTarget {
            canonical: PathBuf::from("/ext/a"),
            access: PathAccess::Read,
            class: PathClass::External,
            escalated: false,
        }],
    );
    for other in [other_argv, other_cwd, with_target] {
        assert!(
            fixture
                .runtime
                .permissions
                .session_memory_grant(fixture.session, &other)
                .is_none(),
            "a different exact call must not hit the entry"
        );
    }
}

/// AC-4: `approval.rules.revoke --session` clears both in-memory buckets and
/// reports the memory entries in `revoked` (spec 302 §2.1 item 7).
#[tokio::test]
async fn session_revoke_counts_and_clears_memory_entries() {
    use rsia_core::permissions::{SessionMemoryKey, ShellExactSessionKey};
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    for index in 0..2 {
        fixture
            .runtime
            .permissions
            .add_session_grant(
                fixture.session,
                fixture.workspace.clone(),
                PathBuf::from("/work/fill"),
                session_matcher(&[&format!("fill-{index}")]),
                Timestamp::from_millis(1),
            )
            .expect("the store has room");
    }
    for index in 0..3 {
        let key = SessionMemoryKey::ShellExact(ShellExactSessionKey::new(
            ToolId::new("shell.exec").unwrap(),
            vec!["gh".to_owned(), format!("api{index}")],
            PathBuf::from("/work/repo"),
            Vec::new(),
        ));
        fixture
            .runtime
            .permissions
            .add_session_memory(
                fixture.session,
                fixture.workspace.clone(),
                PathBuf::from("/work/repo"),
                key,
                Timestamp::from_millis(2),
            )
            .expect("the store has room");
    }
    assert_eq!(
        fixture
            .runtime
            .permissions
            .session_memory_count(fixture.session),
        3
    );
    let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
    let result = router
        .dispatch(
            "approval.rules.revoke",
            json!({"session": fixture.session, "all": true}),
            &conn,
        )
        .await
        .expect("the router serves a session revoke");
    assert_eq!(result["revoked"], 5, "{result}");
    assert!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .is_empty()
    );
    assert_eq!(
        fixture
            .runtime
            .permissions
            .session_memory_count(fixture.session),
        0
    );
    assert!(
        fixture
            .runtime
            .permissions
            .session_grant_has_capacity(fixture.session)
    );
}

/// The session-memory entries share `SESSION_GRANT_LIMIT` with the matcher
/// grants, and a full store fails the `s` answer closed rather than allowing
/// the call.
#[tokio::test]
async fn session_memory_shares_the_grant_limit_and_fails_closed() {
    use rsia_core::permissions::{GitNetworkSubcommand, SessionMemoryKey, ShellGitSessionKey};
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    // Fill the shared store to the limit with matcher grants, so the memory
    // entry has no slot left.
    for index in 0..SESSION_GRANT_LIMIT {
        fixture
            .runtime
            .permissions
            .add_session_grant(
                fixture.session,
                fixture.workspace.clone(),
                PathBuf::from("/work/fill"),
                session_matcher(&[&format!("fill-{index}")]),
                Timestamp::from_millis(1),
            )
            .expect("the store has room");
    }
    assert!(
        !fixture
            .runtime
            .permissions
            .session_grant_has_capacity(fixture.session)
    );
    let key = SessionMemoryKey::ShellGit(ShellGitSessionKey {
        tool_id: ToolId::new("shell.exec").unwrap(),
        repo: PathBuf::from("/work/repo"),
        subcommand: GitNetworkSubcommand::Fetch,
    });
    assert!(
        fixture
            .runtime
            .permissions
            .add_session_memory(
                fixture.session,
                fixture.workspace.clone(),
                PathBuf::from("/work/repo"),
                key.clone(),
                Timestamp::from_millis(2),
            )
            .is_err(),
        "the shared limit refuses the entry"
    );
    fixture
        .approvals
        .router()
        .register_approver(fixture.session, 1);
    let request = ApprovalRequest {
        meta: ApprovalRequestMeta {
            session_rememberable: true,
            ..ApprovalRequestMeta::default()
        },
        cwd: PathBuf::from("/work/repo"),
        session_key: Some(key.clone()),
        ..pending_request(fixture.session, fixture.agent.clone())
    };
    let broker = Arc::clone(fixture.approvals.broker());
    let clock = Arc::new(FrozenClock);
    let abort = Arc::new(AbortCell::new());
    let pending = tokio::spawn(async move {
        broker
            .request(request, clock.as_ref(), abort.as_ref())
            .await
            .into_parts()
            .0
    });
    let approval_id = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(view) = fixture
                .approvals
                .broker()
                .pending_views(fixture.session)
                .first()
            {
                return view.approval_id;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the approval registers");
    respond_grant(&fixture, &conn, approval_id, "session")
        .await
        .expect("the answer is accepted");
    assert!(
        !matches!(
            pending.await.expect("the wait resolves"),
            ApprovalOutcome::Allowed { .. }
        ),
        "a full store fails the call closed"
    );
    assert!(
        fixture
            .runtime
            .permissions
            .session_memory_grant(fixture.session, &key)
            .is_none()
    );
}
