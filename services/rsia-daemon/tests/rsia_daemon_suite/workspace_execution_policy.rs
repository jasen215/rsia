//! One execution policy without persistent workspace write authorizations (spec 287).
#![cfg(unix)]
use crate::support;

use rsia_core::EventStore;
use rsia_daemon::{Handler, RequestMeta};
use rsia_extension::{Capability, ToolCall, ToolId};
use rsia_protocol::{
    ClientId, ContentBlock, Event, EventId, MessageId, MessageRole, MessageSource, Notification,
    RootMode, SessionEvent, SessionMessage, Timestamp, ToolCallId, WorkspaceTrust,
};
use rsia_storage::registry::{CreateSession, Registry as _, UpdateWorkspace};
use rsia_testkit::{ScriptedProvider, ScriptedTurn};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use support::method_fixture::{CONFIG, Fixture, user_message};
use tokio::time::{sleep, timeout};

fn call(name: &str, args: Value) -> ToolCall {
    ToolCall::new(ToolCallId::new(), ToolId::new(name).unwrap(), args)
}

fn assert_rejected(fixture: &Fixture, session: rsia_protocol::SessionId) {
    let outcomes = results(fixture, session);
    let outcome = outcomes.last().expect("the attempted write has a result");
    assert!(outcome.is_error, "{outcome:?}");
    assert!(
        !json!(outcomes)
            .to_string()
            .contains("workspace_write_authorization"),
        "{outcomes:?}"
    );
    assert!(
        !fixture
            .paths
            .state
            .join("workspace_write_authorizations.json")
            .exists(),
        "ordinary FS policy must not create a P250 grant"
    );
}

async fn add_rule(fixture: &Fixture, effect: &str, matcher: Value) {
    let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
    let conn = fixture.conn_for(fixture.session).with_local_operator();
    router
        .dispatch(
            "approval.rules.add",
            json!({"scope":"user","effect":effect,"matcher":matcher}),
            &conn,
        )
        .await
        .unwrap();
}

fn readonly_session(fixture: &Fixture) -> rsia_protocol::SessionId {
    // Spec 287 retains the accepted read-only + Ro posture. The profile alone
    // does not rewrite filesystem roots or add an authorization abstraction.
    let mut roots = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .unwrap()
        .roots;
    for root in &mut roots {
        root.mode = RootMode::Ro;
    }
    let workspace = fixture
        .registry
        .update_workspace(UpdateWorkspace {
            id: fixture.workspace.clone(),
            expected_generation: None,
            name: None,
            roots: Some(roots),
            default_agent_id: None,
            trust: None,
        })
        .unwrap();
    let binding = fixture.registry.session_binding(fixture.session).unwrap();
    fixture
        .registry
        .create_session(CreateSession {
            agent_id: binding.agent_id,
            workspace_id: Some(binding.workspace_id),
            cwd: fixture.registry.session_cwd(fixture.session).unwrap(),
            workspace_generation: Some(workspace.generation),
            client_id: ClientId::new(),
            preset_id: None,
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "registry".into(),
            security_profile: Some("read-only".to_owned()),
        })
        .unwrap()
        .session_id
}

fn text() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["done".into()],
        delay: None,
    }
}

fn workspace_root(fixture: &Fixture) -> PathBuf {
    fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .unwrap()
        .roots[0]
        .path
        .clone()
}

fn set_capabilities(fixture: &Fixture, capabilities: &[Capability]) {
    let binding = fixture.registry.session_binding(fixture.session).unwrap();
    let capabilities = serde_json::to_string(capabilities).unwrap();
    fixture
        .index
        .with_connection(|conn| conn.execute(
            "UPDATE preset_generations SET requested_capabilities = ?1 WHERE preset_id = ?2 AND generation = ?3",
            rusqlite::params![capabilities, binding.preset_id.to_string(), binding.preset_generation as i64],
        ))
        .unwrap();
}

fn enable_fs_tools(fixture: &Fixture) {
    set_capabilities(fixture, &[Capability::FsRead, Capability::FsWrite]);
}

async fn finish(fixture: &mut Fixture, session: rsia_protocol::SessionId) -> Vec<Notification> {
    let conn = fixture.conn_for(session).with_local_operator();
    let (params, _) = user_message("write an ordinary workspace file");
    fixture
        .handler()
        .handle(
            params,
            &RequestMeta {
                local_operator: true,
                ..Default::default()
            },
            &conn,
        )
        .await
        .unwrap();
    let notices = timeout(Duration::from_secs(20), async {
        let mut notices = Vec::new();
        loop {
            let notice = fixture.inbound.recv().await.unwrap();
            let done = notice.method == "turn.finished";
            notices.push(notice);
            if done {
                return notices;
            }
        }
    })
    .await
    .unwrap();
    await_tool_results(fixture, session, &notices).await;
    notices
}

async fn await_tool_results(
    fixture: &Fixture,
    session: rsia_protocol::SessionId,
    notices: &[Notification],
) {
    // The live turn.finished notification can precede the final JSONL append.
    // Both ordinary calls and approval denials must reach the persisted log.
    let expected_ids: Vec<_> = notices
        .iter()
        .filter(|notice| notice.method == "tool.call")
        .map(|notice| {
            ToolCallId::parse(notice.params["payload"]["tool_call_id"].as_str().unwrap()).unwrap()
        })
        .collect();
    let mut cursor = 0;
    let mut observed_ids = HashSet::new();
    timeout(Duration::from_secs(5), async {
        loop {
            let events = fixture.store.read_from(session, cursor, 1000).unwrap();
            if let Some(last) = events.last() {
                cursor = last.seq + 1;
            }
            observed_ids.extend(tool_messages(events).filter_map(|message| message.tool_call_id));
            if expected_ids.iter().all(|id| observed_ids.contains(id)) {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "missing persisted tool results: session={}, expected={expected_ids:?}, observed={:?}",
            session,
            results(fixture, session)
        )
    });
}

fn results(fixture: &Fixture, session: rsia_protocol::SessionId) -> Vec<SessionMessage> {
    tool_messages(fixture.store.read_from(session, 0, 1000).unwrap()).collect::<Vec<_>>()
}

fn tool_messages(events: impl IntoIterator<Item = Event>) -> impl Iterator<Item = SessionMessage> {
    events.into_iter().filter_map(|event| match event.event {
        SessionEvent::Message(message) if message.role == MessageRole::Tool => Some(message),
        _ => None,
    })
}

#[tokio::test]
async fn await_tool_results_advances_past_a_full_event_read() {
    let providers = BTreeMap::from([(
        "test".to_owned(),
        Arc::new(ScriptedProvider::new(Vec::new())) as Arc<dyn rsia_extension::Provider>,
    )]);
    let fixture = Fixture::new_routed(CONFIG, providers);
    let mut seq = fixture
        .store
        .read_from(fixture.session, 0, 1000)
        .unwrap()
        .last()
        .map_or(1, |event| event.seq + 1);
    for _ in 0..1000 {
        let message = SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "older event".to_owned(),
            }],
            MessageSource {
                producer: "test".to_owned(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(seq as i64),
        )
        .unwrap();
        let event = Event::new(
            EventId::new(),
            fixture.session,
            seq,
            SessionEvent::Message(message),
            None,
            None,
            Timestamp::from_millis(seq as i64),
        )
        .unwrap();
        seq = fixture.store.append(event).unwrap() + 1;
    }
    let call_id = ToolCallId::new();
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::Tool,
        vec![ContentBlock::Text {
            text: "persisted result".to_owned(),
        }],
        MessageSource {
            producer: "test".to_owned(),
            form: None,
        },
        Some(call_id),
        false,
        Timestamp::from_millis(seq as i64),
    )
    .unwrap();
    let event = Event::new(
        EventId::new(),
        fixture.session,
        seq,
        SessionEvent::Message(message),
        None,
        None,
        Timestamp::from_millis(seq as i64),
    )
    .unwrap();
    fixture.store.append(event).unwrap();
    let notice: Notification = serde_json::from_value(json!({
        "jsonrpc": "2.0",
        "method": "tool.call",
        "params": {"payload": {"tool_call_id": call_id}},
    }))
    .unwrap();

    await_tool_results(&fixture, fixture.session, &[notice]).await;
}

#[tokio::test]
async fn fs_writes_ignore_workspace_trust_but_keep_source_isolation() {
    for trust in [WorkspaceTrust::Trusted, WorkspaceTrust::Untrusted] {
        let turns = vec![
            ScriptedTurn::ToolCalls(vec![call(
                "fs_write",
                json!({"path":"ordinary.txt","content":"before"}),
            )]),
            text(),
            ScriptedTurn::ToolCalls(vec![
                call("fs_read", json!({"path":"ordinary.txt"})),
                call(
                    "fs_edit",
                    json!({"path":"ordinary.txt","old":"before","new":"after"}),
                ),
            ]),
            text(),
        ];
        let provider = Arc::new(ScriptedProvider::new(turns));
        let providers = BTreeMap::from([(
            "test".to_owned(),
            Arc::clone(&provider) as Arc<dyn rsia_extension::Provider>,
        )]);
        let config = CONFIG.replace(
            "agent_instructions = 4000",
            "agent_instructions = 4000\nworkspace_memory = 512",
        );
        let mut fixture = Fixture::new_routed(&config, providers);
        fixture.set_workspace_trust(trust);
        enable_fs_tools(&fixture);
        let root = workspace_root(&fixture);
        std::fs::write(root.join("AGENTS.md"), "PROJECT AGENTS SOURCE").unwrap();
        let skill = root.join(".agents/skills/project-source");
        std::fs::create_dir_all(&skill).unwrap();
        std::fs::write(
            skill.join("SKILL.md"),
            "---\nname: project-source\ndescription: PROJECT SKILL SOURCE\n---\n",
        )
        .unwrap();
        let memory = fixture.paths.workspace_memory(fixture.workspace.clone());
        std::fs::create_dir_all(memory.parent().unwrap()).unwrap();
        std::fs::write(memory, "PROJECT MEMORY SOURCE").unwrap();
        let session = fixture.session;
        for (content, call_index, tool) in [("before", 0, "fs.write"), ("after", 2, "fs.edit")] {
            let notices = finish(&mut fixture, session).await;
            assert!(
                !notices
                    .iter()
                    .any(|notice| notice.method == "approval.requested")
            );
            assert!(
                provider.calls()[call_index]
                    .tool_ids
                    .contains(&tool.to_owned())
            );
            assert_eq!(
                std::fs::read_to_string(root.join("ordinary.txt")).unwrap(),
                content,
                "{:?}",
                results(&fixture, fixture.session)
            );
        }
        let started = fixture
            .runtime
            .context
            .start(session, rsia_protocol::TurnId::new())
            .unwrap();
        let system = started
            .build
            .frozen
            .system_text(&started.build.context)
            .unwrap();
        let trusted = trust == WorkspaceTrust::Trusted;
        assert_eq!(system.contains("PROJECT AGENTS SOURCE"), trusted);
        assert_eq!(
            started
                .build
                .memory
                .entries
                .contains(&"PROJECT MEMORY SOURCE".to_owned()),
            trusted,
            "{:?}",
            started.build.memory.entries
        );
        let snapshot = started.build.render_candidates().unwrap().snapshot;
        assert_eq!(
            snapshot.contains("PROJECT MEMORY SOURCE"),
            trusted,
            "{snapshot}"
        );
        assert_eq!(
            started
                .build
                .frozen
                .skills
                .entries
                .iter()
                .any(|entry| entry.name == "project-source"),
            trusted
        );
        assert_eq!(
            started
                .build
                .memory
                .entries
                .contains(&"PROJECT MEMORY SOURCE".to_owned()),
            trusted
        );
    }
}

#[tokio::test]
async fn fs_writes_work_with_shell_backend_unavailable() {
    use rsia_core::sandbox::BackendPreference;
    let python = std::env::var_os("RSIA_TEST_PYTHON3").unwrap_or_else(|| "/usr/bin/python3".into());
    let turns = vec![
        ScriptedTurn::ToolCalls(vec![call(
            "fs_write",
            json!({"path":"ordinary.txt","content":"before"}),
        )]),
        text(),
        ScriptedTurn::ToolCalls(vec![
            call("fs_read", json!({"path":"ordinary.txt"})),
            call(
                "fs_edit",
                json!({"path":"ordinary.txt","old":"before","new":"after"}),
            ),
        ]),
        text(),
        ScriptedTurn::ToolCalls(vec![call(
            "shell_exec",
            json!({"argv":[python, "-c", "from pathlib import Path; Path('shell-ran').write_text('ran')"]}),
        )]),
        text(),
    ];
    let config = rsia_core::sandbox::SandboxConfig {
        backend: BackendPreference::None,
        ..Default::default()
    };
    let mut fixture = Fixture::new_with_real_sandbox(turns, config);
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    set_capabilities(
        &fixture,
        &[
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
        ],
    );
    assert_eq!(fixture.sandbox.selected_str(), "none");
    let root = workspace_root(&fixture);
    let session = fixture.session;
    for content in ["before", "after"] {
        let notices = finish(&mut fixture, session).await;
        assert!(
            !notices
                .iter()
                .any(|notice| notice.method == "approval.requested")
        );
        assert_eq!(
            std::fs::read_to_string(root.join("ordinary.txt")).unwrap(),
            content
        );
    }
    let notices = finish(&mut fixture, session).await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested")
    );
    assert!(
        !root.join("shell-ran").exists(),
        "{:?}",
        results(&fixture, fixture.session)
    );
    let log = std::fs::read_dir(&fixture.paths.logs)
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!log.contains("isolation=workspace_bounded"), "{log}");
}

#[tokio::test]
async fn fs_write_roots_deny_and_ask_are_still_enforced() {
    let external = support::temp_root();
    for (case, path, expects_approval) in [
        ("protected", PathBuf::from("rsia-write-policy-probe"), false),
        (
            "credential-home",
            PathBuf::from("home/.ssh/rsia-write-probe"),
            false,
        ),
        (
            "system",
            PathBuf::from("/etc/rsia-write-policy-probe"),
            false,
        ),
        ("external", external.path().join("target.txt"), true),
    ] {
        let data_root = support::temp_root();
        let workspace = support::temp_root();
        let path = if matches!(case, "protected" | "credential-home") {
            data_root.path().join(path)
        } else {
            path
        };
        if case == "credential-home" {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        }
        let calls = vec![call("fs_write", json!({"path":path,"content":"changed"}))];
        if case != "external" {
            assert!(
                !path.exists(),
                "negative test target must initially be absent: {case}"
            );
        }
        let mut fixture = Fixture::new_with_paths(
            vec![ScriptedTurn::ToolCalls(calls), text()],
            &data_root,
            &workspace,
        );
        fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
        enable_fs_tools(&fixture);
        let session = fixture.session;
        let notices = if case == "external" {
            finish_with_approval(&mut fixture, session, "deny").await
        } else {
            finish(&mut fixture, session).await
        };
        assert_eq!(
            notices
                .iter()
                .any(|notice| notice.method == "approval.requested"),
            expects_approval,
            "{case}: {notices:?}"
        );
        assert_rejected(&fixture, session);
        assert!(!path.exists(), "{case}");
    }

    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![
            call("fs_read", json!({"path":"target.txt"})),
            call(
                "fs_edit",
                json!({"path":"target.txt","old":"keep","new":"changed"}),
            ),
        ]),
        text(),
    ]);
    enable_fs_tools(&fixture);
    let session = readonly_session(&fixture);
    let path = workspace_root(&fixture).join("target.txt");
    std::fs::write(&path, "keep").unwrap();
    let notices = finish(&mut fixture, session).await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested")
    );
    assert_eq!(
        fixture
            .registry
            .session_binding(session)
            .unwrap()
            .security_profile
            .as_deref(),
        Some("read-only")
    );
    assert!(
        fixture.scripted.as_ref().unwrap().calls()[0]
            .tool_ids
            .contains(&"fs.edit".to_owned()),
        "the call must reach policy, not be skipped by the fixture"
    );
    let finished = notices
        .iter()
        .find(|notice| notice.method == "turn.finished")
        .unwrap();
    assert_eq!(
        finished.params["payload"]["reason"], "completed",
        "{finished:?}"
    );
    assert_rejected(&fixture, session);
    assert_eq!(std::fs::read_to_string(path).unwrap(), "keep");

    let external = support::temp_root();
    let path = external.path().join("target.txt");
    std::fs::write(&path, "keep").unwrap();
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![
            call("fs_read", json!({"path":path})),
            call("fs_edit", json!({"path":path,"old":"keep","new":"changed"})),
        ]),
        text(),
    ]);
    enable_fs_tools(&fixture);
    add_rule(
        &fixture,
        "allow",
        json!({"type":"path","path":external.path(),"access":"write"}),
    )
    .await;
    add_rule(
        &fixture,
        "deny",
        json!({"type":"path","path":path,"access":"write"}),
    )
    .await;
    let session = fixture.session;
    let notices = finish(&mut fixture, session).await;
    let finished = notices
        .iter()
        .find(|notice| notice.method == "turn.finished")
        .unwrap();
    assert_eq!(
        finished.params["payload"]["reason"], "completed",
        "{finished:?}"
    );
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "{notices:?}"
    );
    assert_rejected(&fixture, fixture.session);
    assert_eq!(std::fs::read_to_string(path).unwrap(), "keep");
}

#[tokio::test]
async fn an_explicit_fs_ask_can_be_approved_without_a_persistent_grant() {
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![call(
            "fs_write",
            json!({"path":"approved.txt","content":"approved"}),
        )]),
        text(),
    ]);
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    enable_fs_tools(&fixture);
    add_rule(&fixture, "ask", json!({"type":"tool","tool_id":"fs.write"})).await;
    let session = fixture.session;
    let notices = finish_with_approval(&mut fixture, session, "allow").await;
    let requested: Vec<_> = notices
        .iter()
        .filter(|notice| notice.method == "approval.requested")
        .collect();
    assert_eq!(requested.len(), 1);
    assert!(
        !requested[0]
            .params
            .to_string()
            .contains("workspace_write_authorization")
    );
    assert_eq!(
        std::fs::read_to_string(workspace_root(&fixture).join("approved.txt")).unwrap(),
        "approved"
    );
    assert!(
        !fixture
            .paths
            .state
            .join("workspace_write_authorizations.json")
            .exists()
    );
}

async fn finish_with_approval(
    fixture: &mut Fixture,
    session: rsia_protocol::SessionId,
    decision: &str,
) -> Vec<Notification> {
    let conn = fixture.conn_for(session).with_local_operator();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts":["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .unwrap();
    let (params, _) = user_message("respond to the explicit filesystem approval");
    fixture
        .handler()
        .handle(
            params,
            &RequestMeta {
                local_operator: true,
                ..Default::default()
            },
            &conn,
        )
        .await
        .unwrap();
    let notices = timeout(Duration::from_secs(20), async {
        let mut notices = Vec::new();
        loop {
            let notice = fixture.inbound.recv().await.unwrap();
            if notice.method == "approval.requested" {
                let id = notice.params["payload"]["approval_id"].clone();
                fixture
                    .approval_respond_handler()
                    .handle(
                        json!({"approval_id":id,"decision":decision}),
                        &RequestMeta::default(),
                        &conn,
                    )
                    .await
                    .unwrap();
            }
            let done = notice.method == "turn.finished";
            notices.push(notice);
            if done {
                return notices;
            }
        }
    })
    .await
    .unwrap();
    await_tool_results(fixture, session, &notices).await;
    notices
}

#[tokio::test]
async fn posture_does_not_read_legacy_authorization_files() {
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    let session = fixture.session;
    for (trust, expected) in [
        (WorkspaceTrust::Untrusted, "untrusted"),
        (WorkspaceTrust::Trusted, "trusted"),
    ] {
        fixture.set_workspace_trust(trust);
        finish(&mut fixture, session).await;
        let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
        let conn = fixture.conn_for(session);
        let status = router
            .dispatch(
                "security.status",
                json!({"session_id":session.to_string()}),
                &conn,
            )
            .await
            .unwrap();
        let posture = &status["posture"];
        assert_eq!(posture["profile"], "workspace-write");
        assert_eq!(posture["trust"], expected);
        assert!(posture["sandbox"].is_string());
        assert!(posture["approval"].is_string());
        for field in [
            "workspace_write",
            "workspace_write_scope",
            "workspace_write_expires_at",
            "workspace_write_reason",
            "authorization_id",
        ] {
            assert!(
                posture.get(field).is_none(),
                "{field} must be absent: {posture}"
            );
        }
    }
}

#[tokio::test]
async fn retired_workspace_authorization_method_is_not_found() {
    let fixture = Fixture::new(vec![]);
    let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
    let conn = fixture.bare_conn().with_local_operator();
    let error = router.dispatch(
        "workspace.write_authorization",
        json!({"action":"status", "handle":fixture.workspace.to_string(), "session_id":fixture.session.to_string()}),
        &conn,
    ).await.expect_err("the retired method must not remain wired");
    assert_eq!(error.code_enum(), rsia_protocol::ErrorCode::MethodNotFound);
}

#[tokio::test]
async fn legacy_authorization_state_is_untouched_by_real_daemon_startup() {
    use rsia_daemon::prepare_with_secrets;
    use rsia_provider::secret::InMemorySecretStore;
    use rsia_storage::registry::Registry as _;
    use support::{config, temp_root};

    let legacy = serde_json::to_vec(&json!({
        "version": 1,
        "authorizations": [{
            "authorization_id": rsia_protocol::EventId::new().to_string(),
            "workspace_handle": "WORKSPACE_HANDLE",
            "workspace_identity": "legacy-workspace-identity",
            "workspace_generation": 1,
            "scope": "workspace-write",
            "created_by": "local_operator",
            "created_at": 1,
            "expires_at": i64::MAX,
            "state": "active"
        }]
    }))
    .unwrap();
    for (case, bytes) in [
        ("missing", None),
        ("corrupt", Some(b"\xffnot JSON".to_vec())),
        (
            "wrong-version",
            Some(br#"{"version":999,"authorizations":[]}"#.to_vec()),
        ),
        ("active", Some(legacy)),
    ] {
        let fixture = Fixture::new(vec![]);
        let path = fixture
            .paths
            .state
            .join("workspace_write_authorizations.json");
        let bytes = bytes.map(|bytes| {
            let workspace = fixture
                .registry
                .get_workspace(fixture.workspace.clone())
                .unwrap();
            let bytes = String::from_utf8(bytes).map_or_else(
                |_| b"\xffnot JSON".to_vec(),
                |text| {
                    text.replace("WORKSPACE_HANDLE", &workspace.id.to_string())
                        .into_bytes()
                },
            );
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            bytes
        });
        // The same preparation as the daemon, with the actual fixture data root.
        let temp = temp_root();
        let mut run = config(&temp, fixture.paths.socket.clone());
        run.paths = fixture.paths.clone();
        let prepared = prepare_with_secrets(&run, Arc::new(InMemorySecretStore::new()))
            .await
            .expect("startup ignores legacy workspace write authorization state");
        assert!(prepared.shared.turn.is_some(), "{case}");
        assert_eq!(path.exists(), bytes.is_some(), "{case}");
        if let Some(bytes) = bytes {
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "{case}");
        }
        drop(prepared);
    }
}
