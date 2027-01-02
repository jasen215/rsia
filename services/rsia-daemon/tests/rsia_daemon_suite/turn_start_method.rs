#![allow(dead_code, unused_imports)]
//! `turn.start` at the method layer (spec 38 §4 rule 1, AC-2, AC-9, AC-17).
//!
//! The fixture lives in `support::method_fixture` and builds the same real data
//! root the daemon reads. The session comes from the connection: p24's
//! `TurnInput` carries no session id, and p06's flow names `session.attach` as
//! the step that binds a connection to a session, so `ConnectionContext` holds
//! that binding.

#![cfg(unix)]

use crate::support;

use std::time::Duration;

use rsia_daemon::{ConnectionContext, Handler, RequestMeta, Router};
use rsia_protocol::{
    ContextForm, Disposition, ErrorCode, EventKind, MessageId, MessageRole, SessionEvent,
    SessionId, SessionMessage, TurnEndReason, TurnId,
};
use rsia_storage::ConfigPublicationRow;
use rsia_storage::registry::Registry;
use rsia_testkit::{CallRecord, ScriptedTurn};
use serde_json::{Value, json};
use support::method_fixture::{Fixture, receipt_disposition, receipt_turn_id, user_message};

#[tokio::test]
async fn a_valid_start_appends_user_message_then_turn_start_before_the_receipt() {
    let mut fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let handler = fixture.handler();
    let (params, message_id) = user_message("hello");

    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");
    assert_eq!(receipt_disposition(&receipt), Disposition::Started);
    assert_eq!(receipt["provider"], json!("test"));
    assert_eq!(receipt["model"], json!("test-model"));
    let turn_id = receipt_turn_id(&receipt);

    // AC-2: the log already shows the user message and `turn.start` before the
    // receipt reached the caller.
    let events = fixture.turn_events();
    assert!(
        matches!(&events[0].event, SessionEvent::Message(message)
            if message.role == MessageRole::User && message.id == message_id),
        "the first event is the user message"
    );
    assert!(
        matches!(&events[1].event, SessionEvent::TurnStart { turn_id: started, input_message_id }
            if *started == turn_id && *input_message_id == message_id),
        "the second event is turn.start"
    );

    let started = fixture.notification("turn.started").await;
    assert_eq!(started.params["payload"]["turn_id"], json!(turn_id));
    assert_eq!(started.params["seq"], json!(events[1].seq));

    // Let the spawned turn finish so no task outlives the test.
    fixture.notification("turn.finished").await;
}

#[tokio::test]
async fn an_archived_session_is_a_conflict() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    fixture
        .registry
        .archive_session(fixture.session)
        .expect("archive the session");
    let handler = fixture.handler();
    let (params, _) = user_message("hello");

    let error = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect_err("an archived session cannot start a turn");
    assert_eq!(error.code_enum(), ErrorCode::Conflict_);
    assert!(
        fixture.turn_events().is_empty(),
        "no turn event was written"
    );
}

#[tokio::test]
async fn estop_rejects_turn_start() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    fixture
        .index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO runtime_security_state (\"key\", value_json) VALUES (?1, ?2)",
                rusqlite::params![
                    "estop",
                    r#"{"engaged":true,"scope":"global","reason":"operator","engaged_at":1793232000000}"#
                ],
            )
        })
        .expect("engage the estop");
    let handler = fixture.handler();
    let (params, _) = user_message("hello");

    let error = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect_err("an engaged estop rejects turn.start");
    assert_eq!(error.code_enum(), ErrorCode::EstopActive);
    assert!(
        fixture.turn_events().is_empty(),
        "no turn event was written"
    );
}

/// An engaged estop revokes every session grant, not just the current root's.
#[tokio::test]
async fn an_engaged_estop_clears_session_grants() {
    use rsia_core::permissions::PermissionMatcher;
    use rsia_protocol::Timestamp;

    let fixture = Fixture::new(vec![]);
    let service = &fixture.runtime.permissions;
    let matcher = || PermissionMatcher::CommandPrefix {
        argv: vec!["cargo".into(), "test".into()],
    };
    let other = fixture.add_session();
    for root in [fixture.session, other] {
        service
            .add_session_grant(
                root,
                fixture.workspace.clone(),
                std::path::PathBuf::from("/ws"),
                matcher(),
                Timestamp::from_millis(1),
            )
            .expect("the grant fits");
    }
    fixture
        .index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO runtime_security_state (\"key\", value_json) VALUES (?1, ?2)",
                rusqlite::params![
                    "estop",
                    r#"{"engaged":true,"scope":"global","reason":"operator","engaged_at":1793232000000}"#
                ],
            )
        })
        .expect("engage the estop");

    let (params, _) = user_message("hello");
    let error = fixture
        .handler()
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect_err("an engaged estop rejects turn.start");
    assert_eq!(error.code_enum(), ErrorCode::EstopActive);
    assert!(service.session_grants(fixture.session).is_empty());
    assert!(service.session_grants(other).is_empty());
}

/// A stop scoped to one session leaves its sibling startable.
#[tokio::test]
async fn a_session_scoped_estop_blocks_only_that_session() {
    let mut fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let other = fixture.add_session();
    let row = json!({
        "engaged": true,
        "scope": { "session_id": other.to_string() },
        "reason": "operator",
        "engaged_at": 1793232000000_i64
    });
    fixture
        .index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO runtime_security_state (\"key\", value_json) VALUES (?1, ?2)",
                rusqlite::params!["estop", row.to_string()],
            )
        })
        .expect("engage the estop for the other session");

    let (params, _) = user_message("hello");
    let error = fixture
        .handler()
        .handle(params, &RequestMeta::default(), &fixture.conn_for(other))
        .await
        .expect_err("a session-scoped estop rejects that session");
    assert_eq!(error.code_enum(), ErrorCode::EstopActive);
    assert!(
        fixture.turn_events().is_empty(),
        "the stopped session wrote no turn event"
    );

    // The fixture's own session is outside the scope and still starts.
    fixture.run_turn("hello").await;
    assert_eq!(fixture.turn_starts(), 1);
}

/// A stop scoped to an agent blocks every session running as it.
#[tokio::test]
async fn an_agent_scoped_estop_blocks_the_agents_sessions() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let row = json!({
        "engaged": true,
        "scope": { "agent_id": fixture.agent.to_string() },
        "reason": "operator",
        "engaged_at": 1793232000000_i64
    });
    fixture
        .index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO runtime_security_state (\"key\", value_json) VALUES (?1, ?2)",
                rusqlite::params!["estop", row.to_string()],
            )
        })
        .expect("engage the estop for the agent");

    let (params, _) = user_message("hello");
    let error = fixture
        .handler()
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect_err("an agent-scoped estop rejects its sessions");
    assert_eq!(error.code_enum(), ErrorCode::EstopActive);
    assert!(
        fixture.turn_events().is_empty(),
        "no turn event was written"
    );
}

#[tokio::test]
async fn a_client_kernel_producer_is_invalid_params() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let handler = fixture.handler();
    let (mut params, _) = user_message("hello");
    // The producer decides `input_is_user`, so a client may not claim the
    // kernel's namespace.
    params["message"]["source"]["producer"] = json!("kernel:todo");

    let error = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect_err("a client cannot name a kernel producer");
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
    assert!(
        fixture.turn_events().is_empty(),
        "no turn event was written"
    );
}

#[tokio::test]
async fn a_repeated_idempotency_key_returns_a_replayed_receipt() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let handler = fixture.handler();
    let (params, _) = user_message("hello");
    let meta = RequestMeta {
        idempotency_key: Some("idem-1".into()),
        ..RequestMeta::default()
    };

    let first = handler
        .handle(params.clone(), &meta, &fixture.conn())
        .await
        .expect("the first start");
    assert_eq!(receipt_disposition(&first), Disposition::Started);

    let second = handler
        .handle(params.clone(), &meta, &fixture.conn())
        .await
        .expect("the replay");
    assert_eq!(receipt_disposition(&second), Disposition::Replayed);
    assert_eq!(receipt_turn_id(&second), receipt_turn_id(&first));
    assert_eq!(fixture.turn_starts(), 1, "a replay writes no second turn");

    let (changed, _) = user_message("a different prompt");
    let error = handler
        .handle(changed, &meta, &fixture.conn())
        .await
        .expect_err("changed params under the same key conflict");
    assert_eq!(error.code_enum(), ErrorCode::VersionConflict);
    assert_eq!(fixture.turn_starts(), 1);
}

#[tokio::test]
async fn an_idempotency_write_failure_does_not_strand_the_accepted_turn() {
    // `get` still succeeds, but the insert made after the closure accepted the
    // turn fails. The accepted turn has no other owner, so it must still reach
    // a terminal state.
    let mut fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    fixture
        .index
        .with_connection(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER fail_idempotency_put BEFORE INSERT ON idempotency_keys \
                 BEGIN SELECT RAISE(ABORT, 'idempotency write failed'); END;",
            )
        })
        .expect("install the failing insert trigger");
    let handler = fixture.handler();
    let (params, message_id) = user_message("hello");
    let meta = RequestMeta {
        idempotency_key: Some("idem-fail-write".into()),
        ..RequestMeta::default()
    };

    let error = handler
        .handle(params, &meta, &fixture.conn())
        .await
        .expect_err("the idempotency record cannot be written");
    assert_eq!(error.code_enum(), ErrorCode::InternalError);

    // The turn accepted before the failed write is closed and announced.
    let finished = fixture.notification("turn.finished").await;
    assert!(
        finished.params["payload"]["turn_id"].is_string(),
        "turn.finished names the accepted turn: {finished:?}"
    );
    let event = fixture
        .turn_events()
        .into_iter()
        .find(|event| matches!(&event.event, SessionEvent::TurnEnd { .. }))
        .expect("the accepted turn has a turn.end");
    let SessionEvent::TurnEnd { reason, .. } = event.event else {
        unreachable!("the event was matched as turn.end");
    };
    assert_eq!(reason, TurnEndReason::Completed);
    assert!(
        fixture
            .turn_events()
            .iter()
            .any(|event| matches!(&event.event, SessionEvent::Message(message) if message.id == message_id)),
        "the accepted user message is in the log"
    );
}

#[tokio::test]
async fn an_unusable_provider_closes_the_accepted_turn_before_the_receipt() {
    // Ruling 4: `turn.start` is durable, so a provider that cannot resolve
    // closes the turn with a terminal notice instead of leaving the client
    // with an accepted turn that never finishes.
    let mut fixture = Fixture::new_with_provider(Vec::new(), false);
    let handler = fixture.handler();
    let (params, message_id) = user_message("hello");

    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the turn is accepted even when the provider is unusable");
    assert_eq!(receipt_disposition(&receipt), Disposition::Started);
    let turn_id = receipt_turn_id(&receipt);

    let events = fixture.turn_events();
    assert!(matches!(&events[0].event, SessionEvent::Message(message) if message.id == message_id));
    assert!(matches!(&events[1].event, SessionEvent::TurnStart { .. }));
    assert!(
        matches!(&events[2].event, SessionEvent::TurnEnd { turn_id: ended, reason, error_code, .. }
            if *ended == turn_id && *reason == TurnEndReason::Failed
                && *error_code == Some(ErrorCode::InternalError)),
        "the turn is closed as failed with an internal error"
    );

    let finished = fixture.notification("turn.finished").await;
    assert_eq!(finished.params["payload"]["turn_id"], json!(turn_id));
    assert_eq!(finished.params["payload"]["reason"], "failed");
    assert_eq!(finished.params["payload"]["error_code"], "internal_error");
    assert_eq!(finished.params["payload"]["usage"], Value::Null);
}

#[tokio::test]
async fn a_context_generation_the_runtime_has_not_published_closes_the_turn() {
    // The frozen context reads the index, while this runtime's provider belongs
    // to the previous publication. Pairing them would run the turn under a
    // provider the frozen context never named.
    let mut fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let published = fixture.config.snapshot().1;
    let digest = format!("sha256:{}", "11".repeat(32));
    fixture
        .index
        .insert_config_publication(&ConfigPublicationRow {
            generation: published + 1,
            saved_hash: digest.clone(),
            applied_hash: digest,
            status: "applied".to_owned(),
            saved_at: 0,
            applied_at: 0,
        })
        .expect("a publication row this runtime has not observed");

    let handler = fixture.handler();
    let (params, message_id) = user_message("hello");
    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the turn is accepted even when the publication moved");
    assert_eq!(receipt_disposition(&receipt), Disposition::Started);
    let turn_id = receipt_turn_id(&receipt);

    let events = fixture.turn_events();
    assert!(matches!(&events[0].event, SessionEvent::Message(message) if message.id == message_id));
    assert!(
        matches!(&events[2].event, SessionEvent::TurnEnd { turn_id: ended, reason, error_code, .. }
            if *ended == turn_id && *reason == TurnEndReason::Failed
                && *error_code == Some(ErrorCode::InternalError)),
        "a generation mismatch closes the turn as failed"
    );
    let finished = fixture.notification("turn.finished").await;
    assert_eq!(finished.params["payload"]["reason"], json!("failed"));
}

#[tokio::test]
async fn a_second_start_while_the_first_is_open_is_a_conflict() {
    let fixture = Fixture::new(vec![ScriptedTurn::Hang]);
    let handler = fixture.handler();

    let (first, _) = user_message("one");
    let receipt = handler
        .handle(first, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the first start");
    assert_eq!(receipt_disposition(&receipt), Disposition::Started);

    let (second, _) = user_message("two");
    let error = handler
        .handle(second, &RequestMeta::default(), &fixture.conn())
        .await
        .expect_err("the session already has an open turn");
    assert_eq!(error.code_enum(), ErrorCode::Conflict_);
    assert_eq!(fixture.turn_starts(), 1, "no second turn.start was written");
    // The spawned turn is still pending on the scripted provider; dropping the
    // test runtime aborts it and releases the lease.
}

#[tokio::test]
async fn a_connection_without_an_active_session_is_not_found() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let handler = fixture.handler();
    let (params, _) = user_message("hello");
    let conn = ConnectionContext::new(1, fixture.outbound.clone());

    let error = handler
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect_err("no session is attached");
    assert_eq!(error.code_enum(), ErrorCode::NotFound_);
    assert!(fixture.turn_events().is_empty());
}

#[tokio::test]
async fn an_attached_session_without_a_binding_is_not_found() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let handler = fixture.handler();
    let (params, _) = user_message("hello");
    let conn = fixture.conn_for(SessionId::new());

    let error = handler
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect_err("the session has no binding");
    assert_eq!(error.code_enum(), ErrorCode::NotFound_);
    assert!(fixture.turn_events().is_empty());
}

#[tokio::test]
async fn a_malformed_idempotency_key_is_invalid_params_before_the_estop_gate() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    fixture
        .index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO runtime_security_state (\"key\", value_json) VALUES (?1, ?2)",
                rusqlite::params!["estop", r#"{"engaged":true}"#],
            )
        })
        .expect("engage the estop");
    let handler = fixture.handler();
    let (params, _) = user_message("hello");
    let meta = RequestMeta {
        idempotency_key: Some("not a valid key".into()),
        ..RequestMeta::default()
    };

    let error = handler
        .handle(params, &meta, &fixture.conn())
        .await
        .expect_err("a malformed key is a parameter error");
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
}

#[tokio::test]
async fn a_non_user_message_is_rejected_with_the_input_not_user_reason() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let handler = fixture.handler();
    let (mut params, _) = user_message("hello");
    params["message"]["role"] = json!("assistant");

    let error = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect_err("only a user message may open a turn");
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
    assert_eq!(
        error.data.expect("details")["details"]["reason"],
        json!("input_not_user")
    );
    assert!(fixture.turn_events().is_empty());
}

#[tokio::test]
async fn the_same_key_on_another_session_is_a_version_conflict() {
    let fixture = Fixture::new(vec![
        ScriptedTurn::Text {
            chunks: vec!["one".into()],
            delay: None,
        },
        ScriptedTurn::Text {
            chunks: vec!["two".into()],
            delay: None,
        },
    ]);
    let handler = fixture.handler();
    let (params, _) = user_message("hello");
    let meta = RequestMeta {
        idempotency_key: Some("idem-1".into()),
        ..RequestMeta::default()
    };

    handler
        .handle(params.clone(), &meta, &fixture.conn())
        .await
        .expect("the first start");
    let second = fixture.conn_for(fixture.add_session());
    let error = handler
        .handle(params, &meta, &second)
        .await
        .expect_err("the key is scoped to the first session");
    assert_eq!(error.code_enum(), ErrorCode::VersionConflict);
    assert_eq!(fixture.turn_starts(), 1);
}

#[tokio::test]
async fn a_second_turn_starts_after_the_first_finishes() {
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::Text {
            chunks: vec!["one".into()],
            delay: None,
        },
        ScriptedTurn::Text {
            chunks: vec!["two".into()],
            delay: None,
        },
    ]);
    let handler = fixture.handler();

    let (first, _) = user_message("first");
    handler
        .handle(first, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the first start");
    fixture.notification("turn.finished").await;

    let (second, _) = user_message("second");
    let receipt = handler
        .handle(second, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the lease was released by turn.finished");
    assert_eq!(receipt_disposition(&receipt), Disposition::Started);
    assert_eq!(fixture.turn_starts(), 2);
    fixture.notification("turn.finished").await;
}

#[tokio::test]
async fn a_connection_holds_one_active_session() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let conn = fixture.conn();
    assert_eq!(conn.active_session(), Some(fixture.session));
    assert!(conn.attach_session(fixture.session).is_ok(), "idempotent");

    let other = SessionId::new();
    let error = conn
        .attach_session(other)
        .expect_err("a second session is refused, not silently replaced");
    assert_eq!(error.code, ErrorCode::Conflict_);
    assert_eq!(conn.active_session(), Some(fixture.session));
}

#[tokio::test]
async fn turn_start_is_registered_only_when_the_runtime_exists() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let conn = fixture.conn();

    let wired = Router::from_catalog(fixture.shared(true));
    let error = wired
        .dispatch("turn.start", json!({}), &conn)
        .await
        .expect_err("an empty body fails parameter validation");
    assert_eq!(
        error.code_enum(),
        ErrorCode::InvalidParams,
        "a registered handler validates before running"
    );

    let unwired = Router::from_catalog(fixture.shared(false));
    let error = unwired
        .dispatch("turn.start", json!({}), &conn)
        .await
        .expect_err("without the runtime the sentinel answers");
    assert_eq!(error.code_enum(), ErrorCode::NotImplemented);
}

#[tokio::test]
async fn turn_start_registers_before_the_loop_and_unregisters_after_it_ends() {
    let mut fixture = Fixture::new(vec![ScriptedTurn::Hang]);
    let handler = fixture.handler();
    let (params, _) = user_message("hello");

    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");
    let turn_id = receipt_turn_id(&receipt);

    assert_eq!(
        fixture.runtime.active.active(fixture.session),
        Some(turn_id),
        "the turn is registered before the loop runs"
    );

    // Cancel the hanging turn so it closes and the spawned task releases the
    // registration.
    assert!(fixture.runtime.active.cancel_session(fixture.session));
    fixture.notification("turn.finished").await;

    assert_eq!(
        fixture.runtime.active.active(fixture.session),
        None,
        "the registration is released after the turn ends"
    );
}

#[tokio::test]
async fn a_started_turn_builds_tooling_before_the_provider_runs() {
    let mut fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["ok".into()],
        delay: None,
    }]);
    let (params, _) = user_message("hi");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");

    // The receipt precedes the provider, so wait for the loop to close the
    // turn before reading the log.
    fixture.notification("turn.finished").await;

    let events = fixture.turn_events();
    assert!(
        events.iter().any(|event| matches!(
            event.event,
            SessionEvent::TurnEnd {
                reason: TurnEndReason::Completed,
                ..
            }
        )),
        "the turn completed through a loop whose tooling was built first"
    );
}

#[tokio::test]
async fn a_tooling_spec_mismatch_closes_the_turn_as_internal_error() {
    // The runtime recomputes capabilities from a registry with no grant while
    // the context service still froze the full builtin table, so construction
    // must refuse the turn instead of running it with a different tool set.
    let mut fixture = Fixture::new_with_narrowed_runtime_grant(vec![ScriptedTurn::Text {
        chunks: vec!["ok".into()],
        delay: None,
    }]);
    let (params, _) = user_message("hi");
    let receipt = fixture
        .handler()
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the accepted turn is closed rather than rejected");

    assert_eq!(receipt_disposition(&receipt), Disposition::Started);
    let events = fixture.turn_events();
    assert!(
        events.iter().any(|event| matches!(
            event.event,
            SessionEvent::TurnEnd {
                reason: TurnEndReason::Failed,
                error_code: Some(ErrorCode::InternalError),
                ..
            }
        )),
        "the turn closed failed with the opaque internal error"
    );
    assert!(
        !events
            .iter()
            .any(|event| event.event.kind() == EventKind::ContextBuilt),
        "no context.built was written"
    );

    let finished = fixture.notification("turn.finished").await;
    assert_eq!(finished.params["payload"]["reason"], json!("failed"));

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("read the daemon log");
    assert!(
        log.contains("turn.tool_spec_mismatch turn="),
        "the mismatch names the turn in the log: {log}"
    );
}

/// A `turn.start` that asks to steer a busy session.
fn steer_params(text: &str) -> (Value, MessageId) {
    let (mut params, id) = user_message(text);
    params["steer_when_busy"] = json!(true);
    (params, id)
}

/// A valid user message for seeding the session queue directly.
fn queued_message(text: &str) -> SessionMessage {
    let (params, _) = user_message(text);
    serde_json::from_value(params["message"].clone()).expect("a valid user message")
}

/// How many `Message` events in `events` carry `id`.
fn messages_with_id(events: &[rsia_protocol::Event], id: MessageId) -> usize {
    events
        .iter()
        .filter(|event| matches!(&event.event, SessionEvent::Message(message) if message.id == id))
        .count()
}

#[tokio::test]
async fn a_busy_start_with_steer_is_queued_with_depth_and_message_id() {
    let fixture = Fixture::new(vec![ScriptedTurn::Hang]);
    let handler = fixture.handler();
    let (first, _) = user_message("one");
    let started = handler
        .handle(first, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the first start");
    let turn_id = receipt_turn_id(&started);

    let (second, second_id) = steer_params("two");
    let queued = handler
        .handle(second, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("a steer joins the open turn");

    // AC-1: the receipt names the running turn, the steered message, and the
    // depth it reached, but no provider: no new turn started.
    assert_eq!(receipt_disposition(&queued), Disposition::Queued);
    assert_eq!(receipt_turn_id(&queued), turn_id);
    assert_eq!(queued["message_id"], json!(second_id));
    assert_eq!(queued["queue_depth"], json!(1));
    assert_eq!(queued["provider"], Value::Null);
    assert_eq!(queued["model"], Value::Null);
    assert_eq!(fixture.turn_starts(), 1, "a steer writes no second turn");
    assert_eq!(fixture.runtime.inputs.len(fixture.session), 1);
    assert_eq!(
        fixture.runtime.active.active(fixture.session),
        Some(turn_id),
        "the first turn is still running"
    );
    assert_eq!(
        messages_with_id(&fixture.turn_events(), second_id),
        0,
        "a queued input does not reach the log until it is injected"
    );
}

#[tokio::test]
async fn a_busy_start_without_steer_is_still_a_conflict() {
    let fixture = Fixture::new(vec![ScriptedTurn::Hang]);
    let handler = fixture.handler();
    let (first, _) = user_message("one");
    handler
        .handle(first, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the first start");

    // AC-2: without the flag the open-turn gate keeps its old answer.
    let (second, _) = user_message("two");
    let error = handler
        .handle(second, &RequestMeta::default(), &fixture.conn())
        .await
        .expect_err("the session already has an open turn");
    assert_eq!(error.code_enum(), ErrorCode::Conflict_);
    assert_eq!(fixture.runtime.inputs.len(fixture.session), 0);
    assert_eq!(fixture.turn_starts(), 1);
}

/// The queued entry keeps the request's origin so the continuation turn, which
/// has no wire request of its own, still gates the local operator's writes.
#[tokio::test]
async fn a_steer_keeps_the_request_origin_in_the_queue() {
    let fixture = Fixture::new(vec![ScriptedTurn::Hang]);
    let handler = fixture.handler();
    let local = RequestMeta {
        local_operator: true,
        ..RequestMeta::default()
    };
    let (first, _) = user_message("one");
    handler
        .handle(first, &local, &fixture.conn())
        .await
        .expect("the first start");

    let (second, _) = steer_params("two");
    handler
        .handle(second, &local, &fixture.conn())
        .await
        .expect("a local steer joins the open turn");
    let queued = fixture
        .runtime
        .inputs
        .pop_front(fixture.session)
        .expect("the local steer is queued");
    assert!(queued.local_operator, "a local request stays local");

    let (third, _) = steer_params("three");
    handler
        .handle(third, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("a non-local steer joins the open turn");
    let queued = fixture
        .runtime
        .inputs
        .pop_front(fixture.session)
        .expect("the non-local steer is queued");
    assert!(
        !queued.local_operator,
        "a non-local request stays non-local"
    );
}

#[tokio::test]
async fn a_full_queue_is_too_many_requests() {
    let fixture = Fixture::new(vec![ScriptedTurn::Hang]);
    let handler = fixture.handler();
    let (first, _) = user_message("one");
    handler
        .handle(first, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the first start");

    // AC-9: the queue holds eight, and the ninth is refused with the reason and
    // the depth it saw.
    for index in 0..8 {
        let (params, _) = steer_params(&format!("steer-{index}"));
        let receipt = handler
            .handle(params, &RequestMeta::default(), &fixture.conn())
            .await
            .expect("the queue has room");
        assert_eq!(receipt["queue_depth"], json!(index + 1));
    }
    let (ninth, _) = steer_params("ninth");
    let error = handler
        .handle(ninth, &RequestMeta::default(), &fixture.conn())
        .await
        .expect_err("the queue is full");
    assert_eq!(error.code_enum(), ErrorCode::TooManyRequests);
    let data = error.data.expect("the error carries details");
    assert_eq!(data["details"]["reason"], json!("input_queue_full"));
    assert_eq!(data["details"]["depth"], json!(8));
    assert_eq!(fixture.runtime.inputs.len(fixture.session), 8);
}

#[tokio::test]
async fn an_error_message_is_not_queued() {
    let fixture = Fixture::new(vec![ScriptedTurn::Hang]);
    let handler = fixture.handler();
    let (first, _) = user_message("one");
    handler
        .handle(first, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the first start");

    let (mut params, _) = steer_params("provider failed");
    params["message"]["is_error"] = json!(true);
    let error = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect_err("an error message is not injectable user prose");
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
    assert_eq!(
        error.data.expect("details")["details"]["reason"],
        json!("input_not_user")
    );
    assert_eq!(fixture.runtime.inputs.len(fixture.session), 0);
    assert_eq!(fixture.turn_starts(), 1);
}

#[tokio::test]
async fn a_replayed_steer_key_does_not_enqueue_twice() {
    let fixture = Fixture::new(vec![ScriptedTurn::Hang]);
    let handler = fixture.handler();
    let (first, _) = user_message("one");
    handler
        .handle(first, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the first start");

    let meta = RequestMeta {
        idempotency_key: Some("steer-1".into()),
        ..RequestMeta::default()
    };
    let (params, _) = steer_params("two");
    let retry_params = params.clone();
    let first_steer = handler
        .handle(params, &meta, &fixture.conn())
        .await
        .expect("the first steer is queued");
    assert_eq!(receipt_disposition(&first_steer), Disposition::Queued);
    assert_eq!(first_steer["queue_depth"], json!(1));

    // The same bytes under the same key replay the stored receipt and do not
    // insert the message a second time.
    let retry = handler
        .handle(retry_params, &meta, &fixture.conn())
        .await
        .expect("the retry replays");
    // The message still did not open a turn, so the replay repeats `queued`
    // instead of claiming a turn it does not own (spec 145 §3.2).
    assert_eq!(receipt_disposition(&retry), Disposition::Queued);
    assert_eq!(retry["turn_id"], first_steer["turn_id"]);
    assert_eq!(retry["message_id"], first_steer["message_id"]);
    assert_eq!(
        fixture.runtime.inputs.len(fixture.session),
        1,
        "no second enqueue"
    );
    assert_eq!(fixture.turn_starts(), 1);
}

#[tokio::test]
async fn a_cancelled_turn_parks_queued_input_without_an_orphan_message() {
    let mut fixture = Fixture::new(vec![ScriptedTurn::Hang]);
    let handler = fixture.handler();
    let (first, _) = user_message("one");
    let started = handler
        .handle(first, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the first start");
    let turn_id = receipt_turn_id(&started);

    let (parked_one, parked_one_id) = steer_params("parked-1");
    let (parked_two, parked_two_id) = steer_params("parked-2");
    for params in [parked_one, parked_two] {
        handler
            .handle(params, &RequestMeta::default(), &fixture.conn())
            .await
            .expect("the steer is queued");
    }

    fixture
        .cancel_handler()
        .handle(
            json!({ "turn_id": turn_id }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("turn.cancel is acknowledged");

    // AC-6: the cancel parks the queue instead of opening a new turn, and the
    // two inputs never reach this turn's log.
    let finished = fixture.notification("turn.finished").await;
    assert_eq!(finished.params["payload"]["reason"], json!("cancelled"));
    assert_eq!(fixture.turn_starts(), 1, "a cancel opens no new turn");
    assert_eq!(fixture.runtime.inputs.len(fixture.session), 2);
    let events = fixture.turn_events();
    assert_eq!(messages_with_id(&events, parked_one_id), 0);
    assert_eq!(messages_with_id(&events, parked_two_id), 0);
}

#[tokio::test]
async fn the_next_turn_folds_parked_input_before_the_trigger() {
    let mut fixture = Fixture::new(vec![
        // The first chunk proves the first turn reached the provider, so the
        // cancel below cannot leave its script for the next turn.
        ScriptedTurn::TextThenHang {
            chunks: vec!["parked".into()],
        },
        ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        },
    ]);
    let handler = fixture.handler();
    let (first, _) = user_message("one");
    let started = handler
        .handle(first, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the first start");
    let turn_id = receipt_turn_id(&started);
    fixture.notification("message.delta").await;

    let (parked_one, parked_one_id) = steer_params("parked-1");
    let (parked_two, parked_two_id) = steer_params("parked-2");
    for params in [parked_one, parked_two] {
        handler
            .handle(params, &RequestMeta::default(), &fixture.conn())
            .await
            .expect("the steer is queued");
    }
    fixture
        .cancel_handler()
        .handle(
            json!({ "turn_id": turn_id }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("turn.cancel is acknowledged");
    fixture.notification("turn.finished").await;

    let (trigger, trigger_id) = user_message("trigger");
    let receipt = handler
        .handle(trigger, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the next turn folds the parked input");
    let second_turn = receipt_turn_id(&receipt);

    // AC-7: the parked items were submitted first, so they precede the trigger,
    // and `TurnStart` closes the opening round after all of them.
    let events = fixture.turn_events();
    let start_index = events
        .iter()
        .position(|event| {
            matches!(&event.event, SessionEvent::TurnStart { turn_id, .. } if *turn_id == second_turn)
        })
        .expect("the second turn started");
    let opening: Vec<MessageId> = events[..start_index]
        .iter()
        .rev()
        .take(3)
        .rev()
        .filter_map(|event| match &event.event {
            SessionEvent::Message(message) => Some(message.id),
            _ => None,
        })
        .collect();
    assert_eq!(opening, vec![parked_one_id, parked_two_id, trigger_id]);
    assert_eq!(fixture.runtime.inputs.len(fixture.session), 0);

    fixture.notification("turn.finished").await;
}

#[tokio::test]
async fn a_completed_turn_opens_the_next_turn_from_the_queue() {
    let mut fixture = Fixture::new(vec![
        // Two chunks make the delay real: it pauses between them, leaving the
        // first turn open while the ninth input arrives. The margin is wide so
        // a loaded runner's handler latency does not close the turn first.
        ScriptedTurn::Text {
            chunks: vec!["one".into(), "!".into()],
            delay: Some(Duration::from_millis(500)),
        },
        ScriptedTurn::Text {
            chunks: vec!["two".into()],
            delay: None,
        },
    ]);
    let handler = fixture.handler();

    // Eight parked inputs fill the first turn's whole injection budget, so the
    // ninth cannot be injected into it and must wait for the continuation.
    let parked_turn = TurnId::new();
    for index in 0..8 {
        fixture
            .runtime
            .inputs
            .enqueue(
                fixture.session,
                queued_message(&format!("parked-{index}")),
                parked_turn,
                false,
            )
            .expect("the queue has room");
    }

    let (trigger, trigger_id) = user_message("trigger");
    let receipt = handler
        .handle(trigger, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the first start");
    let first_turn = receipt_turn_id(&receipt);

    let (ninth, ninth_id) = steer_params("ninth");
    let queued = handler
        .handle(ninth, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the steer joins the running turn");
    assert_eq!(receipt_disposition(&queued), Disposition::Queued);
    assert_eq!(queued["queue_depth"], json!(1));

    // AC-5 + §4.3: the first turn completes without the ninth input, then the
    // queue opens the next turn with the ninth as its trigger.
    let first_finished = fixture.notification("turn.finished").await;
    assert_eq!(
        first_finished.params["payload"]["turn_id"],
        json!(first_turn)
    );
    let second_finished = fixture.notification("turn.finished").await;
    let second_turn: TurnId =
        serde_json::from_value(second_finished.params["payload"]["turn_id"].clone())
            .expect("the continuation names its turn");
    assert_ne!(second_turn, first_turn);
    assert_eq!(fixture.turn_starts(), 2);

    let events = fixture.turn_events();
    let first_end = events
        .iter()
        .position(|event| {
            matches!(&event.event, SessionEvent::TurnEnd { turn_id, .. } if *turn_id == first_turn)
        })
        .expect("the first turn ended");
    let second_start = events
        .iter()
        .position(|event| {
            matches!(&event.event, SessionEvent::TurnStart { turn_id, .. } if *turn_id == second_turn)
        })
        .expect("the second turn started");
    assert_eq!(
        messages_with_id(&events[..first_end], ninth_id),
        0,
        "the first turn never saw the ninth input"
    );
    assert_eq!(
        messages_with_id(&events[..second_start], ninth_id),
        1,
        "the ninth input is written before the second TurnStart"
    );

    // Spec 145 §3.8 / AC-12: the continuation is a new TurnContext over the
    // same session log, never a new session. This fixture is far below the
    // context budget, so no compaction or truncation applies and the request
    // must carry every conversation message the first turn sent.
    let calls = fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider")
        .calls();
    assert_eq!(calls.len(), 2, "one model call per turn");
    assert_eq!(calls[0].turn_id, Some(first_turn));
    assert_eq!(calls[1].turn_id, Some(second_turn));
    let conversation = |call: &CallRecord| -> Vec<MessageId> {
        call.messages
            .iter()
            .filter(|message| {
                message.role != MessageRole::System
                    && message.source.form != Some(ContextForm::Snapshot)
            })
            .map(|message| message.id)
            .collect()
    };
    let first_messages = conversation(&calls[0]);
    let second_messages = conversation(&calls[1]);
    assert_eq!(
        first_messages.len(),
        9,
        "eight parked inputs plus the trigger reach the first turn"
    );
    assert_eq!(first_messages.last(), Some(&trigger_id));
    assert!(
        second_messages.starts_with(&first_messages),
        "the continuation keeps the first-turn history: {first_messages:?} vs {second_messages:?}"
    );
    assert!(
        second_messages.len() > first_messages.len(),
        "the continuation adds the first answer and the ninth input"
    );
    assert!(
        second_messages.contains(&ninth_id),
        "the continuation carries the queued ninth input"
    );
}
