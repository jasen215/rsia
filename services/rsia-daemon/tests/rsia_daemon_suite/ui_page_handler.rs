#![allow(dead_code, unused_imports)]
//! `session.ui_page` reports the live facts the handler wires together
//! (spec 60.0 §4.3).
//!
//! The projection tests feed `build_ui_page` directly; this test calls the
//! handler over a real data root so the meter, publication, and todo wiring
//! are exercised too.

#![cfg(unix)]

use crate::support;

use std::sync::Arc;

use rsia_daemon::{Handler, RequestMeta, SessionUiPageHandler};
use rsia_protocol::ui_page::UiPageWire;
use rsia_protocol::{SessionEvent, Timestamp, TurnId};
use rsia_storage::record_turn_end;
use serde_json::json;
use support::method_fixture::Fixture;

fn todo_event(version: u64, content: &str) -> SessionEvent {
    SessionEvent::Custom {
        kind: "todo.updated".into(),
        payload: json!({
            "version": version,
            "todos": [{ "content": content, "status": "in_progress" }],
        }),
        display: false,
    }
}

fn context_event(tokens_estimated: u64) -> SessionEvent {
    SessionEvent::ContextBuilt {
        turn_id: TurnId::new(),
        model_call_index: 0,
        context_hash: "context".into(),
        system_prompt_hash: "system".into(),
        snapshot_hash: None,
        tokens_estimated,
        segments: Vec::new(),
        truncated: Vec::new(),
        tool_table_tokens: None,
        truncated_total: None,
        deduped: Vec::new(),
        skill_skipped: Vec::new(),
        model_context_window: None,
        model_input_limit: None,
        model_output_reservation: None,
        model_window_source: None,
        model_input_source: None,
        model_limit_source: None,
        estimate_ratio: None,
        estimate_factor: None,
        fallback: None,
        observed_above_window: None,
        catalog_status: None,
        model_capability_vision_source: None,
        history_first_seq: None,
        history_last_seq: None,
        history_entry_count: None,
        history_wire_message_count: None,
        history_prefix_hash: None,
        prefix_state: None,
    }
}

#[tokio::test]
async fn the_handler_returns_the_todo_usage_and_model_facts() {
    let fixture = Fixture::new(Vec::new());

    fixture
        .writer
        .append(fixture.session, None, todo_event(1, "Ship it"))
        .expect("append the todo update");
    let context = fixture
        .writer
        .append(fixture.session, None, context_event(42))
        .expect("append the context build");
    assert!(
        record_turn_end(
            &fixture.index,
            fixture.session,
            context.seq,
            Timestamp::from_millis(1_760_000_000_000),
        )
        .expect("record the session row")
    );

    let handler = SessionUiPageHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn rsia_storage::registry::Registry>),
        Some(Arc::clone(&fixture.runtime)),
    );
    let page: UiPageWire = serde_json::from_value(
        handler
            .handle(
                json!({ "session_id": fixture.session }),
                &RequestMeta::default(),
                &fixture.bare_conn(),
            )
            .await
            .expect("session.ui_page is served"),
    )
    .expect("a UiPageWire");

    assert_eq!(page.session_id, fixture.session);
    let todo = page.facts.todo.expect("an existing session has todos");
    assert_eq!(todo.version, 1);
    assert_eq!(todo.items.len(), 1);
    assert_eq!(todo.items[0].content, "Ship it");

    let usage = page.facts.usage.expect("usage is reported");
    assert_eq!(usage.context_tokens, Some(42));
    assert_eq!(usage.context_window, Some(200_000));

    let model = page.facts.model.expect("the published model is reported");
    assert_eq!(model.provider, "test");
    assert_eq!(model.id, "test-model");
    assert_eq!(model.effort, None);

    assert_eq!(page.facts.active_turn, None);
    assert!(page.facts.pending_interaction.is_none());
}
