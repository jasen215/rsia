//! `session.goal.get` and `session.goal.clear` (spec 144 §3.2).
//!
//! The handlers read the published `[goal]` table and project the session's
//! event log; the fixture builds the same data root the daemon reads.

#![allow(dead_code)]

use crate::support;

use rsia_daemon::Handler;
use rsia_daemon::RequestMeta;
use rsia_daemon::Router;
use rsia_protocol::{ErrorCode, SessionEvent};
use serde_json::json;

fn append_goal(fixture: &support::method_fixture::Fixture) {
    fixture
        .writer
        .append(
            fixture.session,
            None,
            SessionEvent::Custom {
                kind: "goal.updated".into(),
                payload: json!({
                    "goal_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
                    "revision": 1,
                    "objective": "ship it",
                    "status": "active",
                    "max_rounds": 8,
                    "rounds_started": 0,
                    "tokens_used": 0,
                    "created_at": 1,
                    "updated_at": 1
                }),
                display: false,
            },
        )
        .expect("the goal event is appended");
}

fn cleared_count(fixture: &support::method_fixture::Fixture) -> usize {
    fixture
        .events()
        .iter()
        .filter(|event| {
            matches!(
                &event.event,
                SessionEvent::Custom { kind, payload, display }
                    if kind == "goal.updated"
                        && payload == &json!({"status":"cleared"})
                        && !*display
            )
        })
        .count()
}

#[tokio::test]
async fn get_is_null_before_create_and_full_after_create() {
    let fixture = support::method_fixture::Fixture::new_with_goal(vec![]);
    let handler = fixture.session_goal_get_handler();
    let params = json!({ "session_id": fixture.session });
    let value = handler
        .handle(params.clone(), &RequestMeta::default(), &fixture.conn())
        .await
        .unwrap();
    assert_eq!(value, serde_json::Value::Null);
    append_goal(&fixture);
    let value = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .unwrap();
    assert_eq!(value["status"], "active");
    assert_eq!(value["objective"], "ship it");
}

#[tokio::test]
async fn clear_is_idempotent_and_writes_a_cleared_event_only_once() {
    let fixture = support::method_fixture::Fixture::new_with_goal(vec![]);
    let clear = fixture.session_goal_clear_handler();
    let params = json!({ "session_id": fixture.session });
    clear
        .handle(params.clone(), &RequestMeta::default(), &fixture.conn())
        .await
        .unwrap();
    assert_eq!(
        cleared_count(&fixture),
        0,
        "no goal existed, so clear writes nothing"
    );
    append_goal(&fixture);
    clear
        .handle(params.clone(), &RequestMeta::default(), &fixture.conn())
        .await
        .unwrap();
    assert_eq!(cleared_count(&fixture), 1);
    clear
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .unwrap();
    assert_eq!(cleared_count(&fixture), 1, "a second clear is a no-op");
}

#[tokio::test]
async fn disabled_configuration_hides_the_goal_even_when_events_exist() {
    let fixture = support::method_fixture::Fixture::new(vec![]); // CONFIG has no [goal]
    append_goal(&fixture);
    let handler = fixture.session_goal_get_handler();
    let value = handler
        .handle(
            json!({ "session_id": fixture.session }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .unwrap();
    assert_eq!(value, serde_json::Value::Null);
    let clear = fixture.session_goal_clear_handler();
    clear
        .handle(
            json!({ "session_id": fixture.session }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .unwrap();
    assert_eq!(cleared_count(&fixture), 0, "disabled clear never writes");
}

#[tokio::test]
async fn the_router_serves_both_methods_and_rejects_bad_params() {
    let fixture = support::method_fixture::Fixture::new_with_goal(vec![]);
    let router = Router::from_catalog(fixture.shared(true));
    let conn = fixture.conn();
    // A missing router registration answers `NotImplemented`, and a broken
    // params canonicalization never reaches the handler at all, so this fails
    // if either wiring step is dropped.
    for method in ["session.goal.get", "session.goal.clear"] {
        let error = router
            .dispatch(method, json!({ "bogus": 1 }), &conn)
            .await
            .expect_err("a bogus parameter is rejected");
        assert_eq!(error.code, ErrorCode::InvalidParams.number(), "{method}");
    }
}
