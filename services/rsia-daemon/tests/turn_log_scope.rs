#![allow(dead_code, unused_imports)]
use std::sync::{Arc, Mutex};

use rsia_runtime::log_scope::{self, LogScope};
use rsia_testkit::harness::HarnessTurn;

#[tokio::test]
async fn the_turn_wrapper_sets_session_and_turn_and_keeps_conn() {
    let seen = Arc::new(Mutex::new(None));
    let probe = Arc::clone(&seen);
    let _ = log_scope::scoped(
        LogScope {
            conn: Some(7),
            session: None,
            turn: None,
        },
        HarnessTurn::text(&["hello"]).with_scope_probe(probe).run(),
    )
    .await;
    let scope = seen
        .lock()
        .expect("probe mutex")
        .take()
        .expect("the store was read");
    assert_eq!(scope.conn, Some(7));
    assert!(scope.session.is_some());
    assert!(scope.turn.is_some());
}
