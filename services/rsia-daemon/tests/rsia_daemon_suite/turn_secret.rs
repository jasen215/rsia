#![allow(dead_code, unused_imports)]
//! `turn.start` credential resolution (spec 33 §3, spec 38 §4 ruling 4).
//!
//! The fixture resolves a `secret_ref` from a real store. A missing entry is
//! not a request error: the turn is already durable, so it closes as
//! `unauthorized`, and the log records only the fixed reason.

#![cfg(unix)]

use crate::support;

use rsia_daemon::{Handler, RequestMeta};
use rsia_protocol::Disposition;
use rsia_testkit::ScriptedTurn;
use support::method_fixture::{Fixture, receipt_disposition, user_message};

#[tokio::test]
async fn a_missing_secret_closes_the_turn_as_unauthorized() {
    // The record store holds no keychain entry for `test`, so the
    // reference is absent regardless of any value the process happens to hold.
    let mut fixture = Fixture::new_with_secret_ref(
        vec![ScriptedTurn::Text {
            chunks: vec!["hi".into()],
            delay: None,
        }],
        "keychain:test",
    );
    let handler = fixture.handler();
    let (params, _) = user_message("hello");
    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");
    assert_eq!(receipt_disposition(&receipt), Disposition::Started);
    let finished = fixture.notification("turn.finished").await;
    assert_eq!(finished.params["payload"]["error_code"], "unauthorized");
    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.paths.logs.join("daemon.log")).unwrap();
    assert!(log.contains("warn - turn.start credential failed"), "{log}");
    assert!(log.contains("credential failed: not_found"), "{log}");
}

#[tokio::test]
async fn a_present_secret_value_is_never_logged() {
    const SECRET: &str = "sk-p33-turn-secret-value";
    let mut fixture = Fixture::new_with_secret_ref(
        vec![ScriptedTurn::Text {
            chunks: vec!["hi".into()],
            delay: None,
        }],
        "keychain:test",
    );
    fixture.insert_secret(
        rsia_provider::secret::SecretSource::Keychain {
            provider_id: "test".into(),
        },
        SECRET,
    );
    let handler = fixture.handler();
    let (params, _) = user_message("hello");
    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");
    assert_eq!(receipt_disposition(&receipt), Disposition::Started);
    let _ = fixture.notification("turn.finished").await;
    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.paths.logs.join("daemon.log")).unwrap();
    assert!(
        !log.contains(SECRET),
        "the value must never be logged: {log}"
    );
}
