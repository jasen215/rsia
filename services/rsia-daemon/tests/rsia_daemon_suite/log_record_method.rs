#![allow(dead_code, unused_imports)]
//! `log.record` at the method layer (spec 66 §4).
//!
//! The fixture builds a real data root, so the assertions read the segment
//! files the writer actually produced rather than a captured mock.

#![cfg(unix)]

use crate::support;

use rsia_daemon::Router;
use rsia_protocol::ErrorCode;
use serde_json::{Value, json};
use support::method_fixture::Fixture;

/// A secret the `rsia.redact.v2` ruleset recognizes.
const SECRET: &str = "sk-live-0123456789abcdef";

fn router(fixture: &Fixture) -> Router {
    Router::from_catalog(fixture.shared(false))
}

/// Every record in `records/`, oldest segment first.
fn records(fixture: &Fixture) -> Vec<Value> {
    let dir = fixture.paths.logs.join("records");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("the records directory exists")
        .map(|entry| entry.expect("a readable entry").path())
        .collect();
    files.sort();
    files
        .iter()
        .flat_map(|path| {
            std::fs::read_to_string(path)
                .expect("a readable segment")
                .lines()
                .map(|line| serde_json::from_str(line).expect("one JSON record"))
                .collect::<Vec<Value>>()
        })
        .collect()
}

#[tokio::test]
async fn a_reported_record_lands_with_its_scope_and_optional_fields() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let response = router
        .dispatch(
            "log.record",
            json!({"records": [{
                "level": "info", "source": "client", "category": "client.ui",
                "message": "connected", "fields": {"client": "rsia-tui"},
                "session_id": fixture.session, "trace_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1E"
            }]}),
            &conn,
        )
        .await
        .unwrap();
    assert_eq!(
        response,
        json!({"accepted": true, "idempotent_replay": false})
    );
    fixture.runtime.log.flush();
    let record = &records(&fixture)[0];
    assert_eq!(record["source"], "client");
    assert_eq!(record["category"], "client.ui");
    assert_eq!(record["session_id"], fixture.session.to_string());
    assert_eq!(record["fields"]["client"], "rsia-tui");
    assert!(record["id"].as_str().unwrap().len() == 26);
    assert!(record["ts"].is_number());
    assert!(record.get("redaction").is_none());
}

#[tokio::test]
async fn an_omitted_session_is_filled_from_the_attached_connection() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    fixture.attach_session(&conn, 1).await.expect("attach");
    router
        .dispatch(
            "log.record",
            json!({"records": [{
                "level": "warn", "source": "client", "category": "client.attach",
                "message": "attached"
            }]}),
            &conn,
        )
        .await
        .unwrap();
    fixture.runtime.log.flush();
    assert_eq!(
        records(&fixture)[0]["session_id"],
        fixture.session.to_string()
    );
}

#[tokio::test]
async fn an_injected_secret_is_redacted_before_the_segment() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    router
        .dispatch(
            "log.record",
            json!({"records": [{
                "level": "info", "source": "client", "category": "client.ui",
                "message": format!("provider echoed {SECRET}")
            }]}),
            &conn,
        )
        .await
        .unwrap();
    fixture.runtime.log.flush();
    let text = std::fs::read_to_string(records_path(&fixture)).unwrap();
    assert!(!text.contains(SECRET), "{text}");
    assert_eq!(records(&fixture)[0]["redaction"], "Prefix");
}

fn records_path(fixture: &Fixture) -> std::path::PathBuf {
    let dir = fixture.paths.logs.join("records");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("the records directory exists")
        .map(|entry| entry.expect("a readable entry").path())
        .collect();
    files.sort();
    files.pop().expect("at least one segment")
}

#[tokio::test]
async fn more_than_256_records_is_invalid_params() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let batch: Vec<Value> = (0..257)
        .map(|index| {
            json!({
                "level": "info", "source": "client", "category": "client.ui",
                "message": format!("line {index}")
            })
        })
        .collect();
    let error = router
        .dispatch("log.record", json!({"records": batch}), &conn)
        .await
        .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
}

#[tokio::test]
async fn a_non_object_fields_value_is_invalid_params() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let error = router
        .dispatch(
            "log.record",
            json!({"records": [{
                "level": "info", "source": "client", "category": "client.ui",
                "message": "connected", "fields": "x"
            }]}),
            &conn,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
    assert_eq!(
        error.data.expect("details")["details"]["path"],
        "params.records[0].fields"
    );
}
