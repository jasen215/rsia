#![allow(dead_code, unused_imports)]
//! The p41 output envelope, NDJSON vocabulary, and exit-code table.

use rsia_cli::cli::exit_code_for_code;
use rsia_cli::commands::envelope::{CliError, Ndjson, failure_envelope, success_envelope};
use rsia_client::ClientError;
use rsia_protocol::{
    ErrorClass, ErrorCode, EventId, NotificationEnvelope, SessionId, Timestamp, TurnId,
};
use serde_json::{Value, json};

fn server_error(code: ErrorCode, message: &str) -> ClientError {
    ClientError::Server {
        code,
        class: code.class(),
        retryable: false,
        message: message.to_string(),
        data: None,
    }
}

fn envelope(method: &str, payload: Value) -> NotificationEnvelope {
    NotificationEnvelope::daemon(method, "1.0", EventId::new(), Timestamp(0), payload)
}

#[test]
fn success_carries_integer_schema_version() {
    let value = success_envelope(json!({"items": []}));
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["ok"], true);
    assert_eq!(value["data"]["items"], json!([]));
}

#[test]
fn failure_copies_the_error_data_verbatim() {
    let error = CliError::from_client(server_error(ErrorCode::ConfigInvalid, "bad field"));
    let value = failure_envelope(&error);
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["code"], "config_invalid");
    assert_eq!(value["error"]["class"], "config");
    assert_eq!(value["error"]["retryable"], false);
}

#[test]
fn permission_denied_maps_to_exit_four() {
    let error = CliError::from_client(ClientError::PermissionDenied {
        path: "/tmp/x.sock".into(),
    });
    assert_eq!(error.exit_code(), 4);
    let value = failure_envelope(&error);
    assert_eq!(value["error"]["code"], "forbidden");
    assert_eq!(value["error"]["class"], "auth");
}

#[test]
fn ndjson_notification_line_has_the_frozen_shape() {
    let line = Ndjson::line_notification(&envelope("message.delta", json!({"text": "hi"})));
    assert_eq!(line["type"], "message.delta");
    assert_eq!(line["schema_version"], 1);
    assert_eq!(line["protocol_version"], "1.0");
    assert_eq!(line["payload"]["text"], "hi");
}

#[test]
fn done_carries_the_exit_code() {
    assert_eq!(Ndjson::line_done(130)["payload"]["exit_code"], 130);
}

#[test]
fn start_carries_the_ids() {
    let session = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("session");
    let turn = TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").expect("turn");
    let line = Ndjson::line_start(session, Some(turn));
    assert_eq!(line["type"], "start");
    assert_eq!(line["schema_version"], 1);
    assert_eq!(line["session_id"], "01JCE7Y8Z6QK4M2N8V3T5B9X1B");
    assert_eq!(line["turn_id"], "01JCE7Y8Z6QK4M2N8V3T5B9X1C");
}

#[test]
fn start_omits_turn_id_when_following_a_session() {
    let session = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("session");
    let line = Ndjson::line_start(session, None);
    assert_eq!(line["type"], "start");
    assert_eq!(line["schema_version"], 1);
    assert_eq!(line["session_id"], "01JCE7Y8Z6QK4M2N8V3T5B9X1B");
    assert!(line.get("turn_id").is_none());
}

#[test]
fn error_line_carries_the_feature_14_data_object() {
    let error = CliError::from_client(server_error(ErrorCode::VersionConflict, "version conflict"));
    let line = Ndjson::line_error(&error);
    assert_eq!(line["type"], "error");
    assert_eq!(line["payload"]["code"], "version_conflict");
    assert_eq!(line["payload"]["class"], "conflict");
}

#[test]
fn the_exit_table_covers_every_frozen_code() {
    for code in ErrorCode::ALL {
        assert_eq!(exit_code_for_code(*code), expected_exit(*code), "{code}");
    }
}

fn expected_exit(code: ErrorCode) -> u8 {
    match code {
        ErrorCode::MethodNotFound
        | ErrorCode::NotImplemented
        | ErrorCode::VersionMismatch
        | ErrorCode::ProtocolVersionMissing
        | ErrorCode::VersionConflict => 7,
        ErrorCode::CommandBlocked | ErrorCode::IndexRebuilding | ErrorCode::ResyncRequired => 1,
        ErrorCode::EstopActive
        | ErrorCode::BindingImmutable
        | ErrorCode::WorkspaceBusy
        | ErrorCode::StaleRead
        | ErrorCode::Conflict_ => 6,
        ErrorCode::ParseError
        | ErrorCode::InvalidRequest
        | ErrorCode::InvalidParams
        | ErrorCode::Validation_
        | ErrorCode::CursorInvalid => 2,
        ErrorCode::Unauthorized
        | ErrorCode::Forbidden
        | ErrorCode::ApprovalRequired
        | ErrorCode::ApprovalDenied => 4,
        ErrorCode::ConfigInvalid | ErrorCode::ConfigApplyFailed | ErrorCode::RestartRequired => 5,
        other => match other.class() {
            ErrorClass::Protocol | ErrorClass::Validation => 2,
            ErrorClass::Auth | ErrorClass::Security => 4,
            ErrorClass::Config => 5,
            ErrorClass::Conflict => 6,
            _ => 1,
        },
    }
}

#[test]
fn local_constructors_project_their_documented_codes() {
    assert_eq!(CliError::config_invalid("bad").exit_code(), 5);
    assert_eq!(CliError::conflict("agent_exists", "taken").exit_code(), 6);
    let value = failure_envelope(&CliError::conflict("agent_exists", "taken"));
    assert_eq!(value["error"]["code"], "conflict");
    assert_eq!(value["error"]["details"]["reason"], "agent_exists");
}
