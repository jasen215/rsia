#![allow(dead_code, unused_imports)]
use rsia_protocol::{Incoming, ProtocolVersion, Request, Response, V1, parse_frame};

const REQUEST_GOLDEN: &str = include_str!("../contract/envelope/request.json");
const NOTIFICATION_GOLDEN: &str = include_str!("../contract/envelope/notification.json");
const RESPONSE_OK_GOLDEN: &str = include_str!("../contract/envelope/response_ok.json");
const RESPONSE_ERROR_GOLDEN: &str = include_str!("../contract/envelope/response_error.json");
const INVALID_BOTH: &str = include_str!("../contract/envelope/invalid_both.json");

fn one_line(input: &str) -> &str {
    input.trim_end_matches('\n')
}

#[test]
fn request_golden_is_byte_stable() {
    let request = Request::parse(one_line(REQUEST_GOLDEN)).unwrap();
    assert_eq!(
        format!("{}\n", serde_json::to_string(&request).unwrap()),
        REQUEST_GOLDEN
    );
}

#[test]
fn notification_golden_is_byte_stable() {
    let frame = parse_frame(one_line(NOTIFICATION_GOLDEN)).unwrap();
    let Incoming::Notification(note) = frame else {
        panic!("expected notification");
    };
    assert_eq!(
        format!("{}\n", serde_json::to_string(&note).unwrap()),
        NOTIFICATION_GOLDEN
    );
}

#[test]
fn response_ok_golden_is_byte_stable() {
    let response = Response::parse(one_line(RESPONSE_OK_GOLDEN)).unwrap();
    assert_eq!(
        format!("{}\n", serde_json::to_string(&response).unwrap()),
        RESPONSE_OK_GOLDEN
    );
}

#[test]
fn response_error_golden_is_byte_stable() {
    let response = Response::parse(one_line(RESPONSE_ERROR_GOLDEN)).unwrap();
    assert_eq!(
        format!("{}\n", serde_json::to_string(&response).unwrap()),
        RESPONSE_ERROR_GOLDEN
    );
}

#[test]
fn ac2_major_mismatch_is_rejected_with_supported_range() {
    let request = Request::parse(
        r#"{"jsonrpc":"2.0","id":"req-01JCE7Y8Z6","method":"turn.start","params":{"protocol_version":"2.0"}}"#,
    )
    .unwrap();
    let response = request.negotiate(V1).unwrap_err().into_response();
    assert_eq!(
        format!("{}\n", serde_json::to_string(&response).unwrap()),
        RESPONSE_ERROR_GOLDEN
    );
}

#[test]
fn ac3_minor_upgrade_is_accepted() {
    let request = Request::parse(
        r#"{"jsonrpc":"2.0","id":"req-1","method":"turn.start","params":{"protocol_version":"1.7"}}"#,
    )
    .unwrap();
    assert_eq!(
        request.negotiate(V1).unwrap(),
        ProtocolVersion { major: 1, minor: 7 }
    );
}

#[test]
fn ac4_missing_version_is_rejected() {
    let request =
        Request::parse(r#"{"jsonrpc":"2.0","id":"req-1","method":"turn.start","params":{}}"#)
            .unwrap();
    assert_eq!(request.negotiate(V1).unwrap_err().code(), -32002);
}

#[test]
fn ac5_result_and_error_together_are_rejected() {
    let rejection = Response::parse(one_line(INVALID_BOTH)).unwrap_err();
    assert_eq!(rejection.code(), -32600);
}

#[test]
fn ac6_a_notification_with_an_id_is_a_request() {
    let frame = parse_frame(
        r#"{"jsonrpc":"2.0","id":"n1","method":"turn.started","params":{"protocol_version":"1.0","seq":1,"session_id":"s"}}"#,
    )
    .unwrap();
    assert!(matches!(frame, Incoming::Request(_)));
}
