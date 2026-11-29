//! JSON-RPC 2.0 envelopes: requests, notifications, responses and errors.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::reject::ProtocolRejection;
use crate::{ErrorClass, ErrorCode, ErrorData};
use crate::{ProtocolVersion, RequestId, VersionRange};

/// A JSON-RPC error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, thiserror::Error)]
#[error("protocol error {code}: {message}")]
pub struct ErrorObject {
    /// Numeric error code.
    pub code: i32,
    /// Human-readable summary; never contains secrets or file content.
    pub message: String,
    /// Optional structured detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl ErrorObject {
    /// An error with no `data`.
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// The same error with structured `data`.
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    /// A coded error that carries the full `data` envelope.
    pub fn from_code(code: ErrorCode, message: impl Into<String>) -> Self {
        let message = message.into();
        let data = serde_json::to_value(ErrorData::for_code(code, message.clone()))
            .expect("ErrorData always serializes");
        Self {
            code: code.number(),
            message,
            data: Some(data),
        }
    }

    /// Merge `details` into `data`, keeping class, retryable, code and message.
    pub fn with_details(mut self, details: Value) -> Self {
        let code = self.code_enum();
        let mut data = self
            .data
            .take()
            .and_then(|value| serde_json::from_value::<ErrorData>(value).ok())
            .unwrap_or_else(|| ErrorData::for_code(code, self.message.clone()));
        data.details = Some(details);
        self.data = Some(serde_json::to_value(data).expect("ErrorData always serializes"));
        self
    }

    /// The catalog code, or `InternalError` when the integer is unknown.
    pub fn code_enum(&self) -> ErrorCode {
        ErrorCode::from_number(self.code).unwrap_or(ErrorCode::InternalError)
    }

    /// The class derived from the numeric code, never from `data` or the message.
    pub fn class(&self) -> ErrorClass {
        self.code_enum().class()
    }

    /// Whether the wire says this error may be retried.
    pub fn retryable(&self) -> bool {
        if self.code_enum() == ErrorCode::InternalError {
            return false;
        }
        self.data
            .as_ref()
            .and_then(|data| data.get("retryable"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }
}

/// A JSON-RPC request: an envelope carrying an id.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Request {
    /// Always `"2.0"` on the wire.
    pub jsonrpc: String,
    /// Non-empty request id.
    pub id: RequestId,
    /// Method name, for example `turn.start`.
    pub method: String,
    /// Method parameters, including `protocol_version`.
    pub params: Value,
}

impl Request {
    /// Build a request. Parts are not re-validated; incoming frames go through
    /// [`Request::parse`], which validates every rule.
    pub fn new(id: RequestId, method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            method: method.into(),
            params,
        }
    }

    /// Parse and validate one request frame.
    pub fn parse(input: &str) -> Result<Self, ProtocolRejection> {
        match parse_frame(input)? {
            Incoming::Request(request) => Ok(request),
            Incoming::Notification(_) => Err(ProtocolRejection::invalid_request(
                best_effort_id(input),
                "expected a request",
            )),
        }
    }

    /// Read `params.protocol_version` without checking it against a range.
    pub fn protocol_version(&self) -> Result<ProtocolVersion, ProtocolRejection> {
        read_protocol_version(&self.params, Some(self.id.clone()))
    }

    /// Read `params.protocol_version` and check it against `supported`.
    pub fn negotiate(&self, supported: VersionRange) -> Result<ProtocolVersion, ProtocolRejection> {
        let version = self.protocol_version()?;
        if supported.accepts(version) {
            Ok(version)
        } else {
            Err(ProtocolRejection::version_mismatch(
                Some(self.id.clone()),
                supported,
            ))
        }
    }
}

#[derive(Deserialize)]
struct RawRequest {
    jsonrpc: Option<String>,
    id: Option<RequestId>,
    method: Option<String>,
    #[serde(default)]
    params: Value,
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawRequest::deserialize(deserializer)?;
        if raw.jsonrpc.as_deref() != Some("2.0") {
            return Err(D::Error::custom("jsonrpc must be \"2.0\""));
        }
        let id = raw
            .id
            .ok_or_else(|| D::Error::custom("request id is required"))?;
        if matches!(&id, RequestId::String(value) if value.is_empty()) {
            return Err(D::Error::custom("request id must be non-empty"));
        }
        let method = raw
            .method
            .filter(|method| !method.is_empty())
            .ok_or_else(|| D::Error::custom("method is required"))?;
        Ok(Request {
            jsonrpc: "2.0".into(),
            id,
            method,
            params: raw.params,
        })
    }
}

/// A JSON-RPC notification: an envelope with no id.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Notification {
    /// Always `"2.0"` on the wire.
    pub jsonrpc: String,
    /// Method name, for example `turn.started`.
    pub method: String,
    /// Notification payload, including `protocol_version`.
    pub params: Value,
}

impl Notification {
    /// Build a notification. Parts are not re-validated.
    pub fn new(method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            method: method.into(),
            params,
        }
    }

    /// Parse and validate one notification frame.
    pub fn parse(input: &str) -> Result<Self, ProtocolRejection> {
        match parse_frame(input)? {
            Incoming::Notification(notification) => Ok(notification),
            Incoming::Request(_) => Err(ProtocolRejection::invalid_request(
                best_effort_id(input),
                "expected a notification",
            )),
        }
    }

    /// Read `params.protocol_version` without checking it against a range.
    pub fn protocol_version(&self) -> Result<ProtocolVersion, ProtocolRejection> {
        read_protocol_version(&self.params, None)
    }

    /// Read `params.protocol_version` and check it against `supported`.
    pub fn negotiate(&self, supported: VersionRange) -> Result<ProtocolVersion, ProtocolRejection> {
        let version = self.protocol_version()?;
        if supported.accepts(version) {
            Ok(version)
        } else {
            Err(ProtocolRejection::version_mismatch(None, supported))
        }
    }
}

#[derive(Deserialize)]
struct RawNotification {
    jsonrpc: Option<String>,
    method: Option<String>,
    #[serde(default)]
    params: Value,
    id: Option<Value>,
}

impl<'de> Deserialize<'de> for Notification {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawNotification::deserialize(deserializer)?;
        if raw.jsonrpc.as_deref() != Some("2.0") {
            return Err(D::Error::custom("jsonrpc must be \"2.0\""));
        }
        if raw.id.is_some() {
            return Err(D::Error::custom("a notification must not carry an id"));
        }
        let method = raw
            .method
            .filter(|method| !method.is_empty())
            .ok_or_else(|| D::Error::custom("method is required"))?;
        Ok(Notification {
            jsonrpc: "2.0".into(),
            method,
            params: raw.params,
        })
    }
}

/// A JSON-RPC response: exactly one of `result` and `error` is present.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Response {
    /// Always `"2.0"` on the wire.
    pub jsonrpc: String,
    /// The request id, or `None` when the request could not be parsed.
    pub id: Option<RequestId>,
    /// Present on success, including a null result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Present on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorObject>,
}

impl Response {
    /// A success response.
    pub fn success(id: RequestId, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id: Some(id),
            result: Some(result),
            error: None,
        }
    }

    /// A failure response. `id` is `None` only when it could not be recovered.
    pub fn error(id: Option<RequestId>, error: ErrorObject) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(error),
        }
    }

    /// Parse and validate one response frame.
    pub fn parse(input: &str) -> Result<Self, ProtocolRejection> {
        if serde_json::from_str::<Value>(input).is_err() {
            return Err(ProtocolRejection::parse_error(best_effort_id(input)));
        }
        serde_json::from_str::<Response>(input).map_err(|error| {
            ProtocolRejection::invalid_request(best_effort_id(input), error.to_string())
        })
    }
}

#[derive(Deserialize)]
struct RawResponse {
    jsonrpc: Option<String>,
    id: Option<RequestId>,
    #[serde(default, deserialize_with = "present_option")]
    result: Option<Value>,
    #[serde(default)]
    error: Option<ErrorObject>,
}

/// Distinguishes a present `null` (`Some(Value::Null)`) from an absent member
/// (`None`), which a plain `Option<Value>` cannot do.
fn present_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl<'de> Deserialize<'de> for Response {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawResponse::deserialize(deserializer)?;
        if raw.jsonrpc.as_deref() != Some("2.0") {
            return Err(D::Error::custom("jsonrpc must be \"2.0\""));
        }
        if raw.result.is_some() == raw.error.is_some() {
            return Err(D::Error::custom(
                "exactly one of result and error must be present",
            ));
        }
        Ok(Response {
            jsonrpc: "2.0".into(),
            id: raw.id,
            result: raw.result,
            error: raw.error,
        })
    }
}

/// A frame that arrived from the peer.
#[derive(Debug, Clone, PartialEq)]
pub enum Incoming {
    /// A request, which must be answered.
    Request(Request),
    /// A notification, which must not be answered.
    Notification(Notification),
}

/// Parse any frame: the presence of the `id` member decides request vs
/// notification, even when the value is `null` (which is then rejected).
pub fn parse_frame(input: &str) -> Result<Incoming, ProtocolRejection> {
    let value: Value = match serde_json::from_str(input) {
        Ok(value) => value,
        Err(_) => return Err(ProtocolRejection::parse_error(best_effort_id(input))),
    };

    if value.get("id").is_some() {
        serde_json::from_value::<Request>(value)
            .map(Incoming::Request)
            .map_err(|error| {
                ProtocolRejection::invalid_request(best_effort_id(input), error.to_string())
            })
    } else {
        serde_json::from_value::<Notification>(value)
            .map(Incoming::Notification)
            .map_err(|error| {
                ProtocolRejection::invalid_request(best_effort_id(input), error.to_string())
            })
    }
}

fn read_protocol_version(
    params: &Value,
    id: Option<RequestId>,
) -> Result<ProtocolVersion, ProtocolRejection> {
    match params.get("protocol_version") {
        None => Err(ProtocolRejection::protocol_version_missing(id)),
        Some(Value::String(text)) => text.parse().map_err(|_| {
            ProtocolRejection::invalid_request(id, format!("invalid protocol_version: {text}"))
        }),
        Some(_) => Err(ProtocolRejection::invalid_request(
            id,
            "protocol_version must be a string",
        )),
    }
}

fn best_effort_id(input: &str) -> Option<RequestId> {
    if let Ok(value) = serde_json::from_str::<Value>(input) {
        return id_from_value(&value);
    }
    scan_id(input)
}

fn id_from_value(value: &Value) -> Option<RequestId> {
    match value.get("id")? {
        Value::String(text) if !text.is_empty() => Some(RequestId::String(text.clone())),
        Value::Number(number) => number.as_i64().map(RequestId::Number),
        _ => None,
    }
}

/// Recover an id from a frame whose JSON is syntactically broken.
fn scan_id(input: &str) -> Option<RequestId> {
    let start = input.find("\"id\"")? + "\"id\"".len();
    let rest = input[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();

    if let Some(body) = rest.strip_prefix('"') {
        let end = body.find('"')?;
        let text = &body[..end];
        if text.is_empty() || text.contains('\\') {
            return None;
        }
        return Some(RequestId::String(text.to_string()));
    }

    let (negative, digits) = match rest.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, rest),
    };
    let end = digits
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(digits.len());
    if end == 0 {
        return None;
    }
    let magnitude = digits[..end].parse::<i64>().ok()?;
    Some(RequestId::Number(if negative {
        -magnitude
    } else {
        magnitude
    }))
}

#[cfg(test)]
mod tests {
    use super::{Incoming, Notification, Request, parse_frame};
    use crate::{ProtocolVersion, RequestId, V1, codes};
    use serde_json::json;

    fn request_with_version(version: &str) -> String {
        format!(
            r#"{{"jsonrpc":"2.0","id":"r1","method":"turn.start","params":{{"protocol_version":"{version}"}}}}"#
        )
    }

    #[test]
    fn request_requires_jsonrpc_2() {
        let err =
            Request::parse(r#"{"jsonrpc":"1.0","id":"a","method":"m","params":{}}"#).unwrap_err();
        assert_eq!(err.code(), codes::INVALID_REQUEST);
        assert_eq!(err.id, Some(RequestId::String("a".into())));
    }

    #[test]
    fn request_requires_non_empty_id() {
        for raw in [
            r#"{"jsonrpc":"2.0","method":"m","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":"","method":"m","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":null,"method":"m","params":{}}"#,
        ] {
            assert_eq!(
                Request::parse(raw).unwrap_err().code(),
                codes::INVALID_REQUEST,
                "{raw}"
            );
        }
    }

    #[test]
    fn request_requires_non_empty_method() {
        for raw in [
            r#"{"jsonrpc":"2.0","id":"a","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":"a","method":"","params":{}}"#,
        ] {
            assert_eq!(
                Request::parse(raw).unwrap_err().code(),
                codes::INVALID_REQUEST,
                "{raw}"
            );
        }
    }

    #[test]
    fn malformed_json_is_a_parse_error_without_id() {
        let err = Request::parse("{").unwrap_err();
        assert_eq!(err.code(), codes::PARSE_ERROR);
        assert_eq!(err.id, None);
    }

    #[test]
    fn parse_error_backfills_the_id_when_it_is_readable() {
        let err =
            Request::parse(r#"{"jsonrpc":"2.0","id":"req-9","method":"turn.start","params":{"#)
                .unwrap_err();
        assert_eq!(err.code(), codes::PARSE_ERROR);
        assert_eq!(err.id, Some(RequestId::String("req-9".into())));
    }

    #[test]
    fn missing_protocol_version_is_32002() {
        let req = Request::parse(r#"{"jsonrpc":"2.0","id":"a","method":"m"}"#).unwrap();
        assert_eq!(
            req.negotiate(V1).unwrap_err().code(),
            codes::PROTOCOL_VERSION_MISSING
        );
    }

    #[test]
    fn malformed_protocol_version_is_invalid_request() {
        for bad in [r#""1""#, r#""1.x""#, "1", r#""""#, r#""1.0.0""#] {
            let raw = format!(
                r#"{{"jsonrpc":"2.0","id":"a","method":"m","params":{{"protocol_version":{bad}}}}}"#
            );
            let req = Request::parse(&raw).unwrap();
            assert_eq!(
                req.negotiate(V1).unwrap_err().code(),
                codes::INVALID_REQUEST,
                "{bad}"
            );
        }
    }

    #[test]
    fn major_mismatch_carries_the_supported_range() {
        let req = Request::parse(&request_with_version("2.0")).unwrap();
        let rejection = req.negotiate(V1).unwrap_err();
        assert_eq!(rejection.code(), codes::VERSION_MISMATCH);
        let data = rejection.error.data.unwrap();
        assert_eq!(
            data["details"]["supported"],
            json!({"major": 1, "min_minor": 0, "max_minor": null})
        );
        assert_eq!(data["class"], json!("protocol"));
        assert_eq!(data["retryable"], json!(false));
        assert_eq!(data["code"], json!("version_mismatch"));
    }

    #[test]
    fn minor_upgrade_is_accepted() {
        let req = Request::parse(&request_with_version("1.7")).unwrap();
        assert_eq!(
            req.negotiate(V1).unwrap(),
            ProtocolVersion { major: 1, minor: 7 }
        );
    }

    #[test]
    fn frame_with_an_id_is_a_request_even_for_a_notification_method() {
        let frame = parse_frame(
            r#"{"jsonrpc":"2.0","id":"n1","method":"turn.started","params":{"protocol_version":"1.0"}}"#,
        )
        .unwrap();
        assert!(matches!(frame, Incoming::Request(_)));
    }

    #[test]
    fn frame_with_null_id_is_rejected_not_treated_as_notification() {
        let err = parse_frame(r#"{"jsonrpc":"2.0","id":null,"method":"turn.started","params":{}}"#)
            .unwrap_err();
        assert_eq!(err.code(), codes::INVALID_REQUEST);
    }

    #[test]
    fn notification_parses_without_id_and_rejects_one() {
        let ok = Notification::parse(
            r#"{"jsonrpc":"2.0","method":"turn.started","params":{"protocol_version":"1.0"}}"#,
        )
        .unwrap();
        assert_eq!(ok.method, "turn.started");
        let err = Notification::parse(
            r#"{"jsonrpc":"2.0","id":"a","method":"turn.started","params":{}}"#,
        )
        .unwrap_err();
        assert_eq!(err.code(), codes::INVALID_REQUEST);
        assert_eq!(err.id, Some(RequestId::String("a".into())));
    }

    #[test]
    fn notification_negotiates_the_same_way() {
        let note = Notification::parse(
            r#"{"jsonrpc":"2.0","method":"turn.started","params":{"protocol_version":"2.0"}}"#,
        )
        .unwrap();
        let rejection = note.negotiate(V1).unwrap_err();
        assert_eq!(rejection.code(), codes::VERSION_MISMATCH);
        assert_eq!(rejection.id, None);
    }

    #[test]
    fn non_object_params_report_a_missing_version() {
        let req = Request::parse(r#"{"jsonrpc":"2.0","id":"a","method":"m","params":[]}"#).unwrap();
        assert_eq!(
            req.negotiate(V1).unwrap_err().code(),
            codes::PROTOCOL_VERSION_MISSING
        );
    }
}

#[cfg(test)]
mod response_tests {
    use super::{ErrorObject, Request, Response};
    use crate::{ErrorCode, RequestId, V1, codes};
    use serde_json::{Value, json};

    #[test]
    fn success_serializes_only_result() {
        let response = Response::success(
            RequestId::String("r1".into()),
            json!({"submission_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1C"}),
        );
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            r#"{"jsonrpc":"2.0","id":"r1","result":{"submission_id":"01JCE7Y8Z6QK4M2N8V3T5B9X1C"}}"#
        );
    }

    #[test]
    fn error_serializes_only_error_and_keeps_a_null_id() {
        let response = Response::error(
            None,
            ErrorObject::new(codes::PARSE_ERROR, codes::MSG_PARSE_ERROR),
        );
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}"#
        );
    }

    #[test]
    fn response_rejects_both_result_and_error() {
        let err = Response::parse(
            r#"{"jsonrpc":"2.0","id":"r1","result":null,"error":{"code":-32600,"message":"invalid request"}}"#,
        )
        .unwrap_err();
        assert_eq!(err.code(), codes::INVALID_REQUEST);
        assert_eq!(err.id, Some(RequestId::String("r1".into())));
    }

    #[test]
    fn response_rejects_neither_result_nor_error() {
        let err = Response::parse(r#"{"jsonrpc":"2.0","id":"r1"}"#).unwrap_err();
        assert_eq!(err.code(), codes::INVALID_REQUEST);
    }

    #[test]
    fn null_result_is_a_valid_void_success() {
        let response = Response::parse(r#"{"jsonrpc":"2.0","id":"r1","result":null}"#).unwrap();
        assert_eq!(response.result, Some(Value::Null));
        assert!(response.error.is_none());
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            r#"{"jsonrpc":"2.0","id":"r1","result":null}"#
        );
    }

    #[test]
    fn response_requires_jsonrpc_2() {
        let err = Response::parse(r#"{"jsonrpc":"1.0","id":"r1","result":null}"#).unwrap_err();
        assert_eq!(err.code(), codes::INVALID_REQUEST);
    }

    #[test]
    fn rejection_converts_into_a_response() {
        let rejection = Request::parse(
            r#"{"jsonrpc":"2.0","id":"r1","method":"turn.start","params":{"protocol_version":"2.0"}}"#,
        )
        .unwrap()
        .negotiate(V1)
        .unwrap_err();
        let response = rejection.into_response();
        assert_eq!(response.id, Some(RequestId::String("r1".into())));
        assert!(response.result.is_none());
        assert_eq!(response.error.unwrap().code, codes::VERSION_MISMATCH);
    }

    #[test]
    fn from_code_fills_the_four_data_fields() {
        let object =
            ErrorObject::from_code(ErrorCode::TornTail, ErrorCode::TornTail.default_message());
        assert_eq!(
            object.data.clone().unwrap(),
            json!({"class": "storage", "code": "torn_tail", "message": "torn tail", "retryable": true})
        );
    }

    #[test]
    fn with_details_keeps_class_retryable_code_and_message() {
        let object = ErrorObject::from_code(ErrorCode::VersionConflict, "version conflict")
            .with_details(json!({"method": "turn.start"}));
        let data = object.data.unwrap();
        assert_eq!(data["class"], json!("conflict"));
        assert_eq!(data["retryable"], json!(true));
        assert_eq!(data["code"], json!("version_conflict"));
        assert_eq!(data["message"], json!("version conflict"));
        assert_eq!(data["details"]["method"], json!("turn.start"));
    }
}
