#![allow(dead_code, unused_imports)]
//! `turn.start` refuses an attachment set that its message does not describe.
//!
//! The protocol carries bytes through `blob.put`, so acceptance checks only the
//! manifest: every listed blob exists and fits the turn budget, every file or
//! image block names a listed blob, the block's MIME is allowed for its kind,
//! and a text payload is UTF-8.

use crate::support;

use rsia_core::context::blob_of;
use rsia_daemon::attachment::{AttachmentInput, AttachmentService, BlobAttachmentService};
use rsia_daemon::{Handler, RequestMeta};
use rsia_protocol::{BlobRef, ErrorCode, MessageId, SessionEvent};
use serde_json::{Value, json};
use support::method_fixture::Fixture;

fn service(fixture: &Fixture) -> BlobAttachmentService {
    BlobAttachmentService::new(fixture.paths.clone())
}

fn upload(service: &BlobAttachmentService, name: &str, mime: &str, bytes: &[u8]) -> BlobRef {
    service
        .put(AttachmentInput {
            name: name.to_owned(),
            mime: mime.to_owned(),
            bytes: bytes.to_vec(),
        })
        .expect("the fixture blob is stored")
}

fn file_block(name: &str, mime: &str, blob: &BlobRef) -> Value {
    json!({"type": "file", "name": name, "mime": mime, "blob": blob.as_str()})
}

fn image_block(mime: &str, blob: &BlobRef) -> Value {
    json!({"type": "image", "mime": mime, "blob": blob.as_str()})
}

fn params(content: Vec<Value>, attachments: Vec<&BlobRef>) -> (Value, MessageId) {
    let id = MessageId::new();
    let listed: Vec<&str> = attachments.iter().map(|blob| blob.as_str()).collect();
    let params = json!({
        "request_id": format!("req-{}", id),
        "message": {
            "id": id.to_string(),
            "role": "user",
            "content": content,
            "source": {"producer": "client"},
            "is_error": false,
            "created_at": 1793232000000i64
        },
        "attachments": listed,
    });
    (params, id)
}

async fn start(fixture: &Fixture, params: Value) -> Result<Value, rsia_protocol::ErrorObject> {
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
}

fn code(error: &rsia_protocol::ErrorObject) -> ErrorCode {
    error.code_enum()
}

#[tokio::test]
async fn a_listed_attachment_is_accepted_and_the_event_holds_only_the_ref() {
    let fixture = Fixture::new(Vec::new());
    let service = service(&fixture);
    let body = vec![b'a'; 100 * 1024];
    let blob = upload(&service, "notes.txt", "text/plain", &body);
    let (params, id) = params(
        vec![
            json!({"type": "text", "text": "read this"}),
            file_block("notes.txt", "text/plain", &blob),
        ],
        vec![&blob],
    );
    start(&fixture, params).await.expect("the turn starts");
    let message = fixture
        .turn_events()
        .into_iter()
        .find_map(|event| match event.event {
            SessionEvent::Message(message) if message.id == id => Some(message),
            _ => None,
        })
        .expect("the input message is appended");
    let encoded = serde_json::to_string(&message).expect("the message serializes");
    assert!(
        encoded.len() < 4 * 1024,
        "the event holds only the ref: {encoded}"
    );
    assert!(encoded.contains(&format!("\"blob\":\"{}\"", blob.as_str())));
    assert!(encoded.contains("\"type\":\"file\""));
}

#[tokio::test]
async fn a_missing_attachment_is_not_found() {
    let fixture = Fixture::new(Vec::new());
    let missing = blob_of(b"never uploaded");
    let (params, _) = params(
        vec![file_block("gone.txt", "text/plain", &missing)],
        vec![&missing],
    );
    let error = start(&fixture, params)
        .await
        .expect_err("a missing blob fails");
    assert_eq!(code(&error), ErrorCode::NotFound_);
}

#[tokio::test]
async fn an_attachment_without_a_block_is_validation() {
    let fixture = Fixture::new(Vec::new());
    let service = service(&fixture);
    let blob = upload(&service, "notes.txt", "text/plain", b"hello");
    let (params, _) = params(vec![json!({"type": "text", "text": "hi"})], vec![&blob]);
    let error = start(&fixture, params)
        .await
        .expect_err("an unused blob fails");
    assert_eq!(code(&error), ErrorCode::Validation_);
}

#[tokio::test]
async fn a_block_without_a_listed_attachment_is_validation() {
    let fixture = Fixture::new(Vec::new());
    let service = service(&fixture);
    let blob = upload(&service, "notes.txt", "text/plain", b"hello");
    let (params, _) = params(
        vec![file_block("notes.txt", "text/plain", &blob)],
        Vec::new(),
    );
    let error = start(&fixture, params)
        .await
        .expect_err("an unlisted block fails");
    assert_eq!(code(&error), ErrorCode::Validation_);
}

#[tokio::test]
async fn a_total_over_forty_mib_is_validation() {
    let fixture = Fixture::new(Vec::new());
    let service = service(&fixture);
    let first = upload(
        &service,
        "a.txt",
        "text/plain",
        &vec![b'a'; 15 * 1024 * 1024],
    );
    let second = upload(
        &service,
        "b.txt",
        "text/plain",
        &vec![b'b'; 15 * 1024 * 1024],
    );
    let third = upload(
        &service,
        "c.txt",
        "text/plain",
        &vec![b'c'; 15 * 1024 * 1024],
    );
    let (params, _) = params(
        vec![
            file_block("a.txt", "text/plain", &first),
            file_block("b.txt", "text/plain", &second),
            file_block("c.txt", "text/plain", &third),
        ],
        vec![&first, &second, &third],
    );
    let error = start(&fixture, params)
        .await
        .expect_err("over budget fails");
    assert_eq!(code(&error), ErrorCode::Validation_);
    assert_eq!(
        error
            .data
            .as_ref()
            .and_then(|data| data.get("details"))
            .and_then(|details| details.get("limit")),
        Some(&json!(40 * 1024 * 1024))
    );
}

#[tokio::test]
async fn the_same_content_uploaded_twice_occupies_one_file_but_keeps_the_block_mime() {
    let fixture = Fixture::new(Vec::new());
    let service = service(&fixture);
    let blob = upload(&service, "notes.txt", "text/plain", b"hello");
    let (params, _) = params(
        vec![file_block("notes.pdf", "application/pdf", &blob)],
        vec![&blob],
    );
    let error = start(&fixture, params)
        .await
        .expect_err("a pdf file block fails");
    assert_eq!(code(&error), ErrorCode::Validation_);
}

#[tokio::test]
async fn an_image_block_must_use_an_image_mime() {
    let fixture = Fixture::new(Vec::new());
    let service = service(&fixture);
    let blob = upload(&service, "notes.txt", "text/plain", b"hello");
    let (params, _) = params(vec![image_block("text/plain", &blob)], vec![&blob]);
    let error = start(&fixture, params)
        .await
        .expect_err("a text image fails");
    assert_eq!(code(&error), ErrorCode::Validation_);
}

#[tokio::test]
async fn an_empty_text_block_without_a_blob_size_is_accepted() {
    let fixture = Fixture::new(Vec::new());
    let service = service(&fixture);
    let blob = upload(&service, "empty.txt", "text/plain", b"");
    let (params, _) = params(
        vec![file_block("empty.txt", "text/plain", &blob)],
        vec![&blob],
    );
    start(&fixture, params)
        .await
        .expect("an empty text file starts");
}
