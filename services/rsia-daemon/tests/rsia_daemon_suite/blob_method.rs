#![allow(dead_code, unused_imports)]
use crate::support;

use base64::Engine as _;
use rsia_daemon::Router;
use rsia_protocol::{BlobRef, ErrorCode, ErrorObject};
use serde_json::{Value, json};
use support::method_fixture::Fixture;

fn router(fixture: &Fixture) -> Router {
    Router::from_catalog(fixture.shared(false))
}

fn hash_of(bytes: &[u8]) -> BlobRef {
    rsia_core::context::blob_of(bytes)
}

fn put_params(hash: &BlobRef, total: u64, mime: &str, offset: u64, chunk: &[u8]) -> Value {
    json!({
        "hash": hash.as_str(),
        "total": total,
        "mime": mime,
        "offset": offset,
        "chunk_b64": base64::engine::general_purpose::STANDARD.encode(chunk),
    })
}

async fn dispatch(
    router: &Router,
    conn: &rsia_daemon::ConnectionContext,
    method: &str,
    params: Value,
) -> Result<Value, ErrorObject> {
    router.dispatch(method, params, conn).await
}

#[tokio::test]
async fn a_chunked_upload_is_stored_once_and_reports_bytes_received() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let bytes = vec![b'a'; 1024 * 1024];
    let hash = hash_of(&bytes);
    let first = dispatch(
        &router,
        &conn,
        "blob.put",
        put_params(
            &hash,
            bytes.len() as u64,
            "text/plain",
            0,
            &bytes[..512 * 1024],
        ),
    )
    .await
    .expect("first chunk");
    assert_eq!(first["bytes_received"], json!(512 * 1024));
    assert_eq!(first["complete"], json!(false));

    let second = dispatch(
        &router,
        &conn,
        "blob.put",
        put_params(
            &hash,
            bytes.len() as u64,
            "text/plain",
            512 * 1024,
            &bytes[512 * 1024..],
        ),
    )
    .await
    .expect("second chunk");
    assert_eq!(second["bytes_received"], json!(bytes.len() as u64));
    assert_eq!(second["complete"], json!(true));

    let got = dispatch(
        &router,
        &conn,
        "blob.get",
        json!({"hash": hash.as_str(), "offset": 0, "limit": 512 * 1024}),
    )
    .await
    .expect("get");
    let chunk = base64::engine::general_purpose::STANDARD
        .decode(got["chunk_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(chunk, bytes[..512 * 1024]);
    assert_eq!(got["bytes_remaining"], json!(1024 * 1024 - 512 * 1024));
}

#[tokio::test]
async fn the_same_content_uploaded_twice_occupies_one_file() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let bytes = b"same bytes";
    let hash = hash_of(bytes);
    for _ in 0..2 {
        let view = dispatch(
            &router,
            &conn,
            "blob.put",
            put_params(&hash, bytes.len() as u64, "text/plain", 0, bytes),
        )
        .await
        .expect("upload");
        assert_eq!(view["complete"], json!(true));
    }
    let bucket = fixture.paths.blobs.join(&hash.as_str()[..2]);
    let files: Vec<_> = std::fs::read_dir(bucket)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(files.len(), 1);
}

#[tokio::test]
async fn a_file_over_twenty_mib_is_rejected() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let hash = hash_of(b"x");
    let error = dispatch(
        &router,
        &conn,
        "blob.put",
        put_params(&hash, 20 * 1024 * 1024 + 1, "text/plain", 0, b""),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
}

#[tokio::test]
async fn an_unsupported_mime_is_rejected() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let hash = hash_of(b"%PDF");
    let error = dispatch(
        &router,
        &conn,
        "blob.put",
        put_params(&hash, 4, "application/pdf", 0, b"%PDF"),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
}

#[tokio::test]
async fn a_non_utf8_text_upload_is_rejected() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let bytes = [0xffu8];
    let hash = hash_of(&bytes);
    let error = dispatch(
        &router,
        &conn,
        "blob.put",
        put_params(&hash, 1, "text/plain", 0, &bytes),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
}

#[tokio::test]
async fn a_retried_chunk_below_received_is_idempotent() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let bytes = vec![b'a'; 1024 * 1024];
    let hash = hash_of(&bytes);
    let params = put_params(
        &hash,
        bytes.len() as u64,
        "text/plain",
        0,
        &bytes[..512 * 1024],
    );
    let first = dispatch(&router, &conn, "blob.put", params.clone())
        .await
        .expect("first");
    let second = dispatch(&router, &conn, "blob.put", params)
        .await
        .expect("retry");
    assert_eq!(first["bytes_received"], second["bytes_received"]);
    assert_eq!(first["complete"], second["complete"]);
}

#[tokio::test]
async fn a_chunk_larger_than_the_fixed_size_is_rejected() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let bytes = vec![b'a'; 512 * 1024 + 1];
    let hash = hash_of(&bytes);
    let error = dispatch(
        &router,
        &conn,
        "blob.put",
        put_params(&hash, bytes.len() as u64, "text/plain", 0, &bytes),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
}

#[tokio::test]
async fn get_reports_a_missing_hash() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let hash = BlobRef::parse(&"a".repeat(64)).unwrap();
    let error = dispatch(
        &router,
        &conn,
        "blob.get",
        json!({"hash": hash.as_str(), "offset": 0, "limit": 1}),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::NotFound_);
}

#[tokio::test]
async fn a_corrupt_blob_is_reported() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let bytes = b"hello";
    let hash = hash_of(bytes);
    dispatch(
        &router,
        &conn,
        "blob.put",
        put_params(&hash, bytes.len() as u64, "text/plain", 0, bytes),
    )
    .await
    .expect("upload");
    std::fs::write(
        fixture
            .paths
            .blobs
            .join(&hash.as_str()[..2])
            .join(hash.as_str()),
        b"tampered",
    )
    .unwrap();
    let error = dispatch(
        &router,
        &conn,
        "blob.get",
        json!({"hash": hash.as_str(), "offset": 0, "limit": 5}),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::BlobCorrupt);
}

#[tokio::test]
async fn get_rejects_a_limit_over_the_chunk_cap() {
    let fixture = Fixture::new(Vec::new());
    let router = router(&fixture);
    let conn = fixture.bare_conn();
    let hash = BlobRef::parse(&"a".repeat(64)).unwrap();
    let error = dispatch(
        &router,
        &conn,
        "blob.get",
        json!({"hash": hash.as_str(), "offset": 0, "limit": 512 * 1024 + 1}),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
}
