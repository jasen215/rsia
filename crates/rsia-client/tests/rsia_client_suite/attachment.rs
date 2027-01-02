use crate::support;

use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use rsia_client::ResumeOptions;
use rsia_client::attachment::{AttachmentError, prepare_bytes, prepare_path};
use rsia_protocol::{BlobPutParams, BlobPutView, ContentBlock, Response};
use support::resume::{Harness, client, model_state, serve_attach};
use support::{read_request, send};

#[test]
fn a_png_is_prepared_as_an_image_block() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shot.png");
    std::fs::write(&path, b"\x89PNG\r\n\x1a\n").unwrap();
    let prepared = prepare_path(&path).unwrap();
    assert_eq!(prepared.mime, "image/png");
    assert_eq!(prepared.name, "shot.png");
    assert!(matches!(
        prepared.content_block(),
        ContentBlock::Image { .. }
    ));
}

#[test]
fn a_json_file_is_prepared_as_text() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.json");
    std::fs::write(&path, br#"{"a":1}"#).unwrap();
    let prepared = prepare_path(&path).unwrap();
    assert_eq!(prepared.mime, "text/plain");
    assert!(matches!(
        prepared.content_block(),
        ContentBlock::File { mime, .. } if mime == "text/plain"
    ));
}

#[test]
fn an_unknown_binary_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("blob.bin");
    std::fs::write(&path, [0u8, 159, 146, 150]).unwrap();
    assert!(matches!(
        prepare_path(&path),
        Err(AttachmentError::UnsupportedType { .. })
    ));
}

#[test]
fn a_file_over_the_limit_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.log");
    std::fs::write(&path, vec![b'a'; (20 * 1024 * 1024) + 1]).unwrap();
    assert!(matches!(
        prepare_path(&path),
        Err(AttachmentError::TooLarge { .. })
    ));
}

#[test]
fn a_non_utf8_text_file_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.txt");
    std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
    assert!(matches!(
        prepare_path(&path),
        Err(AttachmentError::NotUtf8 { .. })
    ));
}

#[test]
fn prepare_path_records_the_canonical_source() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notes.md");
    std::fs::write(&path, "body").unwrap();
    let prepared = prepare_path(&path).unwrap();
    assert_eq!(prepared.source, Some(std::fs::canonicalize(&path).unwrap()));
}

#[test]
fn prepare_bytes_has_no_source() {
    let prepared = prepare_bytes("note.txt", "text/plain", b"body".to_vec()).unwrap();
    assert_eq!(prepared.source, None);
}

#[cfg(unix)]
#[test]
fn a_symlink_records_the_target_as_source_but_keeps_the_link_name() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real.md");
    std::fs::write(&real, "body").unwrap();
    let link = dir.path().join("alias.md");
    symlink(&real, &link).unwrap();

    let prepared = prepare_path(&link).unwrap();
    assert_eq!(prepared.source, Some(std::fs::canonicalize(&real).unwrap()));
    assert_eq!(prepared.name, "alias.md");
}

#[test]
fn a_url_is_not_a_path() {
    assert!(matches!(
        prepare_path(Path::new("https://example.com/a.png")),
        Err(AttachmentError::Read { .. })
    ));
}

#[tokio::test]
async fn upload_blob_sends_fixed_chunks_and_returns_the_hash() {
    let harness = Harness::new();
    let offsets = Arc::new(Mutex::new(Vec::new()));
    let server_offsets = Arc::clone(&offsets);
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            serve_attach(
                &mut reader,
                &mut writer,
                support::resume::session_id(),
                support::resume::attachment_id(),
                0,
                0,
            )
            .await;
            loop {
                let Some(request) = read_request(&mut reader).await else {
                    break;
                };
                assert_eq!(request.method, "blob.put");
                let params: BlobPutParams = serde_json::from_value(request.params).unwrap();
                let chunk = base64::engine::general_purpose::STANDARD
                    .decode(&params.chunk_b64)
                    .unwrap();
                let received = params.offset + chunk.len() as u64;
                server_offsets
                    .lock()
                    .unwrap()
                    .push((params.offset, chunk.len()));
                let view = BlobPutView {
                    hash: params.hash,
                    bytes_received: received,
                    complete: received == params.total,
                };
                send(
                    &mut writer,
                    Response::success(request.id, serde_json::to_value(view).unwrap()),
                )
                .await;
                if received == params.total {
                    break;
                }
            }
        }
    });

    let (mut resume, _events) = client(&harness, model_state(0), ResumeOptions::default());
    resume.connect().await.unwrap();
    let mut bytes = vec![b'a'; 1024 * 1024];
    bytes.push(b'z');
    let prepared = prepare_bytes("blob.log", "text/plain", bytes).unwrap();
    let hash = resume.upload_blob(&prepared).await.unwrap();
    assert_eq!(hash, prepared.blob);
    server.await.unwrap();
    assert_eq!(
        *offsets.lock().unwrap(),
        vec![(0, 512 * 1024), (512 * 1024, 512 * 1024), (1024 * 1024, 1)]
    );
}

#[tokio::test]
async fn an_empty_file_uploads_one_empty_chunk() {
    let harness = Harness::new();
    let offsets = Arc::new(Mutex::new(Vec::new()));
    let server_offsets = Arc::clone(&offsets);
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            serve_attach(
                &mut reader,
                &mut writer,
                support::resume::session_id(),
                support::resume::attachment_id(),
                0,
                0,
            )
            .await;
            let request = read_request(&mut reader).await.expect("one chunk");
            let params: BlobPutParams = serde_json::from_value(request.params).unwrap();
            let chunk = base64::engine::general_purpose::STANDARD
                .decode(&params.chunk_b64)
                .unwrap();
            server_offsets
                .lock()
                .unwrap()
                .push((params.offset, chunk.len()));
            let view = BlobPutView {
                hash: params.hash,
                bytes_received: params.total,
                complete: true,
            };
            send(
                &mut writer,
                Response::success(request.id, serde_json::to_value(view).unwrap()),
            )
            .await;
        }
    });

    let (mut resume, _events) = client(&harness, model_state(0), ResumeOptions::default());
    resume.connect().await.unwrap();
    let prepared = prepare_bytes("empty.txt", "text/plain", Vec::new()).unwrap();
    resume.upload_blob(&prepared).await.unwrap();
    server.await.unwrap();
    assert_eq!(*offsets.lock().unwrap(), vec![(0, 0)]);
}
