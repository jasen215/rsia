#![allow(dead_code, unused_imports)]
use rsia_daemon::attachment::{
    AttachmentError, AttachmentInput, AttachmentService, BlobAttachmentService,
};
use rsia_storage::paths::{Overrides, Platform, PlatformEnv, resolve_with};

fn service() -> (tempfile::TempDir, BlobAttachmentService) {
    let temp = tempfile::tempdir().unwrap();
    let overrides = Overrides {
        root: Some(temp.path().to_path_buf()),
        socket: None,
    };
    let env = PlatformEnv {
        platform: Platform::Unix,
        home: None,
        local_app_data: None,
        rsia_home: None,
    };
    let paths = resolve_with(&overrides, &env).unwrap();
    (temp, BlobAttachmentService::new(paths))
}

fn text(name: &str, bytes: &[u8]) -> AttachmentInput {
    AttachmentInput {
        name: name.to_owned(),
        mime: "text/plain".to_owned(),
        bytes: bytes.to_vec(),
    }
}

#[test]
fn put_rejects_an_oversized_file() {
    let (_temp, service) = service();
    let error = service
        .put(AttachmentInput {
            name: "big.log".into(),
            mime: "text/plain".into(),
            bytes: vec![b'a'; (20 * 1024 * 1024) + 1],
        })
        .unwrap_err();
    assert!(matches!(error, AttachmentError::TooLarge { .. }));
}

#[test]
fn put_rejects_an_unsupported_mime() {
    let (_temp, service) = service();
    assert!(matches!(
        service.put(AttachmentInput {
            name: "x.pdf".into(),
            mime: "application/pdf".into(),
            bytes: b"%PDF".to_vec(),
        }),
        Err(AttachmentError::UnsupportedMime { .. })
    ));
}

#[test]
fn put_rejects_non_utf8_text() {
    let (_temp, service) = service();
    assert!(matches!(
        service.put(AttachmentInput {
            name: "x.txt".into(),
            mime: "text/plain".into(),
            bytes: vec![0xff, 0xfe],
        }),
        Err(AttachmentError::NotUtf8 { .. })
    ));
}

#[test]
fn put_rejects_an_empty_name() {
    let (_temp, service) = service();
    assert!(matches!(
        service.put(text("", b"hello")),
        Err(AttachmentError::InvalidName)
    ));
}

#[test]
fn put_twice_writes_one_object() {
    let (_temp, service) = service();
    let first = service.put(text("x.txt", b"hello")).unwrap();
    let second = service.put(text("x.txt", b"hello")).unwrap();
    assert_eq!(first, second);
    assert_eq!(service.resolve(&first).unwrap(), b"hello");
    assert_eq!(service.size(&first).unwrap(), 5);
}

#[test]
fn resolve_reports_a_missing_blob() {
    let (_temp, service) = service();
    let hash = rsia_core::context::blob_of(b"absent");
    assert!(matches!(
        service.resolve(&hash),
        Err(AttachmentError::NotFound { .. })
    ));
}
