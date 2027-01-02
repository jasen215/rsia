use crate::support;

use std::time::{Duration, Instant};

use rsia_client::{ClientError, ConnectOptions, ConnectionState};
use rsia_protocol::{
    Capability, DaemonCapabilitiesView, ErrorClass, ErrorCode, ErrorObject, Response,
};
use serde_json::json;
use support::{Handshake, expect_no_bytes, memory, read_request, send, serve_handshake, start};

fn options() -> ConnectOptions {
    ConnectOptions {
        client_name: "test-client".to_string(),
        accepts: vec![Capability::Approval, Capability::Logs],
        ..ConnectOptions::default()
    }
}

#[tokio::test]
async fn ac2_handshake_reports_daemon_capabilities() {
    let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    let fake = start(
        memory(),
        options(),
        move |mut reader, mut writer| async move {
            let (daemon, _client) = serve_handshake(
                &mut reader,
                &mut writer,
                Handshake {
                    capabilities: vec![Capability::Approval, Capability::Logs],
                    ..Handshake::default()
                },
            )
            .await;
            assert_eq!(daemon.params["protocol_version"], "1.0");
            assert_eq!(daemon.params["client_name"], "test-client");
            let _ = hold_rx.await;
        },
    );
    let client = fake.client.await.unwrap().unwrap();
    assert_eq!(
        client.capabilities(),
        &[Capability::Approval, Capability::Logs]
    );
    assert_eq!(client.connection_state(), ConnectionState::Connected);
    drop(hold_tx);
    fake.server.await.unwrap();
}

#[tokio::test]
async fn ac3_major_mismatch_returns_version_mismatch_and_stops() {
    let fake = start(memory(), options(), |mut reader, mut writer| async move {
        let daemon = read_request(&mut reader).await.unwrap();
        assert_eq!(daemon.method, "daemon.capabilities");
        let view = DaemonCapabilitiesView {
            protocol_version: "2.0".to_string(),
            methods: Vec::new(),
            notifications: Vec::new(),
            capabilities: Vec::new(),
        };
        send(
            &mut writer,
            Response::success(daemon.id, serde_json::to_value(view).unwrap()),
        )
        .await;
        expect_no_bytes(&mut reader, Duration::from_millis(200)).await;
    });
    match fake.client.await.unwrap().err().unwrap() {
        ClientError::VersionMismatch {
            server, supported, ..
        } => {
            assert_eq!(server.map(|version| version.major), Some(2));
            assert_eq!(supported.major, 2);
        }
        other => panic!("unexpected error: {other}"),
    }
    fake.server.await.unwrap();
}

#[tokio::test]
async fn ac4_accepts_are_declared_before_connect_returns() {
    let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    let fake = start(
        memory(),
        options(),
        move |mut reader, mut writer| async move {
            let (_daemon, client) =
                serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
            assert_eq!(
                client.params,
                json!({"accepts": ["approval", "logs"], "protocol_version": "1.0"})
            );
            let _ = hold_rx.await;
        },
    );
    let client = fake.client.await.unwrap().unwrap();
    assert_eq!(client.connection_state(), ConnectionState::Connected);
    drop(hold_tx);
    fake.server.await.unwrap();
}

#[tokio::test]
async fn ac5_legacy_daemon_without_client_capabilities_still_connects() {
    let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    let fake = start(
        memory(),
        options(),
        move |mut reader, mut writer| async move {
            serve_handshake(
                &mut reader,
                &mut writer,
                Handshake {
                    client_reply: Some(ErrorObject::from_code(
                        ErrorCode::NotImplemented,
                        "not wired",
                    )),
                    ..Handshake::default()
                },
            )
            .await;
            let _ = hold_rx.await;
        },
    );
    let client = fake.client.await.unwrap().unwrap();
    assert_eq!(client.connection_state(), ConnectionState::Connected);
    drop(hold_tx);
    fake.server.await.unwrap();
}

#[tokio::test]
async fn ac7_silent_daemon_hits_connect_timeout_without_leaking_the_task() {
    let baseline = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    let options = ConnectOptions {
        connect_timeout: Duration::from_millis(100),
        ..options()
    };
    let fake = start(memory(), options, |mut reader, _writer| async move {
        let _ = read_request(&mut reader).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let started = Instant::now();
    match fake.client.await.unwrap().err().unwrap() {
        ClientError::ConnectTimeout { after } => {
            assert_eq!(after, Duration::from_millis(100));
        }
        other => panic!("unexpected error: {other}"),
    }
    assert!(started.elapsed() < Duration::from_secs(1));
    fake.server.abort();
    tokio::time::timeout(Duration::from_secs(1), async {
        while tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
            > baseline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("connect failure must leave no background tasks");
}

#[tokio::test]
async fn an_id_null_conflict_before_the_handshake_is_a_server_conflict_error() {
    let fake = start(memory(), options(), |mut reader, mut writer| async move {
        let _ = read_request(&mut reader).await.unwrap();
        send(
            &mut writer,
            Response::error(
                None,
                ErrorObject::from_code(ErrorCode::Conflict_, "too many"),
            ),
        )
        .await;
    });
    match fake.client.await.unwrap().err().unwrap() {
        ClientError::Server { class, .. } => assert_eq!(class, ErrorClass::Conflict),
        other => panic!("unexpected error: {other}"),
    }
    fake.server.await.unwrap();
}

#[tokio::test]
async fn a_handshake_result_of_the_wrong_shape_is_a_handshake_failure() {
    let fake = start(memory(), options(), |mut reader, mut writer| async move {
        let daemon = read_request(&mut reader).await.unwrap();
        send(
            &mut writer,
            Response::success(daemon.id, json!({"hello": 1})),
        )
        .await;
    });
    assert!(matches!(
        fake.client.await.unwrap().err().unwrap(),
        ClientError::HandshakeFailed { .. }
    ));
    fake.server.await.unwrap();
}

#[tokio::test]
async fn a_coded_handshake_error_is_returned_as_server() {
    let fake = start(memory(), options(), |mut reader, mut writer| async move {
        let daemon = read_request(&mut reader).await.unwrap();
        send(
            &mut writer,
            Response::error(
                Some(daemon.id),
                ErrorObject::from_code(ErrorCode::InternalError, "boom"),
            ),
        )
        .await;
    });
    match fake.client.await.unwrap().err().unwrap() {
        ClientError::Server { code, class, .. } => {
            assert_eq!(code, ErrorCode::InternalError);
            assert_eq!(class, ErrorClass::Internal);
        }
        other => panic!("unexpected error: {other}"),
    }
    fake.server.await.unwrap();
}

#[tokio::test]
async fn a_coded_client_capabilities_error_fails_connect() {
    let fake = start(memory(), options(), |mut reader, mut writer| async move {
        serve_handshake(
            &mut reader,
            &mut writer,
            Handshake {
                client_reply: Some(ErrorObject::from_code(ErrorCode::InternalError, "boom")),
                ..Handshake::default()
            },
        )
        .await;
    });
    assert!(matches!(
        fake.client.await.unwrap().err().unwrap(),
        ClientError::Server { .. }
    ));
    fake.server.await.unwrap();
}
