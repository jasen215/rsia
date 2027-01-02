use crate::support;

use std::time::{Duration, Instant};

use rsia_client::{ClientError, ConnectOptions, ConnectionState};
use rsia_protocol::{MAX_FRAME_BYTES, Response};
use serde_json::json;
use support::{
    Handshake, expect_no_bytes, memory, read_request, send, send_raw, serve_handshake, start,
};

fn options() -> ConnectOptions {
    ConnectOptions::default()
}

#[tokio::test]
async fn ac6_timeout_override_reports_sent() {
    let fake = start(memory(), options(), |mut reader, mut writer| async move {
        serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
        let request = read_request(&mut reader).await.unwrap();
        assert_eq!(request.method, "turn.start");
        tokio::time::sleep(Duration::from_secs(5)).await;
        let _ = &mut writer;
    });
    let client = fake.client.await.unwrap().unwrap();
    let started = Instant::now();
    match client
        .request_with_timeout("turn.start", json!({}), Duration::from_millis(100))
        .await
        .unwrap_err()
    {
        ClientError::Timeout {
            method,
            after,
            sent,
        } => {
            assert_eq!(method, "turn.start");
            assert_eq!(after, Duration::from_millis(100));
            assert!(sent);
        }
        other => panic!("unexpected error: {other}"),
    }
    assert!(started.elapsed() < Duration::from_secs(1));
    fake.server.abort();
}

#[tokio::test]
async fn params_must_be_a_json_object_and_nothing_is_written() {
    let fake = start(memory(), options(), |mut reader, mut writer| async move {
        serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
        expect_no_bytes(&mut reader, Duration::from_millis(200)).await;
    });
    let client = fake.client.await.unwrap().unwrap();
    assert!(matches!(
        client.request("x", json!([1])).await,
        Err(ClientError::NotSent { .. })
    ));
    fake.server.await.unwrap();
}

#[tokio::test]
async fn the_client_version_overwrites_the_callers_protocol_version() {
    let fake = start(memory(), options(), |mut reader, mut writer| async move {
        serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
        let request = read_request(&mut reader).await.unwrap();
        assert_eq!(request.params["protocol_version"], "1.0");
        assert_eq!(request.params["keep"], 1);
        send(
            &mut writer,
            Response::success(request.id, json!({"ok": true})),
        )
        .await;
    });
    let client = fake.client.await.unwrap().unwrap();
    assert_eq!(
        client
            .request("x", json!({"protocol_version": "9.9", "keep": 1}))
            .await
            .unwrap(),
        json!({"ok": true})
    );
    fake.server.await.unwrap();
}

#[tokio::test]
async fn ac8_sixteen_concurrent_requests_match_out_of_order_responses() {
    let fake = start(memory(), options(), |mut reader, mut writer| async move {
        serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
        let mut requests = Vec::new();
        for _ in 0..16 {
            requests.push(read_request(&mut reader).await.unwrap());
        }
        for request in requests.into_iter().rev() {
            let index = request.params["index"].clone();
            send(
                &mut writer,
                Response::success(request.id, json!({"index": index})),
            )
            .await;
        }
    });
    let client = fake.client.await.unwrap().unwrap();
    let mut tasks = Vec::new();
    for index in 0..16usize {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            client.request("echo", json!({"index": index})).await
        }));
    }
    for (index, task) in tasks.into_iter().enumerate() {
        let value = task.await.unwrap().unwrap();
        assert_eq!(value["index"].as_u64(), Some(index as u64));
    }
    fake.server.await.unwrap();
}

#[tokio::test]
async fn ac9_dropping_a_request_future_cleans_pending_and_late_responses_are_ignored() {
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let fake = start(memory(), options(), |mut reader, mut writer| async move {
        serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
        let first = read_request(&mut reader).await.unwrap();
        ready_tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        send(
            &mut writer,
            Response::success(first.id, json!({"late": true})),
        )
        .await;
        let second = read_request(&mut reader).await.unwrap();
        send(
            &mut writer,
            Response::success(second.id, json!({"second": true})),
        )
        .await;
    });
    let client = fake.client.await.unwrap().unwrap();
    let first = tokio::spawn({
        let client = client.clone();
        async move { client.request("slow", json!({})).await }
    });
    ready_rx.await.unwrap();
    first.abort();
    let _ = first.await;
    assert_eq!(
        client.request("fast", json!({})).await.unwrap(),
        json!({"second": true})
    );
    fake.server.await.unwrap();
}

#[tokio::test]
async fn ac10_an_oversized_request_is_rejected_before_the_socket() {
    let fake = start(memory(), options(), |mut reader, mut writer| async move {
        serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
        expect_no_bytes(&mut reader, Duration::from_millis(200)).await;
    });
    let client = fake.client.await.unwrap().unwrap();
    match client
        .request("blob.put", json!({"blob": "a".repeat(MAX_FRAME_BYTES)}))
        .await
        .unwrap_err()
    {
        ClientError::FrameTooLarge { limit } => assert_eq!(limit, MAX_FRAME_BYTES),
        other => panic!("unexpected error: {other}"),
    }
    fake.server.await.unwrap();
}

#[tokio::test]
async fn ac11_an_inbound_illegal_frame_fails_in_flight_with_protocol_and_disconnects() {
    let fake = start(memory(), options(), |mut reader, mut writer| async move {
        serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
        let request = read_request(&mut reader).await.unwrap();
        assert_eq!(request.method, "turn.start");
        let mut line = vec![b' '; MAX_FRAME_BYTES + 2];
        line.push(b'\n');
        send_raw(&mut writer, &line).await;
        expect_no_bytes(&mut reader, Duration::from_millis(500)).await;
    });
    let client = fake.client.await.unwrap().unwrap();
    let mut state = client.watch_state();
    assert!(matches!(
        client.request("turn.start", json!({})).await,
        Err(ClientError::Protocol { .. })
    ));
    while *state.borrow() != ConnectionState::Disconnected {
        state.changed().await.unwrap();
    }
    assert!(matches!(
        client.request("turn.start", json!({})).await,
        Err(ClientError::Disconnected { sent: false })
    ));
    fake.server.await.unwrap();
}

#[tokio::test]
async fn max_in_flight_is_enforced_immediately() {
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let options = ConnectOptions {
        max_in_flight: 1,
        ..options()
    };
    let fake = start(memory(), options, |mut reader, mut writer| async move {
        serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
        let request = read_request(&mut reader).await.unwrap();
        ready_tx.send(()).unwrap();
        release_rx.await.unwrap();
        send(
            &mut writer,
            Response::success(request.id, json!({"done": true})),
        )
        .await;
    });
    let client = fake.client.await.unwrap().unwrap();
    let first = tokio::spawn({
        let client = client.clone();
        async move { client.request("one", json!({})).await }
    });
    ready_rx.await.unwrap();
    assert!(matches!(
        client.request("two", json!({})).await,
        Err(ClientError::TooManyInFlight { limit: 1 })
    ));
    release_tx.send(()).unwrap();
    assert_eq!(first.await.unwrap().unwrap(), json!({"done": true}));
    fake.server.await.unwrap();
}

#[tokio::test]
async fn a_connection_lost_after_the_write_reports_sent_true() {
    let fake = start(memory(), options(), |mut reader, mut _writer| async move {
        serve_handshake(&mut reader, &mut _writer, Handshake::default()).await;
        let _request = read_request(&mut reader).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    });
    let client = fake.client.await.unwrap().unwrap();
    assert!(matches!(
        client.request("turn.start", json!({})).await,
        Err(ClientError::Disconnected { sent: true })
    ));
    fake.server.await.unwrap();
}
