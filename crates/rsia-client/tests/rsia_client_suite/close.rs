use crate::support;

use std::time::{Duration, Instant};

use rsia_client::{ClientError, ConnectOptions, ConnectionState};
use serde_json::json;
use support::{Handshake, memory, read_request, serve_handshake, start};

#[tokio::test]
async fn ac16_close_ends_in_flight_requests_and_is_observable_by_clones() {
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let options = ConnectOptions {
        close_timeout: Duration::from_millis(50),
        ..ConnectOptions::default()
    };
    let fake = start(memory(), options, |mut reader, mut writer| async move {
        serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
        let _request = read_request(&mut reader).await.unwrap();
        ready_tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        let _ = &mut writer;
    });
    let client = fake.client.await.unwrap().unwrap();
    let clone = client.clone();
    let mut state = client.watch_state();
    let in_flight = tokio::spawn({
        let client = client.clone();
        async move { client.request("turn.start", json!({})).await }
    });
    ready_rx.await.unwrap();
    let started = Instant::now();
    client.close().await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(matches!(in_flight.await.unwrap(), Err(ClientError::Closed)));
    assert_eq!(client.connection_state(), ConnectionState::Closed);
    assert_eq!(clone.connection_state(), ConnectionState::Closed);
    while *state.borrow() != ConnectionState::Closed {
        state.changed().await.unwrap();
    }
    assert!(client.close().await.is_ok());
    fake.server.abort();
}

#[tokio::test]
async fn dropping_the_last_clone_closes_the_connection() {
    let (watch_tx, watch_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let fake = start(
        memory(),
        ConnectOptions::default(),
        |mut reader, mut writer| async move {
            serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
            let request = read_request(&mut reader).await.unwrap();
            support::send(
                &mut writer,
                rsia_protocol::Response::success(request.id, json!({"ok": true})),
            )
            .await;
            watch_rx.await.unwrap();
            let mut sink = [0u8; 1];
            let read = tokio::time::timeout(
                Duration::from_secs(2),
                tokio::io::AsyncReadExt::read(&mut reader, &mut sink),
            )
            .await
            .expect("the peer must see EOF after the last clone drops")
            .unwrap();
            assert_eq!(read, 0, "EOF is zero bytes");
            done_tx.send(()).unwrap();
        },
    );
    let client = fake.client.await.unwrap().unwrap();
    let clone = client.clone();
    drop(client);
    assert_eq!(
        clone.request("ping", json!({})).await.unwrap(),
        json!({"ok": true})
    );
    watch_tx.send(()).unwrap();
    drop(clone);
    tokio::time::timeout(Duration::from_secs(2), done_rx)
        .await
        .expect("the connection must close")
        .unwrap();
    fake.server.await.unwrap();
}
