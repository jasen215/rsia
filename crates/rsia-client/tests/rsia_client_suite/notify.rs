use crate::support;

use std::time::Duration;

use rsia_client::{ConnectOptions, NotificationError};
use rsia_protocol::{
    EventId, NotificationEnvelope, NotificationScope, Response, SessionId, Timestamp,
};
use serde_json::json;
use support::{
    Handshake, memory, read_request, send, send_notification, send_raw, serve_handshake,
    session_envelope, start,
};

fn session(text: &str) -> SessionId {
    SessionId::parse(text).unwrap()
}

fn event(text: &str) -> EventId {
    EventId::parse(text).unwrap()
}

fn daemon_envelope(id: &str) -> NotificationEnvelope {
    NotificationEnvelope::daemon(
        "daemon.warning",
        "1.0",
        event(id),
        Timestamp::from_millis(1_793_232_000_000),
        json!({"code": "slow", "message": "slow disk"}),
    )
}

#[tokio::test]
async fn ac12_notifications_arrive_in_order_with_distinct_event_ids() {
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let id = session("01JCE7Y8Z6QK4M2N8V3T5B9X1B");
    let fake = start(
        memory(),
        ConnectOptions::default(),
        move |mut reader, mut writer| async move {
            serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
            go_rx.await.unwrap();
            for (seq, event_id) in [
                (1, "01JCE7Y8Z6QK4M2N8V3T5B9X1C"),
                (2, "01JCE7Y8Z6QK4M2N8V3T5B9X1D"),
                (3, "01JCE7Y8Z6QK4M2N8V3T5B9X1E"),
            ] {
                send_notification(&mut writer, session_envelope(id, seq, event(event_id))).await;
            }
        },
    );
    let client = fake.client.await.unwrap().unwrap();
    let mut stream = client.subscribe();
    go_tx.send(()).unwrap();
    let mut seen = Vec::new();
    for _ in 0..3 {
        seen.push(stream.recv().await.unwrap());
    }
    assert_eq!(
        seen.iter()
            .map(|envelope| envelope.seq.unwrap())
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    let distinct: std::collections::HashSet<_> =
        seen.iter().map(|envelope| envelope.event_id).collect();
    assert_eq!(distinct.len(), 3);
    assert!(matches!(
        stream.recv().await,
        Err(NotificationError::Closed)
    ));
    fake.server.await.unwrap();
}

#[tokio::test]
async fn ac13_session_subscription_keeps_daemon_notifications() {
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let a = session("01JCE7Y8Z6QK4M2N8V3T5B9X1B");
    let b = session("01JCE7Y8Z6QK4M2N8V3T5B9X1F");
    let fake = start(
        memory(),
        ConnectOptions::default(),
        move |mut reader, mut writer| async move {
            serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
            go_rx.await.unwrap();
            send_notification(
                &mut writer,
                session_envelope(a, 1, event("01JCE7Y8Z6QK4M2N8V3T5B9X1C")),
            )
            .await;
            send_notification(
                &mut writer,
                session_envelope(b, 1, event("01JCE7Y8Z6QK4M2N8V3T5B9X1D")),
            )
            .await;
            send_notification(&mut writer, daemon_envelope("01JCE7Y8Z6QK4M2N8V3T5B9X1E")).await;
        },
    );
    let client = fake.client.await.unwrap().unwrap();
    let mut stream = client.subscribe_session(a);
    go_tx.send(()).unwrap();
    let first = stream.recv().await.unwrap();
    assert_eq!(first.session_id, Some(a));
    let second = stream.recv().await.unwrap();
    assert_eq!(second.scope, NotificationScope::Daemon);
    assert_eq!(second.session_id, None);
    assert!(matches!(
        stream.recv().await,
        Err(NotificationError::Closed)
    ));
    fake.server.await.unwrap();
}

#[tokio::test]
async fn ac14_a_slow_subscriber_sees_lagged_then_continues() {
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let id = session("01JCE7Y8Z6QK4M2N8V3T5B9X1B");
    let options = ConnectOptions {
        notification_capacity: 2,
        ..ConnectOptions::default()
    };
    let fake = start(
        memory(),
        options,
        move |mut reader, mut writer| async move {
            serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
            go_rx.await.unwrap();
            for (seq, event_id) in [
                (1, "01JCE7Y8Z6QK4M2N8V3T5B9X1C"),
                (2, "01JCE7Y8Z6QK4M2N8V3T5B9X1D"),
                (3, "01JCE7Y8Z6QK4M2N8V3T5B9X1E"),
                (4, "01JCE7Y8Z6QK4M2N8V3T5B9X1F"),
                (5, "01JCE7Y8Z6QK4M2N8V3T5B9X1G"),
            ] {
                send_notification(&mut writer, session_envelope(id, seq, event(event_id))).await;
            }
            // Barrier: the read loop forwards notifications before this response.
            let request = read_request(&mut reader).await.unwrap();
            send(
                &mut writer,
                Response::success(request.id, json!({"barrier": true})),
            )
            .await;
        },
    );
    let client = fake.client.await.unwrap().unwrap();
    let mut stream = client.subscribe();
    go_tx.send(()).unwrap();
    assert_eq!(
        client.request("barrier", json!({})).await.unwrap(),
        json!({"barrier": true})
    );
    match stream.recv().await {
        Err(NotificationError::Lagged { skipped }) => assert_eq!(skipped, 3),
        other => panic!("expected Lagged, got {other:?}"),
    }
    assert_eq!(stream.recv().await.unwrap().seq, Some(4));
    assert_eq!(stream.recv().await.unwrap().seq, Some(5));
    fake.server.await.unwrap();
}

#[tokio::test]
async fn ac15_unknown_methods_are_delivered_and_malformed_envelopes_dropped() {
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let id = session("01JCE7Y8Z6QK4M2N8V3T5B9X1B");
    let fake = start(
        memory(),
        ConnectOptions::default(),
        move |mut reader, mut writer| async move {
            serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
            go_rx.await.unwrap();
            let mut unknown = session_envelope(id, 1, event("01JCE7Y8Z6QK4M2N8V3T5B9X1C"));
            unknown.method = "future.unknown".to_string();
            send_notification(&mut writer, unknown).await;
            send_raw(
                &mut writer,
                b"{\"jsonrpc\":\"2.0\",\"method\":\"turn.started\",\"params\":{\"protocol_version\":\"1.0\"}}\n",
            )
            .await;
            let request = read_request(&mut reader).await.unwrap();
            send(
                &mut writer,
                Response::success(request.id, json!({"ok": true})),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        },
    );
    let client = fake.client.await.unwrap().unwrap();
    let mut stream = client.subscribe();
    go_tx.send(()).unwrap();
    let envelope = stream.recv().await.unwrap();
    assert_eq!(envelope.method, "future.unknown");
    assert_eq!(
        client.request("ping", json!({})).await.unwrap(),
        json!({"ok": true})
    );
    fake.server.await.unwrap();
}
