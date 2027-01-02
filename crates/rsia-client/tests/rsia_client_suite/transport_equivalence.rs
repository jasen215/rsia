#![cfg(unix)]

use crate::support;

use rsia_client::ConnectOptions;
use rsia_protocol::Response;
use serde_json::json;
use support::{
    Endpoint, Handshake, memory, read_request, send, send_notification, serve_handshake,
    session_envelope, start, uds,
};

async fn case(endpoint: Endpoint) {
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let id = rsia_protocol::SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap();
    let fake = start(
        endpoint,
        ConnectOptions::default(),
        move |mut reader, mut writer| async move {
            serve_handshake(&mut reader, &mut writer, Handshake::default()).await;
            let request = read_request(&mut reader).await.unwrap();
            assert_eq!(request.method, "echo");
            send(
                &mut writer,
                Response::success(request.id, request.params["n"].clone()),
            )
            .await;
            go_rx.await.unwrap();
            for (seq, event_id) in [
                (1, "01JCE7Y8Z6QK4M2N8V3T5B9X1C"),
                (2, "01JCE7Y8Z6QK4M2N8V3T5B9X1D"),
                (3, "01JCE7Y8Z6QK4M2N8V3T5B9X1E"),
            ] {
                send_notification(
                    &mut writer,
                    session_envelope(id, seq, rsia_protocol::EventId::parse(event_id).unwrap()),
                )
                .await;
            }
        },
    );
    let client = fake.client.await.unwrap().unwrap();
    let mut stream = client.subscribe();
    go_tx.send(()).unwrap();
    assert_eq!(
        client.request("echo", json!({"n": 1})).await.unwrap(),
        json!(1)
    );
    for seq in 1..=3 {
        assert_eq!(stream.recv().await.unwrap().seq, Some(seq));
    }
    fake.server.await.unwrap();
}

#[tokio::test]
async fn ac1_memory_transport_round_trips_requests_and_notifications() {
    case(memory()).await;
}

#[tokio::test]
async fn ac1_uds_transport_round_trips_requests_and_notifications() {
    let dir = tempfile::tempdir().unwrap();
    case(uds(dir.path())).await;
}
