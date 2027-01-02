//! TestRig builds the graph in one call.

use crate::support;

use rsia_extension::Provider;
use rsia_protocol::frame::{Outgoing, decode_frame, encode_frame};
use rsia_protocol::{
    Event, EventId, Incoming, MessageId, Request, RequestId, SessionEvent, SessionId, Timestamp,
    TurnId,
};
use rsia_testkit::{MemoryTransport, ScriptedTurn, TestRig};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use support::{RecordingSink, cancel, ctx, limits, test_request};

#[tokio::test]
async fn rig_builds_the_full_graph_and_round_trips_a_frame() {
    let rig = TestRig::new(vec![ScriptedTurn::Text {
        chunks: vec!["ok".to_string()],
        delay: None,
    }]);
    assert!(rig.data.root().is_dir());

    let event = Event::new(
        EventId::new(),
        SessionId::new(),
        1,
        SessionEvent::TurnStart {
            turn_id: TurnId::new(),
            input_message_id: MessageId::new(),
        },
        None,
        None,
        Timestamp::from_millis(0),
    )
    .expect("valid event");
    rig.store.append(event).expect("append");

    let limits = limits();
    let cancel = cancel();
    rig.provider
        .complete(
            test_request("m"),
            &RecordingSink::default(),
            &ctx(&limits, &cancel),
        )
        .await
        .expect("completion");
    assert_eq!(rig.provider.calls().len(), 1);

    let (mut client, server) = MemoryTransport::pair();
    let request = Request::new(
        RequestId::String("1".into()),
        "turn.start",
        json!({"protocol_version": "1.0"}),
    );
    let bytes = encode_frame(&Outgoing::Request(request)).expect("encode");
    client.write_all(&bytes).await.expect("write");
    client.flush().await.expect("flush");
    let mut reader = BufReader::new(server);
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line).await.expect("read");
    assert!(matches!(
        decode_frame(&line).expect("decode"),
        Incoming::Request(_)
    ));
}
