//! Memory transport framing.

use rsia_protocol::frame::{Outgoing, decode_frame, encode_frame};
use rsia_protocol::{Incoming, Request, RequestId};
use rsia_testkit::MemoryTransport;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::test]
async fn pair_carries_encoded_frames_both_ways() {
    let (mut client, server) = MemoryTransport::pair();
    let request = Request::new(
        RequestId::String("1".into()),
        "turn.start",
        json!({"protocol_version": "1.0"}),
    );
    let bytes = encode_frame(&Outgoing::Request(request.clone())).expect("encode");
    client.write_all(&bytes).await.expect("write");
    client.flush().await.expect("flush");

    let mut reader = BufReader::new(server);
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line).await.expect("read");
    assert_eq!(
        decode_frame(&line).expect("decode"),
        Incoming::Request(request)
    );
}
