#![allow(dead_code, unused_imports)]
//! Frame codec acceptance tests (feature 13 AC-7 to AC-9).

use rsia_protocol::frame::{
    FrameError, MAX_FRAME_BYTES, Outgoing, decode_frame, encode_frame, read_frame, write_frame,
};
use rsia_protocol::{Incoming, Request, RequestId};
use serde_json::json;

fn request() -> Request {
    Request::new(
        RequestId::String("1".into()),
        "session.start",
        json!({"protocol_version": "1.0"}),
    )
}

#[test]
fn sync_wrappers_round_trip_a_request() {
    let request = request();
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &Outgoing::Request(request.clone())).expect("write frame");
    assert!(bytes.ends_with(b"\n"));

    let decoded = read_frame(&mut &bytes[..]).expect("read frame");
    assert_eq!(decoded, Incoming::Request(request));
}

#[test]
fn byte_layer_round_trips_and_tolerates_crlf() {
    let request = request();
    let mut bytes = encode_frame(&Outgoing::Request(request.clone())).expect("encode frame");
    assert!(bytes.ends_with(b"\n"));
    bytes.insert(bytes.len() - 1, b'\r');

    assert_eq!(
        decode_frame(&bytes).expect("decode frame"),
        Incoming::Request(request)
    );
}

#[test]
fn oversized_frame_is_rejected_without_parsing() {
    let mut bytes = vec![b' '; MAX_FRAME_BYTES + 1];
    bytes.push(b'\n');
    assert!(matches!(
        read_frame(&mut &bytes[..]),
        Err(FrameError::TooLarge { limit }) if limit == MAX_FRAME_BYTES
    ));
}

#[test]
fn frame_at_the_limit_is_accepted() {
    let prefix =
        br#"{"jsonrpc":"2.0","id":"1","method":"m","params":{"protocol_version":"1.0"},"pad":""#;
    let suffix = b"\"}";
    let padding = MAX_FRAME_BYTES - prefix.len() - suffix.len();
    let mut bytes = Vec::with_capacity(MAX_FRAME_BYTES + 1);
    bytes.extend_from_slice(prefix);
    bytes.extend(std::iter::repeat_n(b'a', padding));
    bytes.extend_from_slice(suffix);
    assert_eq!(bytes.len(), MAX_FRAME_BYTES);

    let decoded = decode_frame(&bytes).expect("frame at the limit parses");
    assert!(matches!(decoded, Incoming::Request(_)));
}

#[test]
fn eof_without_newline_is_truncated() {
    assert!(matches!(
        read_frame(&mut &b"{}"[..]),
        Err(FrameError::Truncated)
    ));
}

#[test]
fn empty_line_is_a_protocol_rejection() {
    assert!(matches!(decode_frame(b"\n"), Err(FrameError::Rejection(_))));
}

#[test]
fn non_utf8_is_rejected() {
    assert!(matches!(
        decode_frame(&[0xff, 0xfe]),
        Err(FrameError::NotUtf8)
    ));
}
