//! Feishu WebSocket frame codec and multi-frame event reassembly.
//!
//! The `.bin` fixtures are checked-in wire bytes. They are the oracle for the
//! decoder: nothing in this file re-encodes a frame to build them, so a bug in
//! `encode` cannot hide itself.

use lark_websocket_protobuf::pbbp2::{Frame, Header};
use rsia_channel::ChannelError;
use rsia_channel::feishu::frame::{
    Reassembler, ack_frame, decode, encode, event_payload, ping_frame, pong_frame,
};
use serde_json::Value;

const EVENT_SINGLE: &[u8] = include_bytes!("fixtures/feishu/frame_event_single.bin");
const EVENT_PART1: &[u8] = include_bytes!("fixtures/feishu/frame_event_part1.bin");
const EVENT_PART2: &[u8] = include_bytes!("fixtures/feishu/frame_event_part2.bin");

fn header<'a>(frame: &'a Frame, key: &str) -> Option<&'a str> {
    frame
        .headers
        .iter()
        .find(|header| header.key == key)
        .map(|header| header.value.as_str())
}

fn sample_frame() -> Frame {
    Frame {
        seq_id: 7,
        log_id: 9,
        service: 1,
        method: 1,
        headers: vec![Header {
            key: "type".into(),
            value: "event".into(),
        }],
        payload_encoding: Some("none".into()),
        payload_type: Some("application/json".into()),
        payload: Some(br#"{"a":1}"#.to_vec()),
        log_id_new: None,
    }
}

fn fragment(message_id: &str, seq: u32, sum: u32, payload: &[u8]) -> Frame {
    Frame {
        seq_id: u64::from(seq) + 1,
        log_id: u64::from(seq) + 100,
        service: 1,
        method: 1,
        headers: vec![
            Header {
                key: "type".into(),
                value: "event".into(),
            },
            Header {
                key: "message_id".into(),
                value: message_id.into(),
            },
            Header {
                key: "seq".into(),
                value: seq.to_string(),
            },
            Header {
                key: "sum".into(),
                value: sum.to_string(),
            },
        ],
        payload_encoding: Some("none".into()),
        payload_type: Some("application/json".into()),
        payload: Some(payload.to_vec()),
        log_id_new: None,
    }
}

#[test]
fn frame_round_trips() {
    let frame = sample_frame();
    let decoded = decode(&encode(&frame)).unwrap();
    assert_eq!(decoded.seq_id, frame.seq_id);
    assert_eq!(decoded.log_id, frame.log_id);
    assert_eq!(decoded.service, frame.service);
    assert_eq!(decoded.method, frame.method);
    assert_eq!(decoded.headers[0].key, "type");
    assert_eq!(decoded.headers[0].value, "event");
    assert_eq!(decoded.payload, frame.payload);
    assert_eq!(decoded.payload_type, frame.payload_type);
}

#[test]
fn multi_frame_event_is_reassembled_in_order() {
    let first = decode(EVENT_PART1).unwrap();
    let second = decode(EVENT_PART2).unwrap();
    let mut reassembler = Reassembler::new();
    assert!(reassembler.push(first.clone()).unwrap().is_none());
    assert_eq!(
        reassembler.push(second.clone()).unwrap().unwrap(),
        br#"{"header":{"event_id":"evt_1"}}"#
    );
    // The completed event is removed, so a late retransmission cannot emit it
    // a second time.
    assert!(reassembler.push(second).unwrap().is_none());
}

#[test]
fn duplicate_frame_is_ignored() {
    let first = decode(EVENT_PART1).unwrap();
    let second = decode(EVENT_PART2).unwrap();
    let mut fresh = Reassembler::new();
    assert!(fresh.push(first.clone()).unwrap().is_none());
    assert!(fresh.push(first).unwrap().is_none());
    assert_eq!(
        fresh.push(second).unwrap().unwrap(),
        br#"{"header":{"event_id":"evt_1"}}"#
    );
}

#[test]
fn incomplete_event_is_not_emitted() {
    let first = decode(EVENT_PART1).unwrap();
    let mut reassembler = Reassembler::new();
    assert!(reassembler.push(first).unwrap().is_none());
    assert!(
        reassembler
            .push(decode(EVENT_PART1).unwrap())
            .unwrap()
            .is_none()
    );
}

#[test]
fn single_frame_event_is_emitted_immediately() {
    let frame = decode(EVENT_SINGLE).unwrap();
    let mut reassembler = Reassembler::new();
    assert_eq!(
        reassembler.push(frame).unwrap().unwrap(),
        br#"{"header":{"event_id":"evt_2"}}"#
    );
}

#[test]
fn stale_partial_events_are_evicted() {
    let first = decode(EVENT_PART1).unwrap();
    let second = decode(EVENT_PART2).unwrap();
    let mut reassembler = Reassembler::new();
    assert!(reassembler.push(first.clone()).unwrap().is_none());
    reassembler.evict_before(i64::MAX);
    // The entry is gone, so a lone second part cannot complete anything.
    assert!(reassembler.push(second.clone()).unwrap().is_none());
    reassembler.evict_before(i64::MAX);
    // A fresh first part starts the event over and completes it.
    assert!(reassembler.push(first).unwrap().is_none());
    assert_eq!(
        reassembler.push(second).unwrap().unwrap(),
        br#"{"header":{"event_id":"evt_1"}}"#
    );
}

#[test]
fn out_of_range_seq_does_not_complete() {
    let mut reassembler = Reassembler::new();
    assert!(
        reassembler
            .push(fragment("om_out", 0, 2, b"{\"a\":"))
            .unwrap()
            .is_none()
    );
    // `seq = 5` is not a fragment of a two-fragment event: on count alone it
    // would look like the event is complete after two frames.
    assert!(
        reassembler
            .push(fragment("om_out", 5, 2, b"junk"))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        reassembler
            .push(fragment("om_out", 1, 2, b"1}"))
            .unwrap()
            .unwrap(),
        br#"{"a":1}"#
    );
}

#[test]
fn middle_fragment_only_completes_after_all_three() {
    let mut reassembler = Reassembler::new();
    assert!(
        reassembler
            .push(fragment("om_three", 0, 3, b"a"))
            .unwrap()
            .is_none()
    );
    assert!(
        reassembler
            .push(fragment("om_three", 2, 3, b"c"))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        reassembler
            .push(fragment("om_three", 1, 3, b"b"))
            .unwrap()
            .unwrap(),
        b"abc"
    );
}

#[test]
fn ack_echoes_identity_and_carries_code_200() {
    let frame = decode(EVENT_SINGLE).unwrap();
    let ack = ack_frame(&frame);
    assert_eq!(ack.seq_id, frame.seq_id);
    assert_eq!(ack.log_id, frame.log_id);
    assert_eq!(ack.service, frame.service);
    assert_eq!(ack.method, frame.method);
    assert_eq!(ack.headers, frame.headers);
    assert_eq!(ack.payload_encoding, None);
    assert_eq!(ack.payload_type, None);
    assert_eq!(ack.payload.as_deref(), Some(br#"{"code":200}"#.as_slice()));
    assert_eq!(
        serde_json::from_slice::<Value>(ack.payload.as_deref().unwrap()).unwrap()["code"],
        200
    );
}

#[test]
fn event_payload_reads_only_event_frames() {
    let frame = decode(EVENT_SINGLE).unwrap();
    assert_eq!(
        event_payload(&frame).unwrap(),
        serde_json::json!({"header": {"event_id": "evt_2"}})
    );

    let mut pong = frame.clone();
    pong.headers = vec![Header {
        key: "type".into(),
        value: "pong".into(),
    }];
    assert!(matches!(
        event_payload(&pong),
        Err(ChannelError::Protocol(_))
    ));
}

#[test]
fn ping_produces_a_pong() {
    let mut ping = sample_frame();
    ping.headers = vec![Header {
        key: "type".into(),
        value: "ping".into(),
    }];
    let pong = pong_frame(&ping);
    assert_eq!(header(&pong, "type"), Some("pong"));
    assert_eq!(pong.payload, None);
    assert_eq!(pong.seq_id, ping.seq_id);
    assert_eq!(pong.log_id, ping.log_id);
    assert_eq!(pong.service, ping.service);
    assert_eq!(pong.method, ping.method);
}

#[test]
fn ping_frame_carries_the_service_and_sequence() {
    let ping = ping_frame(42, 7);
    assert_eq!(ping.seq_id, 7);
    assert_eq!(ping.log_id, 0);
    assert_eq!(ping.service, 42);
    assert_eq!(ping.method, 0);
    assert_eq!(ping.headers.len(), 1);
    assert_eq!(header(&ping, "type"), Some("ping"));
    assert_eq!(ping.payload, None);
    assert!(ping.payload_encoding.is_none());
    assert!(ping.payload_type.is_none());
    assert!(ping.log_id_new.is_none());
}

#[test]
fn malformed_bytes_are_a_protocol_error() {
    assert!(matches!(
        decode(&[0xff, 0xff]),
        Err(ChannelError::Protocol(_))
    ));
}

#[test]
fn event_payload_rejects_malformed_json() {
    let mut frame = sample_frame();
    frame.payload = Some(b"not json".to_vec());
    assert!(matches!(
        event_payload(&frame),
        Err(ChannelError::Protocol(_))
    ));
}
