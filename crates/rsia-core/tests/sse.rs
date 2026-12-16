#![allow(dead_code, unused_imports)]
//! SSE frame decoding (spec 158; frame grammar in spec 32 §4.2).

use rsia_core::sse::{MAX_EVENT_BYTES, SseDecoder, SseError, SseEvent};

fn decode_all(parts: &[&[u8]]) -> Vec<SseEvent> {
    let mut decoder = SseDecoder::new(MAX_EVENT_BYTES);
    let mut events = Vec::new();
    for part in parts {
        events.extend(decoder.push(part).unwrap());
    }
    events.extend(decoder.finish().unwrap());
    events
}

fn data_values(events: &[SseEvent]) -> Vec<&str> {
    events.iter().map(|event| event.data.as_str()).collect()
}

#[test]
fn accepts_lf_crlf_and_cr_line_endings() {
    let events = decode_all(&[b"data: one\n\ndata: two\r\n\r\ndata: three\r\r"]);
    assert_eq!(data_values(&events), ["one", "two", "three"]);
}

#[test]
fn joins_multiline_data_with_a_newline() {
    let events = decode_all(&[b"data: a\ndata: b\n\n"]);
    assert_eq!(events[0].data, "a\nb");
}

#[test]
fn ignores_comment_lines_but_records_them_as_activity() {
    let events = decode_all(&[b": keep-alive\n\n"]);
    assert_eq!(events.len(), 1);
    assert!(events[0].comment);
    assert_eq!(events[0].data, "");
}

#[test]
fn records_event_id_and_retry_but_not_data() {
    let events = decode_all(&[b"event: x\nid: 7\nretry: 100\ndata: d\n\n"]);
    assert_eq!(events[0].event.as_deref(), Some("x"));
    assert_eq!(events[0].id.as_deref(), Some("7"));
    assert_eq!(events[0].retry, Some(100));
    assert_eq!(events[0].data, "d");
}

#[test]
fn splits_a_multibyte_character_across_chunks() {
    let text = "知乎".as_bytes();
    let mut decoder = SseDecoder::new(MAX_EVENT_BYTES);
    let mut events = Vec::new();
    let mut frame = b"data: ".to_vec();
    frame.extend_from_slice(text);
    frame.extend_from_slice(b"\n\n");
    for byte in frame {
        events.extend(decoder.push(&[byte]).unwrap());
    }
    events.extend(decoder.finish().unwrap());
    assert_eq!(events[0].data, "知乎");
}

#[test]
fn holds_a_trailing_cr_until_the_next_byte() {
    let mut decoder = SseDecoder::new(MAX_EVENT_BYTES);
    assert!(decoder.push(b"data: a\r").unwrap().is_empty());
    let events = decoder.push(b"\n\r\n").unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, "a");
}

#[test]
fn flushes_a_final_event_without_a_blank_line() {
    let events = decode_all(&[b"data: last"]);
    assert_eq!(events[0].data, "last");
}

#[test]
fn an_event_over_the_configured_ceiling_is_an_error() {
    // "data: 0123456789" is exactly 16 bytes.
    let mut exact = SseDecoder::new(16);
    assert_eq!(
        exact.push(b"data: 0123456789\n\n").unwrap(),
        vec![SseEvent {
            data: "0123456789".to_owned(),
            has_data: true,
            ..SseEvent::default()
        }]
    );
    let mut over = SseDecoder::new(16);
    assert!(matches!(
        over.push(b"data: 01234567890\n\n"),
        Err(SseError::EventTooLarge)
    ));
}

#[test]
fn one_optional_space_after_the_colon_is_stripped() {
    let events = decode_all(&[b"data:  two spaces\n\n"]);
    assert_eq!(events[0].data, " two spaces");
}

#[test]
fn an_empty_data_field_produces_an_event_with_has_data() {
    let events = decode_all(&[b"data:\n\n"]);
    assert_eq!(events.len(), 1);
    assert!(events[0].has_data);
    assert_eq!(events[0].data, "");
    assert!(!events[0].comment);
}

#[test]
fn a_block_without_comment_or_data_produces_nothing() {
    assert!(decode_all(&[b"event: x\nid: 7\nretry: 5\n\n"]).is_empty());
}

#[test]
fn a_bare_data_line_is_data_with_an_empty_value() {
    let events = decode_all(&[b"data\n\n"]);
    assert_eq!(events.len(), 1);
    assert!(events[0].has_data);
    assert_eq!(events[0].data, "");
}

const FIXTURE: &[u8] = include_bytes!("fixtures/sse_stream.sse");
const GOLDEN: &str = include_str!("fixtures/sse_stream.events.json");

fn as_json(event: &SseEvent) -> serde_json::Value {
    serde_json::json!({
        "event": event.event.as_deref(),
        "id": event.id.as_deref(),
        "retry": event.retry,
        "comment": event.comment,
        "data": event.data.as_str(),
        "has_data": event.has_data,
    })
}

#[test]
fn the_golden_stream_decodes_identically_under_three_chunkings() {
    assert!(
        FIXTURE.windows(2).any(|pair| pair == b"\r\n"),
        "the fixture lost its CRLF line ending"
    );
    assert!(
        FIXTURE
            .windows(2)
            .any(|pair| pair[0] == b'\r' && pair[1] != b'\n'),
        "the fixture lost its bare CR"
    );
    let golden: Vec<serde_json::Value> =
        serde_json::from_str(GOLDEN).expect("the golden file is JSON");
    for size in [1, 3, FIXTURE.len()] {
        let mut decoder = SseDecoder::new(MAX_EVENT_BYTES);
        let mut events = Vec::new();
        for chunk in FIXTURE.chunks(size) {
            events.extend(decoder.push(chunk).expect("the fixture is a valid stream"));
        }
        events.extend(
            decoder
                .finish()
                .expect("the fixture ends on an event boundary"),
        );
        let decoded: Vec<serde_json::Value> = events.iter().map(as_json).collect();
        assert_eq!(decoded, golden, "chunk size {size}");
    }
}

#[test]
fn data_values_join_even_when_the_first_is_empty() {
    let events = decode_all(&[b"data:\ndata: x\n\n"]);
    assert_eq!(events[0].data, "\nx");
    assert!(events[0].has_data);
}

#[test]
fn finish_after_a_trailing_cr_delivers_the_event() {
    let mut decoder = SseDecoder::new(MAX_EVENT_BYTES);
    assert!(decoder.push(b"data: a\r").unwrap().is_empty());
    let events = decoder.finish().unwrap();
    assert_eq!(data_values(&events), ["a"]);
}

#[test]
fn a_crlf_and_a_multibyte_character_split_across_chunks() {
    let mut decoder = SseDecoder::new(MAX_EVENT_BYTES);
    let mut events = Vec::new();
    for part in [&b"data: \xe4\xbd"[..], &b"\xa0\r"[..], &b"\n\r\n"[..]] {
        events.extend(decoder.push(part).unwrap());
    }
    assert_eq!(data_values(&events), ["你"]);
}

#[test]
fn a_line_that_is_not_utf8_is_replaced_not_rejected() {
    let events = decode_all(&[b"data: \xff\n\n"]);
    assert_eq!(data_values(&events), ["\u{FFFD}"]);
}

#[test]
fn an_out_of_range_retry_is_ignored() {
    let events = decode_all(&[b"retry: 99999999999999999999\ndata: d\n\n"]);
    assert_eq!(events[0].retry, None);
    assert_eq!(events[0].data, "d");
}

#[test]
fn an_error_clears_the_decoder_state() {
    let mut decoder = SseDecoder::new(8);
    assert_eq!(
        decoder.push(b"data: 0123456789\n\n"),
        Err(SseError::EventTooLarge)
    );
    assert_eq!(data_values(&decoder.push(b"data: ok\n\n").unwrap()), ["ok"]);
    assert!(decoder.finish().unwrap().is_empty());
}

#[test]
fn an_empty_chunk_changes_nothing() {
    let mut decoder = SseDecoder::new(MAX_EVENT_BYTES);
    assert!(decoder.push(b"data: a").unwrap().is_empty());
    assert!(decoder.push(b"").unwrap().is_empty());
    assert_eq!(data_values(&decoder.push(b"\n\n").unwrap()), ["a"]);
}

#[test]
fn one_chunk_with_several_events_returns_them_in_order() {
    let events = decode_all(&[b"data: 1\n\ndata: 2\n\ndata: 3\n\n"]);
    assert_eq!(data_values(&events), ["1", "2", "3"]);
}

#[test]
fn a_second_finish_returns_nothing() {
    let mut decoder = SseDecoder::new(MAX_EVENT_BYTES);
    assert!(decoder.push(b"data: last").unwrap().is_empty());
    assert_eq!(data_values(&decoder.finish().unwrap()), ["last"]);
    assert!(decoder.finish().unwrap().is_empty());
}

#[test]
fn a_megabyte_line_fed_one_byte_at_a_time_decodes() {
    let mut decoder = SseDecoder::new(MAX_EVENT_BYTES);
    // "data: " is six bytes, so the whole line is exactly the ceiling.
    let payload = "a".repeat(MAX_EVENT_BYTES - 6);
    let mut frame = b"data: ".to_vec();
    frame.extend_from_slice(payload.as_bytes());
    frame.extend_from_slice(b"\n\n");
    let mut events = Vec::new();
    for byte in frame {
        events.extend(decoder.push(&[byte]).unwrap());
    }
    events.extend(decoder.finish().unwrap());
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data, payload);
}
