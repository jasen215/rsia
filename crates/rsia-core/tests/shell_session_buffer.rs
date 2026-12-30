//! Process session types and the head-tail output buffer (spec 52.1, Task 1).

use rsia_core::tools::shell::session::{
    HeadTailBuffer, SessionHandle, SessionStatus, TerminationReason, WaitStop, new_session_id,
    session_id_epoch,
};

#[test]
fn append_advances_the_watermark_by_byte_count() {
    let mut buffer = HeadTailBuffer::new(16);
    assert_eq!(buffer.total(), 0);
    buffer.append(b"hello");
    assert_eq!(buffer.total(), 5);
    buffer.append(b" world");
    assert_eq!(buffer.total(), 11);
    let window = buffer.read_from(0);
    assert_eq!(window.bytes, b"hello world");
    assert_eq!(window.omitted, 0);
}

#[test]
fn read_from_returns_only_the_window_after_offset() {
    let mut buffer = HeadTailBuffer::new(16);
    buffer.append(b"abc");
    assert_eq!(buffer.read_from(1).bytes, b"bc");
    assert!(buffer.read_from(3).bytes.is_empty());
    let past = buffer.read_from(9);
    assert!(past.bytes.is_empty());
    assert_eq!(past.omitted, 0);
    assert_eq!(buffer.total(), 3);
}

#[test]
fn small_buffers_keep_head_and_tail_and_count_the_middle() {
    let mut buffer = HeadTailBuffer::new(8);
    buffer.append(b"0123456789");
    assert_eq!(buffer.total(), 10);
    let start = buffer.read_from(0);
    assert_eq!(start.bytes, b"01236789");
    assert_eq!(start.omitted, 2);
    assert_eq!(start.gap_at, Some(4));
    let from_two = buffer.read_from(2);
    assert_eq!(from_two.bytes, b"236789");
    assert_eq!(from_two.omitted, 2);
    assert_eq!(from_two.gap_at, Some(2));
    let from_four = buffer.read_from(4);
    assert_eq!(from_four.bytes, b"6789");
    assert_eq!(from_four.omitted, 2);
    assert_eq!(
        from_four.gap_at,
        Some(0),
        "a read inside the gap starts with it"
    );
    let from_eight = buffer.read_from(8);
    assert_eq!(from_eight.bytes, b"89");
    assert_eq!(from_eight.omitted, 0);
    assert_eq!(from_eight.gap_at, None);
}

#[test]
fn repeated_overflows_merge_omission_and_keep_the_newest_tail() {
    let mut buffer = HeadTailBuffer::new(8);
    for byte in b"0123456789abcdef" {
        buffer.append(std::slice::from_ref(byte));
    }
    assert_eq!(buffer.total(), 16);
    let window = buffer.read_from(0);
    assert_eq!(window.bytes, b"0123cdef");
    assert_eq!(window.omitted, 8);
    assert_eq!(window.gap_at, Some(4));
}

#[test]
fn exact_capacity_keeps_everything() {
    let mut buffer = HeadTailBuffer::new(4);
    buffer.append(b"abcd");
    let window = buffer.read_from(0);
    assert_eq!(window.bytes, b"abcd");
    assert_eq!(window.omitted, 0);
    assert_eq!(window.gap_at, None);
}

#[test]
fn capacity_rounds_the_head_retention_by_half() {
    let mut buffer = HeadTailBuffer::new(9);
    buffer.append(b"0123456789");
    let window = buffer.read_from(0);
    assert_eq!(window.bytes, b"012356789");
    assert_eq!(window.omitted, 1);
}

#[test]
fn a_reader_before_the_retained_window_reports_the_gap_without_error() {
    let mut buffer = HeadTailBuffer::new(8);
    buffer.append(b"0123456789");
    let window = buffer.read_from(0);
    assert_eq!(window.bytes, b"01236789");
    assert_eq!(window.omitted, 2);
    assert_eq!(window.gap_at, Some(4));
}

#[test]
fn process_session_id_is_prefixed_and_unique() {
    let epoch = "0123456789abcdef";
    let first = new_session_id(epoch);
    let second = new_session_id(epoch);
    assert!(first.starts_with("ps-"));
    assert_eq!(session_id_epoch(&first), Some(epoch));
    assert_eq!(first.len(), 46);
    assert_ne!(first, second);
    let suffix = first
        .strip_prefix(&format!("ps-{epoch}-"))
        .expect("ps-epoch- prefix");
    let parsed = ulid::Ulid::from_string(suffix).expect("a valid ULID");
    assert_eq!(parsed.to_string(), suffix);
}

#[test]
fn session_id_epoch_only_accepts_the_epoch_shape() {
    assert_eq!(session_id_epoch("ps-1"), None);
    assert_eq!(session_id_epoch("ps-missing"), None);
    assert_eq!(session_id_epoch("ps-0123456789abcde-x"), None);
    assert_eq!(session_id_epoch("ps-0123456789ABCDEF-x"), None);
    assert_eq!(session_id_epoch("ps-0123456789abcdef-"), None);
    assert_eq!(
        session_id_epoch("ps-0123456789abcdef-01JCE7Y8Z6QK4M2N8V3T5B9X1B"),
        Some("0123456789abcdef")
    );
}

#[test]
fn session_types_serialize_with_the_contract_field_names() {
    let value = serde_json::to_value(SessionHandle {
        id: "ps-x".to_owned(),
        watermark: 7,
        status: SessionStatus::Exited { exit_code: 3 },
        started_at_ms: 100,
    })
    .expect("serializable");
    for key in ["id", "watermark", "status", "started_at_ms"] {
        assert!(value.get(key).is_some(), "missing {key}: {value}");
    }
    assert_eq!(WaitStop::Exited.as_str(), "exited");
    assert_eq!(WaitStop::Terminated.as_str(), "terminated");
    assert_eq!(WaitStop::Idle.as_str(), "idle");
    assert_eq!(WaitStop::WaitExpired.as_str(), "wait_expired");
    assert_eq!(TerminationReason::Timeout.as_str(), "timeout");
    assert_eq!(TerminationReason::Cancelled.as_str(), "cancelled");
    assert_eq!(TerminationReason::Killed.as_str(), "killed");
}

#[test]
fn multibyte_bytes_are_preserved_for_the_renderer() {
    let mut buffer = HeadTailBuffer::new(16);
    let text = "é".as_bytes();
    assert_eq!(text.len(), 2);
    assert_eq!(text, &[0xc3, 0xa9]);
    buffer.append(&text[..1]);
    buffer.append(&text[1..]);
    let window = buffer.read_from(0);
    assert_eq!(window.bytes, text);
}
