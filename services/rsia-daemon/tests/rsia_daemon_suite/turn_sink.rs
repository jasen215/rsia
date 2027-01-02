#![allow(dead_code, unused_imports)]
//! The async delta sink coalesces provider pushes into frames and wakes the
//! turn loop (spec 38 rule 4).
//!
//! Every test drives the sink through the `DeltaSink` trait, which is the only
//! surface the provider sees, and then reads frames through the same accessors
//! the loop uses.

use std::sync::Arc;
use std::time::Duration;

use rsia_core::turn::{DELTA_FLUSH_BYTES, DELTA_PENDING_MAX_BYTES, MAX_STREAM_OUTPUT_BYTES};
use rsia_daemon::turn::TurnSink;
use rsia_extension::{CancelToken, DeltaSink, SinkClosed, ToolCallDelta};

fn sink() -> TurnSink {
    TurnSink::new(CancelToken::new())
}

fn tool_fragment(arguments: &str) -> ToolCallDelta {
    ToolCallDelta {
        index: 0,
        id: Some("call-1".into()),
        name: Some("read_file".into()),
        arguments_delta: arguments.into(),
    }
}

#[tokio::test]
async fn twenty_small_pushes_inside_the_window_become_one_frame() {
    let sink = sink();
    for _ in 0..20 {
        sink.text("a").expect("sink is open");
    }

    let frame = sink.take_frame().expect("one frame is pending");
    assert_eq!(frame.text, "a".repeat(20));
    assert_eq!(frame.text.len(), 20);
    assert_eq!(frame.offset, 0);
    assert_eq!(frame.revision, 0);

    assert!(sink.take_frame().is_none(), "the buffer is drained");
}

#[tokio::test]
async fn a_push_wakes_the_waiting_loop() {
    let sink = Arc::new(sink());
    let waiting = {
        let sink = Arc::clone(&sink);
        tokio::spawn(async move { sink.changed().await })
    };
    // Let the spawned task reach its await. The notify permit is stored even
    // when the push wins the race, so either order completes the task.
    tokio::task::yield_now().await;

    sink.text("hello").expect("sink is open");

    tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .expect("the push woke the loop")
        .expect("the waiting task did not panic");
}

#[tokio::test]
async fn offsets_and_revisions_stay_monotonic_across_frames() {
    let sink = sink();
    let chunks = ["abc", "de", "f"];
    let mut expected_offset = 0;
    for (revision, chunk) in chunks.into_iter().enumerate() {
        sink.text(chunk).expect("sink is open");
        let frame = sink.take_frame().expect("one frame is pending");
        assert_eq!(frame.revision, u32::try_from(revision).expect("fits"));
        assert_eq!(frame.offset, expected_offset);
        assert_eq!(frame.text, chunk);
        expected_offset += chunk.len() as u64;
    }
    assert!(sink.take_frame().is_none(), "the buffer is drained");
}

#[tokio::test]
async fn cancelling_closes_the_sink_for_the_provider() {
    let sink = sink();
    assert!(!sink.is_cancelled());
    assert_eq!(sink.text("before"), Ok(()));

    sink.close_cancelled();

    assert!(sink.is_cancelled());
    assert_eq!(sink.text("after"), Err(SinkClosed::Cancelled));
    assert_eq!(sink.reasoning("after"), Err(SinkClosed::Cancelled));
    // The text accepted before the close is still readable by the loop.
    assert_eq!(sink.visible_text(), "before");
}

#[tokio::test]
async fn a_tool_fragment_is_accepted_and_ignored() {
    let sink = sink();
    assert_eq!(sink.tool_call(&tool_fragment("{\"path\":")), Ok(()));
    assert_eq!(sink.tool_call(&tool_fragment("\"a\"}")), Ok(()));

    assert_eq!(sink.visible_text(), "");
    assert!(sink.take_frame().is_none(), "no frame is produced");
}

#[tokio::test]
async fn multi_byte_chunks_dropped_by_backpressure_stay_valid_utf8() {
    let sink = sink();
    // 1024 two-byte characters per push, so the pending buffer crosses the
    // ceiling after 512 pushes.
    let chunk = "é".repeat(1024);
    let chunk_bytes = chunk.len();
    let pushes = DELTA_PENDING_MAX_BYTES / chunk_bytes + 100;
    for _ in 0..pushes {
        sink.text(&chunk).expect("sink is open");
    }
    let pushed = (pushes * chunk_bytes) as u64;

    let frame = sink.take_frame().expect("one frame is pending");
    assert!(frame.offset > 0, "backpressure dropped the oldest bytes");
    assert!(
        frame.text.len() <= DELTA_PENDING_MAX_BYTES,
        "the frame stays under the pending ceiling"
    );
    assert_eq!(
        frame.offset + frame.text.len() as u64,
        pushed,
        "the offset jump accounts for every dropped byte"
    );
    assert!(frame.text.chars().all(|c| c == 'é'), "no broken codepoint");

    // The full accumulated text keeps every pushed byte for termination checks.
    let visible = sink.visible_text();
    assert_eq!(visible.len() as u64, pushed);
    assert!(visible.chars().all(|c| c == 'é'), "no broken codepoint");
}

#[tokio::test]
async fn a_cancelled_token_closes_the_sink_before_the_loop_notices() {
    let cancel = CancelToken::new();
    let sink = TurnSink::new(cancel.clone());
    assert_eq!(sink.text("before"), Ok(()));

    cancel.cancel();

    // The loop has not called close_cancelled yet; the sink must still stop
    // the provider (spec 38 rule 19).
    assert!(sink.is_cancelled());
    assert_eq!(sink.text("after"), Err(SinkClosed::Cancelled));

    let already = TurnSink::new(cancel);
    assert!(already.is_cancelled(), "a cancelled token starts closed");
    assert_eq!(already.reasoning("after"), Err(SinkClosed::Cancelled));
}

#[test]
fn the_sink_is_shareable_across_the_provider_and_loop() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<TurnSink>();
}

#[tokio::test]
async fn pending_bytes_tracks_the_unframed_text() {
    let sink = sink();
    for _ in 0..20 {
        sink.text("a").expect("sink is open");
    }
    assert_eq!(sink.pending_bytes(), 20);

    sink.take_frame().expect("one frame is pending");
    assert_eq!(sink.pending_bytes(), 0, "a frame drains the pending text");

    let threshold = "b".repeat(DELTA_FLUSH_BYTES);
    sink.text(&threshold).expect("sink is open");
    assert!(
        sink.pending_bytes() >= DELTA_FLUSH_BYTES,
        "one threshold-sized push reports at least the flush threshold"
    );
}

#[tokio::test]
async fn closing_wakes_a_parked_loop() {
    let sink = Arc::new(sink());
    let waiting = {
        let sink = Arc::clone(&sink);
        tokio::spawn(async move { sink.changed().await })
    };
    tokio::task::yield_now().await;

    sink.close_cancelled();

    tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .expect("the close woke the loop")
        .expect("the waiting task did not panic");
}

#[tokio::test]
async fn reasoning_is_buffered_but_never_framed() {
    let sink = sink();
    sink.reasoning("x").expect("sink is open");

    assert_eq!(sink.reasoning_text(), "x");
    assert_eq!(sink.visible_text(), "");
    assert_eq!(sink.pending_bytes(), 0, "reasoning is never framed");
    assert!(sink.take_frame().is_none(), "no reasoning delta is sent");
}

#[tokio::test]
async fn reasoning_and_truncation_are_recorded_for_the_loop() {
    let sink = sink();
    sink.reasoning("thinking").expect("sink is open");
    sink.text("answer").expect("sink is open");
    assert_eq!(sink.reasoning_text(), "thinking");
    assert!(!sink.truncated());

    // Fill the visible accumulator past its ceiling.
    let chunk = "x".repeat(64 * 1024);
    while !sink.truncated() {
        sink.text(&chunk).expect("sink is open");
    }
    assert!(sink.truncated());
    assert!(
        sink.visible_text().len() <= MAX_STREAM_OUTPUT_BYTES,
        "accumulation stops at the ceiling"
    );
    assert!(
        sink.visible_text().starts_with("answer"),
        "earlier text survives the ceiling"
    );
}
