//! Per-call limits and cancellation behavior.

use crate::support;

use std::time::Instant;

use rsia_extension::{CallCtx, CancelToken, Limits};
use support::block_on;

#[test]
fn tighten_takes_the_intersection() {
    let turn = Limits::new(30_000, 64 * 1024);
    let tool = Limits::new(5_000, 8 * 1024);
    let effective = turn.tighten(tool);
    assert_eq!(effective.timeout_ms, 5_000);
    assert_eq!(effective.max_output_bytes, 8 * 1024);
}

#[test]
fn output_ceiling_has_an_exact_boundary() {
    let limits = Limits::new(1_000, 8);
    assert!(limits.allows_output(8));
    assert!(!limits.allows_output(9)); // AC-11 output case
}

#[test]
fn a_cancelled_call_returns_aborted_within_two_seconds() {
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    let token = Arc::new(CancelToken::new());
    let limits = Limits::new(30_000, 1024);
    let started = Instant::now();
    let worker_token = token.clone();
    let handle = std::thread::spawn(move || -> Result<(), &'static str> {
        let ctx = CallCtx::new(None, None, &limits, &worker_token);
        block_on(async move {
            loop {
                if ctx.cancel.is_cancelled() {
                    return Err("aborted");
                }
                std::thread::yield_now();
            }
        })
    });
    std::thread::sleep(Duration::from_millis(100));
    token.cancel();
    let result = handle.join().unwrap();
    assert_eq!(result, Err("aborted"));
    assert!(started.elapsed() < Duration::from_secs(2)); // AC-6
}

#[test]
fn cancelled_future_observes_a_cancel_that_arrives_after_creation() {
    let token = CancelToken::new();
    let future = token.cancelled(); // created while not cancelled
    let clone = token.clone();
    let handle = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        clone.cancel();
    });
    let started = Instant::now();
    block_on(future);
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    handle.join().unwrap();
}
