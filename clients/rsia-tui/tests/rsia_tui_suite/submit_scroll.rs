#![allow(dead_code, unused_imports)]
//! A submit returns the viewport to the newest output (spec 237).

use crate::support;

use std::time::Duration;

use rsia_tui::{FrameGeometry, InputEvent, last_frame_geometry};
use support::fake_daemon::fake_slow_turn_with_page_text;
use support::harness::Harness;

/// Scrolls up by `scroll` rows (negative scrolls down), then submits `hi`.
///
/// Returns the frames the Enter alone drew and the geometry after the echo has
/// landed. The turn's receipt is parked 30s out on the pinned clock, so the
/// measurement below only yields — it never advances the clock — and the echo
/// cannot add a frame before it is taken.
async fn submit_after_scrolling_up(scroll: i32) -> (usize, FrameGeometry) {
    let (factory, daemon) =
        fake_slow_turn_with_page_text(Duration::from_secs(30), &support::tall_page_text());
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;

    if scroll != 0 {
        harness.push(InputEvent::Scroll(scroll));
        let target = harness.draws() + 1;
        harness.run_until_draws(target).await;
    }

    harness.type_text("hi").await;
    harness.run_until_quiet().await;
    let baseline = harness.draws();
    harness.enter().await;
    for _ in 0..2_000 {
        if !harness.daemon.turn_requests().is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        !harness.daemon.turn_requests().is_empty(),
        "the submit must reach the daemon"
    );
    let drawn = harness.draws() - baseline;

    // Let the receipt and the echo through, then read the settled viewport.
    tokio::time::advance(Duration::from_secs(31)).await;
    harness.run_until_quiet().await;
    assert!(
        harness.last_frame().contains("hi"),
        "the echo must be on screen: {}",
        harness.last_frame()
    );
    let geometry = last_frame_geometry().expect("geometry");
    harness.close_input();
    (drawn, geometry)
}

#[tokio::test(start_paused = true)]
async fn a_submit_after_scrolling_up_returns_to_the_newest_output() {
    let (_, geometry) = submit_after_scrolling_up(60).await;

    assert_eq!(
        geometry.first_visible_row + usize::from(geometry.area.height),
        geometry.rows.len(),
        "a submitted prompt must jump back to the newest output"
    );
}

#[tokio::test(start_paused = true)]
async fn a_submit_at_the_bottom_draws_no_extra_frame() {
    let (at_bottom, _) = submit_after_scrolling_up(0).await;
    let (scrolled, _) = submit_after_scrolling_up(60).await;

    assert_eq!(
        at_bottom, 0,
        "a submit already following the bottom must not draw"
    );
    assert_eq!(
        scrolled, 1,
        "a submit that resets the offset draws exactly its own frame"
    );
}

/// A harness whose transcript overflows the window and whose `!cmd` finishes.
fn tall_with_shell(width: u16, height: u16) -> Harness {
    let (factory, daemon) = support::fake_daemon::fake_with_page_text(&support::tall_page_text());
    let harness = Harness::with_daemon(factory, daemon.with_shell_finishes(), width, height);
    harness.prime_frame(width, height);
    harness
}

#[tokio::test(start_paused = true)]
async fn a_shell_submit_after_scrolling_up_returns_to_the_newest_output() {
    let mut harness = tall_with_shell(80, 24);
    harness.run_until_quiet().await;

    harness.push(InputEvent::Scroll(60));
    let target = harness.draws() + 1;
    harness.run_until_draws(target).await;

    harness.type_text("!echo hi").await;
    harness.enter().await;
    harness
        .wait_until("the shell card", |frames, _| {
            frames.last().is_some_and(|frame| frame.notes == 1)
        })
        .await;
    harness.run_until_quiet().await;

    let frame = harness.snapshot().last().expect("a frame").clone();
    let geometry = last_frame_geometry().expect("geometry");
    assert_eq!(
        geometry.first_visible_row + usize::from(geometry.area.height),
        geometry.rows.len(),
        "a shell submit must jump back to the newest output"
    );
    // The card anchors to the watermark the fixture started at, so it sits at
    // the top of this document, not in the window: spec 237 §5 and §8.2
    // guarantee only that the viewport starts at the bottom.
    assert_eq!(frame.notes, 1, "the finished run still becomes one card");
    harness.close_input();
}
