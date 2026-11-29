//! p59 AC-1/4/5/6/7/8/11/12: session totals and warnings across real turns.

pub mod support;

use std::sync::Arc;

use rsia_core::turn::SessionMeter;
use rsia_extension::FinishReason;
use rsia_protocol::{Budget, TurnEndReason};
use support::turn_fixture::{RecordingNotifier, StubProvider, TurnFixture, provider_usage};

fn session_budget(tokens_in: u64) -> Budget {
    Budget {
        tokens_in,
        ..Budget::default()
    }
}

fn advance(fixture: &mut TurnFixture) {
    fixture.advance(vec!["/work (rw, primary)".into()], "next");
}

#[tokio::test]
async fn three_turns_including_a_cancelled_one_fold_and_warn_once() {
    let recorder = Arc::new(RecordingNotifier::default());
    let mut fixture = TurnFixture::new(vec![], "hello")
        .with_notifier(recorder.clone())
        .with_session_budget(session_budget(100));
    let first = fixture.run_with_usage(provider_usage(40, 1)).await;
    assert!(first.is_ok());
    advance(&mut fixture);
    let second = fixture.run_with_usage(provider_usage(40, 1)).await;
    assert!(second.is_ok());
    advance(&mut fixture);
    let third = fixture
        .run_with_stub(
            StubProvider::new("partial", "partial", FinishReason::Cancelled)
                .with_usage(provider_usage(10, 1)),
        )
        .await
        .expect("the cancelled turn closes");
    assert_eq!(third.reason, TurnEndReason::Cancelled);

    let total = fixture.session_meter.usage(fixture.session_id);
    assert_eq!(
        total.budget.tokens_in, 90,
        "the cancelled turn's usage still counts"
    );
    assert_eq!(total.completed_turns, 3);

    let warnings = recorder.warnings();
    assert_eq!(warnings.len(), 1, "the second turn crosses 80%");
    assert_eq!(warnings[0].warning.dimension.as_str(), "tokens_in");
    assert_eq!(warnings[0].warning.used, 80);
    assert_eq!(warnings[0].warning.limit, 100);
    assert_eq!(warnings[0].warning.threshold_percent, 80);

    let kinds: Vec<_> = recorder
        .notices()
        .iter()
        .map(|notice| notice.kind())
        .collect();
    assert!(
        kinds.contains(&"session.warning"),
        "the warning is a live-only notice"
    );
    assert_eq!(
        fixture.turn_ends(),
        3,
        "every turn, including the cancelled one, is durable"
    );
}

#[tokio::test]
async fn a_session_over_limit_does_not_change_the_turn_outcome() {
    let mut fixture = TurnFixture::new(vec![], "hello").with_session_budget(session_budget(10));
    let outcome = fixture
        .run_with_usage(provider_usage(50, 1))
        .await
        .expect("the turn still completes");
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert!(outcome.error_code.is_none());
}

#[tokio::test]
async fn a_missing_session_budget_aggregates_without_warning() {
    let recorder = Arc::new(RecordingNotifier::default());
    let mut fixture = TurnFixture::new(vec![], "hello").with_notifier(recorder.clone());
    fixture
        .run_with_usage(provider_usage(500, 1))
        .await
        .expect("turn");
    assert!(recorder.warnings().is_empty());
    assert_eq!(
        fixture
            .session_meter
            .usage(fixture.session_id)
            .budget
            .tokens_in,
        500
    );
}

#[tokio::test]
async fn an_estimated_turn_is_counted_not_zeroed() {
    let mut fixture = TurnFixture::new(vec![], "hello");
    fixture
        .run_with_usage(provider_usage(0, 0))
        .await
        .expect("turn");
    let total = fixture.session_meter.usage(fixture.session_id);
    assert_eq!(total.estimated_turns, 1);
    assert!(
        total.budget.tokens_in > 0,
        "the estimate is not written as zero"
    );
}

#[tokio::test]
async fn idle_time_between_turns_is_not_billed_to_wall_time() {
    use support::turn_fixture::AdvancingClock;
    let clock = Arc::new(AdvancingClock::new(1_760_000_000_000, 250));
    let mut fixture = TurnFixture::new(vec![], "hello").with_clock(clock);
    let first = fixture
        .run_with_usage(provider_usage(1, 1))
        .await
        .expect("first turn");
    let first_wall = first.usage.budget.wall_time_ms;
    advance(&mut fixture);
    // Ten simulated seconds of idle before the second model call. Only the
    // wall time measured around the call may count, so these reads must not
    // appear in the Session total.
    for _ in 0..40 {
        let _ = fixture.clock.now();
    }
    let second = fixture
        .run_with_usage(provider_usage(1, 1))
        .await
        .expect("second turn");
    let second_wall = second.usage.budget.wall_time_ms;
    let session_wall = fixture
        .session_meter
        .usage(fixture.session_id)
        .budget
        .wall_time_ms;
    assert_eq!(
        session_wall,
        first_wall + second_wall,
        "the Session total is exactly the two measured calls"
    );
    assert!(first_wall > 0 && second_wall > 0);
    assert!(
        session_wall < 40 * 250,
        "the idle reads before the call are not billed"
    );
}
