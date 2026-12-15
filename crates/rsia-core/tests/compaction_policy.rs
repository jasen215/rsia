#![allow(dead_code, unused_imports)]
use rsia_core::context::compaction::{CompactionPolicy, SummarizerKind, Trigger, latest_summary};
use rsia_protocol::{Event, EventId, SessionEvent, SessionId, Timestamp};

fn compaction(seq: u64, summary: &str) -> Event {
    Event {
        id: EventId::new(),
        session_id: SessionId::new(),
        seq,
        event: SessionEvent::Compaction {
            summary: summary.to_owned(),
            shadowed_event_ids: Vec::new(),
            first_kept_event_id: None,
            tokens_before: 0,
            tokens_after: 0,
        },
        causation_id: None,
        correlation_id: None,
        turn_context_id: None,
        created_at: Timestamp::from_millis(seq as i64),
    }
}

#[test]
fn defaults_match_the_spec() {
    let p = CompactionPolicy::default();
    assert_eq!(p.trigger_ratio, 0.80);
    assert_eq!(p.target_ratio, 0.55);
    assert_eq!(p.keep_recent_tokens, 8192);
    assert_eq!(p.min_keep_messages, 6);
    assert_eq!(p.min_savings_tokens, 2048);
    assert_eq!(p.max_rounds, 2);
    assert_eq!(p.summarizer, SummarizerKind::Model);
    assert_eq!(p.summary_max_bytes, 8192);
    assert_eq!(p.summary_max_tokens, 2048);
    assert_eq!(p.tool_result_excerpt_chars, 2000);
    assert_eq!(p.max_summary_attempts, 2);
}

#[test]
fn a_known_capacity_uses_the_effective_total_and_floors() {
    let p = CompactionPolicy {
        context_window: Some(8192),
        ..Default::default()
    };
    assert_eq!(p.trigger_threshold(1000, 9000).unwrap(), 800);
    assert_eq!(p.target_tokens(1000, 9000).unwrap(), 550);
    assert!(p.trigger_threshold(0, 9000).is_err());
}

#[test]
fn an_unknown_capacity_uses_the_config_total() {
    let p = CompactionPolicy {
        context_window: None,
        ..Default::default()
    };
    assert_eq!(p.trigger_threshold(1000, 2000).unwrap(), 1600);
}

#[test]
fn summary_input_budget_subtracts_the_summary_cap() {
    let p = CompactionPolicy::default();
    assert_eq!(p.summary_input_budget(8192), Some(6144));
    assert_eq!(p.summary_input_budget(1024), None);
}

#[test]
fn the_latest_compaction_summary_wins() {
    assert_eq!(latest_summary(&[]), None);
    let events = vec![compaction(1, "first"), compaction(2, "second")];
    assert_eq!(latest_summary(&events), Some("second"));
}

#[test]
fn triggers_render_their_wire_names() {
    assert_eq!(Trigger::Threshold.as_str(), "threshold");
    assert_eq!(Trigger::Manual.as_str(), "manual");
    assert_eq!(Trigger::Overflow.as_str(), "overflow");
}

#[test]
fn ratios_outside_the_unit_interval_are_invalid_config() {
    use rsia_core::context::compaction::CompactionError;

    for bad in [f32::NAN, f32::INFINITY, -0.1, 1.1] {
        let p = CompactionPolicy {
            trigger_ratio: bad,
            target_ratio: bad,
            ..Default::default()
        };
        assert_eq!(
            p.trigger_threshold(1000, 1000),
            Err(CompactionError::ConfigInvalid),
            "trigger_ratio {bad} must be rejected"
        );
        assert_eq!(
            p.target_tokens(1000, 1000),
            Err(CompactionError::ConfigInvalid),
            "target_ratio {bad} must be rejected"
        );
    }
}

#[test]
fn the_unit_interval_endpoints_are_valid() {
    let zero = CompactionPolicy {
        trigger_ratio: 0.0,
        target_ratio: 0.0,
        ..Default::default()
    };
    assert_eq!(zero.trigger_threshold(1000, 1000), Ok(0));
    assert_eq!(zero.target_tokens(1000, 1000), Ok(0));

    let one = CompactionPolicy {
        trigger_ratio: 1.0,
        target_ratio: 1.0,
        ..Default::default()
    };
    assert_eq!(one.trigger_threshold(1000, 1000), Ok(1000));
    assert_eq!(one.target_tokens(1000, 1000), Ok(1000));
}
