#![allow(dead_code, unused_imports)]
use rsia_protocol::{
    AbortCauseView, AgentId, CUSTOM_KIND_WHITELIST, ErrorCode, Event, EventId, EventKind,
    PROVIDER_RETRY_KIND, ParsedEvent, PresetId, SandboxMode, SessionEvent, SessionHeader,
    SessionId, Timestamp, TurnContextId, WorkspaceId,
};

const CASES: &[(&str, &str)] = &[
    ("header", include_str!("../contract/events/header.json")),
    ("message", include_str!("../contract/events/message.json")),
    (
        "turn.start",
        include_str!("../contract/events/turn.start.json"),
    ),
    (
        "context.built",
        include_str!("../contract/events/context.built.json"),
    ),
    ("turn.end", include_str!("../contract/events/turn.end.json")),
    (
        "compaction",
        include_str!("../contract/events/compaction.json"),
    ),
    ("branch", include_str!("../contract/events/branch.json")),
    ("reset", include_str!("../contract/events/reset.json")),
    (
        "permission",
        include_str!("../contract/events/permission.json"),
    ),
    ("memory", include_str!("../contract/events/memory.json")),
    ("approval", include_str!("../contract/events/approval.json")),
    ("rewind", include_str!("../contract/events/rewind.json")),
    ("plan", include_str!("../contract/events/plan.json")),
    ("hook", include_str!("../contract/events/hook.json")),
    (
        "file.changed",
        include_str!("../contract/events/file.changed.json"),
    ),
    (
        "agent.message",
        include_str!("../contract/events/agent.message.json"),
    ),
    ("custom", include_str!("../contract/events/custom.json")),
];

#[test]
fn every_variant_golden_is_byte_stable_and_round_trips() {
    assert_eq!(CASES.len(), 17);
    for (kind, golden) in CASES {
        assert!(golden.ends_with('\n'), "{kind}");
        let line = golden.trim_end_matches('\n');
        match Event::parse(line).unwrap() {
            ParsedEvent::Known(event) => {
                assert_eq!(event.kind().as_str(), *kind);
                assert_eq!(
                    format!("{}\n", serde_json::to_string(&event).unwrap()),
                    *golden
                );
            }
            ParsedEvent::Unknown(unknown) => panic!("{kind} parsed as unknown {}", unknown.kind),
        }
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        let object = value["event"].as_object().unwrap();
        assert_eq!(object.len(), 1, "{kind}");
        assert!(object.contains_key(*kind), "{kind} tag");
    }
    let expected: Vec<&str> = EventKind::ALL.iter().map(|kind| kind.as_str()).collect();
    let actual: Vec<&str> = CASES.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(expected, actual);
}

#[test]
fn a_cancelled_turn_end_projects_the_estop_cause_byte_stably() {
    const GOLDEN: &str = include_str!("../contract/events/turn.end-cancelled-estop.json");
    let line = GOLDEN.trim_end_matches('\n');
    let ParsedEvent::Known(event) = Event::parse(line).unwrap() else {
        panic!("the estop golden must parse");
    };
    assert_eq!(
        format!("{}\n", serde_json::to_string(&event).unwrap()),
        GOLDEN
    );
    assert!(matches!(
        &event.event,
        SessionEvent::TurnEnd {
            abort_cause: Some(AbortCauseView::Estop),
            ..
        }
    ));
}

#[test]
fn an_injected_unknown_variant_is_skipped_and_the_rest_still_parse() {
    let injected = r#"{"id":"01JCE7Y8Z6QK4M2N8V3T5B9X1C","session_id":"01JCE7Y8Z6QK4M2N8V3T5B9X1B","seq":2,"event":{"future.variant":{"x":1}},"created_at":1793232000000}"#;
    match Event::parse(injected).unwrap() {
        ParsedEvent::Unknown(unknown) => {
            assert_eq!(unknown.kind, "future.variant");
            assert_eq!(unknown.raw["seq"], serde_json::json!(2));
        }
        ParsedEvent::Known(event) => panic!("expected unknown, got {:?}", event.kind()),
    }
    let mut parsed = 0;
    for (kind, golden) in CASES {
        if let ParsedEvent::Known(_) = Event::parse(golden.trim_end_matches('\n')).unwrap() {
            parsed += 1;
        } else {
            panic!("{kind} did not parse");
        }
    }
    assert_eq!(parsed, 17);
}

#[test]
fn seq_gap_is_rejected_before_append() {
    let mut last_seq = 0;
    for seq in [1, 2, 3] {
        assert_eq!(rsia_protocol::check_seq_continuity(last_seq, seq), Ok(()));
        last_seq = seq;
    }
    let error = rsia_protocol::check_seq_continuity(1, 3).unwrap_err();
    assert_eq!(error.code, ErrorCode::EventLogGap);
}

#[test]
fn an_oversized_custom_payload_is_refused() {
    let payload =
        serde_json::json!({ "text": "x".repeat(rsia_protocol::MAX_CUSTOM_PAYLOAD_BYTES) });
    let error = Event::new(
        EventId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").unwrap(),
        SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
        1,
        SessionEvent::Custom {
            kind: "plugin.note".into(),
            payload,
            display: false,
        },
        None,
        None,
        Timestamp::from_millis(1_793_232_000_000),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(error.details.unwrap()["field"], "payload");
}

#[test]
fn the_added_custom_kinds_round_trip_and_are_whitelisted() {
    let cases = [
        (
            "session.archived",
            include_str!("../contract/events/custom.session.archived.json"),
        ),
        (
            "attachment.opened",
            include_str!("../contract/events/custom.attachment.opened.json"),
        ),
        (
            "attachment.closed",
            include_str!("../contract/events/custom.attachment.closed.json"),
        ),
        (
            "session.model",
            include_str!("../contract/events/custom.session.model.set.json"),
        ),
        (
            "session.model",
            include_str!("../contract/events/custom.session.model.reset.json"),
        ),
        (
            "session.effort",
            include_str!("../contract/events/custom.session.effort.set.json"),
        ),
        (
            "session.effort",
            include_str!("../contract/events/custom.session.effort.reset.json"),
        ),
        (
            "provider.retry",
            include_str!("../contract/events/custom.provider.retry.json"),
        ),
    ];
    // Seven pre-route kinds plus `route.attempt`, `route.decision`,
    // `session.model` (p60.19), `session.effort` (p60.20), `goal.updated`
    // (p144), and `provider.retry` (p220).
    assert_eq!(CUSTOM_KIND_WHITELIST.len(), 13);
    assert!(CUSTOM_KIND_WHITELIST.contains(&"approval_rule"));
    assert!(CUSTOM_KIND_WHITELIST.contains(&PROVIDER_RETRY_KIND));
    for (kind, golden) in cases {
        let line = golden.trim_end_matches('\n');
        let ParsedEvent::Known(event) = Event::parse(line).unwrap() else {
            panic!("{kind} parsed as unknown");
        };
        assert_eq!(
            format!("{}\n", serde_json::to_string(&event).unwrap()),
            golden
        );
        assert!(CUSTOM_KIND_WHITELIST.contains(&kind));
    }
}

fn event(seq: u64, event: SessionEvent, session: SessionId) -> Event {
    Event::new(
        EventId::new(),
        session,
        seq,
        event,
        None,
        None,
        Timestamp::from_millis(1),
    )
    .unwrap()
}

#[test]
fn turn_context_id_round_trips_and_is_omitted_when_absent() {
    let session = SessionId::new();
    let base = event(1, SessionEvent::Reset { reason: "x".into() }, session);
    assert!(
        !serde_json::to_string(&base)
            .unwrap()
            .contains("turn_context_id")
    );

    let id = TurnContextId::new();
    let tagged = base.with_turn_context(id);
    assert_eq!(tagged.turn_context_id, Some(id));
    let json = serde_json::to_string(&tagged).unwrap();
    assert!(json.contains("\"turn_context_id\":\""));
    let back: Event = serde_json::from_str(&json).unwrap();
    assert_eq!(back.turn_context_id, Some(id));
}

#[test]
fn sandbox_mode_wire_names_are_frozen() {
    assert_eq!(SandboxMode::ReadOnly.as_str(), "read_only");
    assert_eq!(SandboxMode::WorkspaceWrite.as_str(), "workspace_write");
    assert_eq!(SandboxMode::DangerFullAccess.as_str(), "danger_full_access");
    assert_eq!(
        serde_json::to_string(&SandboxMode::WorkspaceWrite).unwrap(),
        "\"workspace_write\""
    );
}

fn bound_header() -> SessionHeader {
    SessionHeader {
        id: SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
        format_version: 1,
        created_at: Timestamp::from_millis(1_793_232_000_000),
        cwd: None,
        parent_session_id: None,
        delegation_depth: 0,
        origin: "cli".into(),
        agent_id: Some(AgentId::parse("agent-d").unwrap()),
        workspace_id: Some(WorkspaceId::parse("workspace-e").unwrap()),
        workspace_generation: Some(3),
        preset_id: Some(PresetId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1F").unwrap()),
        preset_generation: Some(1),
        security_profile: None,
    }
}

#[test]
fn a_bound_header_round_trips_through_json() {
    let header = bound_header();
    let text = serde_json::to_string(&header).expect("serialize");
    let back: SessionHeader = serde_json::from_str(&text).expect("deserialize");
    assert_eq!(back, header);
    assert!(back.validate_binding().is_ok());
}

#[test]
fn a_legacy_header_parses_with_no_binding_and_validates() {
    let event: Event =
        serde_json::from_str(include_str!("../contract/events/header.json")).expect("legacy event");
    let SessionEvent::Header(header) = event.event else {
        panic!("not a header");
    };
    assert!(header.validate_binding().is_ok());
    assert!(header.agent_id.is_none());
    assert!(header.preset_generation.is_none());
}

#[test]
fn a_mixed_binding_names_the_first_missing_field() {
    type Clear = fn(&mut SessionHeader);
    let clears: [(&str, Clear); 5] = [
        ("agent_id", |header| header.agent_id = None),
        ("workspace_id", |header| header.workspace_id = None),
        ("workspace_generation", |header| {
            header.workspace_generation = None
        }),
        ("preset_id", |header| header.preset_id = None),
        ("preset_generation", |header| {
            header.preset_generation = None
        }),
    ];
    for (field, clear) in clears {
        let mut header = bound_header();
        clear(&mut header);
        let error = header.validate_binding().expect_err("mixed is rejected");
        assert_eq!(error.code, ErrorCode::Validation_, "{field}");
        assert_eq!(
            error.details.expect("details")["field"],
            serde_json::json!(field)
        );
    }
}

#[test]
fn the_bound_header_golden_is_byte_stable_and_round_trips() {
    let golden = include_str!("../contract/events/header.bound.json");
    let line = golden.trim_end_matches('\n');
    let ParsedEvent::Known(event) = Event::parse(line).unwrap() else {
        panic!("unknown");
    };
    assert_eq!(event.kind(), EventKind::Header);
    assert_eq!(
        format!("{}\n", serde_json::to_string(&event).unwrap()),
        golden
    );
}

mod turn_order {
    use rsia_protocol::{
        ContentBlock, DomainError, ErrorCode, Event, EventId, MessageId, MessageRole,
        MessageSource, ParsedEvent, SessionEvent, SessionId, SessionMessage, Timestamp,
        TurnEndReason, TurnId, validate_turn_context_order,
    };

    const MISSING: &str = include_str!("../contract/events/invalid/missing_context_built.jsonl");
    const MISPLACED: &str =
        include_str!("../contract/events/invalid/misplaced_context_built.jsonl");
    const GAP: &str = include_str!("../contract/events/invalid/model_call_index_gap.jsonl");
    const DUPLICATE: &str =
        include_str!("../contract/events/invalid/model_call_index_duplicate.jsonl");
    const INPUT_MISSING: &str =
        include_str!("../contract/events/invalid/input_message_missing.jsonl");
    const NO_ASSISTANT: &str =
        include_str!("../contract/events/invalid/completed_without_assistant.jsonl");
    const MULTI_CALL: &str = include_str!("../contract/events/valid/multi_context_built.jsonl");
    const FAILED_EMPTY: &str =
        include_str!("../contract/events/valid/failed_without_context_built.jsonl");
    const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
    const EVENT: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1C";

    fn parse_all(source: &str) -> Vec<Event> {
        source
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| match Event::parse(line).unwrap() {
                ParsedEvent::Known(event) => *event,
                ParsedEvent::Unknown(unknown) => panic!("unknown {}", unknown.kind),
            })
            .collect()
    }

    fn event(seq: u64, event: SessionEvent) -> Event {
        Event::new(
            EventId::parse(EVENT).unwrap(),
            SessionId::parse(SESSION).unwrap(),
            seq,
            event,
            None,
            None,
            Timestamp::from_millis(1_793_232_000_000),
        )
        .unwrap()
    }

    fn message(seq: u64, id: MessageId, role: MessageRole) -> Event {
        event(
            seq,
            SessionEvent::Message(
                SessionMessage::new(
                    id,
                    role,
                    vec![ContentBlock::Text { text: "x".into() }],
                    MessageSource {
                        producer: "agent".into(),
                        form: None,
                    },
                    None,
                    false,
                    Timestamp::from_millis(1_793_232_000_000),
                )
                .unwrap(),
            ),
        )
    }

    fn turn_start(seq: u64, turn: TurnId, input: MessageId) -> Event {
        event(
            seq,
            SessionEvent::TurnStart {
                turn_id: turn,
                input_message_id: input,
            },
        )
    }

    fn context_built(seq: u64, turn: TurnId, model_call_index: u32) -> Event {
        event(
            seq,
            SessionEvent::ContextBuilt {
                turn_id: turn,
                model_call_index,
                context_hash: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
                    .into(),
                system_prompt_hash:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                snapshot_hash: None,
                tokens_estimated: 10,
                segments: vec![],
                truncated: vec![],
                tool_table_tokens: None,
                truncated_total: None,
                deduped: vec![],
                skill_skipped: vec![],
                model_context_window: None,
                model_input_limit: None,
                model_output_reservation: None,
                model_window_source: None,
                model_input_source: None,
                model_limit_source: None,
                estimate_ratio: None,
                estimate_factor: None,
                fallback: None,
                observed_above_window: None,
                catalog_status: None,
                model_capability_vision_source: None,
                history_first_seq: None,
                history_last_seq: None,
                history_entry_count: None,
                history_wire_message_count: None,
                history_prefix_hash: None,
                prefix_state: None,
            },
        )
    }

    fn turn_end(
        seq: u64,
        turn: TurnId,
        reason: TurnEndReason,
        error_code: Option<ErrorCode>,
    ) -> Event {
        event(
            seq,
            SessionEvent::TurnEnd {
                turn_id: turn,
                reason,
                output_message_id: None,
                finish_reason: None,
                usage: None,
                error_code,
                abort_cause: None,
            },
        )
    }

    fn failed() -> Option<ErrorCode> {
        Some(ErrorCode::InternalError)
    }

    fn field(error: &DomainError) -> String {
        error.details.clone().expect("details")["field"]
            .as_str()
            .expect("field")
            .to_owned()
    }

    #[test]
    fn missing_context_built_is_rejected() {
        let error = validate_turn_context_order(&parse_all(MISSING)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(field(&error), "context_built");
    }

    #[test]
    fn context_built_must_precede_the_first_message() {
        let error = validate_turn_context_order(&parse_all(MISPLACED)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(field(&error), "context_built");
    }

    #[test]
    fn context_built_must_belong_to_the_open_turn() {
        let open = TurnId::new();
        let other = TurnId::new();
        let input = MessageId::new();
        let events = vec![
            message(1, input, MessageRole::User),
            turn_start(2, open, input),
            context_built(3, other, 0),
        ];
        let error = validate_turn_context_order(&events).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(field(&error), "context_built");
    }

    #[test]
    fn a_turn_may_have_two_contiguous_model_calls() {
        let turn = TurnId::new();
        let input = MessageId::new();
        let events = vec![
            message(1, input, MessageRole::User),
            turn_start(2, turn, input),
            context_built(3, turn, 0),
            message(4, MessageId::new(), MessageRole::Assistant),
            context_built(5, turn, 1),
            message(6, MessageId::new(), MessageRole::Assistant),
            turn_end(7, turn, TurnEndReason::Completed, None),
        ];
        assert_eq!(validate_turn_context_order(&events), Ok(()));
    }

    #[test]
    fn the_multi_call_fixture_passes() {
        assert_eq!(validate_turn_context_order(&parse_all(MULTI_CALL)), Ok(()));
    }

    #[test]
    fn a_failed_turn_without_messages_or_context_built_passes() {
        let turn = TurnId::new();
        let input = MessageId::new();
        let events = vec![
            message(1, input, MessageRole::User),
            turn_start(2, turn, input),
            turn_end(3, turn, TurnEndReason::Failed, failed()),
        ];
        assert_eq!(validate_turn_context_order(&events), Ok(()));
    }

    #[test]
    fn the_failed_empty_fixture_passes() {
        assert_eq!(
            validate_turn_context_order(&parse_all(FAILED_EMPTY)),
            Ok(())
        );
    }

    #[test]
    fn a_cancelled_turn_without_messages_passes() {
        let turn = TurnId::new();
        let input = MessageId::new();
        let events = vec![
            message(1, input, MessageRole::User),
            turn_start(2, turn, input),
            turn_end(3, turn, TurnEndReason::Cancelled, None),
        ];
        assert_eq!(validate_turn_context_order(&events), Ok(()));
    }

    #[test]
    fn the_first_model_call_index_must_be_zero() {
        let turn = TurnId::new();
        let input = MessageId::new();
        let events = vec![
            message(1, input, MessageRole::User),
            turn_start(2, turn, input),
            context_built(3, turn, 1),
            turn_end(4, turn, TurnEndReason::Failed, failed()),
        ];
        let error = validate_turn_context_order(&events).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(field(&error), "model_call_index");
        assert_eq!(
            field(&validate_turn_context_order(&parse_all(GAP)).unwrap_err()),
            "model_call_index"
        );
    }

    #[test]
    fn a_duplicate_model_call_index_is_rejected() {
        let turn = TurnId::new();
        let input = MessageId::new();
        let events = vec![
            message(1, input, MessageRole::User),
            turn_start(2, turn, input),
            context_built(3, turn, 0),
            context_built(4, turn, 0),
        ];
        let error = validate_turn_context_order(&events).unwrap_err();
        assert_eq!(field(&error), "model_call_index");
        assert_eq!(
            field(&validate_turn_context_order(&parse_all(DUPLICATE)).unwrap_err()),
            "model_call_index"
        );
    }

    #[test]
    fn a_skipped_model_call_index_is_rejected() {
        let turn = TurnId::new();
        let input = MessageId::new();
        let events = vec![
            message(1, input, MessageRole::User),
            turn_start(2, turn, input),
            context_built(3, turn, 0),
            context_built(4, turn, 2),
        ];
        let error = validate_turn_context_order(&events).unwrap_err();
        assert_eq!(field(&error), "model_call_index");
    }

    #[test]
    fn a_completed_turn_needs_an_assistant_message() {
        let turn = TurnId::new();
        let input = MessageId::new();
        let events = vec![
            message(1, input, MessageRole::User),
            turn_start(2, turn, input),
            context_built(3, turn, 0),
            message(4, MessageId::new(), MessageRole::User),
            turn_end(5, turn, TurnEndReason::Completed, None),
        ];
        let error = validate_turn_context_order(&events).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(field(&error), "output_message_id");
        assert_eq!(
            field(&validate_turn_context_order(&parse_all(NO_ASSISTANT)).unwrap_err()),
            "output_message_id"
        );
    }

    #[test]
    fn input_message_must_exist_before_the_turn() {
        let turn = TurnId::new();
        let events = vec![
            turn_start(1, turn, MessageId::new()),
            turn_end(2, turn, TurnEndReason::Failed, failed()),
        ];
        let error = validate_turn_context_order(&events).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(field(&error), "input_message_id");
        assert_eq!(
            field(&validate_turn_context_order(&parse_all(INPUT_MISSING)).unwrap_err()),
            "input_message_id"
        );
    }

    #[test]
    fn input_message_must_be_a_user_message() {
        let turn = TurnId::new();
        let assistant = MessageId::new();
        let events = vec![
            message(1, assistant, MessageRole::Assistant),
            turn_start(2, turn, assistant),
            turn_end(3, turn, TurnEndReason::Failed, failed()),
        ];
        let error = validate_turn_context_order(&events).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(field(&error), "input_message_id");
    }
}

mod turn_end_attribution {
    use rsia_protocol::{
        Budget, DomainError, ErrorCode, Event, EventId, FinishReasonView, MessageId, ParsedEvent,
        SessionEvent, SessionId, Timestamp, TurnEndReason, TurnId, TurnUsage,
    };

    fn usage() -> TurnUsage {
        TurnUsage {
            budget: Budget {
                tokens_in: 120,
                tokens_out: 34,
                wall_time_ms: 900,
                tool_calls: 0,
                network_bytes: 4096,
                sandbox_fuel: 0,
                sandbox_memory_bytes: 0,
                cost_micros: 17,
            },
            cache_read_tokens: Some(12),
            cache_write_tokens: Some(8),
            reasoning_tokens: None,
            attempts: 0,
            estimated: false,
        }
    }

    fn turn_end(reason: TurnEndReason, error_code: Option<ErrorCode>) -> SessionEvent {
        SessionEvent::TurnEnd {
            turn_id: TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E").unwrap(),
            reason,
            output_message_id: Some(MessageId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1D").unwrap()),
            finish_reason: Some(FinishReasonView::Stop),
            usage: Some(usage()),
            error_code,
            abort_cause: None,
        }
    }

    fn event(event: SessionEvent) -> Result<Event, DomainError> {
        Event::new(
            EventId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").unwrap(),
            SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
            1,
            event,
            None,
            None,
            Timestamp::from_millis(1_793_232_000_000),
        )
    }

    #[test]
    fn the_usage_golden_round_trips_byte_for_byte() {
        let golden = include_str!("../contract/events/turn.end.usage.json");
        let line = golden.trim_end_matches('\n');
        let ParsedEvent::Known(event) = Event::parse(line).unwrap() else {
            panic!("unknown");
        };
        assert_eq!(event.event, turn_end(TurnEndReason::Completed, None));
        assert_eq!(
            format!("{}\n", serde_json::to_string(&event).unwrap()),
            golden
        );
    }

    #[test]
    fn usage_details_are_additive_on_the_wire() {
        let mut expected = usage();
        let old = serde_json::to_value(&expected).unwrap();
        assert!(old.get("reasoning_tokens").is_none());
        assert!(old.get("attempts").is_none());
        assert_eq!(serde_json::from_value::<TurnUsage>(old).unwrap(), expected);

        expected.reasoning_tokens = Some(0);
        expected.attempts = 2;
        let new = serde_json::to_value(&expected).unwrap();
        assert_eq!(new["reasoning_tokens"], 0);
        assert_eq!(new["attempts"], 2);
        assert_eq!(serde_json::from_value::<TurnUsage>(new).unwrap(), expected);
    }

    #[test]
    fn an_estimated_usage_round_trips_through_the_event() {
        // p38.0 AC-13: the flag and the advanced counters are carried by the
        // type. The Meter that decides `estimated` is p59's runtime.
        let mut estimated = usage();
        estimated.estimated = true;
        estimated.budget.tokens_out = 41;
        estimated.cache_read_tokens = None;
        let event = event(SessionEvent::TurnEnd {
            turn_id: TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E").unwrap(),
            reason: TurnEndReason::Completed,
            output_message_id: Some(MessageId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1D").unwrap()),
            finish_reason: Some(FinishReasonView::Length),
            usage: Some(estimated.clone()),
            error_code: None,
            abort_cause: None,
        })
        .unwrap();
        let json = serde_json::to_string(&event).unwrap();
        let back: Event = serde_json::from_str(&json).unwrap();
        let SessionEvent::TurnEnd {
            usage: Some(back), ..
        } = back.event
        else {
            panic!("not a turn.end");
        };
        assert!(back.estimated);
        assert_eq!(back.budget.tokens_out, 41);
        assert_eq!(back, estimated);
    }

    #[test]
    fn a_legacy_turn_end_omits_every_new_field() {
        let event = SessionEvent::TurnEnd {
            turn_id: TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E").unwrap(),
            reason: TurnEndReason::Cancelled,
            output_message_id: None,
            finish_reason: None,
            usage: None,
            error_code: None,
            abort_cause: None,
        };
        let json = serde_json::to_string(&event).unwrap();
        for absent in ["finish_reason", "usage", "error_code"] {
            assert!(!json.contains(absent), "{absent} was written: {json}");
        }
    }

    #[test]
    fn a_completed_turn_must_not_carry_an_error_code() {
        let error = event(turn_end(
            TurnEndReason::Completed,
            Some(ErrorCode::ProviderError),
        ))
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(
            error.details.expect("details")["field"],
            serde_json::json!("error_code")
        );
    }

    #[test]
    fn a_failed_turn_must_carry_an_error_code() {
        let error = event(turn_end(TurnEndReason::Failed, None)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(
            error.details.expect("details")["field"],
            serde_json::json!("error_code")
        );
    }
}

mod context_built_model_call_index {
    use rsia_protocol::{Event, EventId, SessionEvent, SessionId, Timestamp, TurnId};

    fn built(model_call_index: u32) -> Event {
        Event::new(
            EventId::new(),
            SessionId::new(),
            1,
            SessionEvent::ContextBuilt {
                turn_id: TurnId::new(),
                model_call_index,
                context_hash: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
                    .into(),
                system_prompt_hash:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                snapshot_hash: None,
                tokens_estimated: 1,
                segments: vec![],
                truncated: vec![],
                tool_table_tokens: None,
                truncated_total: None,
                deduped: vec![],
                skill_skipped: vec![],
                model_context_window: None,
                model_input_limit: None,
                model_output_reservation: None,
                model_window_source: None,
                model_input_source: None,
                model_limit_source: None,
                estimate_ratio: None,
                estimate_factor: None,
                fallback: None,
                observed_above_window: None,
                catalog_status: None,
                model_capability_vision_source: None,
                history_first_seq: None,
                history_last_seq: None,
                history_entry_count: None,
                history_wire_message_count: None,
                history_prefix_hash: None,
                prefix_state: None,
            },
            None,
            None,
            Timestamp::from_millis(1),
        )
        .unwrap()
    }

    #[test]
    fn index_zero_is_omitted_and_a_later_index_is_written() {
        let zero = serde_json::to_string(&built(0)).unwrap();
        assert!(!zero.contains("model_call_index"), "{zero}");
        let indexed = built(1);
        let one = serde_json::to_string(&indexed).unwrap();
        assert!(one.contains(r#""model_call_index":1"#), "{one}");
        let back: Event = serde_json::from_str(&one).unwrap();
        assert_eq!(back, indexed);
    }
}

#[test]
fn task_events_are_whitelisted_and_validate() {
    use rsia_protocol::{SessionEvent, TASK_DELEGATED_KIND, TASK_RESULT_KIND};
    for kind in [TASK_DELEGATED_KIND, TASK_RESULT_KIND] {
        assert!(rsia_protocol::CUSTOM_KIND_WHITELIST.contains(&kind));
        let event = SessionEvent::Custom {
            kind: kind.into(),
            payload: serde_json::json!({ "task_id": "01JCE7Y8Z6QK4M2N8V3T5B9X20" }),
            display: false,
        };
        assert!(event.validate().is_ok(), "{kind}");
    }
}
