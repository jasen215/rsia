#![allow(dead_code, unused_imports)]
//! The live session facts `session.ui_page` carries (spec 60.0 §4.3).

use rsia_core::config::{
    Compat, DeploymentConfig, ModelDefault, ModelSpec, ProviderConfig, PublicationSnapshot,
    ReasoningConfig, ReasoningEffort, RetryPolicy, Timeouts,
};
use rsia_core::todo::{TodoItem, TodoStatus, todo_fingerprint};
use rsia_core::tools::policy::PendingApprovalView;
use rsia_core::turn::SessionUsage;
use rsia_daemon::ui_facts::{build_facts, model_view_from_snapshot};
use rsia_extension::ToolId;
use rsia_protocol::ui_page::{
    InteractionToneWire, TodoItemViewWire, TodoStatusWire, TodoViewWire, UiFactsWire,
};
use rsia_protocol::{
    ApprovalAction, ApprovalDisplayView, Budget, Event, EventId, SessionEvent, SessionId,
    Timestamp, TurnId,
};

const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";

fn session_id() -> SessionId {
    SessionId::parse(SESSION).expect("valid test session id")
}

fn turn() -> TurnId {
    TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").expect("valid test turn id")
}

fn event(seq: u64, event: SessionEvent) -> Event {
    Event::new(
        EventId::new(),
        session_id(),
        seq,
        event,
        None,
        None,
        Timestamp::from_millis(10 + i64::try_from(seq).expect("small seq")),
    )
    .expect("valid test event")
}

fn todo_event(seq: u64, version: u64, content: &str, status: &str) -> Event {
    event(
        seq,
        SessionEvent::Custom {
            kind: "todo.updated".into(),
            payload: serde_json::json!({
                "version": version,
                "todos": [{ "content": content, "status": status }],
            }),
            display: false,
        },
    )
}

fn rewind_event(seq: u64, to_event_id: EventId) -> Event {
    event(seq, SessionEvent::Rewind { to_event_id })
}

fn context_event(seq: u64, tokens_estimated: u64) -> Event {
    event(
        seq,
        SessionEvent::ContextBuilt {
            turn_id: turn(),
            model_call_index: 0,
            context_hash: "context".into(),
            system_prompt_hash: "system".into(),
            snapshot_hash: None,
            tokens_estimated,
            segments: Vec::new(),
            truncated: Vec::new(),
            tool_table_tokens: None,
            truncated_total: None,
            deduped: Vec::new(),
            skill_skipped: Vec::new(),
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

#[test]
fn todo_view_mirrors_the_p57_projection_including_the_empty_list() {
    let events = vec![todo_event(3, 1, "Write tests", "in_progress")];
    let facts = build_facts(&events, &SessionUsage::default(), None, None, None, &[]);
    let todo = facts.todo.expect("an existing session always has todos");
    assert_eq!(todo.version, 1);
    assert_eq!(
        todo.items,
        vec![TodoItemViewWire {
            content: "Write tests".into(),
            status: TodoStatusWire::InProgress,
        }]
    );
    assert_eq!(
        todo.fingerprint,
        todo_fingerprint(&[TodoItem {
            content: "Write tests".into(),
            status: TodoStatus::InProgress,
        }])
    );
    assert_eq!(
        serde_json::to_value(&todo.items[0])
            .expect("a wire item serializes")
            .as_object()
            .expect("a wire item is an object")
            .len(),
        2
    );

    let empty = build_facts(&[], &SessionUsage::default(), None, None, None, &[]);
    assert_eq!(
        empty.todo.expect("an empty log still projects"),
        TodoViewWire {
            version: 0,
            items: vec![],
            fingerprint: todo_fingerprint(&[]),
        }
    );
}

#[test]
fn usage_and_active_turn_come_from_live_state() {
    let usage = SessionUsage {
        budget: Budget {
            tokens_out: 12,
            cost_micros: 5,
            ..Default::default()
        },
        ..Default::default()
    };
    let facts = build_facts(
        &[context_event(1, 1_000)],
        &usage,
        None,
        None,
        Some(turn()),
        &[],
    );
    assert_eq!(facts.active_turn, Some(turn()));
    let usage = facts.usage.expect("usage is always reported");
    assert_eq!(usage.output_tokens, Some(12));
    assert_eq!(usage.cost_micros, Some(5));
    assert_eq!(usage.context_tokens, Some(1_000));
    assert_eq!(usage.context_window, None);
    assert_eq!(usage.cached_tokens, None);
}

#[test]
fn a_zero_cost_and_absent_context_stay_unknown() {
    let facts = build_facts(&[], &SessionUsage::default(), None, None, None, &[]);
    let usage = facts.usage.expect("usage is always reported");
    assert_eq!(usage.output_tokens, Some(0));
    assert_eq!(usage.cost_micros, None);
    assert_eq!(usage.context_tokens, None);
    assert!(facts.model.is_none());
    assert!(facts.pending_interaction.is_none());
}

#[test]
fn the_latest_context_build_wins_regardless_of_input_order() {
    let events = vec![context_event(5, 800), context_event(2, 1_000)];
    let facts = build_facts(
        &events,
        &SessionUsage::default(),
        None,
        Some(128_000),
        None,
        &[],
    );
    let usage = facts.usage.expect("usage is always reported");
    assert_eq!(usage.context_tokens, Some(800));
    assert_eq!(usage.context_window, Some(128_000));
}

fn facts_with_context_built(model_input_limit: Option<u64>, configured: u64) -> UiFactsWire {
    let mut context = context_event(1, 500);
    if let SessionEvent::ContextBuilt {
        model_input_limit: limit,
        ..
    } = &mut context.event
    {
        *limit = model_input_limit;
    }
    build_facts(
        &[context],
        &SessionUsage::default(),
        None,
        Some(configured),
        None,
        &[],
    )
}

#[test]
fn ui_prefers_the_latest_model_input_limit() {
    let facts = facts_with_context_built(Some(122_880), 1_000_000);
    assert_eq!(facts.usage.unwrap().context_window, Some(122_880));
}

#[test]
fn ui_falls_back_to_the_configured_window() {
    let facts = facts_with_context_built(None, 1_000_000);
    assert_eq!(facts.usage.unwrap().context_window, Some(1_000_000));
}

#[test]
fn a_pending_approval_becomes_a_three_option_interaction() {
    let pending = vec![PendingApprovalView {
        approval_id: rsia_protocol::ApprovalId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1D")
            .expect("valid approval id"),
        tool_id: Some(ToolId::new("shell").expect("valid tool id")),
        summary: "run rm".into(),
        suggestions: Vec::new(),
        can_remember: true,
        can_remember_session: false,
        display: None,
    }];
    let facts = build_facts(&[], &SessionUsage::default(), None, None, None, &pending);
    let interaction = facts
        .pending_interaction
        .expect("a pending approval is an interaction");
    assert_eq!(interaction.title, "shell");
    assert_eq!(interaction.detail, "run rm");
    assert_eq!(interaction.options.len(), 3);
    let ids: Vec<&str> = interaction
        .options
        .iter()
        .map(|option| option.id.as_str())
        .collect();
    assert_eq!(ids, ["allow_once", "always_allow", "deny"]);
    let tones: Vec<Option<InteractionToneWire>> = interaction
        .options
        .iter()
        .map(|option| option.tone)
        .collect();
    assert_eq!(tones, [None, None, Some(InteractionToneWire::Danger)]);
}

#[test]
fn a_batched_path_approval_labels_the_session_choice_by_count() {
    let suggestions = vec![
        rsia_core::tools::permission_request::entry_suggestion(
            std::path::Path::new("/ext/a"),
            rsia_core::tools::permission_request::PermissionRequestAccess::Read,
        ),
        rsia_core::tools::permission_request::entry_suggestion(
            std::path::Path::new("/ext/b"),
            rsia_core::tools::permission_request::PermissionRequestAccess::Read,
        ),
    ];
    let pending = |suggestions: Vec<rsia_core::tools::policy::ApprovalSuggestion>| {
        vec![PendingApprovalView {
            approval_id: rsia_protocol::ApprovalId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E")
                .expect("valid approval id"),
            tool_id: Some(ToolId::new("permission.request").expect("valid tool id")),
            summary: "2 path(s): read /ext/a; read /ext/b".into(),
            suggestions,
            can_remember: false,
            can_remember_session: true,
            display: None,
        }]
    };

    let facts = build_facts(
        &[],
        &SessionUsage::default(),
        None,
        None,
        None,
        &pending(suggestions.clone()),
    );
    let interaction = facts
        .pending_interaction
        .expect("a pending approval is an interaction");
    let session = interaction
        .options
        .iter()
        .find(|option| option.id == "allow_session")
        .expect("the session choice");
    assert_eq!(session.label, "Allow 2 paths for this session");
    assert!(
        interaction
            .options
            .iter()
            .all(|option| option.id != "always_allow")
    );

    let facts = build_facts(
        &[],
        &SessionUsage::default(),
        None,
        None,
        None,
        &pending(vec![suggestions[0].clone()]),
    );
    let interaction = facts
        .pending_interaction
        .expect("a pending approval is an interaction");
    let session = interaction
        .options
        .iter()
        .find(|option| option.id == "allow_session")
        .expect("the session choice");
    assert_eq!(session.label, suggestions[0].summary);
}

/// A card with no suggestion and a session choice names what the choice
/// remembers instead of copying the "Always allow" fallback (spec 302 §2.1
/// item 8).
#[test]
fn a_no_suggestion_session_choice_reads_allow_for_this_session() {
    let pending = vec![PendingApprovalView {
        approval_id: rsia_protocol::ApprovalId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1F")
            .expect("valid approval id"),
        tool_id: Some(ToolId::new("shell.exec").expect("valid tool id")),
        summary: "gh api repos/foo/bar".into(),
        suggestions: Vec::new(),
        can_remember: false,
        can_remember_session: true,
        display: None,
    }];
    let facts = build_facts(&[], &SessionUsage::default(), None, None, None, &pending);
    let interaction = facts
        .pending_interaction
        .expect("a pending approval is an interaction");
    let ids: Vec<&str> = interaction
        .options
        .iter()
        .map(|option| option.id.as_str())
        .collect();
    assert_eq!(ids, ["allow_once", "allow_session", "deny"]);
    let session = interaction
        .options
        .iter()
        .find(|option| option.id == "allow_session")
        .expect("the session choice");
    assert_eq!(session.label, "Allow for this session");
}

#[test]
fn only_the_first_pending_approval_is_shown() {
    let pending = vec![
        PendingApprovalView {
            approval_id: rsia_protocol::ApprovalId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1D")
                .expect("valid approval id"),
            tool_id: Some(ToolId::new("shell").expect("valid tool id")),
            summary: "run rm".into(),
            suggestions: Vec::new(),
            can_remember: true,
            can_remember_session: false,
            display: Some(ApprovalDisplayView {
                action: ApprovalAction::RunCommand,
                target: "cargo test".into(),
            }),
        },
        PendingApprovalView {
            approval_id: rsia_protocol::ApprovalId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E")
                .expect("valid approval id"),
            tool_id: Some(ToolId::new("fs.write").expect("valid tool id")),
            summary: "write a".into(),
            suggestions: Vec::new(),
            can_remember: false,
            can_remember_session: false,
            display: None,
        },
    ];
    let facts = build_facts(&[], &SessionUsage::default(), None, None, None, &pending);
    let interaction = facts
        .pending_interaction
        .expect("a pending approval is an interaction");
    assert_eq!(interaction.title, "shell");
    assert_eq!(interaction.id, "01JCE7Y8Z6QK4M2N8V3T5B9X1D".to_string());
    assert_eq!(
        interaction.display.as_ref().map(|d| d.target.as_str()),
        Some("cargo test")
    );
}

#[test]
fn rewind_lowers_the_todo_version_and_the_page_keeps_the_new_facts() {
    let first = todo_event(1, 1, "a", "pending");
    let target = first.id;
    let events = vec![
        first,
        todo_event(2, 2, "b", "pending"),
        rewind_event(3, target),
    ];
    let facts = build_facts(&events, &SessionUsage::default(), None, None, None, &[]);
    let todo = facts.todo.expect("an existing session always has todos");
    assert_eq!(todo.version, 1);
    assert_eq!(todo.items[0].content, "a");
}

#[test]
fn an_update_after_the_rewind_applies_to_the_new_branch() {
    let first = todo_event(1, 1, "a", "pending");
    let target = first.id;
    let events = vec![
        first,
        todo_event(2, 2, "b", "pending"),
        rewind_event(3, target),
        todo_event(4, 3, "c", "pending"),
    ];
    let facts = build_facts(&events, &SessionUsage::default(), None, None, None, &[]);
    let todo = facts.todo.expect("an existing session always has todos");
    assert_eq!(todo.version, 3);
    assert_eq!(todo.items[0].content, "c");
}

fn snapshot(model: Option<ModelDefault>, providers: Vec<ProviderConfig>) -> PublicationSnapshot {
    PublicationSnapshot {
        deployment: DeploymentConfig {
            shell: None,
            schema: "rsia.deployment/v1".into(),
            model,
            context_budget: None,
            sandbox: None,
            ssh: None,
            git: None,
            mcp: None,
            permissions: None,
            channels: None,
            providers,
            agents: std::collections::BTreeMap::new(),
            model_aliases: std::collections::BTreeMap::new(),
            agent: None,
            tui: None,
            cron: None,
            goal: None,
            power: None,
        },
        overridden_paths: Vec::new(),
    }
}

fn provider(models: Vec<ModelSpec>) -> ProviderConfig {
    ProviderConfig {
        provider_id: "openai".into(),
        kind: "openai".into(),
        base_url: "https://example.invalid".into(),
        models,
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Compat::default(),
        timeouts: Timeouts::default(),
        retry: RetryPolicy::default(),
    }
}

fn model_spec(effort: Option<ReasoningEffort>) -> ModelSpec {
    ModelSpec {
        model: "gpt-test".into(),
        label: None,
        context_window: 128_000,
        max_output_tokens: 4_096,
        capabilities: None,
        reasoning: effort.map(|effort| ReasoningConfig {
            effort,
            supported: None,
        }),
    }
}

#[test]
fn model_view_reads_the_selected_pair_and_its_effort() {
    let selected = ModelDefault {
        default_provider: "openai".into(),
        default_model: "gpt-test".into(),
    };
    let publication = snapshot(
        Some(selected),
        vec![provider(vec![model_spec(Some(ReasoningEffort::Medium))])],
    );
    let (model, context_window) = model_view_from_snapshot(&publication);
    let model = model.expect("the selected pair is known");
    assert_eq!(model.provider, "openai");
    assert_eq!(model.id, "gpt-test");
    assert_eq!(model.effort.as_deref(), Some("medium"));
    assert_eq!(context_window, Some(128_000));
}

#[test]
fn model_view_is_absent_without_a_complete_selection() {
    let no_pair = snapshot(None, vec![provider(vec![model_spec(None)])]);
    assert_eq!(model_view_from_snapshot(&no_pair), (None, None));

    let missing_model = snapshot(
        Some(ModelDefault {
            default_provider: "openai".into(),
            default_model: "unknown".into(),
        }),
        vec![provider(vec![model_spec(None)])],
    );
    assert_eq!(model_view_from_snapshot(&missing_model), (None, None));

    let missing_provider = snapshot(
        Some(ModelDefault {
            default_provider: "other".into(),
            default_model: "gpt-test".into(),
        }),
        vec![provider(vec![model_spec(None)])],
    );
    assert_eq!(model_view_from_snapshot(&missing_provider), (None, None));
}

#[test]
fn model_view_has_no_effort_when_reasoning_is_absent() {
    let publication = snapshot(
        Some(ModelDefault {
            default_provider: "openai".into(),
            default_model: "gpt-test".into(),
        }),
        vec![provider(vec![model_spec(None)])],
    );
    let (model, _) = model_view_from_snapshot(&publication);
    assert_eq!(model.expect("the selected pair is known").effort, None);
}

#[test]
fn model_view_reports_off_as_a_regular_level() {
    let publication = snapshot(
        Some(ModelDefault {
            default_provider: "openai".into(),
            default_model: "gpt-test".into(),
        }),
        vec![provider(vec![model_spec(Some(ReasoningEffort::Off))])],
    );
    let (model, _) = model_view_from_snapshot(&publication);
    assert_eq!(
        model.expect("the selected pair is known").effort.as_deref(),
        Some("off")
    );
}

#[test]
fn model_view_reads_the_product_default_for_a_profile_model() {
    let mut spec = model_spec(None);
    spec.model = "gpt-5-5".into();
    let publication = snapshot(
        Some(ModelDefault {
            default_provider: "openai".into(),
            default_model: "gpt-5-5".into(),
        }),
        vec![provider(vec![spec])],
    );
    let (model, _) = model_view_from_snapshot(&publication);
    assert_eq!(
        model.expect("the pair is known").effort.as_deref(),
        Some("medium")
    );
}

#[test]
fn a_network_approval_titles_the_host_and_offers_no_persistent_rule() {
    let pending = vec![PendingApprovalView {
        approval_id: rsia_protocol::ApprovalId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1F")
            .expect("valid approval id"),
        tool_id: None,
        summary: "a sandboxed network request needs approval".into(),
        suggestions: Vec::new(),
        can_remember: false,
        can_remember_session: true,
        display: Some(rsia_protocol::ApprovalDisplayView {
            action: rsia_protocol::ApprovalAction::Network,
            target: "api.github.com".into(),
        }),
    }];
    let facts = build_facts(&[], &SessionUsage::default(), None, None, None, &pending);
    let interaction = facts
        .pending_interaction
        .expect("a pending approval is an interaction");
    assert_eq!(interaction.title, "network api.github.com");
    assert_eq!(interaction.can_remember, Some(false));
    assert_eq!(interaction.can_remember_session, Some(true));
    assert!(
        interaction
            .options
            .iter()
            .all(|option| option.id != "always_allow")
    );
}

#[test]
fn a_private_network_interaction_detail_carries_the_warning() {
    let pending = vec![PendingApprovalView {
        approval_id: rsia_protocol::ApprovalId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1F")
            .expect("valid approval id"),
        tool_id: None,
        summary: "a sandboxed network request needs approval".into(),
        suggestions: Vec::new(),
        can_remember: false,
        can_remember_session: true,
        display: Some(ApprovalDisplayView {
            action: ApprovalAction::Network,
            target: "192.168.1.5".into(),
        }),
    }];
    let facts = build_facts(&[], &SessionUsage::default(), None, None, None, &pending);
    let interaction = facts
        .pending_interaction
        .expect("a pending approval is an interaction");
    assert_eq!(interaction.title, "network 192.168.1.5");
    assert!(
        interaction
            .detail
            .contains("192.168.1.5 is a private-network address"),
        "{}",
        interaction.detail
    );
}

#[test]
fn a_degraded_turn_reports_preferred_and_committed() {
    let decision = SessionEvent::Custom {
        kind: rsia_protocol::ROUTE_DECISION_KIND.into(),
        payload: serde_json::to_value(rsia_protocol::RouteDecisionPayload {
            turn_id: TurnId::new(),
            order: vec![
                rsia_protocol::CandidateRef {
                    provider_id: "a".into(),
                    model: "m".into(),
                },
                rsia_protocol::CandidateRef {
                    provider_id: "b".into(),
                    model: "m".into(),
                },
            ],
            committed: Some(1),
        })
        .expect("a decision payload serializes"),
        display: false,
    };
    let events = vec![event(1, decision)];
    let facts = build_facts(&events, &SessionUsage::default(), None, None, None, &[]);
    let route = facts.route.expect("route status");
    assert_eq!(route.preferred.provider_id, "a");
    assert_eq!(route.committed.expect("committed").provider_id, "b");
    assert!(route.degraded);
}

#[test]
fn a_preferred_turn_is_not_degraded() {
    let decision = SessionEvent::Custom {
        kind: rsia_protocol::ROUTE_DECISION_KIND.into(),
        payload: serde_json::to_value(rsia_protocol::RouteDecisionPayload {
            turn_id: TurnId::new(),
            order: vec![rsia_protocol::CandidateRef {
                provider_id: "a".into(),
                model: "m".into(),
            }],
            committed: Some(0),
        })
        .expect("a decision payload serializes"),
        display: false,
    };
    let facts = build_facts(
        &[event(1, decision)],
        &SessionUsage::default(),
        None,
        None,
        None,
        &[],
    );
    let route = facts.route.expect("route status");
    assert_eq!(route.preferred.provider_id, "a");
    assert!(!route.degraded);
}

#[test]
fn a_log_without_a_decision_reports_no_route() {
    let facts = build_facts(&[], &SessionUsage::default(), None, None, None, &[]);
    assert!(facts.route.is_none());
}

fn turn_end(seq: u64, usage: Option<rsia_protocol::TurnUsage>) -> Event {
    event(
        seq,
        SessionEvent::TurnEnd {
            turn_id: turn(),
            reason: rsia_protocol::TurnEndReason::Completed,
            output_message_id: None,
            finish_reason: None,
            usage,
            error_code: None,
            abort_cause: None,
        },
    )
}

fn turn_usage(
    tokens_in: u64,
    read: Option<u64>,
    write: Option<u64>,
    estimated: bool,
) -> rsia_protocol::TurnUsage {
    rsia_protocol::TurnUsage {
        budget: Budget {
            tokens_in,
            ..Budget::default()
        },
        cache_read_tokens: read,
        cache_write_tokens: write,
        reasoning_tokens: None,
        attempts: 0,
        estimated,
    }
}

fn session_usage(
    tokens_in: u64,
    read: Option<u64>,
    completed: u32,
    estimated: u32,
) -> SessionUsage {
    SessionUsage {
        budget: Budget {
            tokens_in,
            ..Budget::default()
        },
        cache_read_tokens: read,
        cache_write_tokens: Some(100),
        reasoning_tokens: None,
        completed_turns: completed,
        estimated_turns: estimated,
        degraded: false,
    }
}

#[test]
fn session_cache_is_the_token_weighted_fold() {
    let facts = build_facts(
        &[],
        &session_usage(2_000, Some(1_500), 2, 0),
        None,
        None,
        None,
        &[],
    );
    let session = facts.usage.unwrap().cache.unwrap().session.unwrap();
    assert_eq!(session.read_tokens, 1_500);
    assert_eq!(session.write_tokens, Some(100));
    assert_eq!(session.prompt_tokens, 2_000);
}

#[test]
fn an_estimated_or_empty_session_reports_no_session_cache() {
    for usage in [
        session_usage(2_000, Some(1_500), 2, 1),
        session_usage(2_000, Some(1_500), 0, 0),
        session_usage(2_000, None, 2, 0),
        session_usage(0, Some(0), 2, 0),
    ] {
        let facts = build_facts(&[], &usage, None, None, None, &[]);
        assert!(facts.usage.unwrap().cache.is_none());
    }
}

#[test]
fn turn_cache_comes_from_the_latest_turn_end() {
    let events = vec![
        turn_end(1, Some(turn_usage(1_000, Some(100), None, false))),
        turn_end(2, Some(turn_usage(1_000, Some(900), Some(50), false))),
    ];
    let facts = build_facts(&events, &SessionUsage::default(), None, None, None, &[]);
    let turn = facts.usage.unwrap().cache.unwrap().turn.unwrap();
    assert_eq!(turn.read_tokens, 900);
    assert_eq!(turn.write_tokens, Some(50));
    assert_eq!(turn.prompt_tokens, 1_000);
}

#[test]
fn the_latest_turn_end_without_cache_does_not_fall_back() {
    let events = vec![
        turn_end(1, Some(turn_usage(1_000, Some(900), None, false))),
        turn_end(2, Some(turn_usage(1_000, None, None, false))),
    ];
    let facts = build_facts(&events, &SessionUsage::default(), None, None, None, &[]);
    assert!(facts.usage.unwrap().cache.is_none());
}

#[test]
fn the_latest_turn_end_with_null_usage_does_not_fall_back() {
    let events = vec![
        turn_end(1, Some(turn_usage(1_000, Some(900), None, false))),
        turn_end(2, None),
    ];
    let facts = build_facts(&events, &SessionUsage::default(), None, None, None, &[]);
    assert!(facts.usage.unwrap().cache.is_none());
}

#[test]
fn session_and_turn_cache_are_reported_together() {
    let events = vec![turn_end(
        1,
        Some(turn_usage(1_000, Some(900), Some(50), false)),
    )];
    let facts = build_facts(
        &events,
        &session_usage(2_000, Some(1_500), 2, 0),
        None,
        None,
        None,
        &[],
    );
    let cache = facts.usage.unwrap().cache.unwrap();
    assert!(cache.session.is_some());
    assert!(cache.turn.is_some());
}

#[test]
fn an_estimated_turn_reports_no_turn_cache() {
    let events = vec![turn_end(1, Some(turn_usage(1_000, Some(500), None, true)))];
    let facts = build_facts(&events, &SessionUsage::default(), None, None, None, &[]);
    assert!(facts.usage.unwrap().cache.is_none());
}

#[test]
fn a_log_without_a_turn_end_reports_no_turn_cache() {
    let facts = build_facts(&[], &SessionUsage::default(), None, None, None, &[]);
    assert!(facts.usage.unwrap().cache.is_none());
}

#[test]
fn an_omitted_window_shows_the_static_default() {
    let mut spec = model_spec(None);
    spec.model = "unknown-model".into();
    spec.context_window = 0;
    spec.max_output_tokens = 0;
    let publication = snapshot(
        Some(ModelDefault {
            default_provider: "openai".into(),
            default_model: "unknown-model".into(),
        }),
        vec![provider(vec![spec])],
    );
    let (_, context_window) = model_view_from_snapshot(&publication);
    assert_eq!(context_window, Some(128_000));
}
