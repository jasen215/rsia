#![allow(dead_code, unused_imports)]
//! p45.2 acceptance for the permission rule wire surface (spec 45.2 §4).

use rsia_protocol::methods::{
    ApprovalGrantScope, ApprovalRespondParams, Method, MethodKind, PermissionEffect,
    PermissionMatcherView, PermissionScope, RulesAddParams, RulesRevokeParams, validate_params,
};
use rsia_protocol::{
    ApprovalDecision, ApprovalId, ApprovalKind, ApprovalRequestedPayload, ErrorCode,
    PermissionRuleId, Timestamp, ToolCallId, TurnId,
};
use serde_json::json;

#[test]
fn the_three_rule_methods_are_in_the_table_with_their_params_and_results() {
    let list = Method::find("approval.rules.list").expect("rule list method");
    assert_eq!(list.kind, MethodKind::Query);
    assert_eq!(list.params_type, "RulesListParams");
    assert_eq!(list.result_type, "RulesListResult");

    let add = Method::find("approval.rules.add").expect("rule add method");
    assert_eq!(add.kind, MethodKind::Command);
    assert_eq!(add.params_type, "RulesAddParams");
    assert_eq!(add.result_type, "PermissionRuleView");

    let revoke = Method::find("approval.rules.revoke").expect("rule revoke method");
    assert_eq!(revoke.kind, MethodKind::Command);
    assert_eq!(revoke.params_type, "RulesRevokeParams");
    assert_eq!(revoke.result_type, "RulesRevokeResult");
}

#[test]
fn approval_respond_accepts_a_scope_and_rejects_remember_plus_scope() {
    let scoped: ApprovalRespondParams = validate_params(&json!({
        "approval_id": ApprovalId::new(),
        "decision": "allow",
        "scope": "project"
    }))
    .expect("a scoped allow parses");
    assert_eq!(scoped.scope, Some(PermissionScope::Project));

    let error = validate_params::<ApprovalRespondParams>(&json!({
        "approval_id": ApprovalId::new(),
        "decision": "allow",
        "remember": true,
        "scope": "project"
    }))
    .expect_err("remember plus scope is ambiguous");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        error.message,
        "grant, remember, and scope are mutually exclusive"
    );

    let denied: ApprovalRespondParams = validate_params(&json!({
        "approval_id": ApprovalId::new(),
        "decision": "deny",
        "scope": "project"
    }))
    .expect("a scoped deny is accepted");
    assert_eq!(denied.decision, ApprovalDecision::Deny);
    assert_eq!(denied.scope, Some(PermissionScope::Project));
}

#[test]
fn absent_optional_fields_do_not_change_the_existing_bytes() {
    let payload = ApprovalRequestedPayload {
        approval_id: ApprovalId::new(),
        kind: ApprovalKind::Tool,
        turn_id: TurnId::new(),
        summary: "write /work/a.txt".into(),
        deadline: Timestamp::from_millis(10),
        tool_id: Some("fs.write".into()),
        tool_call_id: Some(ToolCallId::new()),
        origin_session_id: None,
        task_id: None,
        suggestions: vec![],
        can_remember: None,
        can_remember_session: None,
        display: None,
        execution: None,
        request_digest: None,
        snapshot_id: None,
        policy_epoch: None,
        surface: None,
    };
    let json = serde_json::to_value(payload).expect("payload serializes");
    assert!(json.get("suggestions").is_none());
    assert!(json.get("can_remember").is_none());
    assert!(json.get("can_remember_session").is_none());
    assert!(json.get("display").is_none());

    let respond = validate_params::<ApprovalRespondParams>(&json!({
        "approval_id": ApprovalId::new(),
        "decision": "allow"
    }))
    .expect("respond parses");
    let json = serde_json::to_value(respond).expect("respond serializes");
    assert!(json.get("scope").is_none());
    assert!(json.get("grant").is_none());
}

#[test]
fn grant_decodes_and_is_mutually_exclusive_with_remember_and_scope() {
    let ok: ApprovalRespondParams = validate_params(&json!({
        "approval_id": ApprovalId::new(),
        "decision": "allow",
        "grant": "session"
    }))
    .expect("a session grant parses");
    assert_eq!(ok.grant, Some(ApprovalGrantScope::Session));

    for (grant, name) in [
        (ApprovalGrantScope::Once, "once"),
        (ApprovalGrantScope::Session, "session"),
        (ApprovalGrantScope::Project, "project"),
        (ApprovalGrantScope::User, "user"),
    ] {
        let decoded: ApprovalRespondParams = validate_params(&json!({
            "approval_id": ApprovalId::new(),
            "decision": "allow",
            "grant": name
        }))
        .expect("every scope decodes");
        assert_eq!(decoded.grant, Some(grant));
    }

    let error = validate_params::<ApprovalRespondParams>(&json!({
        "approval_id": ApprovalId::new(),
        "decision": "allow",
        "grant": "session",
        "remember": true
    }))
    .expect_err("grant plus remember is ambiguous");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        error.message,
        "grant, remember, and scope are mutually exclusive"
    );

    let error = validate_params::<ApprovalRespondParams>(&json!({
        "approval_id": ApprovalId::new(),
        "decision": "allow",
        "grant": "session",
        "scope": "project"
    }))
    .expect_err("grant plus scope is ambiguous");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        error.message,
        "grant, remember, and scope are mutually exclusive"
    );
}

#[test]
fn a_revoke_request_requires_either_an_id_or_all_with_a_scope() {
    let error = validate_params::<RulesRevokeParams>(&json!({}))
        .expect_err("neither an id nor all is ambiguous");
    assert_eq!(error.code, ErrorCode::Validation_);

    let error = validate_params::<RulesRevokeParams>(&json!({"all": true}))
        .expect_err("all without a scope is ambiguous");
    assert_eq!(error.code, ErrorCode::Validation_);

    let error = validate_params::<RulesRevokeParams>(&json!({"all": false}))
        .expect_err("all=false without a scope names nothing");
    assert_eq!(error.code, ErrorCode::Validation_);

    // `rsia permissions revoke last` sends exactly this shape: the newest rule
    // in the named scope.
    let last: RulesRevokeParams = validate_params(&json!({
        "scope": "project",
        "all": false
    }))
    .expect("scope plus all=false means the newest rule");
    assert_eq!(last.scope, Some(PermissionScope::Project));
    assert_eq!(last.all, Some(false));
    assert!(last.rule_id.is_none());

    let last_scope_only: RulesRevokeParams = validate_params(&json!({"scope": "user"}))
        .expect("a lone scope also means the newest rule");
    assert_eq!(last_scope_only.scope, Some(PermissionScope::User));

    let by_id: RulesRevokeParams = validate_params(&json!({
        "rule_id": PermissionRuleId::new()
    }))
    .expect("an id alone is enough");
    assert!(by_id.rule_id.is_some());

    let by_scope: RulesRevokeParams = validate_params(&json!({
        "scope": "user",
        "all": true
    }))
    .expect("all with a scope is enough");
    assert_eq!(by_scope.all, Some(true));
    assert_eq!(by_scope.scope, Some(PermissionScope::User));
}

#[test]
fn an_add_request_carries_a_scope_effect_and_matcher() {
    let add: RulesAddParams = validate_params(&json!({
        "scope": "project",
        "effect": "allow",
        "matcher": {"type": "command_prefix", "argv": ["cargo", "test"]},
        "note": "the test suite"
    }))
    .expect("a command prefix rule parses");
    assert_eq!(add.scope, PermissionScope::Project);
    assert_eq!(add.effect, PermissionEffect::Allow);
    assert_eq!(add.note.as_deref(), Some("the test suite"));
    assert_eq!(
        add.matcher,
        PermissionMatcherView::CommandPrefix {
            argv: vec!["cargo".into(), "test".into()]
        }
    );

    let json = serde_json::to_value(&add).expect("add serializes");
    assert!(json.get("expires_at").is_none());
}

#[test]
fn a_session_revoke_names_a_root_and_requires_all() {
    let session = rsia_protocol::SessionId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAV").expect("a ULID");
    let revoked: RulesRevokeParams = validate_params(&json!({
        "session": session,
        "all": true,
    }))
    .expect("a session revoke parses");
    assert_eq!(revoked.session, Some(session));
    assert!(revoked.rule_id.is_none());

    for params in [
        json!({"session": session}),
        json!({"session": session, "all": false}),
        json!({"session": session, "all": true, "rule_id": PermissionRuleId::new()}),
    ] {
        let error = validate_params::<RulesRevokeParams>(&params)
            .expect_err("an incomplete session revoke is refused");
        assert_eq!(error.code, ErrorCode::Validation_, "{params}");
    }
}

#[test]
fn a_list_without_session_grants_omits_the_field() {
    let list = rsia_protocol::RulesListResult {
        generation: 0,
        rules: Vec::new(),
        errors: Vec::new(),
        session_grants: Vec::new(),
    };
    let json = serde_json::to_value(&list).expect("the result serializes");
    assert!(json.get("session_grants").is_none());
}

#[test]
fn rules_suggest_params_defaults_and_bounds() {
    use rsia_protocol::methods::permissions::{
        DEFAULT_SUGGEST_DAYS, DEFAULT_SUGGEST_LIMIT, DEFAULT_SUGGEST_MIN_COUNT, RulesSuggestParams,
    };
    let defaults: RulesSuggestParams = validate_params(&json!({})).expect("defaults parse");
    assert_eq!(defaults.days(), DEFAULT_SUGGEST_DAYS);
    assert_eq!(defaults.min_count(), DEFAULT_SUGGEST_MIN_COUNT);
    assert_eq!(defaults.limit(), DEFAULT_SUGGEST_LIMIT);
    assert_eq!(
        (defaults.days(), defaults.min_count(), defaults.limit()),
        (30, 3, 20)
    );

    for params in [
        json!({"days": 0}),
        json!({"days": 91}),
        json!({"min_count": 0}),
        json!({"limit": 51}),
    ] {
        let error = validate_params::<RulesSuggestParams>(&params)
            .expect_err("an out-of-range value is refused");
        assert_eq!(error.code, ErrorCode::Validation_, "{params}");
    }

    let boundary: RulesSuggestParams =
        validate_params(&json!({"days": 90, "min_count": 1, "limit": 50}))
            .expect("the upper and lower boundaries are accepted");
    assert_eq!(boundary.days(), 90);
    assert_eq!(boundary.min_count(), 1);
    assert_eq!(boundary.limit(), 50);

    let zero_limit: RulesSuggestParams = validate_params(&json!({"limit": 0}))
        .expect("limit zero is legal and returns no candidates");
    assert_eq!(zero_limit.limit(), 0);

    let error = validate_params::<RulesSuggestParams>(&json!({"bogus": 1}))
        .expect_err("unknown fields are refused");
    assert_eq!(error.code, ErrorCode::InvalidParams);
    assert_eq!(error.details.as_ref().unwrap()["path"], "params.bogus");
}

#[test]
fn rules_suggest_method_is_a_query() {
    use rsia_protocol::methods::MethodKind;
    let suggest = Method::find("approval.rules.suggest").expect("suggest method");
    assert_eq!(suggest.kind, MethodKind::Query);
    assert_eq!(suggest.params_type, "RulesSuggestParams");
    assert_eq!(suggest.result_type, "RulesSuggestResult");
}

#[test]
fn rules_suggest_result_round_trips_without_summary() {
    use rsia_protocol::methods::permissions::{RuleSuggestionCandidateView, RulesSuggestResult};
    let result = RulesSuggestResult {
        candidates: vec![
            RuleSuggestionCandidateView {
                matcher: PermissionMatcherView::Tool {
                    tool_id: "mcp__docs__search".into(),
                },
                count: 3,
                last_seen: Timestamp::from_millis(10),
            },
            RuleSuggestionCandidateView {
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec!["cargo".into(), "test".into()],
                },
                count: 5,
                last_seen: Timestamp::from_millis(20),
            },
            RuleSuggestionCandidateView {
                matcher: PermissionMatcherView::Path {
                    path: "/repo/docs".into(),
                    access: rsia_protocol::PathAccess::Read,
                },
                count: 7,
                last_seen: Timestamp::from_millis(30),
            },
        ],
    };
    let json = serde_json::to_value(&result).expect("result serializes");
    let back: RulesSuggestResult = serde_json::from_value(json.clone()).expect("round trip");
    assert_eq!(back, result);
    for candidate in json["candidates"].as_array().expect("candidates") {
        let keys: Vec<&str> = candidate
            .as_object()
            .expect("candidate object")
            .keys()
            .map(String::as_str)
            .collect();
        assert!(!keys.contains(&"summary"), "{candidate}");
    }
}

#[test]
fn a_grant_revoke_names_a_grant_and_nothing_else() {
    use rsia_protocol::methods::Params;
    use rsia_protocol::security::GrantId;

    assert!(
        RulesRevokeParams::FIELDS
            .iter()
            .any(|field| field.name == "grant_id")
    );
    let grant_id = GrantId::new();
    let params: RulesRevokeParams = validate_params(&json!({"grant_id": grant_id}))
        .expect("a grant id alone revokes that grant");
    assert_eq!(params.grant_id, Some(grant_id));
    for shape in [
        json!({"grant_id": grant_id, "session": rsia_protocol::SessionId::new()}),
        json!({"grant_id": grant_id, "rule_id": PermissionRuleId::new()}),
        json!({"grant_id": grant_id, "scope": "project"}),
        json!({"grant_id": grant_id, "all": true}),
        json!({"grant_id": grant_id, "all": false}),
    ] {
        let error = validate_params::<RulesRevokeParams>(&shape)
            .expect_err("a grant revoke names only a grant");
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(error.message, "a grant revoke takes only a grant id");
    }
}
