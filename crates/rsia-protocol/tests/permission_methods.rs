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
