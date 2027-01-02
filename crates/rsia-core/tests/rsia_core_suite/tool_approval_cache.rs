#![allow(dead_code, unused_imports)]
//! p45 acceptance for the approval key and the session-scoped cache
//! (spec 45 §4).

use crate::support;

use rsia_core::tools::policy::{ApprovalCache, approval_key};
use rsia_extension::ToolId;
use rsia_protocol::{ApprovalPolicy, BlobRef, SessionId};
use serde_json::json;
use support::policy::{context_with_session, policy, policy_at, turn_context};

#[test]
fn same_arguments_hit_and_changed_arguments_miss() {
    let ctx = turn_context();
    let policy = policy(ApprovalPolicy::Ask, vec![]);
    let tool = ToolId::new("fs.write").unwrap();
    let cache = ApprovalCache::new();
    let first = approval_key(&ctx, &policy, &tool, &json!({"path": "/a", "content": "x"}));
    assert!(!cache.contains(ctx.session_id(), &first));
    cache.insert(ctx.session_id(), first);
    assert!(cache.contains(ctx.session_id(), &first));
    assert_ne!(
        first,
        approval_key(&ctx, &policy, &tool, &json!({"path": "/a", "content": "y"}))
    );
}

#[test]
fn another_session_misses_and_clear_session_is_scoped() {
    let ctx = turn_context();
    let other = context_with_session(SessionId::new());
    let policy = policy(ApprovalPolicy::Ask, vec![]);
    let tool = ToolId::new("fs.write").unwrap();
    let cache = ApprovalCache::new();
    let mine = approval_key(&ctx, &policy, &tool, &json!({"path": "/a"}));
    cache.insert(ctx.session_id(), mine);
    assert!(!cache.contains(
        other.session_id(),
        &approval_key(&other, &policy, &tool, &json!({"path": "/a"}))
    ));
    cache.clear_session(ctx.session_id());
    assert!(!cache.contains(ctx.session_id(), &mine));
}

#[test]
fn preset_generation_and_tool_policy_hash_participate() {
    let ctx = turn_context();
    let policy = policy(ApprovalPolicy::Ask, vec![]);
    let tool = ToolId::new("fs.write").unwrap();
    let args = json!({"path": "/a"});
    let base = approval_key(&ctx, &policy, &tool, &args);
    let mut next = policy.clone();
    next.preset_generation += 1;
    assert_ne!(base, approval_key(&ctx, &next, &tool, &args));

    let mut next = policy.clone();
    next.approval_policy_hash = BlobRef::parse(&"1".repeat(64)).expect("a blob");
    assert_ne!(base, approval_key(&ctx, &next, &tool, &args));
}

#[test]
fn a_child_and_its_root_compute_one_key() {
    let parent = turn_context();
    let child = context_with_session(SessionId::new());
    let tool = ToolId::new("fs.write").unwrap();
    let args = json!({"path": "/a"});
    let parent_policy = policy_at(
        parent.session_id(),
        parent.tool_policy_hash().clone(),
        ApprovalPolicy::Ask,
    );
    let child_policy = policy_at(
        parent.session_id(),
        parent.tool_policy_hash().clone(),
        ApprovalPolicy::Ask,
    );
    assert_eq!(
        approval_key(&parent, &parent_policy, &tool, &args),
        approval_key(&child, &child_policy, &tool, &args)
    );
}

#[test]
fn a_different_root_computes_a_different_key() {
    let ctx = turn_context();
    let tool = ToolId::new("fs.write").unwrap();
    let args = json!({"path": "/a"});
    let first = policy_at(
        ctx.session_id(),
        ctx.tool_policy_hash().clone(),
        ApprovalPolicy::Ask,
    );
    let second = policy_at(
        SessionId::new(),
        ctx.tool_policy_hash().clone(),
        ApprovalPolicy::Ask,
    );
    assert_ne!(
        approval_key(&ctx, &first, &tool, &args),
        approval_key(&ctx, &second, &tool, &args)
    );
}

#[test]
fn an_fs_reason_change_changes_the_approval_key() {
    let ctx = turn_context();
    let policy = policy(ApprovalPolicy::Ask, vec![]);
    let tool = ToolId::new("fs.read").unwrap();
    let one = approval_key(
        &ctx,
        &policy,
        &tool,
        &json!({"path": "/a", "reason": "one"}),
    );
    let two = approval_key(
        &ctx,
        &policy,
        &tool,
        &json!({"path": "/a", "reason": "two"}),
    );
    let bare = approval_key(&ctx, &policy, &tool, &json!({"path": "/a"}));
    assert_ne!(one, two, "the key still covers the whole args");
    assert_ne!(one, bare);
    assert_ne!(two, bare);
}
