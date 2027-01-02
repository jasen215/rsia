//! Group members and sender labels (spec 110.2 §3.5 rules 5, 6, 12, 19).
//!
//! The member tests drive the real `MemberService` over the same data root the
//! channel lifecycle tests use; the label tests are pure. Handler tests run
//! the catalog's own parameter canonicalization first, so a request is
//! validated exactly as the router validates it.

#![cfg(unix)]

// The suite binary compiles the shared fixtures whole; each test file
// uses a subset.
use crate::support;

use std::collections::BTreeSet;
use std::sync::Arc;

use rsia_daemon::channel::labels::{sanitize_label, unique_label};
use rsia_daemon::channel::methods::{
    ChannelCommandCache, ChannelMemberAddHandler, ChannelMemberListHandler,
    ChannelMemberRemoveHandler, ChannelMemberSetRoleHandler,
};
use rsia_daemon::{ConnectionContext, Handler, NotificationQueue, RequestMeta};
use rsia_protocol::{
    BindingId, ErrorCode, ErrorObject, MemberRole, MemberState, Method, PeerId, Timestamp,
};
use rsia_storage::channel::ChannelMemberRow;
use serde_json::{Value, json};
use support::channel_service::LifecycleHarness;

/// Insert one owner row directly, as the migration backfill does for a direct
/// binding.
fn seed_owner(harness: &LifecycleHarness, binding: BindingId, peer: &PeerId, display: &str) {
    harness
        .fixture
        .index
        .channel_insert_member(&ChannelMemberRow {
            binding_id: binding,
            peer_id: peer.clone(),
            role: MemberRole::Owner,
            state: MemberState::Active,
            display: Some(display.to_string()),
            added_at: Timestamp::from_millis(support::channel_service::START),
        })
        .expect("seed the owner row");
}

/// Call one handler with the catalog's parameter validation in front of it.
async fn call<H: Handler + ?Sized>(
    handler: &H,
    method: &str,
    params: Value,
    key: Option<&str>,
) -> Result<Value, ErrorObject> {
    let spec = Method::find(method).expect("the method is catalogued");
    (spec.params_canonical)(&params).map_err(ErrorObject::from)?;
    let (outbound, _inbound) = NotificationQueue::channel();
    let conn = ConnectionContext::new(1, outbound);
    let meta = RequestMeta {
        idempotency_key: key.map(str::to_string),
        ..RequestMeta::default()
    };
    handler.handle(params, &meta, &conn).await
}

#[tokio::test]
async fn adding_a_candidate_activates_it_and_keeps_its_display() {
    let harness = LifecycleHarness::new();
    let binding = harness.bind("pa", "ou_owner");
    let peer = PeerId::new("ou_member");
    let now = harness.fixture.runtime.clock.now();

    harness
        .service
        .members()
        .record_candidate(binding, &peer, Some("Alice"), now)
        .expect("record the candidate");
    let candidate = harness
        .service
        .members()
        .role(binding, &peer)
        .expect("read the candidate")
        .expect("the candidate row exists");
    assert_eq!(candidate.role, MemberRole::Member);
    assert_eq!(candidate.state, MemberState::Candidate);
    assert_eq!(candidate.display.as_deref(), Some("Alice"));

    let activated = harness
        .service
        .members()
        .add(binding, &peer, None)
        .expect("admit the candidate");
    assert_eq!(activated.state, MemberState::Active);
    assert_eq!(
        activated.display.as_deref(),
        Some("Alice"),
        "add without a display keeps the candidate's label"
    );
    assert_eq!(
        activated.added_at, candidate.added_at,
        "activation preserves the first-seen time"
    );

    let renamed = harness
        .service
        .members()
        .add(binding, &peer, Some("Bob"))
        .expect("rename and admit the member");
    assert_eq!(renamed.display.as_deref(), Some("Bob"));

    harness.service.shutdown().await;
}

#[tokio::test]
async fn adding_a_candidate_sanitizes_a_supplied_display() {
    let harness = LifecycleHarness::new();
    let binding = harness.bind("pa", "ou_owner");
    let peer = PeerId::new("ou_member");
    let now = harness.fixture.runtime.clock.now();

    harness
        .service
        .members()
        .record_candidate(binding, &peer, Some(" Ada\nLovelace [x] "), now)
        .expect("record the candidate");
    let candidate = harness
        .service
        .members()
        .role(binding, &peer)
        .expect("read the candidate")
        .expect("the candidate row exists");
    assert_eq!(candidate.display.as_deref(), Some("Ada Lovelace x"));

    let added = harness
        .service
        .members()
        .add(binding, &peer, Some(" Bob\r\nSmith "))
        .expect("admit and rename the member");
    assert_eq!(added.display.as_deref(), Some("Bob Smith"));

    harness.service.shutdown().await;
}

#[tokio::test]
async fn removing_the_owner_is_refused() {
    let harness = LifecycleHarness::new();
    let binding = harness.bind("pa", "ou_owner");
    let owner = PeerId::new("ou_owner");
    seed_owner(&harness, binding, &owner, "Owner");

    let error = harness
        .service
        .members()
        .remove(binding, &owner)
        .expect_err("the owner cannot be removed");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(error.message, "the owner cannot be removed");

    let row = harness
        .service
        .members()
        .role(binding, &owner)
        .expect("read the owner")
        .expect("the owner row is unchanged");
    assert_eq!(row.role, MemberRole::Owner);
    assert_eq!(row.state, MemberState::Active);

    let missing = harness
        .service
        .members()
        .remove(binding, &PeerId::new("ou_missing"))
        .expect_err("a missing member is not found");
    assert_eq!(missing.code, ErrorCode::NotFound_);
    assert_eq!(missing.message, "member not found");

    harness.service.shutdown().await;
}

#[tokio::test]
async fn set_role_transfers_the_owner_in_one_transaction() {
    let harness = LifecycleHarness::new();
    let binding = harness.bind("pa", "ou_owner");
    let old_owner = PeerId::new("ou_owner");
    let new_owner = PeerId::new("ou_member");
    seed_owner(&harness, binding, &old_owner, "Owner");
    harness
        .service
        .members()
        .add(binding, &new_owner, Some("New Owner"))
        .expect("add the second member");

    let promoted = harness
        .service
        .members()
        .set_role(binding, &new_owner, MemberRole::Owner)
        .expect("transfer ownership");
    assert_eq!(promoted.role, MemberRole::Owner);
    assert_eq!(promoted.display.as_deref(), Some("New Owner"));

    let demoted = harness
        .service
        .members()
        .role(binding, &old_owner)
        .expect("read the old owner")
        .expect("the old owner stays a member");
    assert_eq!(demoted.role, MemberRole::Member);
    assert_eq!(demoted.state, MemberState::Active);
    assert_eq!(
        demoted.added_at,
        Timestamp::from_millis(support::channel_service::START),
        "the transfer preserves the old owner's first-seen time"
    );

    let owner = harness
        .fixture
        .index
        .channel_owner(binding)
        .expect("read the owner")
        .expect("one owner");
    assert_eq!(owner.peer_id, new_owner);

    harness.service.shutdown().await;
}

#[tokio::test]
async fn member_handlers_list_add_promote_and_remove() {
    let harness = LifecycleHarness::new();
    let binding = harness.bind("pa", "ou_owner");
    let owner = PeerId::new("ou_owner");
    seed_owner(&harness, binding, &owner, "Owner");
    let service = Arc::clone(&harness.service);
    let cache = Arc::new(ChannelCommandCache::new());

    let added = call(
        &ChannelMemberAddHandler::new(Arc::clone(&service), Arc::clone(&cache)),
        "channel.member.add",
        json!({"binding_id": binding, "peer_id": "ou_member", "display": "Alice"}),
        Some("add-1"),
    )
    .await
    .expect("add a member");
    assert_eq!(added["peer_id"], json!("ou_member"));
    assert_eq!(added["role"], json!("member"));
    assert_eq!(added["state"], json!("active"));
    assert_eq!(added["display"], json!("Alice"));

    let replay = call(
        &ChannelMemberAddHandler::new(Arc::clone(&service), Arc::clone(&cache)),
        "channel.member.add",
        json!({"binding_id": binding, "peer_id": "ou_member", "display": "Alice"}),
        Some("add-1"),
    )
    .await
    .expect("the replay succeeds");
    assert_eq!(replay, added);

    let list = call(
        &ChannelMemberListHandler::new(Arc::clone(&service)),
        "channel.member.list",
        json!({"binding_id": binding}),
        None,
    )
    .await
    .expect("list the members");
    assert_eq!(list["members"].as_array().expect("members").len(), 2);
    assert_eq!(list["members"][0]["role"], json!("owner"));

    let promoted = call(
        &ChannelMemberSetRoleHandler::new(Arc::clone(&service), Arc::clone(&cache)),
        "channel.member.set_role",
        json!({"binding_id": binding, "peer_id": "ou_member", "role": "owner"}),
        None,
    )
    .await
    .expect("promote the member");
    assert_eq!(promoted["role"], json!("owner"));

    let unknown_role = call(
        &ChannelMemberSetRoleHandler::new(Arc::clone(&service), Arc::clone(&cache)),
        "channel.member.set_role",
        json!({"binding_id": binding, "peer_id": "ou_member", "role": "admin"}),
        None,
    )
    .await
    .expect_err("an unknown role is refused");
    assert_eq!(unknown_role.code, ErrorCode::Validation_.number());

    let removed = call(
        &ChannelMemberRemoveHandler::new(Arc::clone(&service), Arc::clone(&cache)),
        "channel.member.remove",
        json!({"binding_id": binding, "peer_id": "ou_owner"}),
        None,
    )
    .await
    .expect("remove the demoted owner");
    assert_eq!(removed["accepted"], json!(true));

    let refused = call(
        &ChannelMemberRemoveHandler::new(Arc::clone(&service), Arc::clone(&cache)),
        "channel.member.remove",
        json!({"binding_id": binding, "peer_id": "ou_member"}),
        None,
    )
    .await
    .expect_err("the owner cannot be removed");
    assert_eq!(refused.code, ErrorCode::Validation_.number());

    harness.service.shutdown().await;
}

#[tokio::test]
async fn every_member_method_reports_a_missing_binding() {
    let harness = LifecycleHarness::new();
    let missing = BindingId::new();
    let peer = PeerId::new("ou_member");
    let service = Arc::clone(&harness.service);
    let cache = Arc::new(ChannelCommandCache::new());

    let list = call(
        &ChannelMemberListHandler::new(Arc::clone(&service)),
        "channel.member.list",
        json!({"binding_id": missing}),
        None,
    )
    .await
    .expect_err("a missing binding is not found");
    assert_eq!(list.code, ErrorCode::NotFound_.number());
    assert_eq!(list.message, "binding does not exist");

    let add = call(
        &ChannelMemberAddHandler::new(Arc::clone(&service), Arc::clone(&cache)),
        "channel.member.add",
        json!({"binding_id": missing, "peer_id": peer.as_str()}),
        None,
    )
    .await
    .expect_err("a missing binding is not found");
    assert_eq!(add.code, ErrorCode::NotFound_.number());
    assert_eq!(add.message, "binding does not exist");

    let remove = call(
        &ChannelMemberRemoveHandler::new(Arc::clone(&service), Arc::clone(&cache)),
        "channel.member.remove",
        json!({"binding_id": missing, "peer_id": peer.as_str()}),
        None,
    )
    .await
    .expect_err("a missing binding is not found");
    assert_eq!(remove.code, ErrorCode::NotFound_.number());
    assert_eq!(remove.message, "binding does not exist");

    let set_role = call(
        &ChannelMemberSetRoleHandler::new(Arc::clone(&service), Arc::clone(&cache)),
        "channel.member.set_role",
        json!({"binding_id": missing, "peer_id": peer.as_str(), "role": "owner"}),
        None,
    )
    .await
    .expect_err("a missing binding is not found");
    assert_eq!(set_role.code, ErrorCode::NotFound_.number());
    assert_eq!(set_role.message, "binding does not exist");

    harness.service.shutdown().await;
}

#[test]
fn label_is_sanitized_to_one_line() {
    assert_eq!(
        sanitize_label(Some(" Ada\nLovelace [x] "), &PeerId::new("ou_1")),
        "Ada Lovelace x"
    );
    assert_eq!(sanitize_label(None, &PeerId::new("ou_abcd")), "Member2590");
    assert_eq!(
        sanitize_label(Some("\r\n\t"), &PeerId::new("ou_abcd")),
        "Member2590"
    );
}

#[test]
fn label_is_truncated_to_forty_characters() {
    let long = "x".repeat(80);
    assert_eq!(
        sanitize_label(Some(&long), &PeerId::new("ou_1"))
            .chars()
            .count(),
        40
    );
}

#[test]
fn truncation_never_leaves_a_trailing_space() {
    let raw = format!("{} x", "x".repeat(39));
    let label = sanitize_label(Some(&raw), &PeerId::new("ou_1"));
    assert_eq!(label.chars().count(), 39);
    assert!(!label.ends_with(' '), "{label:?}");
}

#[test]
fn duplicate_names_get_a_hash_suffix() {
    let taken: BTreeSet<String> = ["Alice".to_string()].into();
    let unique = unique_label("Alice", &PeerId::new("ou_1"), &taken);
    assert_ne!(unique, "Alice");
    assert!(unique.starts_with("Alice-"), "{unique}");
    assert_eq!(unique.chars().count(), "Alice-".chars().count() + 4);
}

#[test]
fn a_taken_hash_suffix_grows_instead_of_colliding() {
    let peer = PeerId::new("ou_1");
    let first = unique_label("Alice", &peer, &BTreeSet::new());
    assert_eq!(first, "Alice");

    let mut taken: BTreeSet<String> = ["Alice".to_string()].into();
    let four = unique_label("Alice", &peer, &taken);
    taken.insert(four.clone());
    let longer = unique_label("Alice", &peer, &taken);
    assert_ne!(longer, four);
    assert!(longer.starts_with("Alice-"), "{longer}");
    assert!(longer.chars().count() > four.chars().count());
}
