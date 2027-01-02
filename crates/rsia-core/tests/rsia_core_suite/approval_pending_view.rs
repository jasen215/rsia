#![allow(dead_code, unused_imports)]
//! The read-only pending approval projection `session.ui_page` uses (spec 60.0).

use crate::support;

use rsia_core::tools::policy::Responder;
use rsia_protocol::ApprovalDecision;
use support::policy::{fixture, pending_request, wait_fixture};

#[test]
fn pending_views_lists_this_sessions_approvals_in_id_order() {
    let (broker, _sender, session, agent) = fixture();
    let first = broker
        .register(pending_request(session, agent.clone()))
        .expect("first approval registers");
    let second = broker
        .register(pending_request(session, agent.clone()))
        .expect("second approval registers");

    let views = broker.pending_views(session);
    assert_eq!(views.len(), 2);
    assert_eq!(
        views[0].approval_id,
        first.approval_id.min(second.approval_id)
    );
    assert_eq!(
        views[1].approval_id,
        first.approval_id.max(second.approval_id)
    );
    assert_eq!(views[0].tool_id.as_ref().unwrap().as_str(), "fs.write");
    assert_eq!(views[0].summary, "write /work/a.txt");
}

#[test]
fn a_decided_approval_leaves_the_pending_views() {
    let (broker, _sender, session, agent) = fixture();
    let first = broker
        .register(pending_request(session, agent.clone()))
        .expect("first approval registers");
    let second = broker
        .register(pending_request(session, agent.clone()))
        .expect("second approval registers");

    broker
        .respond(
            Responder {
                session_id: session,
                agent_id: agent,
            },
            first.approval_id,
            ApprovalDecision::Allow,
            false,
        )
        .expect("the first approval is owned");

    let views = broker.pending_views(session);
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].approval_id, second.approval_id);
}

#[test]
fn pending_views_ignore_other_sessions() {
    let (broker, _sender, session, agent) = fixture();
    broker
        .register(pending_request(session, agent.clone()))
        .expect("approval registers");
    let other = rsia_protocol::SessionId::new();

    assert!(broker.pending_views(other).is_empty());
}

#[test]
fn a_suggestion_offers_a_session_grant_in_the_view_and_the_payload() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let mut request = pending_request(session, agent.clone());
    request.meta = rsia_core::tools::policy::ApprovalRequestMeta {
        rememberable: true,
        rule_resolvable: true,
        session_rememberable: true,
        suggestions: vec![rsia_core::tools::policy::ApprovalSuggestion {
            scope: rsia_core::permissions::PermissionScope::Project,
            matcher: rsia_core::permissions::PermissionMatcher::Tool {
                tool_id: rsia_core::permissions::ToolId::new("fs.write").unwrap(),
            },
            summary: "always allow fs.write (this project)".into(),
        }],
    };
    let abort = rsia_core::turn::AbortCell::new();
    let _pending_request = broker.request(request.clone(), &clock, &abort);

    assert!(broker.pending_views(session)[0].can_remember_session);
    let requests = sender.requests.lock().unwrap();
    let (_, payload) = requests.last().expect("the request was sent");
    assert_eq!(payload.can_remember_session, Some(true));
}

#[test]
fn no_suggestion_withholds_the_session_grant_in_the_view_and_the_payload() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let abort = rsia_core::turn::AbortCell::new();
    let _pending_request = broker.request(pending_request(session, agent.clone()), &clock, &abort);

    assert!(!broker.pending_views(session)[0].can_remember_session);
    let requests = sender.requests.lock().unwrap();
    let (_, payload) = requests.last().expect("the request was sent");
    assert_eq!(payload.can_remember_session, None);
}

#[test]
fn pending_views_carry_the_display() {
    let (broker, _sender, session, agent) = fixture();
    let mut request = pending_request(session, agent.clone());
    request.display = Some(rsia_protocol::ApprovalDisplayView {
        action: rsia_protocol::ApprovalAction::RunCommand,
        target: "cargo test".into(),
    });
    broker
        .register(request.clone())
        .expect("approval registers");

    assert_eq!(broker.pending_views(session)[0].display, request.display);
}

#[test]
fn a_network_request_publishes_no_tool_ids_and_a_host_display() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let abort = rsia_core::turn::AbortCell::new();
    let _pending = broker.request(
        support::policy::network_request(session, session, agent.clone(), "api.github.com"),
        &clock,
        &abort,
    );

    let requests = sender.requests.lock().unwrap();
    let (_, payload) = requests.last().expect("one request");
    assert_eq!(payload.kind, rsia_protocol::ApprovalKind::Network);
    assert!(payload.tool_id.is_none());
    assert!(payload.tool_call_id.is_none());
    assert_eq!(payload.can_remember, Some(false));
    assert_eq!(payload.can_remember_session, Some(true));
    assert!(payload.suggestions.is_empty());
    assert_eq!(
        payload.display.as_ref().unwrap().line(),
        "network api.github.com"
    );
    let approval_id = payload.approval_id;
    drop(requests);

    assert_eq!(
        broker.pending_kind(
            Responder {
                session_id: session,
                agent_id: agent
            },
            approval_id
        ),
        Some(rsia_protocol::ApprovalKind::Network),
    );
}

#[test]
fn a_non_rememberable_tool_request_publishes_an_explicit_false() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let abort = rsia_core::turn::AbortCell::new();
    let mut request = pending_request(session, agent);
    request.meta.rememberable = false;
    let _pending = broker.request(request, &clock, &abort);

    let requests = sender.requests.lock().unwrap();
    let (_, payload) = requests.last().expect("the request was sent");
    assert_eq!(payload.can_remember, Some(false));
}
