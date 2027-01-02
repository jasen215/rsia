#![allow(dead_code, unused_imports)]
//! 87.2 parent usage aggregation (spec 87.2 §3.6; AC-6).

use crate::support;

use rsia_core::turn::SessionMeter;
use rsia_protocol::{Budget, ClientId, SessionId, TurnId, TurnUsage};
use rsia_storage::registry::{CreateSubagentSession, Registry};
use support::method_fixture::Fixture;

fn usage(tokens_in: u64, tokens_out: u64) -> TurnUsage {
    TurnUsage {
        budget: Budget {
            tokens_in,
            tokens_out,
            ..Budget::default()
        },
        cache_read_tokens: None,
        cache_write_tokens: None,
        reasoning_tokens: None,
        attempts: 0,
        estimated: false,
    }
}

fn child(fixture: &Fixture) -> SessionId {
    let parent = fixture.registry.get_session(fixture.session).unwrap();
    fixture
        .registry
        .create_subagent_session(CreateSubagentSession {
            parent_session_id: fixture.session,
            agent_id: parent.agent_id,
            workspace_id: parent.workspace_id,
            workspace_generation: parent.workspace_generation,
            cwd: None,
            client_id: ClientId::new(),
            preset_id: parent.preset_id,
        })
        .expect("child")
        .session_id
}

#[test]
fn a_parent_usage_includes_its_direct_children() {
    let fixture = Fixture::new(Vec::new());
    let child = child(&fixture);
    let meter = fixture.runtime.session_meter.as_ref();
    assert!(meter.observe_turn_end(fixture.session, TurnId::new(), &usage(100, 50)));
    assert!(meter.observe_turn_end(child, TurnId::new(), &usage(40, 10)));
    let total = meter.usage(fixture.session);
    assert_eq!(total.budget.tokens_in, 140);
    assert_eq!(total.budget.tokens_out, 60);
    assert_eq!(total.completed_turns, 2);
    assert_eq!(meter.usage(child).budget.tokens_in, 40);
}

#[test]
fn a_child_usage_does_not_include_its_parent() {
    let fixture = Fixture::new(Vec::new());
    let child = child(&fixture);
    let meter = fixture.runtime.session_meter.as_ref();
    meter.observe_turn_end(fixture.session, TurnId::new(), &usage(100, 50));
    meter.observe_turn_end(child, TurnId::new(), &usage(40, 10));
    assert_eq!(meter.usage(child).budget.tokens_in, 40);
}
