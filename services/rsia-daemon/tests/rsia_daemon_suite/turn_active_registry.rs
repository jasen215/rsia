#![allow(dead_code, unused_imports)]
//! The daemon's active-turn registry (p39 turn cancel and budget abort).
//!
//! [`ActiveTurnRegistry`] keeps one entry per session while a turn runs, so
//! `turn.cancel`, `session.cancel`, and an emergency stop can reach the live
//! [`AbortCell`]. These tests exercise registration, lookup, cancellation,
//! scope raising, stale-guard safety, and concurrent cancellation without a
//! tokio runtime.

use std::sync::Arc;

use rsia_core::turn::{AbortCause, AbortCell};
use rsia_daemon::turn::ActiveTurnRegistry;
use rsia_protocol::{AgentId, EstopScope, SessionId, TurnId};

/// A distinct agent slug per test call site.
fn agent(slug: &str) -> AgentId {
    AgentId::parse(slug).expect("a valid agent slug")
}

#[test]
fn register_makes_the_turn_visible_and_drop_removes_it() {
    let registry = Arc::new(ActiveTurnRegistry::new());
    let session = SessionId::new();
    let turn = TurnId::new();
    let cell = Arc::new(AbortCell::new());

    let registration = registry.register(session, agent("agent-a"), turn, Arc::clone(&cell));
    assert_eq!(registry.active(session), Some(turn));

    drop(registration);
    assert_eq!(registry.active(session), None);
}

#[test]
fn cancel_turn_and_cancel_session_raise_user_cancel() {
    let registry = Arc::new(ActiveTurnRegistry::new());
    let session_a = SessionId::new();
    let session_b = SessionId::new();
    let turn_a = TurnId::new();
    let turn_b = TurnId::new();
    let cell_a = Arc::new(AbortCell::new());
    let cell_b = Arc::new(AbortCell::new());

    let guard_a = registry.register(session_a, agent("agent-a"), turn_a, Arc::clone(&cell_a));
    let guard_b = registry.register(session_b, agent("agent-a"), turn_b, Arc::clone(&cell_b));

    // cancel_turn targets by turn id.
    assert!(registry.cancel_turn(turn_a));
    assert_eq!(cell_a.cause(), Some(AbortCause::UserCancel));
    assert_eq!(cell_b.cause(), None);

    // cancel_session targets by session id.
    assert!(registry.cancel_session(session_b));
    assert_eq!(cell_b.cause(), Some(AbortCause::UserCancel));
    assert_eq!(cell_a.cause(), Some(AbortCause::UserCancel));

    // Unknown ids return false and touch nothing.
    let unknown_session = SessionId::new();
    let unknown_turn = TurnId::new();
    assert!(!registry.cancel_turn(unknown_turn));
    assert!(!registry.cancel_session(unknown_session));

    drop(guard_a);
    drop(guard_b);
}

#[test]
fn a_stale_guard_does_not_remove_a_newer_turn() {
    let registry = Arc::new(ActiveTurnRegistry::new());
    let session = SessionId::new();
    let turn_a = TurnId::new();
    let turn_b = TurnId::new();

    let guard_a = registry.register(
        session,
        agent("agent-a"),
        turn_a,
        Arc::new(AbortCell::new()),
    );
    let guard_b = registry.register(
        session,
        agent("agent-a"),
        turn_b,
        Arc::new(AbortCell::new()),
    );

    // Dropping the older guard must not remove the newer turn.
    drop(guard_a);
    assert_eq!(registry.active(session), Some(turn_b));

    drop(guard_b);
    assert_eq!(registry.active(session), None);
}

#[test]
fn concurrent_cancels_raise_one_cell_without_deadlock() {
    let registry = Arc::new(ActiveTurnRegistry::new());
    let session = SessionId::new();
    let turn = TurnId::new();
    let cell = Arc::new(AbortCell::new());

    let _guard = registry.register(session, agent("agent-a"), turn, Arc::clone(&cell));

    let handles: Vec<_> = (0..16)
        .map(|_| {
            let registry = Arc::clone(&registry);
            std::thread::spawn(move || registry.cancel_session(session))
        })
        .collect();

    for handle in handles {
        assert!(
            handle.join().expect("a cancel thread joins"),
            "cancel matched"
        );
    }

    assert_eq!(cell.cause(), Some(AbortCause::UserCancel));
    assert!(cell.token().is_cancelled());
}

/// The three scopes a stop can name, each hitting exactly its own turns.
#[test]
fn raise_scope_matches_global_session_and_agent() {
    let registry = Arc::new(ActiveTurnRegistry::new());
    let session_a = SessionId::new();
    let session_b = SessionId::new();
    let agent_a = agent("agent-a");
    let agent_b = agent("agent-b");
    let cell_a = Arc::new(AbortCell::new());
    let cell_b = Arc::new(AbortCell::new());
    let _guard_a = registry.register(
        session_a,
        agent_a.clone(),
        TurnId::new(),
        Arc::clone(&cell_a),
    );
    let _guard_b = registry.register(
        session_b,
        agent_b.clone(),
        TurnId::new(),
        Arc::clone(&cell_b),
    );

    assert!(
        registry
            .raise_scope(&EstopScope::Session(session_a))
            .contains(&session_a)
    );
    assert_eq!(cell_a.cause(), Some(AbortCause::Estop));
    assert_eq!(cell_b.cause(), None, "a session stop spares its sibling");

    let cell_a = Arc::new(AbortCell::new());
    let cell_b = Arc::new(AbortCell::new());
    let registry = Arc::new(ActiveTurnRegistry::new());
    let _guard_a = registry.register(
        session_a,
        agent_a.clone(),
        TurnId::new(),
        Arc::clone(&cell_a),
    );
    let _guard_b = registry.register(session_b, agent_b, TurnId::new(), Arc::clone(&cell_b));
    let hit = registry.raise_scope(&EstopScope::Agent(agent_a));
    assert_eq!(hit, vec![session_a], "an agent stop names its session");
    assert_eq!(cell_a.cause(), Some(AbortCause::Estop));
    assert_eq!(cell_b.cause(), None);

    let cell_a = Arc::new(AbortCell::new());
    let cell_b = Arc::new(AbortCell::new());
    let registry = Arc::new(ActiveTurnRegistry::new());
    let _guard_a = registry.register(
        session_a,
        agent("agent-a"),
        TurnId::new(),
        Arc::clone(&cell_a),
    );
    let _guard_b = registry.register(
        session_b,
        agent("agent-a"),
        TurnId::new(),
        Arc::clone(&cell_b),
    );
    let mut hit = registry.raise_scope(&EstopScope::Global);
    hit.sort();
    let mut expected = vec![session_a, session_b];
    expected.sort();
    assert_eq!(hit, expected, "a global stop names every session");
    assert_eq!(cell_a.cause(), Some(AbortCause::Estop));
    assert_eq!(cell_b.cause(), Some(AbortCause::Estop));
}

/// A stale guard must not take the newer turn's agent with it.
#[test]
fn a_stale_guard_removes_only_its_own_turn() {
    let registry = Arc::new(ActiveTurnRegistry::new());
    let session = SessionId::new();
    let agent_a = agent("agent-a");
    let agent_b = agent("agent-b");
    let guard_a = registry.register(session, agent_a, TurnId::new(), Arc::new(AbortCell::new()));
    let cell_b = Arc::new(AbortCell::new());
    let guard_b = registry.register(session, agent_b.clone(), TurnId::new(), Arc::clone(&cell_b));

    drop(guard_a);
    assert!(
        registry
            .raise_scope(&EstopScope::Agent(agent_b))
            .contains(&session)
    );
    assert_eq!(cell_b.cause(), Some(AbortCause::Estop));
    drop(guard_b);
}

#[test]
fn active_count_tracks_each_registration() {
    let registry = Arc::new(ActiveTurnRegistry::new());
    assert_eq!(registry.active_count(), 0);

    let first = registry.register(
        SessionId::new(),
        agent("agent-a"),
        TurnId::new(),
        Arc::new(AbortCell::new()),
    );
    assert_eq!(registry.active_count(), 1);

    let second = registry.register(
        SessionId::new(),
        agent("agent-a"),
        TurnId::new(),
        Arc::new(AbortCell::new()),
    );
    assert_eq!(registry.active_count(), 2);

    drop(first);
    assert_eq!(registry.active_count(), 1);
    drop(second);
    assert_eq!(registry.active_count(), 0);
}
