//! The task-local identity attached to a running turn.
//!
//! The runtime only sets this scope; the daemon reads it to prefix bridged
//! `tracing` events with the connection, session, and turn that produced them.

use std::future::Future;

use rsia_protocol::{SessionId, TurnId};

/// The identifiers that prefix a log line.
///
/// All three are optional: a task that never entered a connection or a turn
/// still writes its events, with an empty scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogScope {
    /// The connection that produced the event.
    pub conn: Option<u64>,
    /// The session that produced the event.
    pub session: Option<SessionId>,
    /// The turn that produced the event.
    pub turn: Option<TurnId>,
}

tokio::task_local! {
    static CURRENT: LogScope;
}

/// Run `future` with `scope` as the current task-local value.
pub async fn scoped<F: Future>(scope: LogScope, future: F) -> F::Output {
    CURRENT.scope(scope, future).await
}

/// Run `future` with the current connection kept and session/turn replaced.
///
/// This is the single entry point for a turn: the daemon may already have set
/// `conn` on the request task, and the turn must not lose it.
pub async fn scoped_turn<F: Future>(
    session: Option<SessionId>,
    turn: Option<TurnId>,
    future: F,
) -> F::Output {
    let scope = LogScope {
        conn: current().conn,
        session,
        turn,
    };
    scoped(scope, future).await
}

/// The current task's scope, or the empty scope outside any [`scoped`] call.
#[must_use]
pub fn current() -> LogScope {
    CURRENT.try_with(|scope| *scope).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{SessionId, TurnId};

    use super::{LogScope, current, scoped, scoped_turn};

    #[test]
    fn current_is_default_outside_any_scope() {
        assert_eq!(current(), LogScope::default());
    }

    #[tokio::test]
    async fn scoped_sets_the_current_value() {
        let scope = LogScope {
            conn: Some(4),
            session: None,
            turn: None,
        };
        let seen = scoped(scope, async { current() }).await;
        assert_eq!(seen, scope);
    }

    #[tokio::test]
    async fn scoped_turn_keeps_the_outer_conn_and_sets_session_and_turn() {
        let session = SessionId::new();
        let turn = TurnId::new();
        let outer = LogScope {
            conn: Some(7),
            session: None,
            turn: None,
        };
        let seen = scoped(outer, async {
            scoped_turn(Some(session), Some(turn), async { current() }).await
        })
        .await;
        assert_eq!(
            seen,
            LogScope {
                conn: Some(7),
                session: Some(session),
                turn: Some(turn),
            }
        );
    }
}
