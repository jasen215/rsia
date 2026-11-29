//! The session-scoped approver router (spec 45 §3, rule 12).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use rsia_protocol::SessionId;

use super::types::ApprovalTarget;

/// Which connections can currently answer approvals for a session.
///
/// The daemon registers each attached connection that holds the session's
/// approval capability. `has_approver` is authoritative at request time; a
/// frozen `ApprovalRoute` is attribution only.
#[derive(Debug, Default)]
pub struct ApprovalRouter {
    sessions: Mutex<BTreeMap<SessionId, BTreeSet<u64>>>,
    aliases: Mutex<BTreeMap<SessionId, SessionId>>,
}

impl ApprovalRouter {
    /// An empty router.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `connection_id` as an approver for `session`.
    pub fn register_approver(&self, session: SessionId, connection_id: u64) {
        self.sessions
            .lock()
            .expect("approval router poisoned")
            .entry(session)
            .or_default()
            .insert(connection_id);
    }

    /// Removes `connection_id` as an approver, returning how many approvers
    /// remain for `session` (0 once none remain).
    #[must_use]
    pub fn unregister_approver(&self, session: SessionId, connection_id: u64) -> usize {
        let mut sessions = self.sessions.lock().expect("approval router poisoned");
        if let Some(ids) = sessions.get_mut(&session) {
            ids.remove(&connection_id);
            let remaining = ids.len();
            if remaining == 0 {
                sessions.remove(&session);
            }
            remaining
        } else {
            0
        }
    }

    /// Whether `session` currently has at least one approver.
    #[must_use]
    pub fn has_approver(&self, session: SessionId) -> bool {
        let root = self.root_of(session);
        self.sessions
            .lock()
            .expect("approval router poisoned")
            .get(&root)
            .is_some_and(|ids| !ids.is_empty())
    }

    /// The current approval targets for `session`, in connection order.
    #[must_use]
    pub fn targets(&self, session: SessionId) -> Vec<ApprovalTarget> {
        let root = self.root_of(session);
        self.sessions
            .lock()
            .expect("approval router poisoned")
            .get(&root)
            .map(|ids| {
                ids.iter()
                    .map(|&connection_id| ApprovalTarget::Client { connection_id })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Records that `child` delegates its approvals to `root`.
    ///
    /// A session cannot alias itself; [`Self::root_of`] also falls back to the
    /// requesting session when the table holds a cycle.
    pub fn alias_child(&self, child: SessionId, root: SessionId) {
        if child != root {
            self.aliases
                .lock()
                .expect("approval router poisoned")
                .insert(child, root);
        }
    }

    /// The session whose approvers answer for `session`, following delegation
    /// aliases.
    ///
    /// Resolution is capped at 16 hops; a cycle or a self-reference falls back
    /// to `session` itself.
    #[must_use]
    pub fn root_of(&self, session: SessionId) -> SessionId {
        let aliases = self.aliases.lock().expect("approval router poisoned");
        let mut current = session;
        let mut visited = BTreeSet::new();
        for _ in 0..16 {
            if !visited.insert(current) {
                return session;
            }
            let Some(&next) = aliases.get(&current) else {
                return current;
            };
            if next == current {
                return session;
            }
            current = next;
        }
        session
    }

    /// Forgets every approver registered for `session`, its own alias, and
    /// every child alias that points at it.
    pub fn clear_session(&self, session: SessionId) {
        let mut aliases = self.aliases.lock().expect("approval router poisoned");
        aliases.remove(&session);
        aliases.retain(|_, root| *root != session);
        drop(aliases);
        self.sessions
            .lock()
            .expect("approval router poisoned")
            .remove(&session);
    }
}

#[cfg(test)]
mod tests {
    use super::{ApprovalRouter, ApprovalTarget};
    use rsia_protocol::SessionId;

    #[test]
    fn a_child_resolves_to_its_root_approvers() {
        let router = ApprovalRouter::new();
        let root = SessionId::new();
        let child = SessionId::new();
        router.register_approver(root, 7);
        router.alias_child(child, root);
        assert_eq!(router.root_of(child), root);
        assert!(router.has_approver(child));
        assert_eq!(
            router.targets(child),
            vec![ApprovalTarget::Client { connection_id: 7 }]
        );
    }

    #[test]
    fn a_cycle_falls_back_to_the_requesting_session() {
        let router = ApprovalRouter::new();
        let a = SessionId::new();
        let b = SessionId::new();
        router.alias_child(a, b);
        router.alias_child(b, a);
        assert_eq!(router.root_of(a), a);
    }

    #[test]
    fn clearing_the_root_removes_the_child_alias() {
        let router = ApprovalRouter::new();
        let root = SessionId::new();
        let child = SessionId::new();
        router.register_approver(root, 1);
        router.alias_child(child, root);
        router.clear_session(root);
        assert_eq!(router.root_of(child), child);
        assert!(!router.has_approver(child));
    }
}
