//! The in-memory lease backend the subagent lease tests share.

use std::sync::Arc;

use rsia_core::turn::SystemClock;
use rsia_daemon::WorkspaceLeases;
use rsia_protocol::{SessionId, WorkspaceId};
use rsia_storage::SqliteIndex;

/// An in-memory index, the production lease adapter, and the delegation root.
pub struct LeaseFixture {
    /// The index the lease table lives in.
    pub index: Arc<SqliteIndex>,
    /// The production lease adapter over `index`.
    pub leases: Arc<WorkspaceLeases>,
    /// The workspace every lease is taken for.
    pub workspace: WorkspaceId,
    /// The delegation root every child acquires for.
    pub root: SessionId,
}

impl LeaseFixture {
    /// A fresh fixture over an empty in-memory index.
    #[must_use]
    pub fn new() -> Self {
        let index = Arc::new(SqliteIndex::open_in_memory().expect("index"));
        let clock: Arc<dyn rsia_core::turn::Clock> = Arc::new(SystemClock);
        Self {
            leases: Arc::new(WorkspaceLeases::new(Arc::clone(&index), clock)),
            index,
            workspace: WorkspaceId::parse("workspace-a").unwrap(),
            root: SessionId::new(),
        }
    }

    /// The session the lease row names, read back from the table.
    #[must_use]
    pub fn held_session(&self) -> Option<SessionId> {
        let sessions = self.held_sessions();
        (sessions.len() == 1).then(|| sessions[0])
    }

    /// The session every row names, ordered by session id.
    #[must_use]
    pub fn held_sessions(&self) -> Vec<SessionId> {
        self.index.with_connection(|conn| {
            let mut statement = conn
                .prepare(
                    "SELECT session_id FROM workspace_leases WHERE workspace_id = ?1 \
                     ORDER BY session_id",
                )
                .expect("prepare held sessions");
            let rows = statement
                .query_map([self.workspace.to_string()], |row| row.get::<_, String>(0))
                .expect("query held sessions");
            rows.map(|row| SessionId::parse(&row.expect("held session row")).expect("a session id"))
                .collect()
        })
    }

    /// The number of `workspace_leases` rows.
    #[must_use]
    pub fn lease_rows(&self) -> i64 {
        self.index.with_connection(|conn| {
            conn.query_row("SELECT count(*) FROM workspace_leases", [], |row| {
                row.get(0)
            })
            .expect("count workspace_leases")
        })
    }
}

impl Default for LeaseFixture {
    fn default() -> Self {
        Self::new()
    }
}
