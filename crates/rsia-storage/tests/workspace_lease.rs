#![allow(dead_code, unused_imports)]
//! Acquire behavior for the SQLite workspace write lease (spec 51).
//!
//! Every test drives a real temp-file index so the atomicity guarantee is the
//! SQLite one, not a mock's.

use std::sync::{Arc, Barrier};
use std::time::Duration;

use rsia_protocol::{SessionId, Timestamp, WorkspaceId};
use rsia_storage::SqliteIndex;
use rsia_storage::workspace_lease::{
    LeaseError, LeaseId, LeaseManager, LeaseMode, SqliteLeaseManager,
};

fn setup(ttl_ms: u64) -> (tempfile::TempDir, Arc<SqliteIndex>, SqliteLeaseManager) {
    let dir = tempfile::tempdir().unwrap();
    let index = Arc::new(SqliteIndex::open(dir.path().join("index.db")).unwrap());
    let manager = SqliteLeaseManager::with_ttl(Arc::clone(&index), Duration::from_millis(ttl_ms));
    (dir, index, manager)
}

fn row_count(index: &SqliteIndex) -> i64 {
    index.with_connection(|conn| {
        conn.query_row("SELECT count(*) FROM workspace_leases", [], |row| {
            row.get(0)
        })
        .unwrap()
    })
}

fn stored_lease(index: &SqliteIndex) -> (String, String, i64, i64, String) {
    index.with_connection(|conn| {
        conn.query_row(
            "SELECT id, session_id, expires_at, acquired_at, mode FROM workspace_leases",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .unwrap()
    })
}

fn assert_unavailable<T: std::fmt::Debug>(result: Result<T, LeaseError>) {
    match result {
        Err(LeaseError::Unavailable { .. }) => {}
        other => panic!("expected LeaseError::Unavailable, got {other:?}"),
    }
}

#[test]
fn acquire_creates_one_row_with_the_given_ttl() {
    let (_dir, index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let session = SessionId::new();

    let lease = manager
        .acquire(
            workspace.clone(),
            None,
            session,
            Timestamp::from_millis(1_000),
        )
        .unwrap();

    assert_eq!(lease.workspace_id, workspace);
    assert_eq!(lease.session_id, session);
    assert_eq!(lease.mode, LeaseMode::Write);
    assert_eq!(lease.acquired_at, Timestamp::from_millis(1_000));
    assert_eq!(lease.expires_at, Timestamp::from_millis(61_000));
    assert_eq!(row_count(&index), 1);

    let (id, stored_session, expires_at, acquired_at, mode) = stored_lease(&index);
    assert_eq!(LeaseId::parse(&id).unwrap(), lease.id);
    assert_eq!(stored_session, session.to_string());
    assert_eq!((expires_at, acquired_at), (61_000, 1_000));
    assert_eq!(mode, "write");
}

#[test]
fn a_second_session_gets_busy_with_the_holder_and_expiry() {
    let (_dir, index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let holder = SessionId::new();
    let other = SessionId::new();

    let lease = manager
        .acquire(
            workspace.clone(),
            None,
            holder,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    let error = manager
        .acquire(
            workspace.clone(),
            None,
            other,
            Timestamp::from_millis(1_001),
        )
        .unwrap_err();

    assert_eq!(
        error,
        LeaseError::Busy {
            holder_session_id: Some(holder),
            expires_at: Some(Timestamp::from_millis(61_000)),
        }
    );
    assert_eq!(row_count(&index), 1);
    let (id, stored_session, _, _, _) = stored_lease(&index);
    assert_eq!(LeaseId::parse(&id).unwrap(), lease.id);
    assert_eq!(stored_session, holder.to_string());
}

#[test]
fn the_same_session_acquires_idempotently_and_extends_the_expiry() {
    let (_dir, index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let session = SessionId::new();

    let first = manager
        .acquire(
            workspace.clone(),
            None,
            session,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    let second = manager
        .acquire(
            workspace.clone(),
            None,
            session,
            Timestamp::from_millis(2_000),
        )
        .unwrap();

    assert_eq!(second.id, first.id);
    assert_eq!(second.acquired_at, Timestamp::from_millis(1_000));
    assert_eq!(second.expires_at, Timestamp::from_millis(62_000));
    assert_eq!(row_count(&index), 1);
    assert_eq!(stored_lease(&index).2, 62_000);
}

#[test]
fn a_backward_clock_never_shortens_the_expiry() {
    let (_dir, index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let session = SessionId::new();

    let first = manager
        .acquire(
            workspace.clone(),
            None,
            session,
            Timestamp::from_millis(10_000),
        )
        .unwrap();
    assert_eq!(first.expires_at, Timestamp::from_millis(70_000));

    let second = manager
        .acquire(
            workspace.clone(),
            None,
            session,
            Timestamp::from_millis(5_000),
        )
        .unwrap();

    assert_eq!(second.expires_at, Timestamp::from_millis(70_000));
    assert_eq!(second.id, first.id);
    assert_eq!(row_count(&index), 1);
    assert_eq!(stored_lease(&index).2, 70_000);
}

#[test]
fn an_expired_lease_is_reclaimed_by_the_next_acquire() {
    let (_dir, index, manager) = setup(1_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let first_session = SessionId::new();
    let second_session = SessionId::new();

    let first = manager
        .acquire(
            workspace.clone(),
            None,
            first_session,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    assert_eq!(first.expires_at, Timestamp::from_millis(2_000));

    let second = manager
        .acquire(
            workspace.clone(),
            None,
            second_session,
            Timestamp::from_millis(2_000),
        )
        .unwrap();

    assert_eq!(second.session_id, second_session);
    assert_ne!(second.id, first.id);
    assert_eq!(row_count(&index), 1);
    let (id, stored_session, _, _, _) = stored_lease(&index);
    assert_eq!(LeaseId::parse(&id).unwrap(), second.id);
    assert_eq!(stored_session, second_session.to_string());
}

#[test]
fn concurrent_acquires_leave_exactly_one_winner_and_one_row() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("index.db");
    // Open once before the threads so migration 0005 runs first.
    let bootstrap = SqliteIndex::open(&path).unwrap();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let barrier = Barrier::new(8);

    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let path = path.clone();
                let workspace = workspace.clone();
                let barrier = &barrier;
                scope.spawn(move || {
                    let index = Arc::new(SqliteIndex::open(&path).unwrap());
                    let manager =
                        SqliteLeaseManager::with_ttl(index, Duration::from_millis(60_000));
                    let session = SessionId::new();
                    barrier.wait();
                    (
                        session,
                        manager.acquire(
                            workspace.clone(),
                            None,
                            session,
                            Timestamp::from_millis(1_000),
                        ),
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });

    let winners: Vec<_> = results
        .iter()
        .filter(|(_, result)| result.is_ok())
        .collect();
    assert_eq!(winners.len(), 1, "results: {results:?}");
    let winner_session = winners[0].0;

    let losers = results.iter().filter(|(_, result)| result.is_err()).count();
    assert_eq!(losers, 7);
    for (_, result) in &results {
        if let Err(error) = result {
            assert_eq!(
                error,
                &LeaseError::Busy {
                    holder_session_id: Some(winner_session),
                    expires_at: Some(Timestamp::from_millis(61_000)),
                }
            );
        }
    }

    let count: i64 = bootstrap.with_connection(|conn| {
        conn.query_row("SELECT count(*) FROM workspace_leases", [], |row| {
            row.get(0)
        })
        .unwrap()
    });
    assert_eq!(count, 1);
}

#[test]
fn renew_extends_only_for_the_holder() {
    let (_dir, index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let holder = SessionId::new();
    let other = SessionId::new();

    let lease = manager
        .acquire(
            workspace.clone(),
            None,
            holder,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    assert_eq!(lease.expires_at, Timestamp::from_millis(61_000));

    let error = manager
        .renew(lease.id, other, Timestamp::from_millis(2_000))
        .unwrap_err();
    assert_eq!(error, LeaseError::NotHolder);
    assert_eq!(
        stored_lease(&index).2,
        61_000,
        "a rejected renew must not extend the row"
    );
    assert_eq!(row_count(&index), 1);

    let renewed = manager
        .renew(lease.id, holder, Timestamp::from_millis(2_000))
        .unwrap();

    assert_eq!(renewed.id, lease.id);
    assert_eq!(renewed.workspace_id, workspace);
    assert_eq!(renewed.session_id, holder);
    assert_eq!(renewed.mode, LeaseMode::Write);
    assert_eq!(renewed.acquired_at, Timestamp::from_millis(1_000));
    assert_eq!(renewed.expires_at, Timestamp::from_millis(62_000));
    assert_eq!(row_count(&index), 1);
    assert_eq!(stored_lease(&index).2, 62_000);
}

#[test]
fn renew_keeps_an_expired_row_for_its_original_holder() {
    let (_dir, _index, manager) = setup(1_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let session = SessionId::new();

    let lease = manager
        .acquire(
            workspace.clone(),
            None,
            session,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    assert_eq!(lease.expires_at, Timestamp::from_millis(2_000));

    let renewed = manager
        .renew(lease.id, session, Timestamp::from_millis(5_000))
        .unwrap();

    assert_eq!(renewed.id, lease.id);
    assert_eq!(renewed.acquired_at, Timestamp::from_millis(1_000));
    assert_eq!(renewed.expires_at, Timestamp::from_millis(6_000));
}

#[test]
fn renew_of_a_missing_row_is_not_holder() {
    let (_dir, _index, manager) = setup(60_000);
    let session = SessionId::new();

    let error = manager
        .renew(LeaseId::new(), session, Timestamp::from_millis(1_000))
        .unwrap_err();

    assert_eq!(error, LeaseError::NotHolder);
}

#[test]
fn release_deletes_only_for_the_holder_and_is_idempotent() {
    let (_dir, index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let holder = SessionId::new();
    let other = SessionId::new();

    let lease = manager
        .acquire(
            workspace.clone(),
            None,
            holder,
            Timestamp::from_millis(1_000),
        )
        .unwrap();

    let error = manager.release(lease.id, other).unwrap_err();
    assert_eq!(error, LeaseError::NotHolder);
    assert_eq!(row_count(&index), 1, "a rejected release keeps the row");

    assert_eq!(manager.release(lease.id, holder), Ok(()));
    assert_eq!(row_count(&index), 0);

    assert_eq!(
        manager.release(lease.id, holder),
        Ok(()),
        "releasing a missing row is idempotent"
    );
}

#[test]
fn reclaim_deletes_only_expired_rows() {
    let (_dir, index, manager) = setup(1_000);
    let first_workspace = WorkspaceId::parse("workspace-a").unwrap();
    let second_workspace = WorkspaceId::parse("workspace-b").unwrap();

    manager
        .acquire(
            first_workspace,
            None,
            SessionId::new(),
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    manager
        .acquire(
            second_workspace,
            None,
            SessionId::new(),
            Timestamp::from_millis(4_000),
        )
        .unwrap();
    assert_eq!(row_count(&index), 2);

    assert_eq!(manager.reclaim(Timestamp::from_millis(1_999)), Ok(0));
    assert_eq!(row_count(&index), 2);

    assert_eq!(manager.reclaim(Timestamp::from_millis(2_000)), Ok(1));
    assert_eq!(row_count(&index), 1);
    let (_, stored_session, expires_at, _, _) = stored_lease(&index);
    assert_eq!(expires_at, 5_000);
    assert!(SessionId::parse(&stored_session).is_ok());

    assert_eq!(manager.reclaim(Timestamp::from_millis(5_000)), Ok(1));
    assert_eq!(row_count(&index), 0);
}

#[test]
fn a_null_expiry_row_is_treated_as_expired() {
    let (_dir, index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let stale = SessionId::new();
    let holder = SessionId::new();

    // A row written without an expiry carries no proof of a live lease, so it
    // must be reclaimed by the next acquire instead of holding the workspace.
    index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO workspace_leases \
                 (id, workspace_id, session_id, mode, expires_at, acquired_at) \
             VALUES (?1, ?2, ?3, ?4, NULL, ?5)",
            rusqlite::params![
                LeaseId::new().to_string(),
                workspace.to_string(),
                stale.to_string(),
                "write",
                1_000_i64
            ],
        )
        .unwrap();
    });

    let lease = manager
        .acquire(
            workspace.clone(),
            None,
            holder,
            Timestamp::from_millis(1_000),
        )
        .expect("a null-expiry row must not block acquire");

    assert_eq!(lease.session_id, holder);
    assert_eq!(row_count(&index), 1);
    let (_, stored_session, expires_at, _, _) = stored_lease(&index);
    assert_eq!(stored_session, holder.to_string());
    assert_eq!(expires_at, 61_000);
}

#[test]
fn clear_on_startup_deletes_every_row() {
    let (_dir, index, manager) = setup(60_000);

    for offset in [1_000, 2_000, 3_000] {
        manager
            .acquire(
                WorkspaceId::parse(&format!("workspace-{offset}")).unwrap(),
                None,
                SessionId::new(),
                Timestamp::from_millis(offset),
            )
            .unwrap();
    }
    assert_eq!(row_count(&index), 3);

    assert_eq!(manager.clear_on_startup(), Ok(3));
    assert_eq!(row_count(&index), 0);
}

#[test]
fn a_storage_failure_is_unavailable() {
    let (_dir, index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let session = SessionId::new();
    let lease = manager
        .acquire(
            workspace.clone(),
            None,
            session,
            Timestamp::from_millis(1_000),
        )
        .unwrap();

    index.with_connection(|conn| conn.execute_batch("DROP TABLE workspace_leases").unwrap());

    assert_unavailable(
        manager
            .acquire(
                workspace.clone(),
                None,
                session,
                Timestamp::from_millis(2_000),
            )
            .map(|_| ()),
    );
    assert_unavailable(
        manager
            .renew(lease.id, session, Timestamp::from_millis(2_000))
            .map(|_| ()),
    );
    assert_unavailable(manager.release(lease.id, session));
    assert_unavailable(manager.reclaim(Timestamp::from_millis(2_000)));
    assert_unavailable(manager.clear_on_startup());
}

#[test]
fn two_checkouts_of_one_workspace_hold_independent_rows() {
    let (_dir, index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let first = SessionId::new();
    let second = SessionId::new();

    let main = manager
        .acquire(
            workspace.clone(),
            Some("/repos/x"),
            first,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    assert_eq!(main.checkout_root.as_deref(), Some("/repos/x"));
    assert_eq!(row_count(&index), 1);

    let worktree = manager
        .acquire(
            workspace.clone(),
            Some("/repos/x/.worktrees/y"),
            second,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    assert_eq!(
        worktree.checkout_root.as_deref(),
        Some("/repos/x/.worktrees/y")
    );
    assert_ne!(main.id, worktree.id);
    assert_eq!(row_count(&index), 2);
}

#[test]
fn the_same_checkout_still_refuses_a_second_session() {
    let (_dir, index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let holder = SessionId::new();
    let other = SessionId::new();

    manager
        .acquire(
            workspace.clone(),
            Some("/repos/x"),
            holder,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    let error = manager
        .acquire(
            workspace.clone(),
            Some("/repos/x"),
            other,
            Timestamp::from_millis(1_001),
        )
        .unwrap_err();

    assert_eq!(
        error,
        LeaseError::Busy {
            holder_session_id: Some(holder),
            expires_at: Some(Timestamp::from_millis(61_000)),
        }
    );
    assert_eq!(row_count(&index), 1);
}

#[test]
fn the_workspace_fallback_key_is_the_empty_string_row() {
    let (_dir, index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let holder = SessionId::new();
    let other = SessionId::new();

    let lease = manager
        .acquire(
            workspace.clone(),
            None,
            holder,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    assert_eq!(lease.checkout_root, None);

    let stored: String = index.with_connection(|conn| {
        conn.query_row(
            "SELECT checkout_root FROM workspace_leases WHERE id = ?1",
            [lease.id.to_string()],
            |row| row.get(0),
        )
        .unwrap()
    });
    assert_eq!(stored, "");

    let error = manager
        .acquire(
            workspace.clone(),
            None,
            other,
            Timestamp::from_millis(1_001),
        )
        .unwrap_err();
    assert_eq!(
        error,
        LeaseError::Busy {
            holder_session_id: Some(holder),
            expires_at: Some(Timestamp::from_millis(61_000)),
        }
    );
    assert_eq!(row_count(&index), 1);
}

#[test]
fn holders_lists_every_row_with_its_checkout_root() {
    let (_dir, _index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();

    manager
        .acquire(
            workspace.clone(),
            Some("/repos/x"),
            SessionId::new(),
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    manager
        .acquire(
            workspace.clone(),
            Some("/repos/x/.worktrees/y"),
            SessionId::new(),
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    manager
        .acquire(
            workspace,
            None,
            SessionId::new(),
            Timestamp::from_millis(1_000),
        )
        .unwrap();

    let mut rows = manager.holders().unwrap();
    assert_eq!(rows.len(), 3);
    rows.sort_by(|left, right| left.checkout_root.cmp(&right.checkout_root));
    let roots: Vec<Option<&str>> = rows
        .iter()
        .map(|lease| lease.checkout_root.as_deref())
        .collect();
    assert_eq!(
        roots,
        vec![None, Some("/repos/x"), Some("/repos/x/.worktrees/y")]
    );
}

#[test]
fn release_session_deletes_every_row_of_that_session() {
    let (_dir, index, manager) = setup(60_000);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let first = SessionId::new();
    let other = SessionId::new();

    manager
        .acquire(
            workspace.clone(),
            Some("/repos/x"),
            first,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    manager
        .acquire(
            workspace.clone(),
            Some("/repos/y"),
            first,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    manager
        .acquire(
            workspace.clone(),
            Some("/repos/z"),
            other,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    assert_eq!(row_count(&index), 3);

    assert_eq!(manager.release_session(first), Ok(2));
    assert_eq!(row_count(&index), 1);
    assert_eq!(manager.release_session(first), Ok(0));
    assert_eq!(row_count(&index), 1);

    let remaining = manager.holders().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].session_id, other);
    assert_eq!(remaining[0].checkout_root.as_deref(), Some("/repos/z"));
}
