#![allow(dead_code, unused_imports)]
//! 87.2 lease behavior (spec 87.2 §3.1, §4; AC-15).

use crate::support;

use std::sync::Arc;

use rsia_core::tools::fs::WriteLease;
use rsia_daemon::RootLease;
use rsia_protocol::SessionId;
use support::lease_fixture::LeaseFixture;

#[test]
fn a_child_acquires_as_the_root() {
    let ports = LeaseFixture::new();
    let lease = RootLease::new(Arc::clone(&ports.leases), ports.root);
    lease
        .acquire(ports.workspace.clone(), None, SessionId::new())
        .expect("child writes");
    assert_eq!(
        ports.held_session(),
        Some(ports.root),
        "the row belongs to the root"
    );
}

#[test]
fn a_second_child_of_the_same_root_is_not_busy() {
    let ports = LeaseFixture::new();
    let lease = RootLease::new(Arc::clone(&ports.leases), ports.root);
    lease
        .acquire(ports.workspace.clone(), None, SessionId::new())
        .expect("first child");
    lease
        .acquire(ports.workspace.clone(), None, SessionId::new())
        .expect("second child is the same holder");
}

#[test]
fn a_third_party_sees_busy_while_the_root_holds() {
    let ports = LeaseFixture::new();
    let lease = RootLease::new(Arc::clone(&ports.leases), ports.root);
    lease
        .acquire(ports.workspace.clone(), None, SessionId::new())
        .expect("root lease");
    let error = ports
        .leases
        .acquire(ports.workspace.clone(), None, SessionId::new())
        .expect_err("another session is refused");
    assert!(matches!(
        error,
        rsia_core::tools::fs::LeaseError::Busy { .. }
    ));
}

// AC-7：同一 worktree 上的兄弟共享一个 checkout 键；另一个 worktree 另起一行，
// 但两行的持有者仍是委派根。
#[test]
fn the_root_lease_shares_one_checkout_key_across_siblings() {
    let ports = LeaseFixture::new();
    let lease = RootLease::new(Arc::clone(&ports.leases), ports.root);
    lease
        .acquire(
            ports.workspace.clone(),
            Some("/repos/x/.worktrees/y"),
            SessionId::new(),
        )
        .expect("first child");
    lease
        .acquire(
            ports.workspace.clone(),
            Some("/repos/x/.worktrees/y"),
            SessionId::new(),
        )
        .expect("second child");
    assert_eq!(ports.lease_rows(), 1);
    assert_eq!(ports.held_session(), Some(ports.root));

    lease
        .acquire(ports.workspace.clone(), Some("/repos/x"), SessionId::new())
        .expect("another worktree");
    assert_eq!(ports.lease_rows(), 2);
    assert_eq!(ports.held_sessions(), vec![ports.root, ports.root]);
}
