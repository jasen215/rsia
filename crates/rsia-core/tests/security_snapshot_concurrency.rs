//! 315.3 §3.1 concurrency: one identity per (subject, epoch), exact successors
//! for concurrent commits and single-winner predecessor CAS for publications.
//! Covers S-20 to S-24 from the implementation plan.

mod security_snapshot_support;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Barrier, Mutex};
use std::thread;

use rsia_core::security::{PolicyPublish, PolicyPublishError, SecurityPublication};
use rsia_protocol::security::{PolicyDigest, PolicyEpoch, PolicyNarrowingReason, SnapshotId};
use security_snapshot_support::*;

/// Cap on recorded reads so a slow CI machine cannot grow the sample without
/// bound while the reader threads spin.
const SAMPLE_LIMIT: usize = 4096;

#[test]
fn concurrent_reads_return_one_snapshot_identity() {
    let publication = SecurityPublication::new();
    publish_initial(&publication);
    let barrier = Barrier::new(16);
    let publication = &publication;

    let reads = thread::scope(|scope| {
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });

    let first = &reads[0];
    for read in &reads {
        assert_eq!(read.snapshot.snapshot_id, first.snapshot.snapshot_id);
        assert!(std::sync::Arc::ptr_eq(&read.snapshot, &first.snapshot));
    }
    assert_eq!(publication.epoch(), PolicyEpoch(1));
}

#[test]
fn concurrent_grant_commits_produce_exact_successors() {
    let publication = SecurityPublication::new();
    publish_initial(&publication);
    let barrier = Barrier::new(8);
    let publication = &publication;

    let epochs = thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|index| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let grant =
                        session_grant(&grant_id(index).to_string(), &subject_b(), WORKSPACE_ID);
                    publication
                        .commit_grants(|draft| {
                            draft.push(grant);
                            Ok::<(), ()>(())
                        })
                        .map(|snapshot| snapshot.policy_epoch)
                        .map_err(|error| format!("{error:?}"))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });

    let mut epochs: Vec<PolicyEpoch> = epochs
        .into_iter()
        .map(|result| result.unwrap_or_else(|error| panic!("commit failed: {error}")))
        .collect();
    epochs.sort();
    assert_eq!(epochs, (2..=9).map(PolicyEpoch).collect::<Vec<_>>());
    assert_eq!(publication.epoch(), PolicyEpoch(9));

    let grants = publication.grant_snapshot();
    assert_eq!(grants.grants.len(), 8);
    assert_eq!(grants.policy_epoch, PolicyEpoch(9));
    assert!(grants.grants.windows(2).all(|pair| pair[0].id < pair[1].id));
}

#[test]
fn concurrent_policy_publish_with_shared_predecessor_keeps_exactly_one() {
    let publication = SecurityPublication::new();
    publish_initial(&publication);
    let barrier = Barrier::new(2);
    let publication = &publication;

    let candidates = [
        (active_policy_always(), PolicyNarrowingReason::Ceiling),
        (active_policy_never(), PolicyNarrowingReason::Origin),
    ];
    let outcomes = thread::scope(|scope| {
        let handles: Vec<_> = candidates
            .iter()
            .map(|(active, reason)| {
                let active = active.clone();
                let reason = *reason;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let request = policy_publication(
                        &subject_a(),
                        WORKSPACE_ID,
                        active.clone(),
                        vec![reason],
                        T0_MS,
                    );
                    (
                        active,
                        reason,
                        publication.publish_policy(PolicyEpoch(1), &request),
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });

    let mut published = Vec::new();
    let mut stale = Vec::new();
    for (active, reason, result) in outcomes {
        match result {
            Ok(PolicyPublish::Published { epoch }) => {
                assert_eq!(epoch, PolicyEpoch(2));
                published.push((active, reason));
            }
            Err(PolicyPublishError::StalePredecessor { current }) => {
                assert_eq!(current, PolicyEpoch(2));
                stale.push(reason);
            }
            other => panic!("unexpected publication outcome: {other:?}"),
        }
    }
    assert_eq!(published.len(), 1);
    assert_eq!(stale.len(), 1);
    let (winner_active, winner_reason) = published.remove(0);
    assert_eq!(publication.epoch(), PolicyEpoch(2));

    let read = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    assert_eq!(read.snapshot.active_policy, winner_active);
    assert_eq!(
        read.snapshot.policy_digest,
        expected_digest(&winner_active, Vec::new())
    );
    assert_eq!(read.narrowed_reasons.as_ref(), &[winner_reason]);
}

#[test]
fn concurrent_commit_and_read_never_pair_epochs() {
    let publication = SecurityPublication::new();
    publish_initial(&publication);
    let done = AtomicBool::new(false);
    let records = Mutex::new(Vec::<(PolicyEpoch, PolicyEpoch, SnapshotId)>::new());

    thread::scope(|scope| {
        let mut readers = Vec::new();
        for _ in 0..4 {
            readers.push(scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    if let Ok(read) = publication.snapshot_for(&subject_a(), timestamp(T0_MS)) {
                        let mut records = records.lock().unwrap();
                        if records.len() < SAMPLE_LIMIT {
                            records.push((
                                read.snapshot.policy_epoch,
                                read.grant_snapshot.policy_epoch,
                                read.snapshot.snapshot_id,
                            ));
                        }
                    }
                }
            }));
        }
        for index in 0..20 {
            let grant = turn_grant(
                &grant_id(index).to_string(),
                &subject_a(),
                WORKSPACE_ID,
                TURN_ID,
            );
            publication
                .commit_grants(|draft| {
                    draft.push(grant);
                    Ok::<(), ()>(())
                })
                .unwrap();
        }
        // Wait for one sampled read before readers stop, so the assertions below
        // never depend on how the threads happen to be scheduled.
        while records.lock().unwrap().is_empty() {
            thread::yield_now();
        }
        done.store(true, Ordering::SeqCst);
        for reader in readers {
            reader.join().unwrap();
        }
    });

    assert_eq!(publication.epoch(), PolicyEpoch(21));
    let records = records.into_inner().unwrap();
    assert!(!records.is_empty());

    let mut ids_by_epoch: HashMap<PolicyEpoch, SnapshotId> = HashMap::new();
    for (snapshot_epoch, grant_epoch, snapshot_id) in &records {
        assert_eq!(
            snapshot_epoch, grant_epoch,
            "a read pairs the snapshot with the same-epoch grant view"
        );
        match ids_by_epoch.entry(*snapshot_epoch) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(*snapshot_id);
            }
            std::collections::hash_map::Entry::Occupied(entry) => {
                assert_eq!(entry.get(), snapshot_id);
            }
        }
    }
    let distinct_ids: HashSet<SnapshotId> = ids_by_epoch.values().copied().collect();
    assert_eq!(distinct_ids.len(), ids_by_epoch.len());
}

#[test]
fn concurrent_policy_publishes_yield_one_identity_per_epoch() {
    let publication = SecurityPublication::new();
    let expected_by_epoch: Mutex<HashMap<PolicyEpoch, PolicyDigest>> = Mutex::new(HashMap::new());
    let initial = active_policy();
    expect_published(
        publication.publish_policy(
            PolicyEpoch(0),
            &policy_publication(
                &subject_a(),
                WORKSPACE_ID,
                initial.clone(),
                Vec::new(),
                T0_MS,
            ),
        ),
        1,
    );
    expected_by_epoch
        .lock()
        .unwrap()
        .insert(PolicyEpoch(1), expected_digest(&initial, Vec::new()));
    let done = AtomicBool::new(false);
    let records = Mutex::new(Vec::<(PolicyEpoch, SnapshotId, PolicyDigest)>::new());

    thread::scope(|scope| {
        let mut readers = Vec::new();
        for _ in 0..4 {
            readers.push(scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    if let Ok(read) = publication.snapshot_for(&subject_a(), timestamp(T0_MS)) {
                        let mut records = records.lock().unwrap();
                        if records.len() < SAMPLE_LIMIT {
                            records.push((
                                read.snapshot.policy_epoch,
                                read.snapshot.snapshot_id,
                                read.snapshot.policy_digest.clone(),
                            ));
                        }
                    }
                }
            }));
        }
        for index in 0..20 {
            let content = if index % 2 == 0 {
                active_policy_always()
            } else {
                active_policy()
            };
            loop {
                let expected = publication.epoch();
                let request = policy_publication(
                    &subject_a(),
                    WORKSPACE_ID,
                    content.clone(),
                    Vec::new(),
                    T0_MS,
                );
                match publication.publish_policy(expected, &request) {
                    Ok(PolicyPublish::Published { epoch }) => {
                        expected_by_epoch
                            .lock()
                            .unwrap()
                            .insert(epoch, expected_digest(&content, Vec::new()));
                        break;
                    }
                    Ok(PolicyPublish::Unchanged { .. }) => break,
                    Err(PolicyPublishError::StalePredecessor { .. }) => continue,
                    Err(error) => panic!("unexpected publish error: {error:?}"),
                }
            }
        }
        // Wait for one sampled read before readers stop, so the assertions below
        // never depend on how the threads happen to be scheduled.
        while records.lock().unwrap().is_empty() {
            thread::yield_now();
        }
        done.store(true, Ordering::SeqCst);
        for reader in readers {
            reader.join().unwrap();
        }
    });

    assert_eq!(publication.epoch(), PolicyEpoch(21));
    let expected_by_epoch = expected_by_epoch.into_inner().unwrap();
    let records = records.into_inner().unwrap();
    assert!(!records.is_empty());

    let mut ids_by_epoch: HashMap<PolicyEpoch, SnapshotId> = HashMap::new();
    for (epoch, snapshot_id, digest) in &records {
        match ids_by_epoch.entry(*epoch) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(*snapshot_id);
            }
            std::collections::hash_map::Entry::Occupied(entry) => {
                assert_eq!(entry.get(), snapshot_id);
            }
        }
        assert_eq!(expected_by_epoch.get(epoch), Some(digest));
    }
}
