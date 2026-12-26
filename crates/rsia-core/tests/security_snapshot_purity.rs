//! 315.3 purity: repeatable reads for a fixed clock and no ambient effects.
//! Covers P-01 and P-02 from the implementation plan.

mod security_snapshot_support;

use rsia_core::security::SecurityPublication;
use rsia_protocol::security::{PolicyEpoch, PolicyNarrowingReason};
use security_snapshot_support::*;

const PUBLISH_SOURCE: &str = include_str!("../src/security/publish.rs");

#[test]
fn snapshot_fields_are_repeatable_for_a_fixed_clock() {
    let reasons = vec![PolicyNarrowingReason::Ceiling];
    let publication = SecurityPublication::new();
    expect_published(
        publication.publish_policy(
            PolicyEpoch(0),
            &policy_publication(
                &subject_a(),
                WORKSPACE_ID,
                active_policy(),
                reasons.clone(),
                T0_MS,
            ),
        ),
        1,
    );
    let first = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    for _ in 0..100 {
        let again = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
        assert_eq!(again.snapshot.snapshot_id, first.snapshot.snapshot_id);
        assert_eq!(*again.snapshot, *first.snapshot);
        assert_eq!(again.narrowed_reasons, first.narrowed_reasons);
    }

    let other = SecurityPublication::new();
    expect_published(
        other.publish_policy(
            PolicyEpoch(0),
            &policy_publication(&subject_a(), WORKSPACE_ID, active_policy(), reasons, T0_MS),
        ),
        1,
    );
    let second = expect_snapshot(other.snapshot_for(&subject_a(), timestamp(T0_MS)));
    assert_eq!(second.snapshot.policy_digest, first.snapshot.policy_digest);
    assert_eq!(second.snapshot.policy_epoch, first.snapshot.policy_epoch);
    assert_eq!(
        second.snapshot.requested_policy,
        first.snapshot.requested_policy
    );
    assert_eq!(second.snapshot.active_policy, first.snapshot.active_policy);
    assert_eq!(second.snapshot.frozen_at, first.snapshot.frozen_at);
    assert_eq!(
        second.snapshot.evaluator_version,
        first.snapshot.evaluator_version
    );
    assert_eq!(second.snapshot.subject, first.snapshot.subject);
    assert_eq!(second.narrowed_reasons, first.narrowed_reasons);
    assert_ne!(second.snapshot.snapshot_id, first.snapshot.snapshot_id);
}

#[test]
fn publication_module_reads_no_clock_fs_env_network() {
    let forbidden = [
        "std::time",
        "std::fs",
        "std::env",
        "std::net",
        "std::process",
        "std::thread",
        "SystemTime",
        "Instant",
        "rand",
        "unsafe",
        "read_to_string",
        "fs::",
        "env::",
        "net::",
        "File::",
        "Command::",
        "Utc",
        "Local::now",
    ];
    for pattern in forbidden {
        assert!(
            !PUBLISH_SOURCE.contains(pattern),
            "publish.rs contains forbidden ambient effect pattern {pattern:?}"
        );
    }
}
