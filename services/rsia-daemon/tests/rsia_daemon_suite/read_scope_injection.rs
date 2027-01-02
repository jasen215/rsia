#![allow(dead_code, unused_imports)]
//! The daemon's read-scope injection and fail-closed path (spec 309 AC-4, AC-6, AC-7).

use crate::support;

use rsia_core::sandbox::{SandboxAuditKind, SandboxConfig};
use rsia_protocol::security::ReadScope;
use support::method_fixture::{Fixture, files_only_sandbox};

fn full_disk_process_fixture() -> Fixture {
    Fixture::new_with_sandbox_config(
        Vec::new(),
        SandboxConfig {
            read_scope: ReadScope::FullDisk,
            ..files_only_sandbox()
        },
    )
}

#[test]
fn a_missing_frozen_snapshot_fails_closed_to_scoped() {
    let fixture = full_disk_process_fixture();
    let scoped = fixture
        .runtime
        .sandbox_for(fixture.session)
        .expect("the process sandbox");
    assert_eq!(scoped.config().read_scope, ReadScope::Scoped);
    assert_eq!(
        scoped.session_status_view().read_scope,
        Some(ReadScope::Scoped)
    );
}

#[test]
fn a_frozen_policy_scope_is_injected_once_and_derived_everywhere() {
    let fixture = full_disk_process_fixture();
    let full = fixture
        .runtime
        .sandbox_for_scope(fixture.session, ReadScope::FullDisk)
        .expect("the scoped sandbox");
    assert_eq!(full.config().read_scope, ReadScope::FullDisk);
    assert_eq!(
        full.session_status_view().read_scope,
        Some(ReadScope::FullDisk)
    );
}

#[test]
fn external_read_audit_does_not_add_a_sandbox_audit_kind() {
    let kinds = [
        SandboxAuditKind::Violation,
        SandboxAuditKind::AllowUnavailable,
        SandboxAuditKind::ExtraWritePath,
        SandboxAuditKind::NetworkEgressAllowed,
        SandboxAuditKind::NetworkProxyStarted,
        SandboxAuditKind::NetworkProxyStopped,
        SandboxAuditKind::NetworkProxyDenied,
    ];
    let rendered: Vec<_> = kinds.iter().map(|kind| kind.as_str()).collect();
    assert_eq!(
        rendered,
        vec![
            "violation",
            "allow_unavailable",
            "extra_write_path",
            "network_egress_allowed",
            "network_proxy_started",
            "network_proxy_stopped",
            "network_proxy_denied",
        ]
    );
}
