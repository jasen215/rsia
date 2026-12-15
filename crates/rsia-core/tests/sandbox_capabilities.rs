#![allow(dead_code, unused_imports)]
use rsia_core::tools::shell::{NetworkBoundary, SandboxCapabilities, SandboxPromise};

#[test]
fn the_five_constructors_map_to_the_frozen_summaries() {
    for (caps, promise) in [
        (SandboxCapabilities::enforced(), SandboxPromise::Enforced),
        (
            SandboxCapabilities::files_only_proxy(),
            SandboxPromise::FilesOnly,
        ),
        (
            SandboxCapabilities::files_only_allow(),
            SandboxPromise::FilesOnly,
        ),
        (
            SandboxCapabilities::unavailable(),
            SandboxPromise::Unavailable,
        ),
        (
            SandboxCapabilities::danger_full_access(),
            SandboxPromise::DangerFullAccess,
        ),
    ] {
        assert_eq!(caps.summary(), promise, "{caps:?}");
    }
}

#[test]
fn an_unmodelled_pair_summarizes_as_unavailable() {
    let caps = SandboxCapabilities {
        files: true,
        network: NetworkBoundary::Unavailable,
    };
    assert_eq!(caps.summary(), SandboxPromise::Unavailable);
}

#[test]
fn an_unmodelled_pair_still_labels_its_real_axes() {
    for (caps, label) in [
        (
            SandboxCapabilities {
                files: true,
                network: NetworkBoundary::Unavailable,
            },
            "files:full,network:unavailable",
        ),
        (
            SandboxCapabilities {
                files: false,
                network: NetworkBoundary::Isolated,
            },
            "files:none,network:isolated",
        ),
        (
            SandboxCapabilities {
                files: false,
                network: NetworkBoundary::Allowlisted,
            },
            "files:none,network:allowlisted",
        ),
    ] {
        assert_eq!(caps.label(), label);
    }
}

#[test]
fn labels_name_both_axes_for_the_audit() {
    assert_eq!(
        SandboxCapabilities::enforced().label(),
        "files:full,network:isolated"
    );
    assert_eq!(
        SandboxCapabilities::files_only_proxy().label(),
        "files:full,network:allowlisted"
    );
    assert_eq!(
        SandboxCapabilities::files_only_allow().label(),
        "files:full,network:open"
    );
    assert_eq!(
        SandboxCapabilities::unavailable().label(),
        "files:none,network:unavailable"
    );
    assert_eq!(
        SandboxCapabilities::danger_full_access().label(),
        "files:none,network:open"
    );
}
