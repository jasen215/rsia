//! The shell command policy and sandbox promise derived from one probe.
//!
//! Keeping this beside the turn bundle would push `tooling.rs` past its line
//! budget; the values are pure functions of the frozen roots and report.

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::WorkspaceWriteDefault;
use rsia_core::sandbox::writable::EffectiveWritableRoots;
use rsia_core::sandbox::{DimensionState, NetworkEgress, ProbeReport};
use rsia_core::tools::shell::{
    CommandPolicy, ExecutionBackend, SandboxCapabilities, ShellOrigin, WorkspaceBoundExecution,
    WriteApproval,
};
use rsia_protocol::{RootMode, SandboxMode};

/// The shell command policy derived from the frozen roots.
#[expect(
    clippy::too_many_arguments,
    reason = "the frozen turn inputs stay explicit at each call site"
)]
pub(super) fn command_policy(
    roots: &[WorkspaceRoot],
    mode: SandboxMode,
    capabilities: SandboxCapabilities,
    workspace_write: WorkspaceWriteDefault,
    execution: ExecutionBackend,
    origin: ShellOrigin,
    policy_paths: rsia_core::tools::shell::PolicyPathSet,
    writable: EffectiveWritableRoots,
    workspace_bound: Option<WorkspaceBoundExecution>,
) -> CommandPolicy {
    let read = roots.iter().map(|root| root.path.clone()).collect();
    let write = roots
        .iter()
        .filter(|root| root.mode == RootMode::Rw)
        .map(|root| root.path.clone())
        .collect();
    let read_only = roots
        .iter()
        .filter(|root| root.mode == RootMode::Ro)
        .map(|root| root.path.clone())
        .collect();
    let has_private_temp = writable.private_temp.is_some();
    let mut policy = CommandPolicy::new(read, write, read_only).with_writable(writable);
    policy.capabilities = capabilities;
    policy.sandbox_mode = mode;
    policy.execution = execution;
    policy.origin = origin;
    policy.policy_paths = policy_paths;
    if execution == ExecutionBackend::Host {
        policy.env_model = rsia_core::tools::shell::EnvModel::Inherit;
    }
    policy.write_approval = match workspace_write {
        WorkspaceWriteDefault::Ask => WriteApproval::All,
        WorkspaceWriteDefault::Auto => WriteApproval::Bounded,
    };
    if let Some(posture) = workspace_bound
        && execution != ExecutionBackend::Host
        && capabilities.files
        && has_private_temp
    {
        policy = policy.with_workspace_bound(posture);
    }
    policy
}

/// The boundaries this turn's probe result actually enforces (spec 45.9 §3.2).
///
/// The policy input. Callers derive the `SandboxPromise` early-exit summary
/// from the same value, so one probe report is mapped once (spec 45.9 §2.1.2).
pub(super) fn sandbox_capabilities(
    mode: SandboxMode,
    report: Option<&ProbeReport>,
) -> SandboxCapabilities {
    if mode == SandboxMode::DangerFullAccess {
        return SandboxCapabilities::danger_full_access();
    }
    let Some(report) = report else {
        return SandboxCapabilities::unavailable();
    };
    if report.dimensions.files != DimensionState::Full {
        return SandboxCapabilities::unavailable();
    }
    match report.network_egress {
        // 139: the file boundary holds, but egress is a policy choice rather
        // than an enforced boundary.
        NetworkEgress::Allow => SandboxCapabilities::files_only_allow(),
        // 139.1: files remain the only fully isolated axis; network is bounded
        // by a proxy allowlist, not isolated.
        NetworkEgress::Proxy => {
            // Spec 45.9 §3.1: a proxy backend that cannot constrain sockets
            // must report the network axis `Unavailable`, never claim the
            // allowlist. Today's backends satisfy this; the assertion keeps a
            // future backend from silently widening containment.
            debug_assert_eq!(
                report.dimensions.sockets,
                DimensionState::Full,
                "a proxy backend that cannot constrain sockets must report network Unavailable"
            );
            SandboxCapabilities::files_only_proxy()
        }
        NetworkEgress::Deny => {
            if report.dimensions.network == DimensionState::Full
                && report.dimensions.sockets == DimensionState::Full
            {
                SandboxCapabilities::enforced()
            } else {
                SandboxCapabilities::unavailable()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rsia_core::permissions::WorkspaceWriteDefault;
    use rsia_core::sandbox::{
        BackendPreference, DimensionState, NetworkEgress, SandboxBackend, SandboxDimensions,
    };
    use rsia_core::tools::shell::{SandboxCapabilities, SandboxPromise, WriteApproval};
    use rsia_protocol::{BlobRef, SandboxMode, Timestamp};

    use super::{ProbeReport, command_policy, sandbox_capabilities};
    use rsia_core::sandbox::writable::EffectiveWritableRoots;
    use rsia_core::tools::shell::{ExecutionBackend, ShellOrigin};

    fn report_stub(dimensions: SandboxDimensions) -> ProbeReport {
        ProbeReport {
            requested: BackendPreference::Auto,
            selected: SandboxBackend::None,
            enforcement: dimensions.enforcement(),
            dimensions,
            attempts: Vec::new(),
            fallback: false,
            abi: None,
            kernel: None,
            platform: "test".to_owned(),
            probed_at: Timestamp::from_millis(0),
            config_hash: BlobRef::parse(&"0".repeat(64)).expect("a zero digest"),
            network_egress: NetworkEgress::Deny,
            bridge: None,
        }
    }

    fn report_with_egress(mut report: ProbeReport, egress: NetworkEgress) -> ProbeReport {
        report.network_egress = egress;
        report
    }

    #[test]
    fn the_probe_maps_to_capabilities_and_their_summary() {
        let full = report_stub(SandboxDimensions::full());
        let proxy = report_with_egress(
            report_stub(SandboxDimensions {
                files: DimensionState::Full,
                network: DimensionState::Partial,
                sockets: DimensionState::Full,
                process: DimensionState::Full,
            }),
            NetworkEgress::Proxy,
        );
        let allow = report_with_egress(full.clone(), NetworkEgress::Allow);
        let allow_partial = report_with_egress(
            report_stub(SandboxDimensions {
                files: DimensionState::Full,
                network: DimensionState::Partial,
                sockets: DimensionState::Partial,
                process: DimensionState::Full,
            }),
            NetworkEgress::Allow,
        );
        let partial_files = report_with_egress(
            report_stub(SandboxDimensions {
                files: DimensionState::Partial,
                ..SandboxDimensions::full()
            }),
            NetworkEgress::Allow,
        );
        let deny_partial_network = report_stub(SandboxDimensions {
            files: DimensionState::Full,
            network: DimensionState::Partial,
            sockets: DimensionState::Full,
            process: DimensionState::Full,
        });

        for (mode, report, capabilities, promise) in [
            (
                SandboxMode::WorkspaceWrite,
                Some(full.clone()),
                SandboxCapabilities::enforced(),
                SandboxPromise::Enforced,
            ),
            (
                SandboxMode::WorkspaceWrite,
                Some(proxy),
                SandboxCapabilities::files_only_proxy(),
                SandboxPromise::FilesOnly,
            ),
            (
                SandboxMode::WorkspaceWrite,
                Some(allow),
                SandboxCapabilities::files_only_allow(),
                SandboxPromise::FilesOnly,
            ),
            (
                SandboxMode::WorkspaceWrite,
                Some(allow_partial),
                SandboxCapabilities::files_only_allow(),
                SandboxPromise::FilesOnly,
            ),
            (
                SandboxMode::WorkspaceWrite,
                Some(partial_files),
                SandboxCapabilities::unavailable(),
                SandboxPromise::Unavailable,
            ),
            (
                SandboxMode::WorkspaceWrite,
                Some(deny_partial_network),
                SandboxCapabilities::unavailable(),
                SandboxPromise::Unavailable,
            ),
            (
                SandboxMode::WorkspaceWrite,
                None,
                SandboxCapabilities::unavailable(),
                SandboxPromise::Unavailable,
            ),
            (
                SandboxMode::DangerFullAccess,
                Some(full),
                SandboxCapabilities::danger_full_access(),
                SandboxPromise::DangerFullAccess,
            ),
        ] {
            let actual = sandbox_capabilities(mode, report.as_ref());
            assert_eq!(actual, capabilities, "{mode:?}");
            assert_eq!(actual.summary(), promise, "{mode:?}");
        }
    }

    #[test]
    fn workspace_bound_requires_real_process_files_and_private_temp() {
        use rsia_core::domain::WorkspaceRoot;
        use rsia_core::sandbox::SandboxBackend;
        use rsia_core::sandbox::writable::PrivateTempRoot;
        use rsia_core::tools::shell::WorkspaceBoundExecution;
        use rsia_protocol::RootMode;
        let posture = WorkspaceBoundExecution {
            protected: rsia_core::tools::shell::PolicyPathSet::default(),
            workspace_generation: 1,
        };
        let roots = vec![WorkspaceRoot {
            path: "/workspace".into(),
            mode: RootMode::Rw,
            primary: true,
        }];
        let writable = EffectiveWritableRoots::resolve(
            &roots,
            SandboxMode::WorkspaceWrite,
            &[],
            &[],
            PrivateTempRoot::for_backend(SandboxBackend::Seatbelt, std::path::Path::new("/data")),
        );
        let unavailable = command_policy(
            &roots,
            SandboxMode::WorkspaceWrite,
            SandboxCapabilities::unavailable(),
            WorkspaceWriteDefault::Auto,
            ExecutionBackend::Process,
            ShellOrigin::Agent,
            rsia_core::tools::shell::PolicyPathSet::default(),
            writable.clone(),
            Some(posture.clone()),
        );
        assert!(unavailable.workspace_bound.is_none());
        let no_temp = command_policy(
            &roots,
            SandboxMode::WorkspaceWrite,
            SandboxCapabilities::enforced(),
            WorkspaceWriteDefault::Auto,
            ExecutionBackend::Process,
            ShellOrigin::Agent,
            rsia_core::tools::shell::PolicyPathSet::default(),
            EffectiveWritableRoots::resolve(&roots, SandboxMode::WorkspaceWrite, &[], &[], None),
            Some(posture.clone()),
        );
        assert!(no_temp.workspace_bound.is_none());
        let contained = command_policy(
            &roots,
            SandboxMode::WorkspaceWrite,
            SandboxCapabilities::enforced(),
            WorkspaceWriteDefault::Auto,
            ExecutionBackend::Process,
            ShellOrigin::Agent,
            rsia_core::tools::shell::PolicyPathSet::default(),
            writable,
            Some(posture),
        );
        assert!(contained.workspace_bound.is_some());
    }

    #[test]
    fn workspace_write_ask_sets_the_shell_write_approval() {
        let policy = command_policy(
            &[],
            SandboxMode::WorkspaceWrite,
            SandboxCapabilities::enforced(),
            WorkspaceWriteDefault::Ask,
            ExecutionBackend::Process,
            ShellOrigin::Agent,
            rsia_core::tools::shell::PolicyPathSet::default(),
            EffectiveWritableRoots::resolve(&[], SandboxMode::WorkspaceWrite, &[], &[], None),
            None,
        );
        assert_eq!(policy.write_approval, WriteApproval::All);
        let policy = command_policy(
            &[],
            SandboxMode::WorkspaceWrite,
            SandboxCapabilities::enforced(),
            WorkspaceWriteDefault::Auto,
            ExecutionBackend::Process,
            ShellOrigin::Agent,
            rsia_core::tools::shell::PolicyPathSet::default(),
            EffectiveWritableRoots::resolve(&[], SandboxMode::WorkspaceWrite, &[], &[], None),
            None,
        );
        assert_eq!(policy.write_approval, WriteApproval::Bounded);
    }
}
