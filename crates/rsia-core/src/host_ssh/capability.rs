//! Host SSH capability discovery (spec 259 §9).

use std::collections::BTreeMap;

use rsia_protocol::methods::views::{HostCapabilityState, HostSshStatusView};

use crate::config::ResolvedSshHost;

/// Build the capability view from the resolved profiles and platform facts.
///
/// A profile that cannot pass `validate_files` does not make the host path
/// available; the reason names the missing file. Sandbox SSH is always
/// `denied` because the product decision is host-only.
#[must_use]
pub fn capability_view(
    profiles: Option<&BTreeMap<String, ResolvedSshHost>>,
    platform_supported: bool,
    ssh_available: bool,
    sandbox_git_https: HostCapabilityState,
) -> HostSshStatusView {
    let mut reasons = Vec::new();
    let mut host = HostCapabilityState::Unavailable;
    let profiles = profiles.filter(|profiles| !profiles.is_empty());
    if !platform_supported {
        reasons.push("unsupported_platform".to_owned());
    } else if profiles.is_none() {
        reasons.push("ssh_host_profile_missing".to_owned());
    } else if !ssh_available {
        reasons.push("openssh_missing".to_owned());
    } else if profiles.is_some_and(|profiles| {
        profiles
            .values()
            .any(|profile| profile.validate_files().is_ok())
    }) {
        host = HostCapabilityState::Available;
    } else if let Some(profile) = profiles.and_then(|profiles| profiles.values().next()) {
        reasons.push(match profile.validate_files() {
            Ok(()) => "identity_file_missing".to_owned(),
            Err(error) => match error.field.as_deref() {
                Some(field) if field.ends_with("known_hosts") => "known_hosts_missing".to_owned(),
                _ => "identity_file_missing".to_owned(),
            },
        });
    }

    match sandbox_git_https {
        HostCapabilityState::Available => reasons.push("git_https_provided_by_sandbox".to_owned()),
        HostCapabilityState::Unavailable => reasons.push("git_https_unavailable".to_owned()),
        HostCapabilityState::Denied => reasons.push("git_https_denied_by_policy".to_owned()),
    }
    reasons.push("sandbox_ssh_denied_by_policy".to_owned());
    // Host shell Git over SSH is open under spec 313.3 §3.1.1; the guarantee
    // comes from the controlled mediation and audit, not OS isolation.
    reasons.push("host_git_over_ssh_open".to_owned());

    HostSshStatusView {
        host_git_ssh: host,
        host_bare_ssh: host,
        sandbox_git_https,
        sandbox_ssh: HostCapabilityState::Denied,
        execution_target: "host".to_owned(),
        authentication_refs: vec!["host_identity_file".to_owned()],
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;

    use rsia_protocol::methods::views::HostCapabilityState;

    use super::capability_view;
    use crate::config::ResolvedSshHost;

    fn profile(root: &std::path::Path) -> ResolvedSshHost {
        let identity = root.join("id_ed25519");
        let known = root.join("known_hosts");
        fs::write(&identity, b"key").unwrap();
        fs::write(&known, b"host ssh-ed25519 AAAA\n").unwrap();
        ResolvedSshHost {
            id: "host".into(),
            address: "127.0.0.1".into(),
            user: "git".into(),
            port: 22,
            identity_file: identity,
            known_hosts: known,
            timeout_ms: 30_000,
        }
    }

    fn profiles(profile: ResolvedSshHost) -> BTreeMap<String, ResolvedSshHost> {
        [("host".to_owned(), profile)].into()
    }

    #[test]
    fn no_profiles_reports_unavailable_with_profile_missing() {
        let view = capability_view(None, true, true, HostCapabilityState::Available);
        assert_eq!(view.host_git_ssh, HostCapabilityState::Unavailable);
        assert_eq!(view.host_bare_ssh, HostCapabilityState::Unavailable);
        assert_eq!(view.sandbox_ssh, HostCapabilityState::Denied);
        assert_eq!(view.execution_target, "host");
        assert!(
            view.reasons
                .iter()
                .any(|reason| reason == "ssh_host_profile_missing")
        );
    }

    #[test]
    fn an_unsupported_platform_reports_unavailable_with_platform_reason() {
        let root = tempfile::tempdir().unwrap();
        let view = capability_view(
            Some(&profiles(profile(root.path()))),
            false,
            true,
            HostCapabilityState::Available,
        );
        assert_eq!(view.host_git_ssh, HostCapabilityState::Unavailable);
        assert!(
            view.reasons
                .iter()
                .any(|reason| reason == "unsupported_platform")
        );
    }

    #[test]
    fn a_missing_openssh_reports_unavailable_with_binary_reason() {
        let root = tempfile::tempdir().unwrap();
        let view = capability_view(
            Some(&profiles(profile(root.path()))),
            true,
            false,
            HostCapabilityState::Available,
        );
        assert_eq!(view.host_bare_ssh, HostCapabilityState::Unavailable);
        assert!(
            view.reasons
                .iter()
                .any(|reason| reason == "openssh_missing")
        );
    }

    #[test]
    fn a_resolved_profile_and_supported_platform_report_available() {
        let root = tempfile::tempdir().unwrap();
        let view = capability_view(
            Some(&profiles(profile(root.path()))),
            true,
            true,
            HostCapabilityState::Available,
        );
        assert_eq!(view.host_git_ssh, HostCapabilityState::Available);
        assert_eq!(view.host_bare_ssh, HostCapabilityState::Available);
        assert_eq!(view.authentication_refs, ["host_identity_file"]);
    }

    #[test]
    fn a_missing_identity_file_reports_unavailable_with_identity_reason() {
        let root = tempfile::tempdir().unwrap();
        let mut profile = profile(root.path());
        profile.identity_file = root.path().join("missing");
        let view = capability_view(
            Some(&profiles(profile)),
            true,
            true,
            HostCapabilityState::Available,
        );
        assert_eq!(view.host_git_ssh, HostCapabilityState::Unavailable);
        assert!(
            view.reasons
                .iter()
                .any(|reason| reason == "identity_file_missing")
        );
    }

    #[test]
    fn the_host_shell_git_over_ssh_surface_is_disclosed_without_the_pin() {
        let view = capability_view(None, true, true, HostCapabilityState::Available);
        assert_eq!(
            view.reasons
                .iter()
                .filter(|reason| reason.as_str() == "host_git_over_ssh_open")
                .count(),
            1
        );
        assert_eq!(
            view.reasons.last().map(String::as_str),
            Some("host_git_over_ssh_open")
        );
        for forbidden in ["BatchMode", "ConnectTimeout", "ssh -T", "IdentityFile"] {
            assert!(
                !view.reasons.iter().any(|reason| reason.contains(forbidden)),
                "{forbidden} leaked into reasons"
            );
        }
    }

    #[test]
    fn sandbox_ssh_is_always_denied() {
        for profiles in [None, Some(BTreeMap::new())] {
            let view =
                capability_view(profiles.as_ref(), false, false, HostCapabilityState::Denied);
            assert_eq!(view.sandbox_ssh, HostCapabilityState::Denied);
        }
        let root = tempfile::tempdir().unwrap();
        let view = capability_view(
            Some(&profiles(profile(root.path()))),
            true,
            true,
            HostCapabilityState::Available,
        );
        assert_eq!(view.sandbox_ssh, HostCapabilityState::Denied);
    }
}
