//! The `security` posture line: the effective default profile, its preset
//! approval, the sandbox and egress words from `security.status`, a
//! credential count, and the daemon-level policy projection tokens
//! (`epoch`, `evaluator`, `integrity`).
//!
//! The daemon owns every runtime fact; this module only reads the already
//! projected `security.status` view and the lenient `config.toml` projection.
//! It never recomputes execution policy and never prints a credential value,
//! a secret reference, or a URL. Warnings name a configuration key and, when
//! one exists, a single existing remediation.

use std::path::Path;

use rsia_protocol::{
    ApprovalPolicy, CredentialStatusView, NetworkEgressView, PolicyIntegrityView,
    SecurityStatusView,
};
use rsia_provider::config::{DeploymentView, SecurityProfile, read_deployment};

use super::{Check, CheckStatus};

/// Build the `security` check from a daemon view and the local config file.
///
/// The caller shares one `security.status` result across the `security`,
/// `sandbox`, and `mcp` checks. An unreadable config still reports the daemon
/// facts; the line is then `unavailable`.
pub(super) fn check_security(
    status: Result<&SecurityStatusView, &'static str>,
    credentials: Option<&CredentialStatusView>,
    config: &Path,
) -> Check {
    let config = read_deployment(config).map_err(|error| error.to_string());
    security_check(status, credentials, config)
}

/// The pure form of [`check_security`], taking an already-read projection.
fn security_check(
    status: Result<&SecurityStatusView, &'static str>,
    credentials: Option<&CredentialStatusView>,
    config: Result<Option<DeploymentView>, String>,
) -> Check {
    let name = "security";
    let daemon_failed = status.is_err();
    let config_failed = config.is_err();
    // A missing table or field reads as the default, which is `on`
    // (spec 325 §3.6).
    let reconfirm = match &config {
        Ok(Some(view)) => view
            .permissions
            .as_ref()
            .and_then(|table| table.policy_baseline_reconfirm)
            .map_or("on", |on| if on { "on" } else { "off" }),
        Ok(None) => "on",
        Err(_) => "unknown",
    };

    let (profile, ceiling, warnings) = match config {
        Ok(Some(view)) => posture(&view),
        Ok(None) => (
            SecurityProfile::WorkspaceWrite.as_str().to_owned(),
            SecurityProfile::WorkspaceWrite.as_str().to_owned(),
            Vec::new(),
        ),
        Err(_) => ("unknown".to_owned(), "unknown".to_owned(), Vec::new()),
    };

    let sandbox = status.ok().and_then(|view| view.sandbox.as_ref());
    let selected = sandbox.map_or("unknown", |sandbox| sandbox.selected.as_str());
    let egress = egress_word(sandbox.and_then(|sandbox| sandbox.network_egress));

    let mut detail = format!(
        "profile={profile} max={ceiling} approval={} sandbox={selected} \
         egress={egress} credentials={} {} baseline_reconfirm={reconfirm}",
        approval_word(&profile),
        credential_summary(credentials),
        projection_tokens(status.ok()),
    );
    for warning in &warnings {
        detail.push_str("; ");
        detail.push_str(warning);
    }

    let check_status = if daemon_failed || config_failed {
        CheckStatus::Unavailable
    } else if !warnings.is_empty() {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };

    Check {
        name,
        status: check_status,
        detail,
    }
}

/// The daemon-level policy tokens appended after the existing posture words
/// (spec 315.5 §3.2 rules 1–2). Absent fields mean an older daemon.
fn projection_tokens(view: Option<&SecurityStatusView>) -> String {
    let epoch = view
        .and_then(|view| view.policy_epoch)
        .map_or("unavailable".to_owned(), |epoch| epoch.0.to_string());
    let evaluator = view
        .and_then(|view| view.evaluator_version)
        .map_or("unavailable".to_owned(), |version| version.0.to_string());
    let integrity = match view.and_then(|view| view.policy_integrity) {
        Some(PolicyIntegrityView::Match) => "match",
        Some(PolicyIntegrityView::Mismatch) => "mismatch",
        Some(PolicyIntegrityView::New) => "new",
        Some(PolicyIntegrityView::Unknown) | None => "unavailable",
    };
    format!("epoch={epoch} evaluator={evaluator} integrity={integrity}")
}

/// Resolve the reportable profile, its ceiling, and every static warning.
///
/// The default agent answers the report: the named default, else the only
/// agent, else the built-in `workspace-write`. A dangling default is ignored
/// and falls back like no default, which selects the only agent when exactly
/// one is configured.
fn posture(view: &DeploymentView) -> (String, String, Vec<String>) {
    let selected = view
        .default_agent
        .as_ref()
        .and_then(|id| view.agents.get(id))
        .or_else(|| {
            if view.agents.len() == 1 {
                view.agents.values().next()
            } else {
                None
            }
        });

    let profile = selected
        .and_then(|agent| agent.security_profile.as_deref())
        .and_then(SecurityProfile::parse)
        .map_or(
            SecurityProfile::WorkspaceWrite.as_str(),
            SecurityProfile::as_str,
        )
        .to_owned();
    let ceiling = selected.map_or_else(
        || profile.clone(),
        |agent| match agent.max_security_profile.as_deref() {
            Some(raw) => SecurityProfile::parse(raw)
                .map_or("unknown", SecurityProfile::as_str)
                .to_owned(),
            None => profile.clone(),
        },
    );

    let mut warnings = Vec::new();
    let mut any_danger_ceiling = false;
    for (id, agent) in &view.agents {
        let id = id.as_str();
        if agent.security_profile.as_deref() == Some(SecurityProfile::DangerFullAccess.as_str()) {
            warnings.push(format!(
                "invalid: agents.{id}.security_profile=danger-full-access; \
                 danger-full-access cannot be an agent default; run rsia config validate"
            ));
        }
        if let Some(raw) = agent.security_profile.as_deref()
            && SecurityProfile::parse(raw).is_none()
        {
            warnings.push(format!(
                "invalid: agents.{id}.security_profile={raw}; run rsia config validate"
            ));
        }
        if let Some(raw) = agent.max_security_profile.as_deref()
            && SecurityProfile::parse(raw).is_none()
        {
            warnings.push(format!(
                "invalid: agents.{id}.max_security_profile={raw}; run rsia config validate"
            ));
        }
        if agent.max_security_profile.as_deref() == Some(SecurityProfile::DangerFullAccess.as_str())
        {
            any_danger_ceiling = true;
            warnings.push(format!(
                "relaxed: agents.{id}.max_security_profile=danger-full-access allows local \
                 sessions to request danger-full-access; set \
                 agents.{id}.max_security_profile=\"workspace-write\" to narrow"
            ));
        }
    }

    let asks = view
        .permissions
        .as_ref()
        .and_then(|permissions| permissions.workspace_write.as_deref())
        == Some("ask");
    if asks && any_danger_ceiling {
        warnings.push(
            "conflict: permissions.workspace_write=ask never prompts under \
             danger-full-access (approval=never); remove permissions.workspace_write"
                .to_owned(),
        );
    }

    (profile, ceiling, warnings)
}

/// The preset approval for a profile, matching the core seed.
fn approval_word(profile: &str) -> &'static str {
    match SecurityProfile::parse(profile) {
        Some(SecurityProfile::ReadOnly | SecurityProfile::WorkspaceWrite) => {
            ApprovalPolicy::Ask.as_str()
        }
        Some(SecurityProfile::DangerFullAccess) => ApprovalPolicy::Never.as_str(),
        None => "unknown",
    }
}

/// The egress word, or `unknown` when the daemon reported none.
fn egress_word(egress: Option<NetworkEgressView>) -> &'static str {
    match egress {
        Some(NetworkEgressView::Deny) => "deny",
        Some(NetworkEgressView::Allow) => "allow",
        Some(NetworkEgressView::Proxy) => "proxy",
        None => "unknown",
    }
}

/// A credential presence count that never names a reference or a value.
fn credential_summary(credentials: Option<&CredentialStatusView>) -> String {
    let Some(credentials) = credentials else {
        return "unavailable".to_owned();
    };
    if credentials.entries.is_empty() {
        return "none".to_owned();
    }
    let present = credentials
        .entries
        .iter()
        .filter(|entry| entry.state == rsia_protocol::CredentialStateView::Present)
        .count();
    format!("{present}/{}", credentials.entries.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_protocol::{
        CredentialEntryView, CredentialStateView, EnforcementView, EstopScope, NetworkEgressView,
        SandboxBackendView, SandboxDimensionsView, SandboxPreferenceView, SandboxStatusView,
        SecurityStatusView, Timestamp,
    };
    use rsia_provider::config::{DeploymentAgentView, DeploymentPermissionsView, DeploymentView};

    fn agent(profile: Option<&str>, ceiling: Option<&str>) -> DeploymentAgentView {
        DeploymentAgentView {
            security_profile: profile.map(str::to_owned),
            max_security_profile: ceiling.map(str::to_owned),
            ..Default::default()
        }
    }

    fn deployment(
        default: Option<&str>,
        agents: &[(&str, DeploymentAgentView)],
        workspace_write: Option<&str>,
    ) -> DeploymentView {
        DeploymentView {
            default_agent: default.map(|id| rsia_protocol::AgentId::parse(id).unwrap()),
            agents: agents
                .iter()
                .map(|(id, view)| (rsia_protocol::AgentId::parse(id).unwrap(), view.clone()))
                .collect(),
            permissions: workspace_write.map(|value| DeploymentPermissionsView {
                workspace_write: Some(value.to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn status(egress: NetworkEgressView) -> SecurityStatusView {
        SecurityStatusView {
            execution: None,
            host_ssh: None,
            engaged: false,
            scope: EstopScope::Global,
            since: None,
            reason: None,
            sandbox: Some(SandboxStatusView {
                requested: SandboxPreferenceView::Auto,
                selected: SandboxBackendView::Bubblewrap,
                enforcement: EnforcementView::Full,
                dimensions: SandboxDimensionsView {
                    files: EnforcementView::Full,
                    network: EnforcementView::Full,
                    sockets: EnforcementView::Full,
                    process: EnforcementView::Full,
                },
                fallback: false,
                reasons: Vec::new(),
                abi: None,
                network_egress: Some(egress),
                network_proxy: None,
                scratch_tmp: None,
                read_scope: None,
                probed_at: Timestamp::from_millis(0),
            }),
            mcp: None,
            permissions: None,
            policy: None,
            policy_epoch: None,
            evaluator_version: None,
            policy_integrity: None,
            surfaces: None,
            posture: None,
        }
    }

    fn entry(state: CredentialStateView) -> CredentialEntryView {
        CredentialEntryView {
            secret_ref: "keychain:scout".to_owned(),
            consumer: "provider:scout".to_owned(),
            state,
        }
    }

    #[test]
    fn a_default_agent_reports_its_profile_and_preset_approval() {
        let config = deployment(
            Some("scout"),
            &[("scout", agent(Some("read-only"), Some("workspace-write")))],
            None,
        );
        let view = status(NetworkEgressView::Deny);
        let check = security_check(Ok(&view), None, Ok(Some(config)));
        assert_eq!(check.name, "security");
        assert_eq!(check.status, CheckStatus::Ok);
        assert!(
            check.detail.starts_with(
                "profile=read-only max=workspace-write approval=ask sandbox=bubblewrap egress=deny credentials=unavailable"
            ),
            "{}",
            check.detail
        );
    }

    #[test]
    fn an_agent_that_allows_danger_is_reported_as_a_relaxation() {
        let config = deployment(
            Some("scout"),
            &[("scout", agent(None, Some("danger-full-access")))],
            None,
        );
        let view = status(NetworkEgressView::Deny);
        let check = security_check(Ok(&view), None, Ok(Some(config)));
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check.detail.contains(
                "relaxed: agents.scout.max_security_profile=danger-full-access allows local sessions to request danger-full-access; set agents.scout.max_security_profile=\"workspace-write\" to narrow"
            ),
            "{}",
            check.detail
        );
    }

    #[test]
    fn ask_is_reported_as_ineffective_under_danger() {
        let config = deployment(
            Some("scout"),
            &[("scout", agent(None, Some("danger-full-access")))],
            Some("ask"),
        );
        let view = status(NetworkEgressView::Deny);
        let check = security_check(Ok(&view), None, Ok(Some(config)));
        assert!(
            check.detail.contains(
                "conflict: permissions.workspace_write=ask never prompts under danger-full-access (approval=never); remove permissions.workspace_write"
            ),
            "{}",
            check.detail
        );
    }

    #[test]
    fn an_invalid_profile_is_a_warning_not_a_guess() {
        let config = deployment(Some("scout"), &[("scout", agent(Some("wild"), None))], None);
        let view = status(NetworkEgressView::Deny);
        let check = security_check(Ok(&view), None, Ok(Some(config)));
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check
                .detail
                .contains("invalid: agents.scout.security_profile=wild; run rsia config validate"),
            "{}",
            check.detail
        );
    }

    #[test]
    fn multiple_agents_without_a_default_report_the_builtin_profile() {
        let config = deployment(
            None,
            &[
                ("a", agent(Some("read-only"), None)),
                ("b", agent(Some("read-only"), None)),
            ],
            None,
        );
        let view = status(NetworkEgressView::Allow);
        let check = security_check(Ok(&view), None, Ok(Some(config)));
        assert_eq!(check.status, CheckStatus::Ok);
        assert!(
            check.detail.starts_with(
                "profile=workspace-write max=workspace-write approval=ask sandbox=bubblewrap egress=allow"
            ),
            "{}",
            check.detail
        );
    }

    #[test]
    fn credentials_are_summarized_without_changing_the_status() {
        let config = deployment(
            Some("scout"),
            &[("scout", agent(Some("workspace-write"), None))],
            None,
        );
        let view = status(NetworkEgressView::Deny);
        let credentials = CredentialStatusView {
            entries: vec![
                entry(CredentialStateView::Present),
                entry(CredentialStateView::Absent),
            ],
        };
        let check = security_check(Ok(&view), Some(&credentials), Ok(Some(config)));
        assert_eq!(check.status, CheckStatus::Ok);
        assert!(
            check.detail.contains(
                "credentials=1/2 epoch=unavailable evaluator=unavailable integrity=unavailable baseline_reconfirm=on"
            ),
            "{}",
            check.detail
        );
    }

    #[test]
    fn an_unreachable_daemon_keeps_the_local_profile() {
        let config = deployment(
            Some("scout"),
            &[("scout", agent(Some("read-only"), None))],
            None,
        );
        let check = security_check(Err("daemon unreachable"), None, Ok(Some(config)));
        assert_eq!(check.status, CheckStatus::Unavailable);
        assert!(
            check.detail.starts_with(
                "profile=read-only max=read-only approval=ask sandbox=unknown egress=unknown credentials=unavailable"
            ),
            "{}",
            check.detail
        );
    }

    #[test]
    fn an_invalid_ceiling_is_reported_as_unknown_not_the_profile() {
        let config = deployment(
            Some("scout"),
            &[("scout", agent(Some("read-only"), Some("wild")))],
            None,
        );
        let view = status(NetworkEgressView::Deny);
        let check = security_check(Ok(&view), None, Ok(Some(config)));
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check
                .detail
                .starts_with("profile=read-only max=unknown approval=ask"),
            "{}",
            check.detail
        );
        assert!(
            check
                .detail
                .contains("invalid: agents.scout.max_security_profile=wild"),
            "{}",
            check.detail
        );
    }

    #[test]
    fn a_danger_default_is_invalid_not_a_relaxation() {
        let config = deployment(
            Some("scout"),
            &[("scout", agent(Some("danger-full-access"), None))],
            None,
        );
        let view = status(NetworkEgressView::Deny);
        let check = security_check(Ok(&view), None, Ok(Some(config)));
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check.detail.contains(
                "invalid: agents.scout.security_profile=danger-full-access; danger-full-access cannot be an agent default; run rsia config validate"
            ),
            "{}",
            check.detail
        );
        assert!(!check.detail.contains("relaxed:"), "{}", check.detail);
    }

    #[test]
    fn an_unreachable_daemon_is_unavailable_even_with_a_warning() {
        let config = deployment(
            Some("scout"),
            &[("scout", agent(None, Some("danger-full-access")))],
            None,
        );
        let check = security_check(Err("daemon unreachable"), None, Ok(Some(config)));
        assert_eq!(check.status, CheckStatus::Unavailable);
        assert!(check.detail.contains("relaxed:"), "{}", check.detail);
    }

    fn projection_view(
        epoch: Option<u64>,
        evaluator: Option<u64>,
        integrity: Option<PolicyIntegrityView>,
    ) -> SecurityStatusView {
        let mut view = status(NetworkEgressView::Deny);
        view.policy_epoch = epoch.map(rsia_protocol::security::PolicyEpoch);
        view.evaluator_version = evaluator.map(rsia_protocol::security::EvaluatorVersion);
        view.policy_integrity = integrity;
        view
    }

    fn plain_config() -> DeploymentView {
        deployment(
            Some("scout"),
            &[("scout", agent(Some("workspace-write"), None))],
            None,
        )
    }

    #[test]
    fn security_detail_appends_epoch_evaluator_and_integrity_after_credentials() {
        let view = projection_view(Some(3), Some(1), Some(PolicyIntegrityView::Match));
        let check = security_check(Ok(&view), None, Ok(Some(plain_config())));
        assert_eq!(check.status, CheckStatus::Ok);
        assert!(
            check.detail.ends_with(
                "credentials=unavailable epoch=3 evaluator=1 integrity=match baseline_reconfirm=on"
            ),
            "{}",
            check.detail
        );
    }

    #[test]
    fn the_security_line_discloses_the_baseline_reconfirm_switch() {
        let view = projection_view(Some(3), Some(1), Some(PolicyIntegrityView::Match));
        let mut off = plain_config();
        off.permissions = Some(DeploymentPermissionsView {
            policy_baseline_reconfirm: Some(false),
            ..Default::default()
        });
        let check = security_check(Ok(&view), None, Ok(Some(off)));
        assert!(
            check.detail.ends_with("baseline_reconfirm=off"),
            "{}",
            check.detail
        );
        let check = security_check(Ok(&view), None, Ok(Some(plain_config())));
        assert!(
            check.detail.ends_with("baseline_reconfirm=on"),
            "{}",
            check.detail
        );
        let check = security_check(Ok(&view), None, Ok(None));
        assert!(
            check.detail.ends_with("baseline_reconfirm=on"),
            "{}",
            check.detail
        );
        let check = security_check(Ok(&view), None, Err("unreadable".to_owned()));
        assert!(
            check.detail.ends_with("baseline_reconfirm=unknown"),
            "{}",
            check.detail
        );
    }

    #[test]
    fn security_detail_reports_unavailable_for_a_missing_projection() {
        let view = projection_view(None, None, None);
        let check = security_check(Ok(&view), None, Ok(Some(plain_config())));
        assert_eq!(check.status, CheckStatus::Ok);
        assert!(
            check
                .detail
                .ends_with(
                    "epoch=unavailable evaluator=unavailable integrity=unavailable baseline_reconfirm=on"
                ),
            "{}",
            check.detail
        );
    }

    #[test]
    fn security_detail_reports_epoch_zero_for_no_published_policy() {
        let view = projection_view(Some(0), Some(1), None);
        let check = security_check(Ok(&view), None, Ok(Some(plain_config())));
        assert!(
            check
                .detail
                .contains("epoch=0 evaluator=1 integrity=unavailable"),
            "{}",
            check.detail
        );
    }

    #[test]
    fn an_unknown_integrity_value_is_unavailable_not_match() {
        let view = projection_view(Some(1), Some(1), Some(PolicyIntegrityView::Unknown));
        let check = security_check(Ok(&view), None, Ok(Some(plain_config())));
        assert_eq!(check.status, CheckStatus::Ok);
        assert!(
            check.detail.contains("integrity=unavailable"),
            "{}",
            check.detail
        );
        assert!(
            !check.detail.contains("integrity=match"),
            "{}",
            check.detail
        );
    }

    #[test]
    fn projection_tokens_precede_the_existing_warnings() {
        let config = deployment(
            Some("scout"),
            &[("scout", agent(None, Some("danger-full-access")))],
            None,
        );
        let view = projection_view(Some(3), Some(1), Some(PolicyIntegrityView::Match));
        let check = security_check(Ok(&view), None, Ok(Some(config)));
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check.detail.contains(
                "integrity=match baseline_reconfirm=on; relaxed: agents.scout.max_security_profile=danger-full-access"
            ),
            "{}",
            check.detail
        );
    }

    #[test]
    fn an_unreachable_daemon_reports_unavailable_projection_tokens() {
        let check = security_check(Err("daemon unreachable"), None, Ok(Some(plain_config())));
        assert_eq!(check.status, CheckStatus::Unavailable);
        assert!(
            check.detail.starts_with(
                "profile=workspace-write max=workspace-write approval=ask sandbox=unknown egress=unknown credentials=unavailable epoch=unavailable evaluator=unavailable integrity=unavailable baseline_reconfirm=on"
            ),
            "{}",
            check.detail
        );
    }

    #[test]
    fn integrity_mismatch_and_new_are_printed_without_a_verdict_yet() {
        // D6: the `fail` gate stays unimplemented until 312 §7.3 defines the
        // integrity trigger conditions (spec §8 item 7), so only the token is
        // locked here; the status mapping is unchanged for now.
        for (value, word) in [
            (PolicyIntegrityView::Mismatch, "mismatch"),
            (PolicyIntegrityView::New, "new"),
        ] {
            let view = projection_view(Some(3), Some(1), Some(value));
            let check = security_check(Ok(&view), None, Ok(Some(plain_config())));
            assert!(
                check.detail.contains(&format!("integrity={word}")),
                "{}",
                check.detail
            );
            let baseline = security_check(
                Ok(&projection_view(Some(3), Some(0), None)),
                None,
                Ok(Some(plain_config())),
            );
            assert_eq!(check.status, baseline.status);
        }
    }
}
