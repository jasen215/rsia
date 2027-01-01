//! Preparing one turn's sandbox, including its session proxy (spec 139.1).

use std::sync::Arc;

use rsia_core::config::DeploymentConfig;
use rsia_core::domain::WorkspaceRoot;
use rsia_core::sandbox::proxy::SessionProxy;
use rsia_core::sandbox::writable::EffectiveWritableRoots;
use rsia_core::sandbox::{
    HandleProtected, NetworkEgress, ProbeReport, ProxySession, SandboxAuditSink, SandboxService,
    SandboxSession, SandboxUnavailableDiagnosis, diagnose,
};
use rsia_core::tools::shell::{CommandExecutor, ExecutorAudit, SandboxExecutor};
use rsia_protocol::{LogSource, SandboxMode, SessionId, TurnId};
use rsia_provider::config::derived_allow;
use rsia_storage::LogRecord;

use crate::log::{DaemonLog, LogLevel};
use crate::sandbox_proxy::{ProxyHandle, SandboxProxyRegistry};
use crate::turn::tooling_hooks::UnavailableExecutor;

/// Everything one turn's sandbox preparation reads.
pub(super) struct SandboxPrep<'a> {
    pub(super) service: &'a SandboxService,
    pub(super) roots: &'a [WorkspaceRoot],
    pub(super) mode: SandboxMode,
    /// The turn's writable roots, resolved once by the shell builder.
    pub(super) writable: EffectiveWritableRoots,
    pub(super) audit: Arc<dyn SandboxAuditSink>,
    pub(super) log: Arc<DaemonLog>,
    pub(super) context: ExecutorAudit,
    pub(super) registry: &'a SandboxProxyRegistry,
    /// The approval root whose network session grants the proxy reads and
    /// writes (spec 342 C3): the session itself on a root turn, the delegation
    /// root on a subagent job.
    pub(super) approval_root: SessionId,
    /// The deployment whose provider, MCP, and channel URLs feed the derived
    /// allowlist.
    pub(super) deployment: &'a DeploymentConfig,
    /// The turn's frozen protected-write view when a workspace-bounded posture
    /// is active (spec 278 §4.1).
    pub(super) protected: Option<HandleProtected>,
}

/// Prepares the sandbox exactly once and returns the turn's view of it.
///
/// The session is kept beside the executor so a later rebind can reuse the
/// probed report and rebuild the sandbox for external roots.
pub(super) async fn prepare_sandbox(
    prep: SandboxPrep<'_>,
) -> (
    Option<SandboxSession>,
    Arc<dyn CommandExecutor>,
    Option<Arc<ProxyHandle>>,
    EffectiveWritableRoots,
) {
    let baseline = prep.writable.clone();
    let config = prep.service.config();
    // `prep.context` moves into the executor on the success path, so the scope
    // every failure record needs is copied first.
    let scope_session = prep.context.session_id;
    let scope_turn = prep.context.turn_id;
    // The handle is returned even when the probe later fails: the turn installs
    // and clears its approval seam through it, and that seam must not depend on
    // a sandbox backend being available (spec 45.5 §3.4).
    let handle = if config.network_egress == NetworkEgress::Proxy {
        let Some(policy) = config.policy.as_ref() else {
            sandbox_unavailable(
                prep.log.as_ref(),
                scope_session,
                scope_turn,
                "proxy_unavailable",
                "missing network policy",
            );
            return (
                None,
                unavailable(
                    Arc::clone(&prep.log),
                    scope_session,
                    scope_turn,
                    diagnose(None, config, prep.mode),
                ),
                None,
                baseline,
            );
        };
        let effective = effective_policy(policy, prep.deployment);
        match prep
            .registry
            .ensure(prep.context.session_id, prep.approval_root, &effective)
        {
            Ok(handle) => Some(handle),
            Err(error) => {
                sandbox_unavailable(
                    prep.log.as_ref(),
                    scope_session,
                    scope_turn,
                    "proxy_unavailable",
                    error,
                );
                return (
                    None,
                    unavailable(
                        Arc::clone(&prep.log),
                        scope_session,
                        scope_turn,
                        diagnose(None, config, prep.mode),
                    ),
                    None,
                    baseline,
                );
            }
        }
    } else {
        None
    };
    let prepared = prep
        .service
        .prepare_with_writable(
            prep.roots,
            prep.mode,
            handle.as_ref().map(|handle| ProxySession {
                endpoint: handle.endpoint(),
                bridge_socket: handle.bridge_socket(),
            }),
            prep.protected,
            &prep.writable,
        )
        .await;
    match prepared {
        Ok((session, writable)) => {
            let report: Arc<ProbeReport> = Arc::clone(&session.report);
            let built = SandboxExecutor::new(
                report,
                config,
                prep.mode,
                session.sandbox.clone(),
                Arc::clone(&prep.audit),
                prep.context,
            );
            let built = match (built, handle.as_ref()) {
                (Ok(executor), Some(handle)) => {
                    Ok(executor.with_proxy(Arc::clone(handle) as Arc<dyn SessionProxy>))
                }
                (Ok(executor), None) => Ok(executor),
                (Err(error), _) => Err(error),
            };
            match built {
                Ok(executor) => (
                    Some(session),
                    Arc::new(executor) as Arc<dyn CommandExecutor>,
                    handle,
                    writable,
                ),
                Err(error) => {
                    // The probe report is the only place the self-test's
                    // failure reason exists; without it the operator sees a
                    // bare `SandboxUnavailable` and `rsia doctor` cannot say
                    // what failed.
                    let attempts = probe_attempts(&session.report);
                    sandbox_unavailable(
                        prep.log.as_ref(),
                        scope_session,
                        scope_turn,
                        "executor_refused",
                        format!("{error:?} attempts=[{attempts}]"),
                    );
                    (
                        None,
                        unavailable(
                            Arc::clone(&prep.log),
                            scope_session,
                            scope_turn,
                            diagnose(Some(session.report.as_ref()), config, prep.mode),
                        ),
                        handle,
                        writable,
                    )
                }
            }
        }
        Err(error) => {
            sandbox_unavailable(
                prep.log.as_ref(),
                scope_session,
                scope_turn,
                "prepare_failed",
                error,
            );
            (
                None,
                unavailable(
                    Arc::clone(&prep.log),
                    scope_session,
                    scope_turn,
                    diagnose(None, config, prep.mode),
                ),
                handle,
                baseline,
            )
        }
    }
}

/// The fixed backend and detail identifiers of every probe attempt.
fn probe_attempts(report: &ProbeReport) -> String {
    report
        .attempts
        .iter()
        .filter(|attempt| !attempt.detail.is_empty())
        .map(|attempt| format!("{}={}", attempt.backend.as_str(), attempt.detail))
        .collect::<Vec<_>>()
        .join(",")
}

/// The manual proxy policy with the deployment-derived exact hosts merged in.
///
/// The manual policy is left untouched, so the sandbox config hash and every
/// later reader still see the operator's own list.
fn effective_policy(
    policy: &rsia_core::sandbox::NetworkPolicy,
    deployment: &DeploymentConfig,
) -> rsia_core::sandbox::NetworkPolicy {
    let hosts: Vec<String> = derived_allow(deployment)
        .into_iter()
        .map(|entry| entry.host)
        .collect();
    policy.merged_with_allow(&hosts)
}

/// Report one sandbox preparation failure to both sinks.
///
/// The text line keeps the existing operator contract; the record adds the
/// scope and the structured fields.
fn sandbox_unavailable(
    log: &DaemonLog,
    session: SessionId,
    turn: Option<TurnId>,
    reason: &str,
    error: impl std::fmt::Display,
) {
    let error = error.to_string();
    let text = format!("turn.sandbox_unavailable reason={reason} error={error}");
    log.line(&text);
    let mut record = LogRecord::new(
        LogLevel::Warn,
        LogSource::Sandbox,
        "turn.sandbox_unavailable",
        text,
    )
    .field("reason", reason)
    .field("error", error)
    .session(session);
    if let Some(turn) = turn {
        record = record.turn(turn);
    }
    log.record(record);
}

/// The closed state: a sandbox that never runs anything.
pub(super) fn unavailable(
    log: Arc<DaemonLog>,
    session: SessionId,
    turn: Option<TurnId>,
    diagnosis: SandboxUnavailableDiagnosis,
) -> Arc<dyn CommandExecutor> {
    Arc::new(UnavailableExecutor {
        diagnosis,
        log,
        session,
        turn,
    })
}

#[cfg(test)]
mod tests {
    use super::effective_policy;
    use rsia_core::sandbox::NetworkPolicy;
    use rsia_provider::config::load_deployment;

    #[test]
    fn effective_policy_merges_derived_hosts_without_mutating_the_manual_policy() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            r#"
[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://api.example.test/v1"

[[providers.models]]
model = "m"
context_window = 128000
max_output_tokens = 1024
"#,
        )
        .unwrap();
        let deployment = load_deployment(dir.path()).unwrap();
        let manual = NetworkPolicy::default();
        let effective = effective_policy(&manual, &deployment);
        assert!(effective.allow.contains(&"api.example.test".to_owned()));
        assert!(manual.allow.is_empty());
    }
}
