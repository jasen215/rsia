//! The shell configuration one user-originated run inherits (spec 147 §4.4).
//!
//! A `!` command belongs to no turn, but it runs under the same session
//! sandbox, workspace roots, command policy, and redaction as `shell.exec`.
//! This module resolves those facts once per run and hands the executor the
//! sandbox session and proxy handle that must outlive the command.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use rsia_core::sandbox::{SandboxAuditSink, SandboxSession};
use rsia_core::tools::output::default_policy;
use rsia_core::tools::shell::{
    ExecutorAudit, SandboxPromise, ShellAuditSink, ShellToolConfig, UnavailableRebinder,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_protocol::{SandboxMode, SessionId, UserShellRunId};
use rsia_storage::registry::path_within;

use crate::sandbox_proxy::ProxyHandle;
use crate::turn::TurnRuntime;
use crate::turn::sandbox_policy::{command_policy, sandbox_capabilities};
use crate::turn::sandbox_prep::{SandboxPrep, prepare_sandbox};
use crate::turn::tooling_hooks::DaemonSandboxAudit;

/// Everything one user shell run needs from the session.
pub(crate) struct SessionShell {
    pub(crate) config: ShellToolConfig,
    /// Kept alive for the whole run so the probed sandbox stays open.
    _session: Option<SandboxSession>,
    /// Kept alive beside the session so proxied egress keeps its bridge.
    _proxy: Option<Arc<ProxyHandle>>,
}

/// Why a run could not be prepared, carrying the facts the card still shows.
pub(crate) struct SessionShellFailure {
    pub(crate) mode: SandboxMode,
    pub(crate) cwd: String,
    pub(crate) code: &'static str,
}

/// A conservative internal failure with no trustworthy mode or cwd yet.
fn internal(mode: SandboxMode, cwd: &str) -> SessionShellFailure {
    SessionShellFailure {
        mode,
        cwd: cwd.to_owned(),
        code: "internal_error",
    }
}

/// Resolves the session shell configuration for one run.
///
/// The sandbox mode is parsed first: every later failure carries it, and a
/// missing or damaged preset row can only report the conservative
/// `workspace_write`. A `WorkspaceWrite` run whose sandbox is unavailable
/// fails closed; it never falls back to an unsandboxed executor.
pub(crate) async fn session_shell_config(
    runtime: &TurnRuntime,
    session: SessionId,
    run_id: UserShellRunId,
) -> Result<SessionShell, SessionShellFailure> {
    let unknown = SandboxMode::WorkspaceWrite;
    let binding = runtime
        .registry
        .session_binding(session)
        .map_err(|_| internal(unknown, ""))?;
    let snapshot = runtime.config.snapshot().0;
    let agent = snapshot
        .agents()
        .get(&binding.agent_id)
        .ok_or_else(|| internal(unknown, ""))?;
    let requested = crate::security_profile::requested_profile(binding.security_profile.as_deref())
        .map_err(|_| internal(unknown, ""))?;
    let profile =
        crate::security_profile::select_profile(requested, None, agent, &binding.agent_id, false)
            .map_err(|_| internal(unknown, ""))?;
    let preset = runtime
        .index
        .permission_preset(profile.as_str())
        .map_err(|_| internal(unknown, ""))?
        .ok_or_else(|| internal(unknown, ""))?;
    let mode = SandboxMode::parse(&preset.sandbox).ok_or_else(|| internal(unknown, ""))?;

    let generation = runtime
        .registry
        .resolve_workspace_generation(binding.workspace_id, binding.workspace_generation)
        .map_err(|_| internal(mode, ""))?;
    let cwd = match runtime
        .registry
        .session_cwd(session)
        .map_err(|_| internal(mode, ""))?
    {
        Some(cwd) => PathBuf::from(cwd),
        None => generation
            .primary_root()
            .ok_or_else(|| internal(mode, ""))?
            .to_path_buf(),
    };
    let cwd_text = cwd.display().to_string();
    let inside = generation
        .roots
        .iter()
        .any(|root| path_within(&root.path, &cwd));
    if !cwd.is_dir() || !inside {
        return Err(internal(mode, &cwd_text));
    }

    let service = runtime
        .sandbox_for(session)
        .map_err(|_| internal(mode, &cwd_text))?;
    let audit = Arc::new(DaemonSandboxAudit {
        log: Arc::clone(&runtime.log),
        turn_id: None,
        session_id: session,
        run_id: Some(run_id),
    });
    let sandbox_audit: Arc<dyn SandboxAuditSink> = Arc::clone(&audit) as Arc<dyn SandboxAuditSink>;
    let shell_audit: Arc<dyn ShellAuditSink> = Arc::clone(&audit) as Arc<dyn ShellAuditSink>;
    let executor_audit = ExecutorAudit {
        turn_id: None,
        session_id: session,
        profile: Some(profile),
        network_egress_notified: Arc::new(AtomicBool::new(false)),
        proxy_denied_notified: Arc::new(AtomicBool::new(false)),
    };
    let (session_sandbox, executor, proxy) = prepare_sandbox(SandboxPrep {
        service: service.as_ref(),
        roots: &generation.roots,
        mode,
        audit: sandbox_audit,
        log: runtime.log.as_ref(),
        context: executor_audit,
        registry: runtime.sandbox_proxy.as_ref(),
        deployment: &snapshot.deployment,
    })
    .await;
    let report = session_sandbox
        .as_ref()
        .map(|session| session.report.as_ref());
    let capabilities = sandbox_capabilities(mode, report);
    let promise = capabilities.summary();
    if promise == SandboxPromise::Unavailable {
        return Err(SessionShellFailure {
            mode,
            cwd: cwd_text,
            code: "sandbox_unavailable",
        });
    }

    let redaction = default_policy(SourceKind::Terminal, RedactionMode::Sentinel);
    let client_env = runtime.client_env_for(session);
    let config = ShellToolConfig {
        policy: command_policy(
            &generation.roots,
            mode,
            capabilities,
            runtime.permissions.defaults().workspace_write,
        ),
        cwd: cwd.clone(),
        executor,
        audit: shell_audit,
        redaction,
        roots: generation.roots.clone(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env,
    };
    Ok(SessionShell {
        config,
        _session: session_sandbox,
        _proxy: proxy,
    })
}
