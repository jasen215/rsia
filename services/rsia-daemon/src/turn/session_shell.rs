//! The shell configuration one user-originated run inherits (spec 147 §4.4).
//!
//! A `!` command belongs to no turn, but it runs under the same session
//! workspace roots, command policy, and redaction as `shell.exec`. It always
//! uses the host backend: the command is the local operator's own, and the
//! handler refuses a non-local connection before this configuration is built.

use std::path::PathBuf;
use std::sync::Arc;

use rsia_core::sandbox::writable::EffectiveWritableRoots;
use rsia_core::tools::output::default_policy;
use rsia_core::tools::shell::{
    ExecutionBackend, HostExecutor, SIGTERM_GRACE_MS, SandboxCapabilities, ShellAuditSink,
    ShellOrigin, ShellToolConfig, UnavailableRebinder,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_protocol::{SandboxMode, SessionId, UserShellRunId};
use rsia_storage::registry::path_within;

use crate::turn::TurnRuntime;
use crate::turn::sandbox_policy::command_policy;
use crate::turn::tooling_hooks::DaemonSandboxAudit;

/// Everything one user shell run needs from the session.
pub(crate) struct SessionShell {
    pub(crate) config: ShellToolConfig,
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
/// `workspace_write`. The working directory must resolve to a real path inside
/// the frozen roots; an unresolvable path is refused rather than passed
/// through uncanonicalized.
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
    let requested_cwd = match runtime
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
    let cwd_text = requested_cwd.display().to_string();
    let cwd = std::fs::canonicalize(&requested_cwd).map_err(|_| SessionShellFailure {
        mode,
        cwd: cwd_text.clone(),
        code: "forbidden",
    })?;
    let inside = generation
        .roots
        .iter()
        .any(|root| path_within(&root.path, &cwd));
    if !cwd.is_dir() || !inside {
        return Err(SessionShellFailure {
            mode,
            cwd: cwd_text,
            code: "forbidden",
        });
    }

    let audit = Arc::new(DaemonSandboxAudit {
        log: Arc::clone(&runtime.log),
        turn_id: None,
        session_id: session,
        run_id: Some(run_id),
        // A user shell run has no turn, so it never carries the turn-level
        // binary allowance (spec 343 §3.3.2).
        policy_binary_allowance: false,
    });
    let shell_audit: Arc<dyn ShellAuditSink> = Arc::clone(&audit) as Arc<dyn ShellAuditSink>;
    let execution = ExecutionBackend::Host;
    let origin = ShellOrigin::UserShell;
    let home = runtime
        .permissions
        .home()
        .unwrap_or_else(|| runtime.permissions.data_root());
    let policy_paths = rsia_core::tools::shell::PolicyPathSet::from_environment(
        runtime.permissions.data_root(),
        home,
    );
    let policy_integrity: Option<Arc<dyn rsia_core::tools::shell::PolicyIntegrity>> = Some(
        crate::turn::policy_integrity::DaemonPolicyIntegrity::shared(
            runtime.permissions.data_root(),
            home,
            &runtime.log,
        ),
    );
    let config = ShellToolConfig {
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        sticky: None,
        policy: command_policy(
            &generation.roots,
            mode,
            SandboxCapabilities::host(),
            runtime.permissions.defaults().workspace_write,
            execution,
            origin,
            policy_paths,
            EffectiveWritableRoots::resolve(&generation.roots, mode, &[], &[], None),
            None,
        ),
        cwd,
        executor: Arc::new(HostExecutor::new(
            SIGTERM_GRACE_MS,
            Some(Arc::clone(&runtime.host_processes)),
        )),
        audit: shell_audit,
        redaction: default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
        roots: generation.roots.clone(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: runtime.client_env_for(session),
        origin,
        remember_git_session: snapshot.deployment.remember_git_session(),
        execution,
        policy_integrity,
        spill_dir: None,
    };
    Ok(SessionShell { config })
}
