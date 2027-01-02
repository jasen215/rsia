//! The `shell.exec` tool spec (spec 52).

use std::sync::{Arc, OnceLock};

use rsia_extension::{
    CallCtx, Capability, SeamFuture, ToolCall, ToolError, ToolId, ToolProvider, ToolQuery,
    ToolResult, ToolSource, ToolSpec,
};

use crate::config::DEFAULT_FOREGROUND_BUDGET_MS;
use crate::permissions::EffectiveRoots;

use super::tool::{ShellToolConfig, execute_shell};
use super::types::{DEFAULT_TIMEOUT_MS, ExecutionBackend, ShellRequest};

/// Internal identifier of `shell.exec`.
pub const SHELL_EXEC_ID: &str = "shell.exec";
/// Wire name of `shell.exec`.
pub const SHELL_EXEC_NAME: &str = "shell_exec";
/// Output body budget for the processed shell text.
pub const SHELL_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// The base `shell.exec` description ahead of its examples paragraph.
const SHELL_EXEC_DESCRIPTION_BASE: &str = "Run a command in the workspace. Pass command to run a shell line through bash -c, or argv to execute literally without a shell; the fields are mutually exclusive. In command, pipes, redirects, &&, ;, globs, variable expansion, and keyword scripts work directly. In argv, ;, *, and $VAR are literal and never interpreted.\n\ncwd defaults to the session cwd; cd and export do not persist across calls. timeout_ms is milliseconds, default 120000: on expiry the process group gets SIGTERM, then SIGKILL after 2 seconds. Each stream captures 256 KiB; you see at most 64 KiB, with a truncation marker beyond it. Do not use head or tail to shorten output.\n\nNever assign startup or injection keys (BASH_ENV, LD_PRELOAD, IFS, GIT_SSH_COMMAND, GIT_CONFIG_*); such assignments are always rejected. PAGER=cat, GIT_PAGER=cat, and TERM=dumb are already fixed.\n\nPass escalate on the same call when you know the command needs a path outside the workspace: name the narrowest wider root. That call asks the user for approval before it runs, and the approval covers only that call. escalate is offered on a bounded sandbox (files and network) and on the host backend; on the host the approval grants path policy only and adds no isolation. files-only does not offer it. Prefer fs.* for reading, searching, and editing files.\n\nPass yield_ms or pty: true to start the command as a process session instead of waiting for it: when the window ends with the process still running, the call returns a session handle and one status line, and shell.session wait or read collects the result afterwards. Do not poll a running session with sleep or repeated read: call wait to get the result, and use read only to look at output mid-way. shell.session describes the wait recipe. In session mode only an explicit timeout_ms applies; without it there is no hard deadline.\n\nshell_exec calls in one step run in parallel by default. Set wait_for_previous: true on a call that depends on an earlier call's output or side effects; the runtime never infers dependencies.";

/// The sentence of the base description that states cwd and environment
/// persistence (spec 52.2 §3.5 R22).
const SHELL_ONE_SHOT_PERSISTENCE: &str =
    "cwd defaults to the session cwd; cd and export do not persist across calls.";

/// The sticky replacement of that sentence (spec 52.6 §3 rule 11).
const SHELL_STICKY_PERSISTENCE: &str = "cwd defaults to the session cwd. Within \
one turn, cd, export, and an activated environment persist across calls that do \
not pass yield_ms, pty, or persist; pass one of those for a clean one-shot shell.";

/// The closing examples paragraph of the `shell.exec` description.
const SHELL_EXEC_DESCRIPTION_EXAMPLES: &str = "Examples: command: \"ls -la src | wc -l > count.txt\" or \"if test -f Cargo.toml; then cargo test; fi\"; argv: [\"grep\", \"a; rm -rf /\", \"$HOME\"] stays literal.";

/// The default-handoff sentence of the `shell.exec` description, split around
/// the configured budget in milliseconds (spec 52.4 §2.1 item 5).
const SHELL_DEFAULT_HANDOFF_HEAD: &str =
    "Without yield_ms, the command runs in the foreground for up to ";
const SHELL_DEFAULT_HANDOFF_TAIL: &str = " ms. If it is still running then, the call does not kill it: the process is handed off as a process session and the call returns a session handle with one status line. yield_ms overrides this default window, and pty: true keeps its own 10000 ms window. An explicit timeout_ms is a hard deadline: it kills the process group on expiry and never hands off. There is no completion notification yet, so collect the result in this turn with shell.session wait (block until the process exits or is terminated, and repeat wait when it stops early); do not sleep or poll with repeated read. Follow the shell.session wait recipe: to wait for a condition, write one command that loops until it holds and exits non-zero on failure, and keep one command per result.";

const SHELL_COMMAND_DESCRIPTION: &str = "A shell command line run with bash -c. Mutually exclusive with argv; pipes, redirects, &&, ;, globs, variable expansion, and keyword scripts are allowed. Inline assignments to startup or injection keys (BASH_ENV, LD_PRELOAD, IFS, GIT_SSH_COMMAND, GIT_CONFIG_*) are rejected.";

const SHELL_ARGV_DESCRIPTION: &str = "Program and arguments executed literally without a shell. Mutually exclusive with command; ;, *, and $VAR are not interpreted.";

const SHELL_CWD_DESCRIPTION: &str =
    "Working directory; defaults to the session cwd. cd and export do not persist across calls.";

/// The `cwd` field description when sticky reuse is on: the persistence
/// sentence flips and the bypass rules are named (spec 52.6 §3 rule 11).
const SHELL_STICKY_CWD_DESCRIPTION: &str = "Working directory; defaults to the \
session cwd. Within one turn, cd, export, and the active environment persist \
across calls. Pass yield_ms, pty, or persist for a clean one-shot shell; passing \
cwd reopens the shell, and argv calls always run one-shot.";

const SHELL_TIMEOUT_DESCRIPTION: &str = "Deadline in milliseconds; defaults to 120000. On expiry the process group receives SIGTERM, then SIGKILL after 2 seconds. At most the tool budget. In session mode only an explicit timeout_ms applies: without it a session has no hard deadline.";

const SHELL_YIELD_DESCRIPTION: &str = "Wait window in milliseconds before a running command is handed off as a process session. 0 hands off at once; other values are clamped to 250..=30000. Passing yield_ms enters session mode.";

const SHELL_PTY_DESCRIPTION: &str = "Run the process session behind a pseudo-terminal (local host turns only). pty: true enters session mode; pty: false without yield_ms stays a one-shot call.";

const SHELL_PERSIST_DESCRIPTION: &str = "Keep the session alive across daemon restarts. The output and exit code are written to files, the session has no stdin (write returns write_unavailable), and it cannot be combined with pty; defaults to false.";

/// The persist sentence appended to the `shell.exec` description (spec 52.10
/// §3 rule 1).
const SHELL_PERSIST_SENTENCE: &str = "persist: true enters session mode and keeps the session alive across daemon restarts: the output and exit code are written to files, the session has no stdin (write returns write_unavailable), and persist cannot be combined with pty.";

const SHELL_WAIT_FOR_PREVIOUS_DESCRIPTION: &str = "Set true when this command depends on the output or side effects of an earlier call in the same step. Independent shell_exec calls in one step run in parallel by default. Defaults to false.";

/// The `shell.exec` description for the operator's default foreground budget
/// (spec 52.4 §2.1 item 5) and the sticky switch (spec 52.6 §3 rule 11).
///
/// With sticky off the description is byte-identical to the one-shot text
/// (spec 52.6 AC-2).
fn shell_exec_description(foreground_budget_ms: Option<u64>, sticky: bool) -> String {
    let handoff = foreground_budget_ms
        .map(|budget| {
            format!("\n\n{SHELL_DEFAULT_HANDOFF_HEAD}{budget}{SHELL_DEFAULT_HANDOFF_TAIL}")
        })
        .unwrap_or_default();
    let base = if sticky {
        SHELL_EXEC_DESCRIPTION_BASE.replace(SHELL_ONE_SHOT_PERSISTENCE, SHELL_STICKY_PERSISTENCE)
    } else {
        SHELL_EXEC_DESCRIPTION_BASE.to_owned()
    };
    format!("{base}{handoff}\n\n{SHELL_PERSIST_SENTENCE}\n\n{SHELL_EXEC_DESCRIPTION_EXAMPLES}")
}

fn build_shell_exec_spec(foreground_budget_ms: Option<u64>, sticky: bool) -> ToolSpec {
    let description = shell_exec_description(foreground_budget_ms, sticky);
    let cwd_description = if sticky {
        SHELL_STICKY_CWD_DESCRIPTION
    } else {
        SHELL_CWD_DESCRIPTION
    };
    let mut spec = ToolSpec::new(
        ToolId::new(SHELL_EXEC_ID).expect("static shell.exec id"),
        SHELL_EXEC_NAME,
        description,
        serde_json::json!({
            "type": "object",
            "properties": {
                "argv": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": SHELL_ARGV_DESCRIPTION
                },
                "command": {
                    "type": "string",
                    "description": SHELL_COMMAND_DESCRIPTION
                },
                "cwd": {
                    "type": "string",
                    "description": cwd_description
                },
                "timeout_ms": {
                    "type": "integer",
                    "description": SHELL_TIMEOUT_DESCRIPTION
                },
                "yield_ms": {
                    "type": "integer",
                    "description": SHELL_YIELD_DESCRIPTION
                },
                "pty": {
                    "type": "boolean",
                    "description": SHELL_PTY_DESCRIPTION
                },
                "persist": {
                    "type": "boolean",
                    "description": SHELL_PERSIST_DESCRIPTION
                },
                "wait_for_previous": {
                    "type": "boolean",
                    "description": SHELL_WAIT_FOR_PREVIOUS_DESCRIPTION
                },
                "escalate": {
                    "type": "object",
                    "properties": {
                        "root": {
                            "type": "string",
                            "description": "Absolute path, or relative to cwd, that this call needs access to. Use the narrowest directory that covers the needed path."
                        },
                        "access": {
                            "type": "string",
                            "enum": ["read", "write"],
                            "description": "Whether this call needs read or write access to the root."
                        }
                    },
                    "required": ["root", "access"],
                    "additionalProperties": false
                }
            },
        "additionalProperties": false
        }),
        ToolSource::Builtin,
    );
    spec.capabilities = vec![Capability::CodeExecute];
    spec.timeout_ms = DEFAULT_TIMEOUT_MS;
    spec.max_output_bytes = SHELL_MAX_OUTPUT_BYTES;
    spec
}

/// Builds the `shell.exec` spec under the default foreground budget
/// (spec 52.4 §2.1 item 5).
#[must_use]
pub fn shell_exec_spec() -> ToolSpec {
    shell_exec_spec_with_default_handoff(Some(DEFAULT_FOREGROUND_BUDGET_MS), false)
}

/// Builds the `shell.exec` spec with the default-handoff paragraph for
/// `foreground_budget_ms`, or without it when the budget is off (spec 52.4
/// §2.1 item 5); `sticky` selects the sticky description (spec 52.6 §3 rule
/// 11).
///
/// The disabled and default-budget specs are cached per sticky switch; any
/// other operator value is built per call, which is rare (a turn snapshot and
/// tests).
#[must_use]
pub fn shell_exec_spec_with_default_handoff(
    foreground_budget_ms: Option<u64>,
    sticky: bool,
) -> ToolSpec {
    static DISABLED: OnceLock<[ToolSpec; 2]> = OnceLock::new();
    static DEFAULT: OnceLock<[ToolSpec; 2]> = OnceLock::new();
    let index = usize::from(sticky);
    match foreground_budget_ms {
        None => DISABLED.get_or_init(|| {
            [
                build_shell_exec_spec(None, false),
                build_shell_exec_spec(None, true),
            ]
        })[index]
            .clone(),
        Some(budget) if budget == DEFAULT_FOREGROUND_BUDGET_MS => DEFAULT.get_or_init(|| {
            [
                build_shell_exec_spec(Some(DEFAULT_FOREGROUND_BUDGET_MS), false),
                build_shell_exec_spec(Some(DEFAULT_FOREGROUND_BUDGET_MS), true),
            ]
        })[index]
            .clone(),
        Some(budget) => build_shell_exec_spec(Some(budget), sticky),
    }
}

/// Owns the `shell.exec` configuration for one turn.
pub struct ShellToolProvider {
    config: ShellToolConfig,
}

impl ShellToolProvider {
    /// Wraps a per-turn configuration.
    #[must_use]
    pub fn new(config: ShellToolConfig) -> Self {
        Self { config }
    }

    /// The effective default foreground budget this provider's calls run
    /// under (spec 52.4 §3 rule 7), or `None` when the default handoff is off.
    #[must_use]
    pub fn foreground_budget_ms(&self) -> Option<u64> {
        self.config.foreground_budget_ms
    }

    /// Runs `call` with the roots the gate computed for this invocation.
    ///
    /// When the invocation mounts an external or one-shot root the command
    /// policy is rebuilt to grant those roots. The process backend also
    /// rebuilds its sandbox through [`SandboxRebinder`]; a rebind that yields no
    /// executor fails the call closed with [`ToolError::SandboxUnavailable`] and
    /// never falls back to an executor that would not enforce the mount. The
    /// host backend has no sandbox to rebuild: it keeps its executor and still
    /// runs under the rebuilt policy.
    pub fn invoke_with_roots<'a>(
        &'a self,
        call: ToolCall,
        ctx: &'a CallCtx<'_>,
        roots: &'a EffectiveRoots,
    ) -> SeamFuture<'a, Result<ToolResult, ToolError>> {
        let limits = *ctx.limits;
        let cancel = ctx.cancel.clone();
        let turn_id = ctx.turn_id;
        let tool_call_id = ctx.tool_call_id;
        Box::pin(async move {
            let ctx = CallCtx::new(turn_id, tool_call_id, &limits, &cancel);
            let config = match self.config_for(roots).await {
                Ok(config) => config,
                Err(error) => return Err(error),
            };
            dispatch(&config, call, &ctx).await
        })
    }

    /// The config this invocation runs under.
    ///
    /// With no invocation mounts the frozen config is used unchanged. With
    /// mounts the command policy is rebuilt first, so every backend sees the
    /// same roots the gate computed. The host backend has no sandbox to
    /// rebuild and keeps its executor; the process backend rebinds and fails
    /// closed when no executor comes back.
    async fn config_for(&self, roots: &EffectiveRoots) -> Result<ShellToolConfig, ToolError> {
        let mounts = roots.mounts();
        if mounts.is_empty() {
            return Ok(self.config.clone());
        }
        let mut config = self.config.clone();
        // The start snapshot of a new session is the turn-level policy, not
        // the per-invocation mounts (spec 52.14 §3 rule 4, §6 item 3).
        config.session_policy = Some(Arc::new(self.config.policy.clone()));
        let writable = crate::sandbox::writable::EffectiveWritableRoots::resolve(
            &roots.workspace,
            self.config.policy.sandbox_mode,
            &self.config.policy.writable.extra,
            &mounts,
            self.config.policy.writable.private_temp.clone(),
        );
        config.policy = self.config.policy.for_invocation(roots, writable.clone());
        match self.config.execution {
            // The host backend has no sandbox to rebuild. It keeps the
            // executor the turn built and runs under the rebuilt policy.
            ExecutionBackend::Host => {}
            ExecutionBackend::Process => {
                config.executor = match self
                    .config
                    .rebind
                    .rebind(&roots.workspace, &mounts, &writable)
                    .await
                {
                    Ok(Some(executor)) => executor,
                    Ok(None) | Err(_) => return Err(ToolError::SandboxUnavailable),
                };
            }
        }
        Ok(config)
    }
}

async fn dispatch(
    config: &ShellToolConfig,
    call: ToolCall,
    ctx: &CallCtx<'_>,
) -> Result<ToolResult, ToolError> {
    if call.tool_id.as_str() != SHELL_EXEC_ID {
        return Err(ToolError::ToolNotFound);
    }
    let args: ShellRequest = crate::tools::parse_args(call.args)?;
    let id = call.id;
    execute_shell(config, id, args, ctx).await
}

impl ToolProvider for ShellToolProvider {
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        vec![shell_exec_spec()]
    }

    fn invoke(
        &self,
        call: ToolCall,
        ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        // A provider invocation outside the gate mounts no external root.
        let limits = *ctx.limits;
        let cancel = ctx.cancel.clone();
        let turn_id = ctx.turn_id;
        let tool_call_id = ctx.tool_call_id;
        Box::pin(async move {
            let ctx = CallCtx::new(turn_id, tool_call_id, &limits, &cancel);
            dispatch(&self.config, call, &ctx).await
        })
    }
}

#[cfg(test)]
mod tests {
    mod shell_support {
        use std::sync::Mutex;

        use rsia_extension::{CancelToken, SeamFuture};

        use crate::process::lifecycle::GroupKill;
        use crate::tools::shell::{
            CapturedStream, CommandCapture, CommandExecutor, DenialReason, ExecRequest,
            ExecutionBackend, ShellError, StreamCapture,
        };

        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/rsia_core_suite/support/recording_shell.rs"
        ));
    }

    use std::fs;
    use std::path::Path;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use rsia_extension::{CancelToken, ToolCall, ToolError};
    use rsia_protocol::RootMode;

    use self::shell_support::RecordingExecutor;
    use super::dispatch;
    use crate::domain::WorkspaceRoot;
    use crate::permissions::{EffectiveRoots, ExternalRoot, OneShotRoot};
    use crate::tools::shell::{
        CommandExecutor, CommandPolicy, ExecutionBackend, NoopAudit, PathChecker, PolicyPathSet,
        SandboxRebinder, ShellError, ShellOrigin, ShellToolConfig, ShellToolProvider,
    };

    type RecordedRebind = (
        crate::sandbox::writable::EffectiveWritableRoots,
        Vec<WorkspaceRoot>,
        Vec<ExternalRoot>,
    );

    struct RebindStub {
        outcome: RebindOutcome,
        calls: AtomicUsize,
        recorded: std::sync::Mutex<Vec<RecordedRebind>>,
        executor: Arc<RecordingExecutor>,
    }

    enum RebindOutcome {
        None,
        Error,
        Success,
    }

    impl SandboxRebinder for RebindStub {
        fn rebind<'a>(
            &'a self,
            roots: &'a [WorkspaceRoot],
            mounts: &'a [ExternalRoot],
            writable: &'a crate::sandbox::writable::EffectiveWritableRoots,
        ) -> rsia_extension::SeamFuture<'a, Result<Option<Arc<dyn CommandExecutor>>, ShellError>>
        {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.recorded.lock().expect("recorded lock").push((
                writable.clone(),
                roots.to_vec(),
                mounts.to_vec(),
            ));
            let outcome: Result<Option<Arc<dyn CommandExecutor>>, ShellError> = match &self.outcome
            {
                RebindOutcome::None => Ok(None),
                RebindOutcome::Success => Ok(Some(self.executor.clone())),
                RebindOutcome::Error => Err(ShellError::SandboxUnavailable {
                    diagnosis: crate::sandbox::SandboxUnavailableDiagnosis {
                        class: crate::sandbox::DiagnosisClass::ProbeFailed,
                        reasons: vec!["rebind_failed".to_owned()],
                        missing: Vec::new(),
                    },
                }),
            };
            Box::pin(async move { outcome })
        }
    }

    fn recording_executor() -> Arc<RecordingExecutor> {
        Arc::new(RecordingExecutor::new(b"ok", b""))
    }

    fn stub(outcome: RebindOutcome) -> Arc<RebindStub> {
        Arc::new(RebindStub {
            outcome,
            calls: AtomicUsize::new(0),
            recorded: std::sync::Mutex::new(Vec::new()),
            executor: recording_executor(),
        })
    }

    impl RebindStub {
        fn executor_calls(&self) -> usize {
            self.executor.call_count()
        }
    }

    fn provider(
        ws: &Path,
        execution: ExecutionBackend,
        rebind: Arc<dyn SandboxRebinder>,
    ) -> ShellToolProvider {
        let roots = vec![WorkspaceRoot {
            path: ws.to_path_buf(),
            mode: RootMode::Rw,
            primary: true,
        }];
        ShellToolProvider::new(ShellToolConfig {
            sticky: None,
            session_policy: None,
            sessions: None,
            foreground_budget_ms: None,
            policy: CommandPolicy::new(vec![ws.to_path_buf()], vec![ws.to_path_buf()], Vec::new()),
            cwd: ws.to_path_buf(),
            executor: recording_executor(),
            audit: Arc::new(NoopAudit),
            redaction: crate::tools::output::default_policy(
                rsia_extension::tool::output::SourceKind::Terminal,
                rsia_extension::tool::output::RedactionMode::Sentinel,
            ),
            roots,
            rebind,
            git_author: None,
            client_env: None,
            origin: ShellOrigin::Agent,
            remember_git_session: true,
            execution,
            policy_integrity: None,
            spill_dir: None,
        })
    }

    fn external(path: &Path, mode: RootMode) -> ExternalRoot {
        ExternalRoot {
            path: path.to_path_buf(),
            mode,
            rule_id: rsia_protocol::PermissionRuleId::new(),
        }
    }

    #[test]
    fn shell_policy_for_invocation_mounts_one_shot_ro_root_without_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = fs::canonicalize(dir.path()).expect("canonical base");
        let ws = base.join("workspace");
        let skill = base.join("external-skills/demo");
        fs::create_dir_all(&ws).expect("workspace");
        fs::create_dir_all(skill.join("scripts")).expect("skill dir");
        let script = skill.join("scripts/run.sh");
        fs::write(&script, b"#!/bin/sh\necho ok\n").expect("script");

        let base_policy = CommandPolicy::new(vec![ws.clone()], vec![ws.clone()], Vec::new());
        let effective = EffectiveRoots {
            workspace: vec![WorkspaceRoot {
                path: ws.clone(),
                mode: RootMode::Rw,
                primary: true,
            }],
            external: Vec::new(),
            one_shot: Vec::new(),
        }
        .with_one_shot(&[OneShotRoot {
            path: skill.clone(),
            mode: RootMode::Ro,
        }]);

        let writable = base_policy.writable.clone();
        let rebuilt = base_policy.for_invocation(&effective, writable);
        assert!(
            rebuilt.read_only_roots.contains(&skill),
            "for_invocation must mount RO one-shot skill root in read_only_roots"
        );
        assert!(
            !rebuilt.write_roots.contains(&skill),
            "for_invocation must not add RO one-shot skill root to write_roots"
        );
        assert_eq!(
            rebuilt.writable, base_policy.writable,
            "for_invocation must not append writable roots for an RO one-shot mount"
        );
        let after = PathChecker::new(&rebuilt);
        assert!(
            after
                .check_read(&script.to_string_lossy(), Path::new(&ws))
                .is_ok()
        );
        assert!(
            after
                .check_write(&skill.to_string_lossy(), Path::new(&ws))
                .is_err()
        );
        assert!(
            after
                .check_write(&script.to_string_lossy(), Path::new(&ws))
                .is_err()
        );
        let _ = PolicyPathSet::from_environment(&base.join("data"), &base.join("home"));
    }

    #[tokio::test]
    async fn a_fresh_invocation_drops_previous_one_shot_mounts() {
        let temp = tempfile::tempdir().expect("tempdir");
        let base = fs::canonicalize(temp.path()).expect("canonical base");
        let ws = base.join("workspace");
        let first = base.join("first-ro");
        let second = base.join("second-ro");
        let external_rw = base.join("external-rw");
        fs::create_dir_all(&ws).expect("workspace");
        fs::create_dir_all(&first).expect("first");
        fs::create_dir_all(&second).expect("second");
        fs::create_dir_all(&external_rw).expect("external");
        let baseline = CommandPolicy::new(vec![ws.clone()], vec![ws.clone()], Vec::new());
        let first_roots = EffectiveRoots {
            workspace: vec![WorkspaceRoot {
                path: ws.clone(),
                mode: RootMode::Rw,
                primary: true,
            }],
            external: vec![external(&external_rw, RootMode::Rw)],
            one_shot: vec![OneShotRoot {
                path: first.clone(),
                mode: RootMode::Ro,
            }],
        };
        let second_roots = EffectiveRoots {
            workspace: first_roots.workspace.clone(),
            external: Vec::new(),
            one_shot: vec![OneShotRoot {
                path: second.clone(),
                mode: RootMode::Ro,
            }],
        };
        let first_snapshot = crate::sandbox::writable::EffectiveWritableRoots::resolve(
            &first_roots.workspace,
            rsia_protocol::SandboxMode::WorkspaceWrite,
            &[],
            &first_roots.mounts(),
            None,
        );
        let second_snapshot = crate::sandbox::writable::EffectiveWritableRoots::resolve(
            &second_roots.workspace,
            rsia_protocol::SandboxMode::WorkspaceWrite,
            &[],
            &second_roots.mounts(),
            None,
        );
        let first_policy = baseline.for_invocation(&first_roots, first_snapshot.clone());
        let second_policy = baseline.for_invocation(&second_roots, second_snapshot.clone());
        assert!(first_policy.read_only_roots.contains(&first));
        assert!(!second_policy.read_only_roots.contains(&first));
        assert!(second_policy.read_only_roots.contains(&second));
        assert_eq!(second_policy.writable, second_snapshot);
        assert!(!second_policy.write_roots.contains(&first));
        assert!(!second_policy.write_roots.contains(&external_rw));
        assert!(
            PathChecker::new(&second_policy)
                .check_read(&second.to_string_lossy(), Path::new(&ws))
                .is_ok()
        );
        assert!(
            PathChecker::new(&second_policy)
                .check_write(&second.to_string_lossy(), Path::new(&ws))
                .is_err()
        );
        let rebind = stub(RebindOutcome::Success);
        let provider = provider(&ws, ExecutionBackend::Process, rebind.clone());
        let first_config = provider.config_for(&first_roots).await.expect("first");
        let second_config = provider.config_for(&second_roots).await.expect("second");
        let recorded = rebind.recorded.lock().unwrap();
        assert_eq!(recorded[0].0, first_config.policy.writable);
        assert_eq!(recorded[1].0, second_config.policy.writable);
        assert!(first_config.policy.write_roots.contains(&external_rw));
        assert!(first_config.policy.read_only_roots.contains(&first));
        assert!(!second_config.policy.write_roots.contains(&external_rw));
        assert!(!second_config.policy.read_only_roots.contains(&first));
        assert!(second_config.policy.read_only_roots.contains(&second));
    }

    #[tokio::test]
    async fn shell_provider_fails_closed_when_rebind_returns_none_or_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = fs::canonicalize(dir.path()).expect("canonical base");
        let ws = base.join("workspace");
        let skill = base.join("external-skills/demo");
        fs::create_dir_all(&ws).expect("workspace");
        fs::create_dir_all(&skill).expect("skill dir");

        let effective = EffectiveRoots {
            workspace: vec![WorkspaceRoot {
                path: ws.clone(),
                mode: RootMode::Rw,
                primary: true,
            }],
            external: Vec::new(),
            one_shot: Vec::new(),
        }
        .with_one_shot(&[OneShotRoot {
            path: skill,
            mode: RootMode::Ro,
        }]);

        for outcome in [RebindOutcome::None, RebindOutcome::Error] {
            let rebind = stub(outcome);
            let provider = provider(&ws, ExecutionBackend::Process, rebind.clone());
            match provider.config_for(&effective).await {
                Err(ToolError::SandboxUnavailable) => {}
                Err(other) => panic!("expected SandboxUnavailable, got {other:?}"),
                Ok(_) => panic!("rebind failure must fail closed"),
            }
            assert_eq!(rebind.calls.load(Ordering::SeqCst), 1);
            assert_eq!(rebind.executor_calls(), 0);
        }
    }

    #[tokio::test]
    async fn provider_passes_one_frozen_snapshot_to_policy_and_rebind() {
        let temp = tempfile::tempdir().expect("tempdir");
        let ws = temp.path().join("ws");
        let external_rw = temp.path().join("external-rw");
        let one_shot_ro = temp.path().join("one-shot-ro");
        for path in [&ws, &external_rw, &one_shot_ro] {
            fs::create_dir_all(path).expect("root");
        }
        let rebind = stub(RebindOutcome::Success);
        let provider = provider(&ws, ExecutionBackend::Process, rebind.clone());
        let original_policy = provider.config.policy.clone();
        let roots = EffectiveRoots {
            workspace: provider.config.roots.clone(),
            external: vec![external(&external_rw, RootMode::Rw)],
            one_shot: vec![OneShotRoot {
                path: one_shot_ro.clone(),
                mode: RootMode::Ro,
            }],
        };
        let expected_mounts = roots.mounts();
        let config = provider.config_for(&roots).await.expect("config");
        let expected = crate::sandbox::writable::EffectiveWritableRoots::resolve(
            &roots.workspace,
            rsia_protocol::SandboxMode::WorkspaceWrite,
            &[],
            &roots.mounts(),
            None,
        );
        let recorded = rebind.recorded.lock().unwrap();
        assert_eq!(rebind.calls.load(Ordering::SeqCst), 1);
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, expected);
        assert_eq!(config.policy.writable, expected);
        assert_eq!(config.policy.write_roots, expected.write_roots());
        assert!(config.policy.write_roots.contains(&external_rw));
        assert!(!config.policy.write_roots.contains(&one_shot_ro));
        assert!(config.policy.read_only_roots.contains(&one_shot_ro));
        assert!(recorded[0].1.contains(&roots.workspace[0]));
        assert_eq!(recorded[0].2.len(), 2);
        for (actual, expected) in recorded[0].2.iter().zip(&expected_mounts) {
            assert_eq!(actual.path, expected.path);
            assert_eq!(actual.mode, expected.mode);
        }
        assert_eq!(provider.config.policy, original_policy);
        assert_eq!(
            provider.config.policy.writable,
            crate::sandbox::writable::EffectiveWritableRoots::resolve(
                &roots.workspace,
                rsia_protocol::SandboxMode::WorkspaceWrite,
                &[],
                &[],
                None
            )
        );
    }

    #[tokio::test]
    async fn host_invocation_keeps_executor_without_rebinding() {
        let temp = tempfile::tempdir().expect("tempdir");
        let ws = temp.path().join("ws");
        let ro = temp.path().join("ro");
        fs::create_dir_all(&ws).expect("ws");
        fs::create_dir_all(&ro).expect("ro");
        let rebind = stub(RebindOutcome::None);
        let mut provider = provider(&ws, ExecutionBackend::Host, rebind.clone());
        let executor = recording_executor();
        provider.config.executor = executor.clone();
        let roots = EffectiveRoots {
            workspace: provider.config.roots.clone(),
            external: Vec::new(),
            one_shot: vec![OneShotRoot {
                path: ro.clone(),
                mode: RootMode::Ro,
            }],
        };
        let config = provider.config_for(&roots).await.expect("host config");
        assert_eq!(rebind.calls.load(Ordering::SeqCst), 0);
        assert!(Arc::ptr_eq(
            &config.executor,
            &(executor.clone() as Arc<dyn CommandExecutor>)
        ));
        assert!(config.policy.read_only_roots.contains(&ro));
        assert_eq!(
            config.policy.writable,
            crate::sandbox::writable::EffectiveWritableRoots::resolve(
                &roots.workspace,
                rsia_protocol::SandboxMode::WorkspaceWrite,
                &[],
                &roots.mounts(),
                None
            )
        );
        let limits = rsia_extension::Limits::new(1000, 1024);
        let cancel = CancelToken::new();
        let ctx = rsia_extension::CallCtx::new(
            Some(rsia_protocol::TurnId::new()),
            Some(rsia_protocol::ToolCallId::new()),
            &limits,
            &cancel,
        );
        dispatch(
            &config,
            ToolCall::new(
                rsia_protocol::ToolCallId::new(),
                rsia_extension::ToolId::new(super::SHELL_EXEC_ID).unwrap(),
                serde_json::json!({"argv": ["true"]}),
            ),
            &ctx,
        )
        .await
        .expect("execute");
        assert_eq!(executor.call_count(), 1);
    }

    #[tokio::test]
    async fn invocations_are_independent_and_do_not_retry() {
        let temp = tempfile::tempdir().expect("tempdir");
        let ws = temp.path().join("ws");
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        for path in [&ws, &first, &second] {
            fs::create_dir_all(path).expect("root");
        }
        let rebind = stub(RebindOutcome::Success);
        let provider = provider(&ws, ExecutionBackend::Process, rebind.clone());
        let workspace = provider.config.roots.clone();
        let a = EffectiveRoots {
            workspace: workspace.clone(),
            external: Vec::new(),
            one_shot: vec![OneShotRoot {
                path: first.clone(),
                mode: RootMode::Ro,
            }],
        };
        let b = EffectiveRoots {
            workspace: workspace.clone(),
            external: Vec::new(),
            one_shot: vec![OneShotRoot {
                path: second.clone(),
                mode: RootMode::Rw,
            }],
        };
        let config_a = provider.config_for(&a).await.expect("a");
        let config_b = provider.config_for(&b).await.expect("b");
        assert!(!config_a.policy.write_roots.contains(&first));
        assert!(config_b.policy.write_roots.contains(&second));
        {
            let recorded = rebind.recorded.lock().unwrap();
            assert_eq!(recorded[0].0, config_a.policy.writable);
            assert_eq!(recorded[1].0, config_b.policy.writable);
            assert!(config_a.policy.read_only_roots.contains(&first));
            assert!(!config_b.policy.read_only_roots.contains(&first));
            assert_eq!(rebind.calls.load(Ordering::SeqCst), 2);
        }
        let failing = stub(RebindOutcome::Error);
        let failing_provider = self::provider(&ws, ExecutionBackend::Process, failing.clone());
        assert!(matches!(
            failing_provider.config_for(&a).await,
            Err(ToolError::SandboxUnavailable)
        ));
        assert_eq!(failing.calls.load(Ordering::SeqCst), 1);
        assert_eq!(failing.executor_calls(), 0);
    }

    struct TestServiceRebinder {
        service: crate::sandbox::SandboxService,
        session: crate::sandbox::SandboxSession,
        calls: Arc<AtomicUsize>,
    }
    impl SandboxRebinder for TestServiceRebinder {
        fn rebind<'a>(
            &'a self,
            roots: &'a [WorkspaceRoot],
            external: &'a [ExternalRoot],
            writable: &'a crate::sandbox::writable::EffectiveWritableRoots,
        ) -> rsia_extension::SeamFuture<'a, Result<Option<Arc<dyn CommandExecutor>>, ShellError>>
        {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let result = self.service.rebind_with_writable(
                &self.session,
                roots,
                external,
                rsia_protocol::SandboxMode::WorkspaceWrite,
                None,
                writable,
            );
            Box::pin(async move {
                result
                    .map(|session| {
                        session
                            .sandbox
                            .map(|_| recording_executor() as Arc<dyn CommandExecutor>)
                    })
                    .map_err(|_| ShellError::SandboxUnavailable {
                        diagnosis: crate::sandbox::SandboxUnavailableDiagnosis {
                            class: crate::sandbox::DiagnosisClass::ProbeFailed,
                            reasons: vec!["builder_failed".into()],
                            missing: Vec::new(),
                        },
                    })
            })
        }
    }

    struct FailingBuilder {
        calls: Arc<AtomicUsize>,
    }
    impl crate::sandbox::backend::CandidateBuilder for FailingBuilder {
        fn build(
            &self,
            _: crate::sandbox::SandboxBackend,
            ruleset: &crate::sandbox::RuleSet,
            _: &crate::sandbox::config::SandboxConfig,
        ) -> Result<Arc<dyn rsia_extension::Sandbox>, crate::sandbox::RejectReason> {
            assert!(!ruleset.write.is_empty());
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(crate::sandbox::RejectReason {
                code: "builder_failed",
                detail: "injected candidate builder failure".into(),
            })
        }
    }

    #[tokio::test]
    async fn provider_does_not_execute_on_snapshot_builder_failure() {
        use crate::sandbox::{
            Platform, PlatformInfo, SandboxPaths, SandboxService, config::SandboxConfig,
        };
        let temp = tempfile::tempdir().expect("tempdir");
        let ws = temp.path().join("ws");
        let external_rw = temp.path().join("rw");
        fs::create_dir_all(&ws).expect("ws");
        fs::create_dir_all(&external_rw).expect("rw");
        let config = SandboxConfig::default();
        let paths = SandboxPaths {
            data_root: temp.path().join("data"),
            socket: temp.path().join("s"),
        };
        let platform = PlatformInfo {
            platform: Platform::Linux,
            kernel: Some("test".into()),
            os: "linux".into(),
            container: None,
        };
        let service = SandboxService::for_test(config.clone(), paths, platform);
        let workspace = vec![WorkspaceRoot {
            path: ws.clone(),
            mode: RootMode::Rw,
            primary: true,
        }];
        let snapshot = crate::sandbox::writable::EffectiveWritableRoots::resolve(
            &workspace,
            rsia_protocol::SandboxMode::WorkspaceWrite,
            &[],
            &[],
            None,
        );
        let (session, _) = service
            .prepare_with_writable(
                &workspace,
                rsia_protocol::SandboxMode::WorkspaceWrite,
                None,
                None,
                &snapshot,
            )
            .await
            .unwrap();
        assert!(session.sandbox.is_some());
        let calls = Arc::new(AtomicUsize::new(0));
        let service = service.with_test_builder(Arc::new(FailingBuilder {
            calls: calls.clone(),
        }));
        let provider = provider(
            &ws,
            ExecutionBackend::Process,
            Arc::new(TestServiceRebinder {
                service,
                session,
                calls: Arc::new(AtomicUsize::new(0)),
            }),
        );
        let roots = EffectiveRoots {
            workspace: workspace.clone(),
            external: vec![external(&external_rw, RootMode::Rw)],
            one_shot: Vec::new(),
        };
        assert!(matches!(
            provider.config_for(&roots).await,
            Err(ToolError::SandboxUnavailable)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
