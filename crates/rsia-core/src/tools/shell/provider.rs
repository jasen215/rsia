//! The `shell.exec` tool spec (spec 52).

use std::sync::OnceLock;

use rsia_extension::{
    CallCtx, Capability, SeamFuture, ToolCall, ToolError, ToolId, ToolProvider, ToolQuery,
    ToolResult, ToolSource, ToolSpec,
};

use crate::permissions::EffectiveRoots;

use super::tool::{ShellToolConfig, execute_shell};
use super::types::{DEFAULT_TIMEOUT_MS, ExecutionBackend, ShellRequest};

/// Internal identifier of `shell.exec`.
pub const SHELL_EXEC_ID: &str = "shell.exec";
/// Wire name of `shell.exec`.
pub const SHELL_EXEC_NAME: &str = "shell_exec";
/// Output body budget for the processed shell text.
pub const SHELL_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Builds the `shell.exec` spec.
#[must_use]
pub fn shell_exec_spec() -> ToolSpec {
    static SPEC: OnceLock<ToolSpec> = OnceLock::new();
    SPEC.get_or_init(|| {
        let mut spec = ToolSpec::new(
            ToolId::new(SHELL_EXEC_ID).expect("static shell.exec id"),
            SHELL_EXEC_NAME,
            "Run a command inside the workspace. Pass argv to execute \
             literally without a shell, or command for a policy-checked \
             command line. The command runs inside the sandbox; when the \
             sandbox denies an operation, resend the exact command with \
             escalate naming the narrowest wider root.",
            serde_json::json!({
            "type": "object",
            "properties": {
                "argv": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Program and arguments, executed without a shell. Mutually exclusive with command."
                },
                "command": {
                    "type": "string",
                    "description": "A command line. Mutually exclusive with argv; shell operators require policy permission."
                },
                "cwd": {
                    "type": "string",
                    "description": "Working directory inside the workspace; defaults to the session cwd."
                },
                "timeout_ms": {
                    "type": "integer",
                    "description": "Deadline in milliseconds, at most the tool budget."
                },
                "escalate": {
                    "type": "object",
                    "properties": {
                        "root": {
                            "type": "string",
                            "description": "Absolute path, or relative to cwd, that the retry needs mounted. Use the narrowest directory that covers the denied target."
                        },
                        "access": {
                            "type": "string",
                            "enum": ["read", "write"],
                            "description": "Whether the retry needs read or write access to the root."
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
    })
    .clone()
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
        config.policy = self.config.policy.for_invocation(roots);
        match self.config.execution {
            // The host backend has no sandbox to rebuild. It keeps the
            // executor the turn built and runs under the rebuilt policy.
            ExecutionBackend::Host => {}
            ExecutionBackend::Process => {
                config.executor = match self.config.rebind.rebind(&roots.workspace, &mounts).await {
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
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    use rsia_extension::ToolError;
    use rsia_protocol::RootMode;

    use crate::domain::WorkspaceRoot;
    use crate::permissions::{EffectiveRoots, ExternalRoot, OneShotRoot};
    use crate::tools::shell::{
        CommandExecutor, CommandPolicy, ExecutionBackend, HostExecutor, NoopAudit, PathChecker,
        PolicyPathSet, SIGTERM_GRACE_MS, SandboxRebinder, ShellError, ShellOrigin, ShellToolConfig,
        ShellToolProvider,
    };

    struct RebindStub {
        outcome: RebindOutcome,
    }

    enum RebindOutcome {
        None,
        Error,
    }

    impl SandboxRebinder for RebindStub {
        fn rebind<'a>(
            &'a self,
            _roots: &'a [WorkspaceRoot],
            _mounts: &'a [ExternalRoot],
        ) -> rsia_extension::SeamFuture<'a, Result<Option<Arc<dyn CommandExecutor>>, ShellError>>
        {
            let outcome = match self.outcome {
                RebindOutcome::None => Ok(None),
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

        let rebuilt = base_policy.for_invocation(&effective);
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
            let policy = CommandPolicy::new(vec![ws.clone()], vec![ws.clone()], Vec::new());
            let provider = ShellToolProvider::new(ShellToolConfig {
                policy,
                cwd: ws.clone(),
                executor: Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
                audit: Arc::new(NoopAudit),
                redaction: crate::tools::output::default_policy(
                    rsia_extension::tool::output::SourceKind::Terminal,
                    rsia_extension::tool::output::RedactionMode::Sentinel,
                ),
                roots: vec![WorkspaceRoot {
                    path: ws.clone(),
                    mode: RootMode::Rw,
                    primary: true,
                }],
                rebind: Arc::new(RebindStub { outcome }),
                git_author: None,
                client_env: None,
                origin: ShellOrigin::Agent,
                execution: ExecutionBackend::Process,
                policy_integrity: None,
            });
            match provider.config_for(&effective).await {
                Err(ToolError::SandboxUnavailable) => {}
                Err(other) => panic!("expected SandboxUnavailable, got {other:?}"),
                Ok(_) => panic!("rebind failure must fail closed"),
            }
        }
    }
}
