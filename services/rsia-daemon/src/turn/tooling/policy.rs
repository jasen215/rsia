//! The daemon's tool-policy hook for one turn (spec 44.1 §3.2).
//!
//! Routes approval and path checks to the owning fs or shell hook, and keeps
//! the always-exempt task and skill tools out of the approval prompt.

use rsia_core::context::skill_tool::SKILL_MANAGE_ID;
use rsia_core::context::turn_context::TurnBuild;
use rsia_core::domain::SessionBinding;
use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::fs::{FS_EDIT_ID, FS_WRITE_ID, write::FsWritePolicyHook};
use rsia_core::tools::git::{GIT_FETCH_ID, GIT_PUSH_ID, GitFetchPolicyHook};
use rsia_core::tools::policy::{
    ApprovalContext, ApprovalNeed, ApprovalRequestMeta, ApprovalRoute, HookFacts, OverlapAdmission,
    PathCheck, ToolPolicy, ToolPolicyHook,
};
use rsia_core::tools::shell::session::{SHELL_SESSION_ID, ShellSessionPolicyHook};
use rsia_core::tools::shell::{SHELL_EXEC_ID, ShellPolicyHook};
use rsia_core::tools::ssh::{SSH_EXEC_ID, SshExecPolicyHook};
use rsia_core::tools::task::{TASK_COMPLETE_ID, TASK_DELEGATE_ID};
use rsia_extension::ToolCall;
use rsia_protocol::GroupToolProfile;

use super::{APPROVAL_TIMEOUT_MS, ToolingDeps};
use crate::turn::tooling_hooks::fs_path_checks;

use super::git::GitPolicyHook;

/// Routes a call's approval and path checks to the owning tool hook.
pub(crate) struct DaemonPolicyHook {
    fs: FsWritePolicyHook,
    shell: ShellPolicyHook,
    shell_session: ShellSessionPolicyHook,
    ssh: SshExecPolicyHook,
    git: GitPolicyHook,
    git_fetch: GitFetchPolicyHook,
}

impl DaemonPolicyHook {
    /// Pairs the fs, shell, and git hooks one turn's gate routes through.
    pub(crate) fn new(
        fs: FsWritePolicyHook,
        shell: ShellPolicyHook,
        shell_session: ShellSessionPolicyHook,
        ssh: SshExecPolicyHook,
        git: GitPolicyHook,
        git_fetch: GitFetchPolicyHook,
    ) -> Self {
        Self {
            fs,
            shell,
            shell_session,
            ssh,
            git,
            git_fetch,
        }
    }
}

impl ToolPolicyHook for DaemonPolicyHook {
    fn approval_need(
        &self,
        call: &ToolCall,
        ctx: &rsia_core::context::turn_context::TurnContext,
    ) -> ApprovalNeed {
        match call.tool_id.as_str() {
            // The gate applies to both write tools, so the "need" must be the
            // routed context's need or the two entry points disagree about the
            // same security decision.
            FS_WRITE_ID | FS_EDIT_ID => self.approval_context(call, ctx).need,
            SHELL_EXEC_ID => self.shell.approval_need(call, ctx),
            SHELL_SESSION_ID => self.shell_session.approval_need(call, ctx),
            SSH_EXEC_ID => self.ssh.approval_need(call, ctx),
            GIT_PUSH_ID => self.git.approval_need(),
            GIT_FETCH_ID => self.git_fetch.approval_need(call, ctx),
            _ => ApprovalNeed::NotRequired,
        }
    }

    fn path_checks(
        &self,
        call: &ToolCall,
        ctx: &rsia_core::context::turn_context::TurnContext,
    ) -> Vec<PathCheck> {
        match call.tool_id.as_str() {
            FS_WRITE_ID => self.fs.path_checks(call, ctx),
            SHELL_EXEC_ID => self.shell.path_checks(call, ctx),
            SSH_EXEC_ID => self.ssh.path_checks(call, ctx),
            GIT_PUSH_ID => self.git.path_checks(call),
            GIT_FETCH_ID => self.git_fetch.path_checks(call, ctx),
            other => fs_path_checks(other, call).unwrap_or_default(),
        }
    }

    fn approval_context(
        &self,
        call: &ToolCall,
        ctx: &rsia_core::context::turn_context::TurnContext,
    ) -> ApprovalContext {
        match call.tool_id.as_str() {
            FS_WRITE_ID => self.fs.approval_context(call, ctx),
            FS_EDIT_ID => ApprovalContext::not_required(),
            SHELL_EXEC_ID => self.shell.approval_context(call, ctx),
            SHELL_SESSION_ID => self.shell_session.approval_context(call, ctx),
            SSH_EXEC_ID => self.ssh.approval_context(call, ctx),
            // Without roots the commit cannot be frozen, so this entry never
            // writes the slot; the gate reads the frozen decision through
            // `hook_facts`.
            GIT_PUSH_ID => ApprovalContext {
                need: self.git.approval_need(),
                meta: ApprovalRequestMeta::none(),
                command: None,
                command_display: None,
            },
            GIT_FETCH_ID => self.git_fetch.approval_context(call, ctx),
            _ => ApprovalContext::not_required(),
        }
    }

    fn approval_context_with_roots(
        &self,
        call: &ToolCall,
        ctx: &rsia_core::context::turn_context::TurnContext,
        roots: &EffectiveRoots,
    ) -> ApprovalContext {
        match call.tool_id.as_str() {
            FS_WRITE_ID => self.fs.approval_context_with_roots(call, ctx, roots),
            FS_EDIT_ID => ApprovalContext::not_required(),
            SHELL_EXEC_ID => self.shell.approval_context_with_roots(call, ctx, roots),
            SSH_EXEC_ID => self.ssh.approval_context_with_roots(call, ctx, roots),
            GIT_PUSH_ID => self.git.approval_context(call, roots),
            GIT_FETCH_ID => self.git_fetch.approval_context_with_roots(call, ctx, roots),
            _ => self.approval_context(call, ctx),
        }
    }

    fn hook_facts(
        &self,
        call: &ToolCall,
        ctx: &rsia_core::context::turn_context::TurnContext,
        roots: &EffectiveRoots,
    ) -> HookFacts {
        match call.tool_id.as_str() {
            SHELL_EXEC_ID => self.shell.hook_facts(call, ctx, roots),
            SHELL_SESSION_ID => self.shell_session.hook_facts(call, ctx, roots),
            SSH_EXEC_ID => self.ssh.hook_facts(call, ctx, roots),
            // The default branch calls the roots-free `approval_context`,
            // which cannot freeze the commit. A push must freeze here.
            GIT_PUSH_ID => HookFacts {
                context: self.approval_context_with_roots(call, ctx, roots),
                paths: self.path_checks(call, ctx),
                containment: None,
                rule_ids: Vec::new(),
                overlap: OverlapAdmission::default(),
            },
            GIT_FETCH_ID => HookFacts {
                context: self.git_fetch.approval_context_with_roots(call, ctx, roots),
                paths: self.git_fetch.path_checks(call, ctx),
                containment: None,
                rule_ids: Vec::new(),
                overlap: OverlapAdmission::default(),
            },
            _ => HookFacts {
                context: self.approval_context(call, ctx),
                paths: self.path_checks(call, ctx),
                containment: None,
                rule_ids: Vec::new(),
                overlap: OverlapAdmission::default(),
            },
        }
    }

    fn always_exempt(
        &self,
        call: &ToolCall,
        _ctx: &rsia_core::context::turn_context::TurnContext,
    ) -> bool {
        matches!(
            call.tool_id.as_str(),
            SKILL_MANAGE_ID | TASK_DELEGATE_ID | TASK_COMPLETE_ID
        )
    }
}

/// The frozen permission facts one turn's policy is built from.
///
/// The task tools are never added to `always_ask`, so neither can prompt; on an
/// `Always` policy the hook's `always_exempt` covers them instead. The approval
/// scope (root, anchor, parent hash) comes from `deps`.
#[must_use]
pub fn turn_tool_policy(
    build: &TurnBuild,
    binding: &SessionBinding,
    deps: &ToolingDeps<'_>,
    approval_route: ApprovalRoute,
    group_profile: Option<GroupToolProfile>,
    execution: rsia_core::tools::shell::ExecutionBackend,
) -> ToolPolicy {
    ToolPolicy::new(
        binding.preset_id,
        binding.preset_generation,
        deps.capabilities.to_vec(),
        build.context.approval_policy(),
        Vec::new(),
        approval_route,
        if deps.approval_timeout_ms == 0 {
            APPROVAL_TIMEOUT_MS
        } else {
            deps.approval_timeout_ms
        },
        deps.approval_root,
        deps.approval_anchor,
        deps.parent_tool_policy_hash.clone(),
        group_profile,
        execution,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;

    use rsia_core::config::{GitUrl, PromptUpdate, ResolvedGitRemote, ResolvedSshHost};
    use rsia_core::context::budget::ContextBudget;
    use rsia_core::context::model_limits::{
        CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
    };
    use rsia_core::context::prefix::PrefixTracker;
    use rsia_core::context::turn_context::{
        ProviderConfigDigest, RuntimeFacts, TurnContext, TurnContextInput, build_turn_context,
    };
    use rsia_core::domain::{SessionBinding, WorkspaceMode, WorkspaceRoot};
    use rsia_core::host_ssh::audit::HostAuditRecord;
    use rsia_core::permissions::EffectiveRoots;
    use rsia_core::tools::fs::FsRoots;
    use rsia_core::tools::fs::{
        FsToolConfig, ReadRecord, ReadRecordStore, ReadStoreError, SinkError, WriteLease,
        WriteLocks,
    };
    use rsia_core::tools::git::{
        GitFetchFreeze, GitFetchTool, GitFetchToolConfig, GitPushFreeze, GitPushTool,
        NoopGitFetchAudit, NoopGitPushAudit,
    };
    use rsia_core::tools::output::default_policy;
    use rsia_core::tools::policy::{Access, PolicyClock, PreExecutionPolicy};
    use rsia_core::tools::shell::{
        CommandPolicy, NoopAudit, ShellToolConfig, TokioExecutor, UnavailableRebinder,
    };
    use rsia_core::tools::ssh::{SshAuditSink, SshExecToolConfig};
    use rsia_extension::tool::output::{RedactionMode, SourceKind};
    use rsia_extension::{InstructionSnapshot, MemorySnapshot, SeamFuture, SkillSnapshot, ToolId};
    use rsia_protocol::{
        AgentId, ApprovalPolicy, BlobRef, Budget, ClientId, PresetId, PromptMode, PromptRole,
        RootMode, SandboxMode, SessionId, Timestamp, ToolCallId, TurnContextId, TurnId,
        WorkspaceId, WorkspaceTrust,
    };
    use rsia_storage::paths::{Overrides, Platform, PlatformEnv, resolve_with};
    use rsia_storage::registry::{CreateSession, RegisterWorkspace, Registry, RegistryService};
    use tempfile::TempDir;

    use super::*;
    use crate::turn::tooling::git::GitPolicyHook;

    struct NoopSshAudit;

    impl SshAuditSink for NoopSshAudit {
        fn record(&self, _record: &HostAuditRecord) {}
    }

    struct World {
        _temp: TempDir,
        _project: TempDir,
        root: PathBuf,
        session: SessionId,
        workspace: rsia_core::domain::Workspace,
    }

    impl World {
        fn new() -> Self {
            let temp = tempfile::tempdir().expect("a temporary data root");
            let project = tempfile::tempdir().expect("a temporary workspace root");
            let root = project.path().join("workspace");
            std::fs::create_dir_all(root.join("src")).expect("the workspace root");
            let paths = resolve_with(
                &Overrides {
                    root: Some(temp.path().to_path_buf()),
                    socket: None,
                },
                &PlatformEnv {
                    platform: Platform::Unix,
                    home: None,
                    local_app_data: None,
                    rsia_home: None,
                },
            )
            .expect("the data paths resolve");
            let registry = Arc::new(RegistryService::open(paths.clone()).expect("registry opens"));
            let agent = AgentId::parse("agent-a").expect("an agent id");
            let mut agent_config = rsia_testkit::agent_config(agent.clone(), "Authorizer");
            agent_config.workspace_mode = WorkspaceMode::Follow;
            rsia_testkit::seed_agent(registry.as_ref(), agent.clone(), agent_config)
                .expect("the agent is seeded");
            let workspace = registry
                .register_workspace(RegisterWorkspace {
                    path: root.clone(),
                    name: None,
                })
                .expect("the workspace registers");
            let session = registry
                .create_session(CreateSession {
                    agent_id: agent,
                    workspace_id: Some(workspace.id.clone()),
                    cwd: None,
                    workspace_generation: Some(workspace.generation),
                    client_id: ClientId::new(),
                    preset_id: None,
                    preset_generation: None,
                    idempotency_key: None,
                    parent_session_id: None,
                    delegation_depth: 0,
                    origin: "registry".into(),
                    security_profile: None,
                })
                .expect("the session is created")
                .session_id;
            Self {
                _temp: temp,
                _project: project,
                root,
                session,
                workspace,
            }
        }
    }

    /// A read-record store that remembers nothing; the gate never reads it.
    struct EmptyStore;

    impl ReadRecordStore for EmptyStore {
        fn get(
            &self,
            _session: SessionId,
            _canonical_path: &str,
        ) -> Result<Option<ReadRecord>, ReadStoreError> {
            Ok(None)
        }

        fn upsert(&self, _record: &ReadRecord) -> Result<(), ReadStoreError> {
            Ok(())
        }

        fn delete(&self, _session: SessionId, _canonical_path: &str) -> Result<(), ReadStoreError> {
            Ok(())
        }

        fn delete_others(
            &self,
            _workspace: WorkspaceId,
            _canonical_path: &str,
            _keep: SessionId,
        ) -> Result<Vec<SessionId>, ReadStoreError> {
            Ok(Vec::new())
        }
    }

    /// A lease that never blocks; the gate never writes.
    struct FreeLease;

    impl WriteLease for FreeLease {
        fn acquire(
            &self,
            _workspace: WorkspaceId,
            _checkout_root: Option<&str>,
            _session: SessionId,
        ) -> Result<(), rsia_core::tools::fs::LeaseError> {
            Ok(())
        }
    }

    /// A change sink that discards every notification.
    struct NoopSink;

    impl rsia_core::tools::fs::FileChangeSink for NoopSink {
        fn file_changed(
            &self,
            _session: SessionId,
            _canonical_path: &str,
        ) -> Result<(), SinkError> {
            Ok(())
        }
    }

    /// A policy clock the inert fs hook never waits on.
    struct TestPolicyClock;

    impl PolicyClock for TestPolicyClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(1_793_232_000_000)
        }

        fn sleep_until(&self, _deadline: Timestamp) -> SeamFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    fn daemon_hook(world: &World) -> DaemonPolicyHook {
        daemon_hook_for(world, BTreeMap::new())
    }
    fn daemon_hook_for(
        world: &World,
        git_remotes: BTreeMap<String, rsia_core::tools::git::HostGitRemote>,
    ) -> DaemonPolicyHook {
        let fs_config = FsToolConfig {
            roots: FsRoots::new(vec![WorkspaceRoot {
                path: world.root.clone(),
                mode: RootMode::Rw,
                primary: true,
            }]),
            cwd: world.root.clone(),
            session_id: world.session,
            workspace_id: world.workspace.id.clone(),
            store: Arc::new(EmptyStore),
            clock: Arc::new(TestPolicyClock),
            redaction: default_policy(SourceKind::FileRead, RedactionMode::Sentinel),
            lease: Arc::new(FreeLease),
            notifier: Arc::new(NoopSink),
            write_locks: Arc::new(WriteLocks::new()),
            missing_baseline_is_stale: false,
            full_disk_read: false,
            external_read_audit: Arc::new(rsia_core::tools::fs::NoopExternalReadSink),
        };
        let shell_config = ShellToolConfig {
            sticky: None,
            session_policy: None,
            sessions: None,
            foreground_budget_ms: None,
            policy: CommandPolicy::new(Vec::new(), Vec::new(), Vec::new()),
            cwd: world.root.clone(),
            executor: Arc::new(TokioExecutor::new()),
            audit: Arc::new(NoopAudit),
            redaction: default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
            roots: Vec::new(),
            rebind: Arc::new(UnavailableRebinder),
            git_author: None,
            client_env: None,
            origin: rsia_core::tools::shell::ShellOrigin::Agent,
            execution: rsia_core::tools::shell::ExecutionBackend::Process,
            policy_integrity: None,
            spill_dir: None,
        };
        let ssh_config = SshExecToolConfig {
            profiles: Arc::new(Default::default()),
            ssh: Some(PathBuf::from("/usr/bin/ssh")),
            platform_supported: true,
            write_roots: Vec::new(),
            session_id: world.session,
            audit: Arc::new(NoopSshAudit),
            redaction: default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
        };
        let git_tool = Arc::new(GitPushTool::new(
            git_remotes.clone(),
            world.root.clone(),
            None,
            Arc::new(GitPushFreeze::default()),
            Arc::new(NoopGitPushAudit),
        ));
        let fetch_config = Arc::new(GitFetchToolConfig {
            remotes: Arc::new(git_remotes),
            cwd: world.root.clone(),
            git: Some(PathBuf::from("/usr/bin/git")),
            ssh: Some(PathBuf::from("/usr/bin/ssh")),
            platform_supported: true,
            write_roots: vec![world.root.clone()],
            session_id: world.session,
            audit: Arc::new(NoopGitFetchAudit),
        });
        let git_fetch = Arc::new(GitFetchTool::new(
            Arc::clone(&fetch_config),
            Arc::new(GitFetchFreeze::default()),
        ));
        DaemonPolicyHook::new(
            FsWritePolicyHook::from_config(&fs_config),
            ShellPolicyHook::from_config(&shell_config),
            ShellSessionPolicyHook::default(),
            SshExecPolicyHook::from_config(Arc::new(ssh_config)),
            GitPolicyHook::new(git_tool),
            rsia_core::tools::git::GitFetchPolicyHook::new(fetch_config, git_fetch),
        )
    }

    fn discovered_remote() -> rsia_core::tools::git::HostGitRemote {
        let endpoint = rsia_core::tools::git::GitEndpoint {
            url: GitUrl {
                text: "git@github.test:owner/repo.git".into(),
                host: "github.test".into(),
                port: 22,
                user: "git".into(),
                path: "owner/repo.git".into(),
            },
            destination: rsia_core::tools::git::GitDestination::Effective(
                rsia_core::tools::git::SshDestination {
                    alias: "github.test".into(),
                    hostname: "github.com".into(),
                    user: "git".into(),
                    port: 2222,
                    config_hash: "03ada86a".into(),
                    home: PathBuf::from("/home/test"),
                },
            ),
        };
        rsia_core::tools::git::HostGitRemote::discovered(
            "origin".into(),
            rsia_core::tools::git::EndpointState::Ready(endpoint.clone()),
            rsia_core::tools::git::EndpointState::Ready(endpoint),
        )
    }

    #[test]
    fn fs_hook_does_not_add_workspace_grant_approval() {
        let world = World::new();
        let hook = daemon_hook(&world);
        let ctx = turn_context();
        for tool in [FS_WRITE_ID, FS_EDIT_ID] {
            assert_eq!(
                hook.approval_need(&call(tool, "src/main.rs"), &ctx),
                ApprovalNeed::NotRequired
            );
        }
    }

    #[test]
    fn a_discovered_fetch_requires_approval_in_the_daemon_hook() {
        let world = World::new();
        let hook = daemon_hook_for(
            &world,
            BTreeMap::from([("origin".into(), discovered_remote())]),
        );
        let ctx = turn_context();
        let roots = effective_roots(&world);
        let call = ToolCall::new(
            ToolCallId::new(),
            ToolId::new("git.fetch").expect("a static tool id"),
            serde_json::json!({"operation": "fetch", "repo": ".", "remote": "origin"}),
        );
        let facts = hook.hook_facts(&call, &ctx, &roots);
        assert!(
            matches!(
                facts.context.need,
                ApprovalNeed::Required {
                    rememberable: false,
                    ..
                }
            ),
            "{:?}",
            facts.context.need
        );
    }

    /// The workspace roots one `hook_facts` call carries.
    fn effective_roots(world: &World) -> EffectiveRoots {
        EffectiveRoots {
            workspace: vec![WorkspaceRoot {
                path: world.root.clone(),
                mode: RootMode::Rw,
                primary: true,
            }],
            external: Vec::new(),
            one_shot: Vec::new(),
        }
    }

    /// A frozen `TurnContext` for the hook routing tests.
    ///
    /// The gate reads its own frozen facts, so only `cwd` matters here; the
    /// builder mirrors the core policy fixture rather than hand-rolling a
    /// stand-in.
    fn turn_context() -> Arc<TurnContext> {
        let digest =
            BlobRef::parse("0000000000000000000000000000000000000000000000000000000000000000")
                .expect("a digest");
        let input = TurnContextInput {
            id: TurnContextId::new(),
            session_id: SessionId::new(),
            turn_id: TurnId::new(),
            session: SessionBinding {
                agent_id: AgentId::parse("agent-a").expect("an agent id"),
                workspace_id: WorkspaceId::parse("workspace-a").expect("a workspace id"),
                workspace_generation: 0,
                preset_id: PresetId::new(),
                preset_generation: 0,
                preset_prompt_hash: digest.clone(),
                security_profile: None,
            },
            cwd: "/work".into(),
            provider: "openai".into(),
            model: "gpt-test".into(),
            reasoning_effort: None,
            model_limits: ModelLimits::from_config(128_000, 4_096),
            effective_capabilities: rsia_core::config::EffectiveCapabilities::default(),
            model_calibration: Arc::new(
                ModelCalibrationCell::detached(ModelCalibration::default()),
            ),
            catalog_status: CatalogStatus::NotConfigured,
            prefix_tracker: Arc::new(PrefixTracker::detached()),
            prefix_route: "test|model".into(),
            wire_format: rsia_core::config::ReasoningFormat::OpenRouter,
            sandbox_mode: SandboxMode::WorkspaceWrite,
            workspace_trust: WorkspaceTrust::Untrusted,
            local_operator: true,
            sandbox_facts: None,
            approval_policy: ApprovalPolicy::Ask,
            permission_preset: "workspace-write".into(),
            config_generation: 1,
            prompt_update: PromptUpdate::InPlace,
            prompt_mode: PromptMode::Composed,
            prompt_role: PromptRole::Parent,
            tools: Vec::new(),
            provider_config_digest: ProviderConfigDigest {
                compat: digest.clone(),
                reasoning: digest.clone(),
                timeouts: digest.clone(),
                retry: digest,
            },
            instructions: Arc::new(InstructionSnapshot::default()),
            skills: Arc::new(SkillSnapshot::default()),
            memory: Arc::new(MemorySnapshot::default()),
            user: None,
            memory_scope: None,
            group_backlog: Vec::new(),
            group_paths: None,
            group_scope: None,
            runtime: RuntimeFacts::capture().expect("runtime facts"),
            context_budget: ContextBudget::default(),
            budget_limits: Budget::default(),
            plan_mode: false,
            route: None,
            created_at: Timestamp::from_millis(0),
        };
        build_turn_context(input)
            .expect("the context builds")
            .context
    }

    fn call(tool: &str, path: &str) -> ToolCall {
        ToolCall::new(
            ToolCallId::new(),
            ToolId::new(tool).expect("a static tool id"),
            serde_json::json!({ "path": path }),
        )
    }

    #[test]
    fn hook_facts_freezes_a_git_push_before_the_prompt() {
        let world = World::new();
        let git = rsia_core::sandbox::HostTools::from_process_env()
            .0
            .git
            .expect("git is on PATH");
        for args in [
            vec!["init", "-q", "-b", "main"],
            vec![
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "init",
            ],
        ] {
            let status = std::process::Command::new(&git)
                .current_dir(&world.root)
                .args(&args)
                .status()
                .expect("the host git runs");
            assert!(status.success(), "git {args:?} failed");
        }
        let remotes = rsia_core::tools::git::merge_remotes(
            BTreeMap::from([(
                "origin".to_owned(),
                ResolvedGitRemote {
                    id: "origin".into(),
                    url: GitUrl {
                        text: "git@github.com:owner/repo.git".into(),
                        host: "github.com".into(),
                        port: 22,
                        user: "git".into(),
                        path: "owner/repo.git".into(),
                    },
                    ssh_host: ResolvedSshHost {
                        id: "github".into(),
                        address: "github.com".into(),
                        user: "git".into(),
                        port: 22,
                        identity_file: PathBuf::from("/keys/id_ed25519"),
                        known_hosts: PathBuf::from("/keys/known_hosts"),
                        timeout_ms: 30_000,
                    },
                },
            )]),
            BTreeMap::new(),
        );
        let hook = daemon_hook_for(&world, remotes);
        let ctx = turn_context();
        let roots = effective_roots(&world);
        let call = ToolCall::new(
            ToolCallId::new(),
            ToolId::new("git.push").expect("a static tool id"),
            serde_json::json!({"repo": ".", "remote": "origin", "branch": "agent/fix"}),
        );

        let facts = hook.hook_facts(&call, &ctx, &roots);

        assert!(
            matches!(
                facts.context.need,
                ApprovalNeed::Required {
                    rememberable: false,
                    ..
                }
            ),
            "{:?}",
            facts.context.need
        );
        assert_eq!(
            facts.paths,
            vec![PathCheck {
                path: ".".into(),
                access: Access::Read,
                escalated: false,
            }]
        );
    }

    #[test]
    fn daemon_policy_and_precondition_route_shell_session() {
        let world = World::new();
        let hook = daemon_hook(&world);
        let ctx = turn_context();
        let roots = effective_roots(&world);
        let session_call = |args: serde_json::Value| {
            ToolCall::new(
                ToolCallId::new(),
                ToolId::new("shell.session").expect("a static tool id"),
                args,
            )
        };
        let write = session_call(
            serde_json::json!({"action": "write", "session_id": "ps-1", "text": "y\n"}),
        );
        // The verdict is rememberable so an identical write hits the approval
        // cache (spec 52.1 rule 2, spec 52.5 §3 rule 8); no rule suggestion is
        // offered.
        assert!(
            matches!(
                hook.approval_need(&write, &ctx),
                ApprovalNeed::Required {
                    rememberable: true,
                    ..
                }
            ),
            "{:?}",
            hook.approval_need(&write, &ctx)
        );
        assert!(hook.hook_facts(&write, &ctx, &roots).paths.is_empty());
        for action in ["read", "wait", "kill", "close", "list"] {
            let call = session_call(serde_json::json!({ "action": action }));
            assert_eq!(
                hook.approval_need(&call, &ctx),
                ApprovalNeed::NotRequired,
                "{action}"
            );
        }

        // The precondition refuses a malformed call before approval, naming
        // the field the provider would name.
        let shell_config = ShellToolConfig {
            sticky: None,
            session_policy: None,
            sessions: None,
            foreground_budget_ms: None,
            policy: CommandPolicy::new(Vec::new(), Vec::new(), Vec::new()),
            cwd: world.root.clone(),
            executor: Arc::new(TokioExecutor::new()),
            audit: Arc::new(NoopAudit),
            redaction: default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
            roots: Vec::new(),
            rebind: Arc::new(UnavailableRebinder),
            git_author: None,
            client_env: None,
            origin: rsia_core::tools::shell::ShellOrigin::Agent,
            execution: rsia_core::tools::shell::ExecutionBackend::Process,
            policy_integrity: None,
            spill_dir: None,
        };
        let ssh_config = Arc::new(SshExecToolConfig {
            profiles: Arc::new(Default::default()),
            ssh: None,
            platform_supported: false,
            write_roots: Vec::new(),
            session_id: world.session,
            audit: Arc::new(NoopSshAudit),
            redaction: default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
        });
        let fetch_config = Arc::new(rsia_core::tools::git::GitFetchToolConfig {
            remotes: Arc::new(BTreeMap::new()),
            cwd: world.root.clone(),
            git: None,
            ssh: None,
            platform_supported: false,
            write_roots: Vec::new(),
            session_id: world.session,
            audit: Arc::new(rsia_core::tools::git::NoopGitFetchAudit),
        });
        let precondition = crate::turn::tooling_hooks::DaemonPreExecution {
            shell: rsia_core::tools::shell::ShellPreExecution::from_config(&shell_config),
            shell_session: rsia_core::tools::shell::session::ShellSessionPreExecution::default(),
            ssh: rsia_core::tools::ssh::SshExecPreExecution::from_config(Arc::clone(&ssh_config)),
            git_fetch: rsia_core::tools::git::GitFetchPreExecution::from_config(fetch_config),
        };
        let spec = rsia_core::tools::shell::session::shell_session_spec();
        let malformed = session_call(serde_json::json!({ "action": "list", "session_id": "ps-1" }));
        let error = precondition
            .check(&malformed, &spec, &ctx)
            .expect_err("an invalid shell.session call is refused");
        assert_eq!(error.code(), rsia_protocol::ErrorCode::InvalidParams);
        assert_eq!(error.details()["field"], "session_id");
        let valid = session_call(serde_json::json!({ "action": "list" }));
        assert!(precondition.check(&valid, &spec, &ctx).is_ok());
        // Other tools are untouched by the shell.session route.
        assert!(
            precondition
                .check(&call("fs.read", "src/main.rs"), &spec, &ctx)
                .is_ok()
        );
    }
}
