//! The daemon's tool-policy hook for one turn (spec 44.1 §3.2).
//!
//! Routes approval and path checks to the owning fs or shell hook, and keeps
//! the always-exempt task and skill tools out of the approval prompt.

use std::path::PathBuf;
use std::sync::Arc;

use rsia_core::context::skill_tool::SKILL_MANAGE_ID;
use rsia_core::context::turn_context::TurnBuild;
use rsia_core::domain::SessionBinding;
use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::fs::{FS_EDIT_ID, FS_WRITE_ID, FsRoots, write::FsWritePolicyHook};
use rsia_core::tools::git::{GIT_FETCH_ID, GIT_PUSH_ID, GitFetchPolicyHook};
use rsia_core::tools::policy::{
    ApprovalContext, ApprovalNeed, ApprovalReason, ApprovalRequestMeta, ApprovalRoute, HookFacts,
    PathCheck, PolicyError, ToolPolicy, ToolPolicyHook,
};
use rsia_core::tools::shell::{SHELL_EXEC_ID, ShellPolicyHook};
use rsia_core::tools::ssh::{SSH_EXEC_ID, SshExecPolicyHook};
use rsia_core::tools::task::{TASK_COMPLETE_ID, TASK_DELEGATE_ID};
use rsia_extension::{Capability, ToolCall};
use rsia_protocol::{GroupToolProfile, SessionId, WorkspaceId, WorkspaceTrust};

use super::{APPROVAL_TIMEOUT_MS, ToolingDeps};
use crate::turn::tooling_hooks::fs_path_checks;
use crate::write_authorization::{AuthorizationCheck, WriteAuthorizationService};

use super::git::GitPolicyHook;

/// The approval reason code a workspace write authorization reports.
const WORKSPACE_WRITE_AUTHORIZATION_CODE: &str = "workspace_write_authorization";

/// What the write authorization gate decided for one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WriteAuthorizationDecision {
    /// The gate does not apply; the existing approval and path checks decide.
    NotApplicable,
    /// A session or workspace grant authorizes the write.
    Allowed,
    /// No grant authorizes the write; the operator may approve this one call.
    RequiresApproval(String),
    /// The authorization store cannot be read, so the write fails closed.
    Unavailable(String),
}

/// The frozen write authorization facts for one local turn.
///
/// The gate only applies to an untrusted workspace, a local-operator turn, the
/// `workspace-write` profile, and a target inside a frozen workspace root. Every
/// other call is left to the existing profile, trust, root, deny, and path
/// behavior, so the gate never widens or replaces it.
pub(crate) struct WriteAuthorizationGate {
    service: Arc<WriteAuthorizationService>,
    session: SessionId,
    workspace: WorkspaceId,
    generation: u64,
    trust: WorkspaceTrust,
    local_operator: bool,
    preset: String,
    roots: FsRoots,
    cwd: PathBuf,
}

impl WriteAuthorizationGate {
    /// Freezes the turn's write authorization inputs.
    #[allow(clippy::too_many_arguments)] // The frozen turn facts are distinct.
    pub(crate) fn new(
        service: Arc<WriteAuthorizationService>,
        session: SessionId,
        workspace: WorkspaceId,
        generation: u64,
        trust: WorkspaceTrust,
        local_operator: bool,
        preset: String,
        roots: FsRoots,
        cwd: PathBuf,
    ) -> Self {
        Self {
            service,
            session,
            workspace,
            generation,
            trust,
            local_operator,
            preset,
            roots,
            cwd,
        }
    }

    /// The decision this call gets from the frozen authorization facts.
    pub(crate) fn decide(&self, call: &ToolCall) -> WriteAuthorizationDecision {
        if self.trust != WorkspaceTrust::Untrusted
            || !self.local_operator
            || rsia_core::config::SecurityProfile::parse(&self.preset)
                != Some(rsia_core::config::SecurityProfile::WorkspaceWrite)
        {
            return WriteAuthorizationDecision::NotApplicable;
        }
        if !matches!(call.tool_id.as_str(), FS_WRITE_ID | FS_EDIT_ID) {
            return WriteAuthorizationDecision::NotApplicable;
        }
        let Some(path) = call.args.get("path").and_then(serde_json::Value::as_str) else {
            return WriteAuthorizationDecision::NotApplicable;
        };
        // An external or invalid target is the existing path check's refusal,
        // not the authorization gate's: the grant only covers workspace roots.
        if self.roots.resolve_write(&self.cwd, path).is_err() {
            return WriteAuthorizationDecision::NotApplicable;
        }
        match self.service.status(self.session, &self.workspace) {
            AuthorizationCheck::Allowed { .. } => WriteAuthorizationDecision::Allowed,
            AuthorizationCheck::NotAuthorized { reason, .. } => {
                WriteAuthorizationDecision::RequiresApproval(reason)
            }
            AuthorizationCheck::Unavailable { reason } => {
                WriteAuthorizationDecision::Unavailable(reason)
            }
        }
    }

    /// The approval summary for a refused write.
    ///
    /// It names the workspace and its frozen generation, never the file
    /// content or the call arguments.
    fn approval_summary(&self, reason: &str) -> String {
        format!(
            "allow workspace writes in workspace {} (generation {}; {reason}); \
             approve once or grant a session or workspace authorization",
            self.workspace, self.generation
        )
    }

    /// The approval summary for a write the store cannot authorize.
    ///
    /// The store failure is the refusal, so the summary names no target and no
    /// call argument. `policy_error` forbids the call before approval; this
    /// context is the fail-closed second read that keeps a transient store
    /// failure from silently allowing the write.
    fn unavailable_summary(&self) -> String {
        format!(
            "the workspace write authorization store is unavailable in workspace {} \
             (generation {}); the write is refused",
            self.workspace, self.generation
        )
    }

    /// Refuses a write whose authorization store is unreadable.
    fn route_policy_error(&self, call: &ToolCall) -> Option<PolicyError> {
        let WriteAuthorizationDecision::Unavailable(reason) = self.decide(call) else {
            return None;
        };
        tracing::warn!(
            tool = call.tool_id.as_str(),
            reason = %reason,
            "write_authorization_store_unavailable"
        );
        Some(PolicyError::Forbidden {
            capability: Capability::FsWrite,
        })
    }

    /// Applies the gate to a write's base approval context.
    ///
    /// A base approval the fs hook already requires (a `force_write`) wins: the
    /// operator sees the stricter prompt, and the authorization gate adds only
    /// where no prompt exists.
    fn route_approval(&self, call: &ToolCall, base: ApprovalContext) -> ApprovalContext {
        if matches!(base.need, ApprovalNeed::Required { .. }) {
            return base;
        }
        match self.decide(call) {
            WriteAuthorizationDecision::NotApplicable | WriteAuthorizationDecision::Allowed => base,
            WriteAuthorizationDecision::Unavailable(reason) => {
                // `policy_error` already forbids the common corrupt-store path.
                // The gate reads the store again here, so a transient failure
                // between the two reads must still require approval instead of
                // falling back to the unprompted base context.
                tracing::warn!(
                    tool = call.tool_id.as_str(),
                    reason = %reason,
                    "write_authorization_store_unavailable_during_approval"
                );
                ApprovalContext {
                    need: ApprovalNeed::Required {
                        reason: ApprovalReason {
                            code: WORKSPACE_WRITE_AUTHORIZATION_CODE.to_owned(),
                            summary: self.unavailable_summary(),
                        },
                        rememberable: false,
                    },
                    meta: ApprovalRequestMeta::none(),
                    command: base.command,
                    command_display: base.command_display,
                }
            }
            WriteAuthorizationDecision::RequiresApproval(reason) => ApprovalContext {
                need: ApprovalNeed::Required {
                    reason: ApprovalReason {
                        code: WORKSPACE_WRITE_AUTHORIZATION_CODE.to_owned(),
                        summary: self.approval_summary(&reason),
                    },
                    rememberable: false,
                },
                // No persistent rule and no session grant may resolve this
                // approval: only one call or an explicit authorization grant.
                meta: ApprovalRequestMeta::none(),
                command: base.command,
                command_display: base.command_display,
            },
        }
    }
}

/// Routes a call's approval and path checks to the owning tool hook.
pub(crate) struct DaemonPolicyHook {
    fs: FsWritePolicyHook,
    shell: ShellPolicyHook,
    ssh: SshExecPolicyHook,
    git: GitPolicyHook,
    git_fetch: GitFetchPolicyHook,
    authorization: WriteAuthorizationGate,
}

impl DaemonPolicyHook {
    /// Pairs the fs, shell, and git hooks one turn's gate routes through.
    pub(crate) fn new(
        fs: FsWritePolicyHook,
        shell: ShellPolicyHook,
        ssh: SshExecPolicyHook,
        git: GitPolicyHook,
        git_fetch: GitFetchPolicyHook,
        authorization: WriteAuthorizationGate,
    ) -> Self {
        Self {
            fs,
            shell,
            ssh,
            git,
            git_fetch,
            authorization,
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

    fn policy_error(
        &self,
        call: &ToolCall,
        _ctx: &rsia_core::context::turn_context::TurnContext,
    ) -> Option<PolicyError> {
        self.authorization.route_policy_error(call)
    }

    fn approval_context(
        &self,
        call: &ToolCall,
        ctx: &rsia_core::context::turn_context::TurnContext,
    ) -> ApprovalContext {
        match call.tool_id.as_str() {
            FS_WRITE_ID => self
                .authorization
                .route_approval(call, self.fs.approval_context(call, ctx)),
            FS_EDIT_ID => self
                .authorization
                .route_approval(call, ApprovalContext::not_required()),
            SHELL_EXEC_ID => self.shell.approval_context(call, ctx),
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
            FS_WRITE_ID => self
                .authorization
                .route_approval(call, self.fs.approval_context_with_roots(call, ctx, roots)),
            FS_EDIT_ID => self
                .authorization
                .route_approval(call, ApprovalContext::not_required()),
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
            SSH_EXEC_ID => self.ssh.hook_facts(call, ctx, roots),
            // The default branch calls the roots-free `approval_context`,
            // which cannot freeze the commit. A push must freeze here.
            GIT_PUSH_ID => HookFacts {
                context: self.approval_context_with_roots(call, ctx, roots),
                paths: self.path_checks(call, ctx),
                containment: None,
                rule_ids: Vec::new(),
            },
            GIT_FETCH_ID => HookFacts {
                context: self.git_fetch.approval_context_with_roots(call, ctx, roots),
                paths: self.git_fetch.path_checks(call, ctx),
                containment: None,
                rule_ids: Vec::new(),
            },
            _ => HookFacts {
                context: self.approval_context(call, ctx),
                paths: self.path_checks(call, ctx),
                containment: None,
                rule_ids: Vec::new(),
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
        if build.context.local_operator() {
            rsia_core::tools::shell::ExecutionBackend::Host
        } else {
            rsia_core::tools::shell::ExecutionBackend::Process
        },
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
    use rsia_core::tools::fs::{
        FsToolConfig, ReadRecord, ReadRecordStore, ReadStoreError, SinkError, WriteLease,
        WriteLocks,
    };
    use rsia_core::tools::git::{
        GitFetchFreeze, GitFetchTool, GitFetchToolConfig, GitPushFreeze, GitPushTool,
        NoopGitFetchAudit, NoopGitPushAudit,
    };
    use rsia_core::tools::output::default_policy;
    use rsia_core::tools::policy::{Access, PolicyClock};
    use rsia_core::tools::shell::{
        CommandPolicy, NoopAudit, ShellToolConfig, TokioExecutor, UnavailableRebinder,
    };
    use rsia_core::tools::ssh::{SshAuditSink, SshExecToolConfig};
    use rsia_core::turn::Clock;
    use rsia_extension::tool::output::{RedactionMode, SourceKind};
    use rsia_extension::{InstructionSnapshot, MemorySnapshot, SeamFuture, SkillSnapshot, ToolId};
    use rsia_protocol::{
        AgentId, ApprovalPolicy, BlobRef, Budget, ClientId, PresetId, PromptMode, PromptRole,
        RootMode, SandboxMode, SessionId, Timestamp, ToolCallId, TurnContextId, TurnId,
        WorkspaceId,
    };
    use rsia_storage::paths::{Overrides, Platform, PlatformEnv, resolve_with};
    use rsia_storage::registry::{CreateSession, RegisterWorkspace, Registry, RegistryService};
    use tempfile::TempDir;

    use super::*;
    use crate::turn::tooling::git::GitPolicyHook;
    use crate::write_authorization::WORKSPACE_WRITE_SCOPE;

    /// The fixture clock; the gate tests never depend on wall time.
    struct TestClock;

    impl Clock for TestClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(1_793_232_000_000)
        }
    }

    struct NoopSshAudit;

    impl SshAuditSink for NoopSshAudit {
        fn record(&self, _record: &HostAuditRecord) {}
    }

    struct World {
        _temp: TempDir,
        _project: TempDir,
        root: PathBuf,
        session: SessionId,
        service: Arc<WriteAuthorizationService>,
        workspace: rsia_core::domain::Workspace,
    }

    impl World {
        fn new(corrupt_store: bool) -> Self {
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
            if corrupt_store {
                std::fs::create_dir_all(&paths.state).expect("the state directory");
                std::fs::write(paths.workspace_write_authorizations(), b"{not json")
                    .expect("the corrupt store");
            }
            let registry = Arc::new(RegistryService::open(paths.clone()).expect("registry opens"));
            let agent = AgentId::parse("agent-a").expect("an agent id");
            let mut agent_config = rsia_testkit::agent_config(agent.clone(), "Authorizer");
            agent_config.workspace_mode = WorkspaceMode::Follow;
            rsia_testkit::seed_agent(registry.as_ref(), agent.clone(), agent_config)
                .expect("the agent is seeded");
            let workspace = registry
                .register_workspace(RegisterWorkspace {
                    path: root.clone(),
                    to: None,
                    id: None,
                    name: None,
                    mode: Some(RootMode::Rw),
                    trust: Some(WorkspaceTrust::Untrusted),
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
            let service = Arc::new(WriteAuthorizationService::open(
                &paths,
                registry,
                Arc::new(TestClock),
            ));
            Self {
                _temp: temp,
                _project: project,
                root,
                session,
                service,
                workspace,
            }
        }

        fn gate(
            &self,
            trust: WorkspaceTrust,
            local_operator: bool,
            preset: &str,
        ) -> WriteAuthorizationGate {
            WriteAuthorizationGate::new(
                Arc::clone(&self.service),
                self.session,
                self.workspace.id.clone(),
                self.workspace.generation,
                trust,
                local_operator,
                preset.to_owned(),
                FsRoots::new(vec![WorkspaceRoot {
                    path: self.root.clone(),
                    mode: RootMode::Rw,
                    primary: true,
                }]),
                self.root.clone(),
            )
        }

        fn grant(&self) {
            self.service
                .grant_workspace(&self.workspace, None, "test")
                .expect("the workspace grant is stored");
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

    /// Builds the real `DaemonPolicyHook` over one frozen gate.
    fn daemon_hook(world: &World, local_operator: bool) -> DaemonPolicyHook {
        daemon_hook_for(
            world,
            WorkspaceTrust::Untrusted,
            local_operator,
            WORKSPACE_WRITE_SCOPE,
            BTreeMap::new(),
        )
    }

    /// Builds the real `DaemonPolicyHook` with explicit frozen facts.
    fn daemon_hook_for(
        world: &World,
        trust: WorkspaceTrust,
        local_operator: bool,
        preset: &str,
        git_remotes: BTreeMap<String, rsia_core::tools::git::HostGitRemote>,
    ) -> DaemonPolicyHook {
        let gate = world.gate(trust, local_operator, preset);
        let fs_config = FsToolConfig {
            roots: gate.roots.clone(),
            cwd: gate.cwd.clone(),
            session_id: gate.session,
            workspace_id: gate.workspace.clone(),
            store: Arc::new(EmptyStore),
            clock: Arc::new(TestPolicyClock),
            redaction: default_policy(SourceKind::FileRead, RedactionMode::Sentinel),
            lease: Arc::new(FreeLease),
            notifier: Arc::new(NoopSink),
            write_locks: Arc::new(WriteLocks::new()),
            missing_baseline_is_stale: false,
        };
        let shell_config = ShellToolConfig {
            policy: CommandPolicy::new(Vec::new(), Vec::new(), Vec::new()),
            cwd: gate.cwd.clone(),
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
        };
        let ssh_config = SshExecToolConfig {
            profiles: Arc::new(Default::default()),
            ssh: Some(PathBuf::from("/usr/bin/ssh")),
            platform_supported: true,
            write_roots: Vec::new(),
            session_id: gate.session,
            audit: Arc::new(NoopSshAudit),
            redaction: default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
        };
        let git_tool = Arc::new(GitPushTool::new(
            git_remotes.clone(),
            gate.cwd.clone(),
            None,
            Arc::new(GitPushFreeze::default()),
            Arc::new(NoopGitPushAudit),
        ));
        let fetch_config = Arc::new(GitFetchToolConfig {
            remotes: Arc::new(git_remotes),
            cwd: gate.cwd.clone(),
            git: Some(PathBuf::from("/usr/bin/git")),
            ssh: Some(PathBuf::from("/usr/bin/ssh")),
            platform_supported: true,
            write_roots: vec![gate.cwd.clone()],
            session_id: gate.session,
            audit: Arc::new(NoopGitFetchAudit),
        });
        let git_fetch = Arc::new(GitFetchTool::new(
            Arc::clone(&fetch_config),
            Arc::new(GitFetchFreeze::default()),
        ));
        DaemonPolicyHook::new(
            FsWritePolicyHook::from_config(&fs_config),
            ShellPolicyHook::from_config(&shell_config),
            SshExecPolicyHook::from_config(Arc::new(ssh_config)),
            GitPolicyHook::new(git_tool),
            rsia_core::tools::git::GitFetchPolicyHook::new(fetch_config, git_fetch),
            gate,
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
    fn a_discovered_fetch_requires_approval_in_the_daemon_hook() {
        let world = World::new(false);
        let hook = daemon_hook_for(
            &world,
            WorkspaceTrust::Trusted,
            true,
            WORKSPACE_WRITE_SCOPE,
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
            permission_preset: WORKSPACE_WRITE_SCOPE.into(),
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

    fn edit_call(path: &str) -> ToolCall {
        ToolCall::new(
            ToolCallId::new(),
            ToolId::new(FS_EDIT_ID).expect("a static tool id"),
            serde_json::json!({ "path": path, "old": "a", "new": "b" }),
        )
    }

    fn write(preset: &str, world: &World) -> WriteAuthorizationDecision {
        world
            .gate(WorkspaceTrust::Untrusted, true, preset)
            .decide(&call(FS_WRITE_ID, "src/main.rs"))
    }

    #[test]
    fn an_untrusted_workspace_write_without_authorization_requires_approval() {
        let world = World::new(false);
        assert!(matches!(
            write("workspace-write", &world),
            WriteAuthorizationDecision::RequiresApproval(_)
        ));
    }

    #[test]
    fn a_granted_workspace_write_is_allowed() {
        let world = World::new(false);
        world.grant();
        assert_eq!(
            write("workspace-write", &world),
            WriteAuthorizationDecision::Allowed
        );
    }

    #[test]
    fn a_trusted_workspace_is_not_gated() {
        let world = World::new(false);
        let gate = world.gate(WorkspaceTrust::Trusted, true, "workspace-write");
        assert_eq!(
            gate.decide(&call(FS_WRITE_ID, "src/main.rs")),
            WriteAuthorizationDecision::NotApplicable
        );
    }

    #[test]
    fn a_non_local_turn_is_not_gated() {
        let world = World::new(false);
        let gate = world.gate(WorkspaceTrust::Untrusted, false, "workspace-write");
        assert_eq!(
            gate.decide(&call(FS_WRITE_ID, "src/main.rs")),
            WriteAuthorizationDecision::NotApplicable
        );
    }

    #[test]
    fn a_read_only_or_danger_preset_is_not_gated() {
        let world = World::new(false);
        for preset in ["read-only", "danger-full-access"] {
            assert_eq!(
                write(preset, &world),
                WriteAuthorizationDecision::NotApplicable,
                "{preset}"
            );
        }
    }

    #[test]
    fn an_external_target_is_not_gated() {
        let world = World::new(false);
        let gate = world.gate(WorkspaceTrust::Untrusted, true, "workspace-write");
        assert_eq!(
            gate.decide(&call(FS_WRITE_ID, "/etc/passwd")),
            WriteAuthorizationDecision::NotApplicable
        );
    }

    #[test]
    fn fs_edit_is_gated_like_fs_write() {
        let world = World::new(false);
        let gate = world.gate(WorkspaceTrust::Untrusted, true, "workspace-write");
        assert!(matches!(
            gate.decide(&edit_call("src/main.rs")),
            WriteAuthorizationDecision::RequiresApproval(_)
        ));
    }

    #[test]
    fn an_unavailable_store_is_reported() {
        let world = World::new(true);
        assert!(matches!(
            write("workspace-write", &world),
            WriteAuthorizationDecision::Unavailable(_)
        ));
    }

    #[test]
    fn a_missing_path_is_not_gated() {
        let world = World::new(false);
        let gate = world.gate(WorkspaceTrust::Untrusted, true, "workspace-write");
        let malformed = ToolCall::new(
            ToolCallId::new(),
            ToolId::new(FS_WRITE_ID).expect("a static tool id"),
            serde_json::json!({}),
        );
        assert_eq!(
            gate.decide(&malformed),
            WriteAuthorizationDecision::NotApplicable
        );
    }

    #[test]
    fn an_unavailable_store_forbids_before_approval() {
        let world = World::new(true);
        let gate = world.gate(WorkspaceTrust::Untrusted, true, "workspace-write");
        assert_eq!(
            gate.route_policy_error(&call(FS_WRITE_ID, "src/main.rs")),
            Some(PolicyError::Forbidden {
                capability: Capability::FsWrite
            })
        );
    }

    #[test]
    fn a_refused_write_carries_a_non_rememberable_authorization_reason() {
        let world = World::new(false);
        let gate = world.gate(WorkspaceTrust::Untrusted, true, "workspace-write");
        let context = gate.route_approval(
            &call(FS_WRITE_ID, "src/main.rs"),
            ApprovalContext::not_required(),
        );
        let ApprovalNeed::Required {
            reason,
            rememberable,
        } = context.need
        else {
            panic!("the gate must require approval");
        };
        assert_eq!(reason.code, WORKSPACE_WRITE_AUTHORIZATION_CODE);
        assert!(!rememberable);
        assert!(!context.meta.rememberable);
        assert!(!context.meta.rule_resolvable);
        assert!(context.meta.suggestions.is_empty());
        assert!(reason.summary.contains(&world.workspace.id.to_string()));
        assert!(reason.summary.contains("approve once"));
        assert!(reason.summary.contains("workspace authorization"));
        assert!(!reason.summary.contains("src/main.rs"));
    }

    #[test]
    fn a_force_write_approval_wins_over_the_gate() {
        let world = World::new(false);
        let gate = world.gate(WorkspaceTrust::Untrusted, true, "workspace-write");
        let base = ApprovalContext {
            need: ApprovalNeed::Required {
                reason: ApprovalReason {
                    code: "force_write".to_owned(),
                    summary: "force write".to_owned(),
                },
                rememberable: false,
            },
            meta: ApprovalRequestMeta::none(),
            command: None,
            command_display: None,
        };
        assert_eq!(
            gate.route_approval(&call(FS_WRITE_ID, "src/main.rs"), base.clone()),
            base
        );
    }

    #[test]
    fn a_granted_write_needs_no_approval_from_the_gate() {
        let world = World::new(false);
        world.grant();
        let gate = world.gate(WorkspaceTrust::Untrusted, true, "workspace-write");
        assert_eq!(
            gate.route_approval(
                &call(FS_WRITE_ID, "src/main.rs"),
                ApprovalContext::not_required()
            ),
            ApprovalContext::not_required()
        );
    }

    /// Asserts one approval context carries the gate reason and no escape.
    fn assert_gate_context(context: &ApprovalContext, world: &World) {
        let ApprovalNeed::Required {
            reason,
            rememberable,
        } = &context.need
        else {
            panic!("the workspace gate must require approval");
        };
        assert_eq!(reason.code, WORKSPACE_WRITE_AUTHORIZATION_CODE);
        assert!(!rememberable);
        assert!(!context.meta.rememberable);
        assert!(!context.meta.rule_resolvable);
        assert!(!context.meta.session_rememberable);
        assert!(context.meta.suggestions.is_empty());
        assert!(reason.summary.contains(&world.workspace.id.to_string()));
        for argument in ["src/main.rs", "\"old\"", "\"new\"", "secret"] {
            assert!(
                !reason.summary.contains(argument),
                "the gate summary must not carry call arguments: {argument}"
            );
        }
    }

    #[test]
    fn an_unavailable_store_requires_approval_instead_of_silently_allowing() {
        let world = World::new(true);
        let hook = daemon_hook(&world, true);
        let ctx = turn_context();
        let context = hook.approval_context(&call(FS_WRITE_ID, "src/main.rs"), &ctx);
        let ApprovalNeed::Required {
            reason,
            rememberable,
        } = &context.need
        else {
            panic!("an unreadable store must not fall back to the base context");
        };
        assert_eq!(reason.code, WORKSPACE_WRITE_AUTHORIZATION_CODE);
        assert!(!rememberable);
        assert!(!context.meta.rememberable);
        assert!(!context.meta.rule_resolvable);
        assert!(context.meta.suggestions.is_empty());
        assert!(reason.summary.contains("unavailable"));
        assert!(reason.summary.contains("refused"));
        assert!(!reason.summary.contains("src/main.rs"));
    }

    #[test]
    fn policy_error_forbids_a_write_when_the_store_is_corrupt() {
        let world = World::new(true);
        let hook = daemon_hook(&world, true);
        let ctx = turn_context();
        for call in [call(FS_WRITE_ID, "src/main.rs"), edit_call("src/main.rs")] {
            assert_eq!(
                hook.policy_error(&call, &ctx),
                Some(PolicyError::Forbidden {
                    capability: Capability::FsWrite,
                }),
                "{}",
                call.tool_id
            );
        }
    }

    #[test]
    fn policy_error_is_none_when_the_gate_does_not_apply() {
        let world = World::new(true);
        let ctx = turn_context();
        let trusted = daemon_hook_for(
            &world,
            WorkspaceTrust::Trusted,
            true,
            WORKSPACE_WRITE_SCOPE,
            BTreeMap::new(),
        );
        assert_eq!(
            trusted.policy_error(&call(FS_WRITE_ID, "src/main.rs"), &ctx),
            None
        );
        let read_only = daemon_hook_for(
            &world,
            WorkspaceTrust::Untrusted,
            true,
            "read-only",
            BTreeMap::new(),
        );
        assert_eq!(
            read_only.policy_error(&call(FS_WRITE_ID, "src/main.rs"), &ctx),
            None
        );
    }

    #[test]
    fn approval_context_returns_the_gate_reason_for_fs_write_and_fs_edit() {
        let world = World::new(false);
        let hook = daemon_hook(&world, true);
        let ctx = turn_context();
        for call in [call(FS_WRITE_ID, "src/main.rs"), edit_call("src/main.rs")] {
            assert_gate_context(&hook.approval_context(&call, &ctx), &world);
        }
    }

    #[test]
    fn approval_context_with_roots_returns_the_gate_reason_for_fs_write_and_fs_edit() {
        let world = World::new(false);
        let hook = daemon_hook(&world, true);
        let ctx = turn_context();
        let roots = effective_roots(&world);
        for call in [call(FS_WRITE_ID, "src/main.rs"), edit_call("src/main.rs")] {
            assert_gate_context(
                &hook.approval_context_with_roots(&call, &ctx, &roots),
                &world,
            );
        }
    }

    #[test]
    fn hook_facts_carries_the_gate_context_for_fs_write_and_fs_edit() {
        let world = World::new(false);
        let hook = daemon_hook(&world, true);
        let ctx = turn_context();
        let roots = effective_roots(&world);
        for call in [call(FS_WRITE_ID, "src/main.rs"), edit_call("src/main.rs")] {
            let facts = hook.hook_facts(&call, &ctx, &roots);
            assert_gate_context(&facts.context, &world);
        }
    }

    #[test]
    fn hook_facts_freezes_a_git_push_before_the_prompt() {
        let world = World::new(false);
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
        let hook = daemon_hook_for(
            &world,
            WorkspaceTrust::Untrusted,
            true,
            WORKSPACE_WRITE_SCOPE,
            remotes,
        );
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
    fn approval_need_agrees_with_approval_context_for_a_gated_write() {
        let world = World::new(false);
        let hook = daemon_hook(&world, true);
        let ctx = turn_context();
        for call in [call(FS_WRITE_ID, "src/main.rs"), edit_call("src/main.rs")] {
            let routed = hook.approval_context(&call, &ctx);
            let need = hook.approval_need(&call, &ctx);
            assert_eq!(need, routed.need, "{}", call.tool_id);
            assert!(
                matches!(need, ApprovalNeed::Required { .. }),
                "the gate requirement reaches both entry points: {}",
                call.tool_id
            );
        }
    }

    #[test]
    fn approval_need_is_not_required_for_an_allowed_grant() {
        let world = World::new(false);
        world.grant();
        let hook = daemon_hook(&world, true);
        let ctx = turn_context();
        for call in [call(FS_WRITE_ID, "src/main.rs"), edit_call("src/main.rs")] {
            assert_eq!(hook.approval_need(&call, &ctx), ApprovalNeed::NotRequired);
            assert_eq!(
                hook.approval_context(&call, &ctx).need,
                ApprovalNeed::NotRequired
            );
        }
    }

    #[test]
    fn approval_need_is_not_required_for_trusted_and_read_only_turns() {
        let world = World::new(false);
        let ctx = turn_context();
        let trusted = daemon_hook_for(
            &world,
            WorkspaceTrust::Trusted,
            true,
            WORKSPACE_WRITE_SCOPE,
            BTreeMap::new(),
        );
        let read_only = daemon_hook_for(
            &world,
            WorkspaceTrust::Untrusted,
            true,
            "read-only",
            BTreeMap::new(),
        );
        for call in [call(FS_WRITE_ID, "src/main.rs"), edit_call("src/main.rs")] {
            for hook in [&trusted, &read_only] {
                assert_eq!(hook.approval_need(&call, &ctx), ApprovalNeed::NotRequired);
                assert_eq!(
                    hook.approval_context(&call, &ctx).need,
                    ApprovalNeed::NotRequired
                );
            }
        }
    }

    #[test]
    fn a_session_grant_makes_the_gate_allowed() {
        let world = World::new(false);
        world
            .service
            .grant_session(world.session, &world.workspace)
            .expect("the session grant is stored");
        let gate = world.gate(WorkspaceTrust::Untrusted, true, WORKSPACE_WRITE_SCOPE);
        assert_eq!(
            gate.decide(&call(FS_WRITE_ID, "src/main.rs")),
            WriteAuthorizationDecision::Allowed
        );
        let hook = daemon_hook(&world, true);
        let ctx = turn_context();
        assert_eq!(
            hook.approval_context(&call(FS_WRITE_ID, "src/main.rs"), &ctx)
                .need,
            ApprovalNeed::NotRequired
        );
    }

    #[test]
    fn approving_once_does_not_cover_the_next_write() {
        let world = World::new(false);
        let hook = daemon_hook(&world, true);
        let ctx = turn_context();
        for attempt in 0..2 {
            let context = hook.approval_context(&call(FS_WRITE_ID, "src/main.rs"), &ctx);
            assert_gate_context(&context, &world);
            assert!(
                matches!(
                    world.service.status(world.session, &world.workspace.id),
                    AuthorizationCheck::NotAuthorized { .. }
                ),
                "attempt {attempt} must not leave a grant behind"
            );
        }
    }

    #[test]
    fn a_cron_turn_cannot_use_a_workspace_authorization() {
        let world = World::new(false);
        let hook = daemon_hook(&world, false);
        let ctx = turn_context();
        assert_eq!(
            hook.approval_context(&call(FS_WRITE_ID, "src/main.rs"), &ctx)
                .need,
            ApprovalNeed::NotRequired
        );
    }

    #[test]
    fn a_group_turn_cannot_use_a_workspace_authorization() {
        let world = World::new(false);
        let gate = world.gate(WorkspaceTrust::Untrusted, false, WORKSPACE_WRITE_SCOPE);
        assert_eq!(
            gate.decide(&edit_call("src/main.rs")),
            WriteAuthorizationDecision::NotApplicable
        );
    }
}
