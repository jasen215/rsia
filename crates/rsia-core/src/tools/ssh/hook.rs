//! Approval and pre-execution policy for `ssh.exec` (spec 263 §4).
//!
//! The hook asks on every call and never offers a persistent rule. The
//! precondition runs before approval and refuses an unregistered host, an
//! invalid request, an unavailable platform, or a credential path inside a
//! workspace write root, so none of those failures can start a process.

use std::sync::Arc;

use rsia_extension::{ToolCall, ToolSpec};
use rsia_protocol::ErrorCode;
use serde_json::json;

use crate::context::turn_context::TurnContext;
use crate::host_ssh::result::HostErrorCategory;
use crate::permissions::EffectiveRoots;
use crate::tools::policy::{
    ApprovalContext, ApprovalNeed, ApprovalReason, ApprovalRequestMeta, PolicyError,
    PreExecutionPolicy, ToolPolicyHook,
};

use super::request::{config_category, credential_detail, resolve_host, resolve_request};
use super::spec::{SSH_EXEC_ID, SshExecArgs};
use super::tool::SshExecToolConfig;

/// Asks on every `ssh.exec` call.
pub struct SshExecPolicyHook {
    config: Arc<SshExecToolConfig>,
}

impl SshExecPolicyHook {
    /// Freeze one turn's configuration.
    #[must_use]
    pub fn from_config(config: Arc<SshExecToolConfig>) -> Self {
        Self { config }
    }

    /// The approval context for one call.
    #[must_use]
    pub fn context_for(&self, call: &ToolCall) -> ApprovalContext {
        if call.tool_id.as_str() != SSH_EXEC_ID {
            return not_required();
        }
        let Ok(args) = serde_json::from_value::<SshExecArgs>(call.args.clone()) else {
            return not_required();
        };
        let Ok(profile) = resolve_host(&self.config.profiles, &args.host) else {
            return not_required();
        };
        let command = args.command.join(" ");
        let summary = format!(
            "run {command} on ssh host {} ({}@{}:{}) profile {}",
            profile.id,
            profile.user,
            profile.address,
            profile.port,
            profile.profile_hash()
        );
        let Ok(reason) = ApprovalReason::new("ssh_exec", summary) else {
            return not_required();
        };
        ApprovalContext {
            need: ApprovalNeed::Required {
                reason,
                rememberable: false,
            },
            meta: ApprovalRequestMeta::none(),
            command: Some(args.command),
            command_display: Some(format!("ssh {} -- {command}", profile.id)),
        }
    }
}

impl ToolPolicyHook for SshExecPolicyHook {
    fn approval_need(&self, call: &ToolCall, _ctx: &TurnContext) -> ApprovalNeed {
        self.context_for(call).need
    }

    fn approval_context(&self, call: &ToolCall, _ctx: &TurnContext) -> ApprovalContext {
        self.context_for(call)
    }

    fn approval_context_with_roots(
        &self,
        call: &ToolCall,
        _ctx: &TurnContext,
        _roots: &EffectiveRoots,
    ) -> ApprovalContext {
        self.context_for(call)
    }

    fn always_exempt(&self, _call: &ToolCall, _ctx: &TurnContext) -> bool {
        false
    }
}

/// Refuses an `ssh.exec` request before approval or process start.
pub struct SshExecPreExecution {
    config: Arc<SshExecToolConfig>,
}

impl SshExecPreExecution {
    /// Freeze one turn's configuration.
    #[must_use]
    pub fn from_config(config: Arc<SshExecToolConfig>) -> Self {
        Self { config }
    }

    /// The refusal for one call, independent of a turn context.
    ///
    /// # Errors
    ///
    /// Returns a `PreExecution` policy error with a stable category for an
    /// unavailable backend, an unregistered host, an invalid request, or a
    /// credential path the profile must not use.
    pub fn check_call(&self, call: &ToolCall, _spec: &ToolSpec) -> Result<(), PolicyError> {
        if call.tool_id.as_str() != SSH_EXEC_ID {
            return Ok(());
        }
        if !self.config.platform_supported || self.config.ssh.is_none() {
            return Err(PolicyError::pre_execution(
                ErrorCode::ToolFailed,
                "ssh unavailable".to_owned(),
                json!({"category": "unsupported"}),
            ));
        }
        let args: SshExecArgs = serde_json::from_value(call.args.clone()).map_err(|_error| {
            PolicyError::InvalidParams {
                field: "args".to_owned(),
            }
        })?;
        let profile = resolve_host(&self.config.profiles, &args.host).map_err(|error| {
            PolicyError::pre_execution(
                ErrorCode::Forbidden,
                format!("{}: {}", error.field, error.detail),
                json!({"category": "policy_denied", "field": error.field}),
            )
        })?;
        resolve_request(&self.config.profiles, &args).map_err(|error| {
            PolicyError::pre_execution(
                ErrorCode::InvalidParams,
                error.to_string(),
                json!({"category": "invalid_request", "field": error.field}),
            )
        })?;
        profile
            .validate_outside(&self.config.write_roots)
            .map_err(|error| credential_refusal(&error, HostErrorCategory::PolicyDenied))?;
        profile
            .validate_files()
            .map_err(|error| credential_refusal(&error, config_category(&error)))?;
        Ok(())
    }
}

impl PreExecutionPolicy for SshExecPreExecution {
    fn check(
        &self,
        call: &ToolCall,
        spec: &ToolSpec,
        _ctx: &TurnContext,
    ) -> Result<(), PolicyError> {
        self.check_call(call, spec)
    }

    fn check_with_roots(
        &self,
        call: &ToolCall,
        spec: &ToolSpec,
        _ctx: &TurnContext,
        _roots: &EffectiveRoots,
    ) -> Result<(), PolicyError> {
        self.check_call(call, spec)
    }
}

fn not_required() -> ApprovalContext {
    ApprovalContext {
        need: ApprovalNeed::NotRequired,
        meta: ApprovalRequestMeta::none(),
        command: None,
        command_display: None,
    }
}

fn credential_refusal(
    error: &crate::config::ConfigError,
    category: HostErrorCategory,
) -> PolicyError {
    PolicyError::pre_execution(
        ErrorCode::ToolFailed,
        credential_detail(error, category),
        json!({"category": category.as_str(), "field": error.field()}),
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use rsia_extension::tool::output::RedactionMode;
    use rsia_extension::{ToolCall, ToolId};
    use rsia_protocol::SessionId;

    use super::{SshExecPolicyHook, SshExecPreExecution};
    use crate::config::ResolvedSshHost;
    use crate::host_ssh::audit::HostAuditRecord;
    use crate::tools::ssh::audit::SshAuditSink;
    use crate::tools::ssh::spec::ssh_exec_spec;
    use crate::tools::ssh::tool::SshExecToolConfig;

    struct NoopSink;

    impl SshAuditSink for NoopSink {
        fn record(&self, _record: &HostAuditRecord) {}
    }

    fn profile(root: &std::path::Path) -> ResolvedSshHost {
        let identity = root.join("id");
        let known = root.join("known_hosts");
        std::fs::write(&identity, b"key").expect("the key fixture");
        std::fs::write(&known, b"host ssh-ed25519 AAAA\n").expect("the known_hosts fixture");
        ResolvedSshHost {
            id: "build".into(),
            address: "127.0.0.1".into(),
            user: "git".into(),
            port: 22,
            identity_file: identity,
            known_hosts: known,
            timeout_ms: 30_000,
        }
    }

    fn config(profile: ResolvedSshHost) -> Arc<SshExecToolConfig> {
        Arc::new(SshExecToolConfig {
            profiles: Arc::new([("build".to_owned(), profile)].into()),
            ssh: Some(PathBuf::from("/usr/bin/ssh")),
            platform_supported: true,
            write_roots: Vec::new(),
            session_id: SessionId::new(),
            audit: Arc::new(NoopSink),
            redaction: crate::tools::output::default_policy(
                rsia_extension::tool::output::SourceKind::Terminal,
                RedactionMode::Sentinel,
            ),
        })
    }

    fn call() -> ToolCall {
        call_for("build")
    }

    fn call_for(host: &str) -> ToolCall {
        ToolCall::new(
            rsia_protocol::ToolCallId::new(),
            ToolId::new("ssh.exec").expect("the id"),
            serde_json::json!({
                "host": host,
                "command": ["uname", "-a"],
                "timeout_ms": 1000
            }),
        )
    }

    #[test]
    fn every_call_requires_approval() {
        let root = tempfile::tempdir().expect("the tempdir");
        let hook = SshExecPolicyHook::from_config(config(profile(root.path())));
        for _ in 0..2 {
            let context = hook.context_for(&call());
            assert!(matches!(
                context.need,
                crate::tools::policy::ApprovalNeed::Required {
                    rememberable: false,
                    ..
                }
            ));
            assert!(!context.meta.rememberable);
            assert!(!context.meta.rule_resolvable);
        }
    }

    #[test]
    fn the_summary_names_the_host_and_profile_hash_without_paths() {
        let root = tempfile::tempdir().expect("the tempdir");
        let profile = profile(root.path());
        let hash = profile.profile_hash();
        let hook = SshExecPolicyHook::from_config(config(profile));
        let context = hook.context_for(&call());
        let crate::tools::policy::ApprovalNeed::Required { reason, .. } = context.need else {
            panic!("approval is required");
        };
        assert!(reason.summary.contains("build"), "{}", reason.summary);
        assert!(
            reason.summary.contains("git@127.0.0.1:22"),
            "{}",
            reason.summary
        );
        assert!(reason.summary.contains(&hash[..12]), "{}", reason.summary);
        assert!(!reason.summary.contains("id_ed25519"), "{}", reason.summary);
        assert!(
            !reason.summary.contains("known_hosts"),
            "{}",
            reason.summary
        );
    }

    #[test]
    fn a_changed_profile_changes_the_summary() {
        let root = tempfile::tempdir().expect("the tempdir");
        let first = profile(root.path()).profile_hash();
        let mut changed = profile(root.path());
        changed.port = 2222;
        assert_ne!(changed.profile_hash(), first);
        let hook = SshExecPolicyHook::from_config(config(changed));
        let context = hook.context_for(&call());
        let crate::tools::policy::ApprovalNeed::Required { reason, .. } = context.need else {
            panic!("approval is required");
        };
        assert!(reason.summary.contains(":2222"), "{}", reason.summary);
    }

    #[test]
    fn an_unregistered_host_is_refused_before_approval() {
        let root = tempfile::tempdir().expect("the tempdir");
        let config = config(profile(root.path()));
        let pre = SshExecPreExecution::from_config(Arc::clone(&config));
        let spec = ssh_exec_spec();
        let error = pre
            .check_call(&call_for("other"), &spec)
            .expect_err("the host is absent");
        let crate::tools::policy::PolicyError::PreExecution { code, details, .. } = error else {
            panic!("a precondition refusal");
        };
        assert_eq!(code, rsia_protocol::ErrorCode::Forbidden);
        assert_eq!(details["category"], "policy_denied");
    }

    #[test]
    fn an_invalid_request_is_refused() {
        let root = tempfile::tempdir().expect("the tempdir");
        let config = config(profile(root.path()));
        let pre = SshExecPreExecution::from_config(config);
        let mut call = call();
        call.args["command"] = serde_json::json!([]);
        let error = pre
            .check_call(&call, &ssh_exec_spec())
            .expect_err("empty argv is invalid");
        let crate::tools::policy::PolicyError::PreExecution { details, .. } = error else {
            panic!("a precondition refusal");
        };
        assert_eq!(details["category"], "invalid_request");
    }

    #[test]
    fn an_unsupported_platform_is_refused() {
        let root = tempfile::tempdir().expect("the tempdir");
        let mut config = (*config(profile(root.path()))).clone();
        config.platform_supported = false;
        let pre = SshExecPreExecution::from_config(Arc::new(config));
        let error = pre
            .check_call(&call(), &ssh_exec_spec())
            .expect_err("the platform is unsupported");
        let crate::tools::policy::PolicyError::PreExecution { details, .. } = error else {
            panic!("a precondition refusal");
        };
        assert_eq!(details["category"], "unsupported");
    }

    #[test]
    fn an_identity_inside_a_write_root_is_refused() {
        let root = tempfile::tempdir().expect("the tempdir");
        let workspace = root.path().join("workspace");
        std::fs::create_dir_all(&workspace).expect("the workspace");
        let mut profile = profile(root.path());
        profile.identity_file = workspace.join("id");
        std::fs::write(&profile.identity_file, b"key").expect("the key");
        let mut config = (*config(profile)).clone();
        config.write_roots = vec![workspace];
        let pre = SshExecPreExecution::from_config(Arc::new(config));
        let error = pre
            .check_call(&call(), &ssh_exec_spec())
            .expect_err("the credential is inside the write root");
        let crate::tools::policy::PolicyError::PreExecution { details, .. } = error else {
            panic!("a precondition refusal");
        };
        assert_eq!(details["category"], "policy_denied");
    }

    #[test]
    fn a_missing_identity_is_authentication_required() {
        let root = tempfile::tempdir().expect("the tempdir");
        let mut profile = profile(root.path());
        profile.identity_file = root.path().join("missing");
        let pre = SshExecPreExecution::from_config(config(profile));
        let error = pre
            .check_call(&call(), &ssh_exec_spec())
            .expect_err("the identity is missing");
        let crate::tools::policy::PolicyError::PreExecution { details, .. } = error else {
            panic!("a precondition refusal");
        };
        assert_eq!(details["category"], "authentication_required");
    }
}
