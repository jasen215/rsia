#![allow(dead_code, unused_imports)]
//! `ssh.exec` approval and pre-spawn refusal tests (spec 263 §4, §5.2).

use std::path::PathBuf;
use std::sync::Arc;

use rsia_core::config::ResolvedSshHost;
use rsia_core::host_ssh::audit::HostAuditRecord;
use rsia_core::tools::policy::{ApprovalNeed, PolicyError};
use rsia_core::tools::ssh::{
    SshAuditSink, SshExecPolicyHook, SshExecPreExecution, SshExecToolConfig, ssh_exec_spec,
};
use rsia_extension::ToolCall;
use rsia_extension::ToolId;
use rsia_protocol::SessionId;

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

fn config(profile: ResolvedSshHost, ssh: Option<PathBuf>) -> Arc<SshExecToolConfig> {
    Arc::new(SshExecToolConfig {
        profiles: Arc::new([("build".to_owned(), profile)].into()),
        ssh: Some(ssh.unwrap_or_else(|| PathBuf::from("/usr/bin/ssh"))),
        platform_supported: true,
        write_roots: Vec::new(),
        session_id: SessionId::new(),
        audit: Arc::new(NoopSink),
        redaction: rsia_core::tools::output::default_policy(
            rsia_extension::tool::output::SourceKind::Terminal,
            rsia_extension::tool::output::RedactionMode::Sentinel,
        ),
    })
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

fn category(error: &PolicyError) -> String {
    let PolicyError::PreExecution { details, .. } = error else {
        panic!("expected a precondition refusal, got {error:?}");
    };
    details["category"]
        .as_str()
        .expect("the category is a string")
        .to_owned()
}

#[test]
fn every_call_requires_approval() {
    let root = tempfile::tempdir().expect("the tempdir");
    let hook = SshExecPolicyHook::from_config(config(profile(root.path()), None));
    for _ in 0..2 {
        let context = hook.context_for(&call_for("build"));
        assert!(matches!(
            context.need,
            ApprovalNeed::Required {
                rememberable: false,
                ..
            }
        ));
        assert!(!context.meta.rememberable);
        assert!(!context.meta.rule_resolvable);
    }
}

#[test]
fn the_approval_summary_names_the_host_and_profile_hash_without_paths() {
    let root = tempfile::tempdir().expect("the tempdir");
    let profile = profile(root.path());
    let hash = profile.profile_hash();
    let hook = SshExecPolicyHook::from_config(config(profile, None));
    let context = hook.context_for(&call_for("build"));
    let ApprovalNeed::Required { reason, .. } = context.need else {
        panic!("approval is required");
    };
    assert!(reason.summary.contains("build"), "{}", reason.summary);
    assert!(
        reason.summary.contains("git@127.0.0.1:22"),
        "{}",
        reason.summary
    );
    assert!(reason.summary.contains(&hash[..12]), "{}", reason.summary);
    assert!(!reason.summary.contains("id"), "{}", reason.summary);
    assert!(
        !reason.summary.contains("known_hosts"),
        "{}",
        reason.summary
    );
}

#[test]
fn the_canonical_args_are_host_command_cwd_and_timeout() {
    let call = call_for("build");
    let keys: std::collections::BTreeSet<&str> = call
        .args
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        ["command", "host", "timeout_ms"].into_iter().collect()
    );
}

#[test]
fn an_unregistered_host_is_refused_before_approval() {
    let root = tempfile::tempdir().expect("the tempdir");
    let pre = SshExecPreExecution::from_config(config(profile(root.path()), None));
    let error = pre
        .check_call(&call_for("other"), &ssh_exec_spec())
        .expect_err("the host is absent");
    assert_eq!(category(&error), "policy_denied");
}

#[test]
fn no_ssh_process_is_spawned_for_a_refused_host() {
    let root = tempfile::tempdir().expect("the tempdir");
    let marker = root.path().join("spawned");
    let script = root.path().join("ssh");
    std::fs::write(
        &script,
        format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
    )
    .expect("the fake ssh");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("the fake ssh is executable");
    }
    let pre = SshExecPreExecution::from_config(config(profile(root.path()), Some(script)));
    let error = pre
        .check_call(&call_for("other"), &ssh_exec_spec())
        .expect_err("the host is absent");
    assert_eq!(category(&error), "policy_denied");
    assert!(!marker.exists(), "a refused call must not spawn ssh");
}

#[test]
fn an_identity_inside_a_write_root_is_refused_before_spawn() {
    let root = tempfile::tempdir().expect("the tempdir");
    let workspace = root.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("the workspace");
    let mut profile = profile(root.path());
    profile.identity_file = workspace.join("id");
    std::fs::write(&profile.identity_file, b"key").expect("the key");
    let mut config = (*config(profile, None)).clone();
    config.write_roots = vec![workspace];
    let pre = SshExecPreExecution::from_config(Arc::new(config));
    let error = pre
        .check_call(&call_for("build"), &ssh_exec_spec())
        .expect_err("the credential is inside the write root");
    assert_eq!(category(&error), "policy_denied");
}

#[test]
fn an_unsupported_platform_is_refused() {
    let root = tempfile::tempdir().expect("the tempdir");
    let mut config = (*config(profile(root.path()), None)).clone();
    config.platform_supported = false;
    let pre = SshExecPreExecution::from_config(Arc::new(config));
    let error = pre
        .check_call(&call_for("build"), &ssh_exec_spec())
        .expect_err("the platform is unsupported");
    assert_eq!(category(&error), "unsupported");
}

#[test]
fn a_control_character_in_an_argument_is_invalid_request() {
    let root = tempfile::tempdir().expect("the tempdir");
    let pre = SshExecPreExecution::from_config(config(profile(root.path()), None));
    let mut call = call_for("build");
    call.args["command"] = serde_json::json!(["a\nb"]);
    let error = pre
        .check_call(&call, &ssh_exec_spec())
        .expect_err("a control character is invalid");
    assert_eq!(category(&error), "invalid_request");
}

#[test]
fn a_missing_identity_is_authentication_required() {
    let root = tempfile::tempdir().expect("the tempdir");
    let mut profile = profile(root.path());
    profile.identity_file = root.path().join("missing");
    let pre = SshExecPreExecution::from_config(config(profile, None));
    let error = pre
        .check_call(&call_for("build"), &ssh_exec_spec())
        .expect_err("the identity is missing");
    assert_eq!(category(&error), "authentication_required");
    let PolicyError::PreExecution { message, .. } = error else {
        panic!("a precondition refusal");
    };
    assert!(!message.contains("missing"), "{message}");
    assert!(
        !message.contains(&root.path().display().to_string()),
        "{message}"
    );
}
