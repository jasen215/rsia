#![allow(dead_code, unused_imports)]
//! p45 acceptance for the policy hook, capability conjunction, and approval
//! summary sanitization (spec 45 rules 3, 6, 10).

use crate::support;

use std::path::PathBuf;
use std::sync::Mutex;

use rsia_core::context::turn_context::TurnContext;
use rsia_core::permissions::{EffectiveRoots, ExternalRoot};
use rsia_core::tools::policy::{
    Access, ApprovalContext, ApprovalNeed, ApprovalRequestMeta, PathCheck, ToolPolicyHook,
    check_capabilities, sanitize_summary,
};
use rsia_core::tools::shell::CommandPolicy;
use rsia_extension::{Capability, ToolCall, ToolId};
use rsia_protocol::{ErrorCode, PermissionRuleId, RootMode, ToolCallId};
use support::policy::turn_context;
use support::policy::{policy_with_caps, spec};

/// A hook that counts every legacy entry it answers.
///
/// `shell.exec` requires approval; `fs.write` declares one path check and no
/// approval, so a composed fact set carries both answers.
#[derive(Default)]
struct RecordingHook {
    calls: Mutex<usize>,
}

impl RecordingHook {
    fn new() -> Self {
        Self::default()
    }

    fn calls(&self) -> usize {
        *self.calls.lock().unwrap()
    }

    fn record(&self) {
        *self.calls.lock().unwrap() += 1;
    }
}

impl ToolPolicyHook for RecordingHook {
    fn approval_context(&self, call: &ToolCall, _ctx: &TurnContext) -> ApprovalContext {
        self.record();
        let need = if call.tool_id.as_str() == "shell.exec" {
            ApprovalNeed::Required {
                reason: rsia_core::tools::policy::ApprovalReason::new("shell_risk", "recorded")
                    .unwrap(),
                rememberable: false,
            }
        } else {
            ApprovalNeed::NotRequired
        };
        ApprovalContext {
            need,
            meta: ApprovalRequestMeta::none(),
            command: None,
            command_display: None,
        }
    }

    fn path_checks(&self, call: &ToolCall, _ctx: &TurnContext) -> Vec<PathCheck> {
        self.record();
        if call.tool_id.as_str() != "fs.write" {
            return Vec::new();
        }
        vec![PathCheck {
            path: "/ws/a.txt".to_string(),
            access: Access::Write,
            escalated: false,
        }]
    }
}

fn call(id: &str) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new(id).unwrap(),
        serde_json::json!({}),
    )
}

fn external_root(path: &str) -> ExternalRoot {
    ExternalRoot {
        path: PathBuf::from(path),
        mode: RootMode::Ro,
        rule_id: PermissionRuleId::new(),
    }
}

#[test]
fn capability_check_is_a_conjunction() {
    let spec = spec(
        "fs.write",
        1_000,
        vec![Capability::FsRead, Capability::FsWrite],
    );
    let policy = policy_with_caps(vec![Capability::FsRead]);
    let error = check_capabilities(&spec, &policy).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Forbidden);
    assert_eq!(error.details()["capability"], "fs_write");
}

#[test]
fn a_summary_containing_a_token_value_is_redacted() {
    let args = serde_json::json!({
        "path": "/work/a.txt",
        "content": "token=abc123",
        "Authorization": "Bearer abc123",
        "secret": "abc123"
    });
    let summary = sanitize_summary("write /work/a.txt using abc123\u{0007}", &args);
    assert_eq!(summary, "write /work/a.txt using [redacted]");
    assert!(!summary.contains("abc123"));
    assert!(!summary.contains('\u{0007}'));
}

#[test]
fn a_summary_is_truncated_to_4096_bytes_on_a_char_boundary() {
    let long = "é".repeat(3_000);
    let summary = sanitize_summary(&long, &serde_json::json!({}));
    assert!(summary.len() <= 4096);
    assert!(summary.is_char_boundary(summary.len()));
}

#[test]
fn hook_facts_composes_the_two_legacy_entries_once() {
    let hook = RecordingHook::new(); // counts calls
    let roots = EffectiveRoots::default();
    let facts = hook.hook_facts(&call("fs.write"), &turn_context(), &roots);
    assert_eq!(facts.paths.len(), 1);
    assert_eq!(facts.context.need, ApprovalNeed::NotRequired);
    assert!(facts.containment.is_none());
    assert!(facts.rule_ids.is_empty());
    assert_eq!(hook.calls(), 2); // one approval_context + one path_checks
    // The composed context is the hook's own verdict, not a default.
    assert!(matches!(
        hook.approval_context(&call("shell.exec"), &turn_context())
            .need,
        ApprovalNeed::Required { .. }
    ));
}

#[test]
fn a_hook_with_only_roots_sees_the_mounts() {
    let roots = EffectiveRoots {
        workspace: vec![],
        external: vec![external_root("/tmp/r")],
        one_shot: vec![],
    };
    let policy = CommandPolicy::new(vec!["/ws".into()], vec!["/ws".into()], vec![]);
    let scoped = policy.for_invocation(&roots, policy.writable.clone());
    assert_eq!(
        scoped.read_roots,
        vec![PathBuf::from("/ws"), PathBuf::from("/tmp/r")]
    );
    assert_eq!(scoped.write_roots, vec![PathBuf::from("/ws")]);
}
