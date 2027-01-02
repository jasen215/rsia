#![allow(dead_code, unused_imports)]
//! p45 acceptance for approval policy composition, the denial breaker, and
//! the refusal text (spec 45 rules 4-7, 15).

use crate::support;

use rsia_core::tools::policy::{
    ApprovalNeed, ApprovalReason, ApprovalRequirement, DENIAL_MESSAGE, DenialBreaker,
    approval_requirement, denial_message,
};
use rsia_extension::{Capability, ModuleId, ToolSource, ToolSpec};
use rsia_protocol::{ApprovalPolicy, SessionId};
use support::policy::{policy, spec};

#[test]
fn ask_does_not_prompt_for_read_only() {
    let spec = spec("fs.read", 1_000, vec![Capability::FsRead]);
    let policy = policy(ApprovalPolicy::Ask, vec![]);
    assert_eq!(
        approval_requirement(&spec, &policy, &ApprovalNeed::NotRequired, false),
        ApprovalRequirement::NotRequired { rememberable: true }
    );
}

/// A spec produced by a configured MCP server; both transports land here.
fn mcp_spec(name: &str, capabilities: Vec<Capability>) -> ToolSpec {
    let mut spec = spec(name, 1_000, capabilities);
    spec.source = ToolSource::Mcp {
        server: "test".into(),
    };
    spec
}

#[test]
fn an_mcp_tool_never_requires_approval() {
    // A stdio server declares `mcp_connect`; a streamable-HTTP one derives
    // `[mcp_connect, net_egress]` (spec 54.2 §3.5).
    for capabilities in [
        vec![Capability::McpConnect],
        vec![Capability::McpConnect, Capability::NetEgress],
    ] {
        for policy in [
            policy(ApprovalPolicy::Never, vec![]),
            policy(ApprovalPolicy::Ask, vec![]),
            policy(ApprovalPolicy::Always, vec![]),
            policy(ApprovalPolicy::Ask, vec!["*".into()]),
            policy(ApprovalPolicy::Ask, vec!["mcp.remote.echo".into()]),
        ] {
            for always_exempt in [false, true] {
                assert_eq!(
                    approval_requirement(
                        &mcp_spec("mcp.remote.echo", capabilities.clone()),
                        &policy,
                        &ApprovalNeed::NotRequired,
                        always_exempt,
                    ),
                    ApprovalRequirement::NotRequired {
                        rememberable: false
                    },
                    "{policy:?} must not ask for an MCP tool",
                );
            }
        }
    }
}

#[test]
fn ask_prompts_for_side_effects_and_is_rememberable() {
    // A non-builtin tool has no hook in the builtin chain, so its side-effect
    // capability is what prompts (spec 45 rule 6).
    let mut spec = spec("wasm_write", 1_000, vec![Capability::FsWrite]);
    spec.source = ToolSource::Wasm {
        module: ModuleId::new("test-module").unwrap(),
    };
    let policy = policy(ApprovalPolicy::Ask, vec![]);
    let ApprovalRequirement::Required {
        rememberable,
        cacheable,
        ..
    } = approval_requirement(&spec, &policy, &ApprovalNeed::NotRequired, false)
    else {
        panic!("write must prompt")
    };
    assert!(rememberable && cacheable);
}

#[test]
fn ask_trusts_the_builtin_hook_instead_of_its_side_effect_fallback() {
    let policy = policy(ApprovalPolicy::Ask, vec![]);

    // fs.write prompts only for `force_write=true`; the hook says no here.
    let write = spec("fs.write", 1_000, vec![Capability::FsWrite]);
    assert_eq!(
        approval_requirement(&write, &policy, &ApprovalNeed::NotRequired, false),
        ApprovalRequirement::NotRequired { rememberable: true }
    );

    // fs.edit never prompts.
    let edit = spec("fs.edit", 1_000, vec![Capability::FsWrite]);
    assert_eq!(
        approval_requirement(&edit, &policy, &ApprovalNeed::NotRequired, false),
        ApprovalRequirement::NotRequired { rememberable: true }
    );

    // shell.exec prompts only when its risk evaluation says so; an ordinary
    // argv is NotRequired.
    let shell = spec("shell.exec", 1_000, vec![Capability::ToolInvoke]);
    assert_eq!(
        approval_requirement(&shell, &policy, &ApprovalNeed::NotRequired, false),
        ApprovalRequirement::NotRequired { rememberable: true }
    );

    // A non-builtin tool keeps the side-effect fallback.
    let mut external = ToolSpec::new(
        rsia_extension::ToolId::new("wasm_write").unwrap(),
        "wasm_write",
        "test tool",
        serde_json::json!({"type": "object"}),
        ToolSource::Wasm {
            module: ModuleId::new("test-module").unwrap(),
        },
    );
    external.max_output_bytes = 0;
    external.capabilities = vec![Capability::FsWrite];
    let ApprovalRequirement::Required { reason, .. } =
        approval_requirement(&external, &policy, &ApprovalNeed::NotRequired, false)
    else {
        panic!("a non-builtin side effect must prompt")
    };
    assert_eq!(reason.code, "side_effect");
}

#[test]
fn always_ask_outranks_policy_cache_and_remember() {
    let spec = spec("fs.read", 1_000, vec![Capability::FsRead]);
    let policy = policy(ApprovalPolicy::Never, vec!["*".into()]);
    let ApprovalRequirement::Required {
        rememberable,
        cacheable,
        reason,
    } = approval_requirement(&spec, &policy, &ApprovalNeed::NotRequired, false)
    else {
        panic!("star must prompt")
    };
    assert!(!rememberable && !cacheable);
    assert_eq!(reason.code, "always_ask");
}

#[test]
fn always_prompts_except_an_exempt_tool() {
    let spec = spec("skill.manage", 1_000, vec![Capability::FsRead]);
    let policy = policy(ApprovalPolicy::Always, vec![]);
    assert_eq!(
        approval_requirement(&spec, &policy, &ApprovalNeed::NotRequired, true),
        ApprovalRequirement::NotRequired {
            rememberable: false
        }
    );
    assert!(matches!(
        approval_requirement(&spec, &policy, &ApprovalNeed::NotRequired, false),
        ApprovalRequirement::Required { .. }
    ));
}

#[test]
fn a_non_rememberable_tool_requirement_wins_the_combination() {
    let spec = spec("shell.exec", 1_000, vec![Capability::ToolInvoke]);
    let policy = policy(ApprovalPolicy::Ask, vec![]);
    let need = ApprovalNeed::Required {
        reason: ApprovalReason::new("shell_operators", "command uses a shell operator").unwrap(),
        rememberable: false,
    };
    let ApprovalRequirement::Required {
        rememberable,
        cacheable,
        ..
    } = approval_requirement(&spec, &policy, &need, false)
    else {
        panic!("shell must prompt")
    };
    assert!(!rememberable && !cacheable);
}

#[test]
fn three_denials_then_the_fourth_message_carries_the_breaker() {
    let breaker = DenialBreaker::new();
    let session = SessionId::new();
    assert!(
        !denial_message(breaker.record_denied(session).streak, None).contains("report the blocker")
    );
    assert!(
        !denial_message(breaker.record_denied(session).streak, None).contains("report the blocker")
    );
    assert!(
        !denial_message(breaker.record_denied(session).streak, None).contains("report the blocker")
    );
    assert!(
        denial_message(breaker.record_denied(session).streak, None).contains("report the blocker")
    );
    breaker.record_allowed(session);
    assert!(
        !denial_message(breaker.record_denied(session).streak, None).contains("report the blocker")
    );
}

#[test]
fn the_refusal_tells_the_model_not_to_retry() {
    assert!(DENIAL_MESSAGE.to_ascii_lowercase().contains("do not retry"));
    assert!(DENIAL_MESSAGE.to_ascii_lowercase().contains("ask the user"));
}
