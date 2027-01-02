#![allow(dead_code, unused_imports)]
//! Wrapper-profile options: a profile basename whose install path does not
//! verify (spec 142 §3.3).

use crate::support;

use rsia_core::tools::policy::ApprovalRequestMeta;
use rsia_core::tools::shell::{RiskLevel, ShellRequest, approval_meta, evaluate};
use support::shell::fixture;

#[test]
fn a_profile_basename_without_its_install_path_is_diagnosed() {
    let fixture = fixture();
    let copied = fixture.temp.path().join("rtk");
    std::fs::copy("/bin/echo", &copied).unwrap();
    let plan = evaluate(
        &ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec![
                copied.to_string_lossy().into_owned(),
                "grep".into(),
                "x".into(),
            ]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &fixture.policy,
        &fixture.rw,
        None,
    )
    .unwrap();
    assert!(
        plan.verdict
            .rule_ids()
            .contains(&"shell.risk.wrapper_unverified".to_owned())
    );
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
    assert_eq!(
        approval_meta(&plan, &fixture.policy),
        ApprovalRequestMeta::rule_only()
    );
}
