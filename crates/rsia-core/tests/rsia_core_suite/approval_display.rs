#![allow(dead_code, unused_imports)]
//! p45.4 acceptance for the approval display derivation (spec 45.4 §3):
//! the action/target mapping, the single redaction pass, control-character
//! folding, and the 512-byte UTF-8 cap.

use crate::support;

use std::path::PathBuf;

use rsia_core::permissions::{ClassifiedPath, PathClass};
use rsia_core::tools::policy::{
    Access, ApprovalContext, ApprovalNeed, ApprovalRequestMeta, PathCheck, build_display,
};
use rsia_core::tools::shell::{Launch, Plan, RiskLevel, RiskVerdict};
use rsia_extension::Capability;
use rsia_protocol::{ApprovalAction, ApprovalDisplayView};
use support::policy::spec;

fn path(canonical: &str, access: Access) -> ClassifiedPath {
    ClassifiedPath {
        check: PathCheck {
            path: canonical.into(),
            access,
            escalated: false,
        },
        canonical: PathBuf::from(canonical),
        class: PathClass::External,
    }
}

fn hook_with(command_display: Option<&str>) -> ApprovalContext {
    ApprovalContext {
        need: ApprovalNeed::NotRequired,
        meta: ApprovalRequestMeta::none(),
        command: None,
        command_display: command_display.map(str::to_owned),
    }
}

fn shell_display(command: &str) -> Option<ApprovalDisplayView> {
    let shell_spec = spec("shell.exec", 0, vec![Capability::CodeExecute]);
    build_display(&shell_spec, &hook_with(Some(command)), &[])
}

#[test]
fn read_and_write_targets_come_from_the_canonical_paths() {
    let read_spec = spec("fs.read", 0, vec![Capability::FsRead]);
    let read = build_display(
        &read_spec,
        &hook_with(None),
        &[path("/work/a.txt", Access::Read)],
    )
    .unwrap();
    assert_eq!(read.action, ApprovalAction::ReadFile);
    assert_eq!(read.target, "/work/a.txt");

    let write_spec = spec("fs.write", 0, vec![Capability::FsWrite]);
    let write = build_display(
        &write_spec,
        &hook_with(None),
        &[path("/work/b.txt", Access::Write)],
    )
    .unwrap();
    assert_eq!(write.action, ApprovalAction::WriteFile);
    assert_eq!(write.target, "/work/b.txt");
}

#[test]
fn an_escalated_target_displays_as_a_file_action() {
    let spec = rsia_core::tools::shell::shell_exec_spec();
    let verdict = ApprovalContext {
        need: ApprovalNeed::NotRequired,
        meta: ApprovalRequestMeta::default(),
        command: None,
        command_display: Some("python3 -c ...".into()),
    };
    let paths = vec![ClassifiedPath {
        check: PathCheck {
            path: "/etc/hosts".into(),
            access: Access::Read,
            escalated: true,
        },
        canonical: PathBuf::from("/etc/hosts"),
        class: PathClass::External,
    }];
    let display = build_display(&spec, &verdict, &paths).expect("a display");
    assert_eq!(display.action, ApprovalAction::ReadFile);
    assert_eq!(display.target, "/etc/hosts");
}

#[test]
fn list_uses_read_file() {
    let list_spec = spec("fs.list", 0, vec![Capability::FsRead]);
    let list = build_display(
        &list_spec,
        &hook_with(None),
        &[path("/work/dir", Access::Read)],
    )
    .unwrap();
    assert_eq!(list.action, ApprovalAction::ReadFile);
    assert_eq!(list.target, "/work/dir");
}

#[test]
fn edit_uses_write_file() {
    let edit_spec = spec("fs.edit", 0, vec![Capability::FsWrite]);
    let edit = build_display(
        &edit_spec,
        &hook_with(None),
        &[path("/work/c.txt", Access::Write)],
    )
    .unwrap();
    assert_eq!(edit.action, ApprovalAction::WriteFile);
    assert_eq!(edit.target, "/work/c.txt");
}

#[test]
fn force_write_is_a_write() {
    // A force-write still runs as `fs.write`; the display picks the first
    // path checked for write access, not the first path in the list.
    let write_spec = spec("fs.write", 0, vec![Capability::FsWrite]);
    let write = build_display(
        &write_spec,
        &hook_with(None),
        &[
            path("/work/read-only.txt", Access::Read),
            path("/work/forced.txt", Access::Write),
        ],
    )
    .unwrap();
    assert_eq!(write.action, ApprovalAction::WriteFile);
    assert_eq!(write.target, "/work/forced.txt");
}

#[test]
fn a_shell_target_is_the_full_command() {
    let display = shell_display("echo hi | cat").unwrap();
    assert_eq!(display.action, ApprovalAction::RunCommand);
    assert_eq!(display.target, "echo hi | cat");
}

#[test]
fn an_unknown_tool_calls_the_tool_id() {
    let external = spec("mcp__github__create_issue", 0, vec![Capability::ToolInvoke]);
    let display = build_display(&external, &hook_with(None), &[]).unwrap();
    assert_eq!(display.action, ApprovalAction::CallTool);
    assert_eq!(display.target, "mcp__github__create_issue");
}

#[test]
fn a_secret_is_redacted_once() {
    let display = shell_display("export TOKEN=sk-abc123def456").unwrap();
    assert!(
        display.target.contains("[[redacted:"),
        "expected a sentinel in {:?}",
        display.target
    );
    assert!(!display.target.contains("sk-abc123def456"));
}

#[test]
fn control_characters_never_reach_the_target() {
    let display = shell_display("echo a\u{1b}[31m\nnext").unwrap();
    assert!(!display.target.contains('\u{1b}'));
    assert!(!display.target.contains('\n'));
    assert!(display.target.contains(' '), "the newline folds to a space");
    assert!(display.target.contains("next"));
}

#[test]
fn a_long_target_is_capped_at_512_bytes() {
    let ascii = "x".repeat(600);
    let display = shell_display(&ascii).unwrap();
    assert!(display.target.len() <= 512, "len {}", display.target.len());
    assert!(display.target.ends_with('…'));
    assert!(
        display
            .target
            .is_char_boundary(display.target.len() - '…'.len_utf8())
    );

    let cjk = "你".repeat(200);
    assert_eq!(cjk.len(), 600);
    let display = shell_display(&cjk).unwrap();
    assert!(display.target.len() <= 512, "len {}", display.target.len());
    assert!(display.target.ends_with('…'));
    assert!(
        display
            .target
            .is_char_boundary(display.target.len() - '…'.len_utf8())
    );
}

#[test]
fn an_empty_target_omits_the_display() {
    assert!(shell_display("\u{7}\u{1}\u{2}").is_none());
    assert!(shell_display("").is_none());
}

#[test]
fn a_missing_source_omits_the_display() {
    let read_spec = spec("fs.read", 0, vec![Capability::FsRead]);
    assert!(build_display(&read_spec, &hook_with(None), &[]).is_none());

    let shell_spec = spec("shell.exec", 0, vec![Capability::CodeExecute]);
    assert!(build_display(&shell_spec, &hook_with(None), &[]).is_none());
}

#[test]
fn display_command_carries_the_whole_exec_vehicle_payload() {
    let plan = Plan {
        launch: Launch::Argv(vec![
            "rtk".into(),
            "run".into(),
            "rm -rf /Users/alice".into(),
        ]),
        cwd: PathBuf::from("/"),
        env: Vec::new(),
        timeout_ms: 1_000,
        verdict: RiskVerdict::new(RiskLevel::Confirm),
        expanded_argv: Some(vec![
            "rtk".into(),
            "run".into(),
            "rm -rf /Users/alice".into(),
        ]),
        unwrapped: None,
        paths: Vec::new(),
        destructive_targets: Vec::new(),
        policy_writes: Vec::new(),
    };
    let raw = plan.launch.display_command();
    assert!(raw.contains("rm -rf /Users/alice"));
    let view = shell_display(&raw).expect("the shell display is built");
    assert_eq!(view.action, ApprovalAction::RunCommand);
    assert!(view.target.contains("rtk run"));
    assert!(view.target.contains("rm -rf /Users/alice"));
}

// --- spec 305: permission.request display ---

fn request_hook(suggestions: Vec<rsia_core::tools::policy::ApprovalSuggestion>) -> ApprovalContext {
    ApprovalContext {
        need: ApprovalNeed::Required {
            reason: rsia_core::tools::policy::ApprovalReason {
                code: "permission_request".to_owned(),
                summary: "2 path(s): x".to_owned(),
            },
            rememberable: false,
        },
        meta: ApprovalRequestMeta {
            rememberable: false,
            rule_resolvable: true,
            suggestions,
            session_rememberable: false,
        },
        command: None,
        command_display: None,
    }
}

fn request_suggestion(
    path: &str,
    access: rsia_core::permissions::PathAccess,
) -> rsia_core::tools::policy::ApprovalSuggestion {
    let matcher = rsia_core::permissions::PermissionMatcher::Path {
        path: PathBuf::from(path),
        access,
    };
    rsia_core::tools::policy::ApprovalSuggestion {
        scope: rsia_core::permissions::PermissionScope::Project,
        summary: rsia_core::permissions::render_matcher(&matcher),
        matcher,
    }
}

#[test]
fn d_01_a_single_permission_request_shows_its_stored_root() {
    let request = rsia_core::tools::permission_request_spec();
    let verdict = request_hook(vec![request_suggestion(
        "/ext/repo-a",
        rsia_core::permissions::PathAccess::Read,
    )]);
    let display = build_display(&request, &verdict, &[]).expect("a display");
    assert_eq!(display.action, ApprovalAction::ReadFile);
    assert_eq!(display.target, "/ext/repo-a");
}

#[test]
fn d_02_several_entries_show_a_count_and_the_first_root_and_a_write_action() {
    let request = rsia_core::tools::permission_request_spec();
    let verdict = request_hook(vec![
        request_suggestion("/ext/repo-a", rsia_core::permissions::PathAccess::Read),
        request_suggestion("/ext/repo-b", rsia_core::permissions::PathAccess::Write),
    ]);
    let display = build_display(&request, &verdict, &[]).expect("a display");
    assert_eq!(display.action, ApprovalAction::WriteFile);
    assert_eq!(display.target, "2 paths (first: /ext/repo-a)");
    assert!(!display.target.contains("always allow"));

    let all_read = request_hook(vec![
        request_suggestion("/ext/repo-a", rsia_core::permissions::PathAccess::Read),
        request_suggestion("/ext/repo-b", rsia_core::permissions::PathAccess::Read),
    ]);
    let display = build_display(&request, &all_read, &[]).expect("a display");
    assert_eq!(display.action, ApprovalAction::ReadFile);
}

#[test]
fn d_03_a_permission_request_target_is_capped_at_512_bytes_by_the_existing_sanitize() {
    let request = rsia_core::tools::permission_request_spec();
    let root = format!("/{}", "x".repeat(600));
    let verdict = request_hook(vec![request_suggestion(
        &root,
        rsia_core::permissions::PathAccess::Read,
    )]);
    let display = build_display(&request, &verdict, &[]).expect("a display");
    assert!(display.target.len() <= 512);
    assert!(display.target.ends_with('…'));
}

#[test]
fn d_04_a_permission_request_without_suggestions_has_no_display() {
    let request = rsia_core::tools::permission_request_spec();
    let verdict = request_hook(Vec::new());
    assert!(build_display(&request, &verdict, &[]).is_none());
}
