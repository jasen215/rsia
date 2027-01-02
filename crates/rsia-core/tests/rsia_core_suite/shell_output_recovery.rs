#![allow(dead_code, unused_imports)]
//! `shell.exec` over-limit output spill and recovery tests (spec 52.3 §3.4).

use crate::support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_core::process::lifecycle::GroupKill;
use rsia_core::tools::output::{default_policy, process_with_window};
use rsia_core::tools::shell::{
    CommandExecutor, ExecutionBackend, MAX_MERGED_CAPTURE_BYTES, OutputSpill, STDERR_HEADER,
    STDOUT_HEADER, ShellAuditKind, ShellOrigin, ShellRequest, ShellToolConfig, SpillAudit,
    SpillFailure, StreamCapture, UnavailableRebinder, execute_shell, merge_captures, spill,
};
use rsia_extension::tool::output::{
    DEFAULT_MAX_LINES, OutputLimits, RedactionMode, Retention, SourceKind,
};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolResult};
use rsia_protocol::{ToolCallId, TurnId};
use support::block_on_poll_once;
use support::shell::{RecordingAudit, RecordingExecutor, fixture, redaction, request};

const MAX_OUTPUT: usize = 128;

fn spill_config(
    executor: Arc<dyn CommandExecutor>,
    audit: Arc<RecordingAudit>,
    spill_dir: Option<PathBuf>,
) -> (ShellToolConfig, tempfile::TempDir) {
    let fixture = fixture();
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        policy: fixture.policy.clone(),
        cwd: fixture.rw.clone(),
        executor,
        audit,
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: ShellOrigin::Agent,
        remember_git_session: true,
        execution: ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir,
        sessions: None,
        foreground_budget_ms: None,
    };
    (config, fixture.temp)
}

fn prepared_dir() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(temp.path()).expect("canonical");
    let dir = spill::turn_spill_dir(&root, TurnId::new());
    spill::prepare_turn_dir(&dir).expect("prepare the turn dir");
    (temp, dir)
}

fn run(config: &ShellToolConfig, turn: Option<TurnId>, max_output_bytes: usize) -> ToolResult {
    let limits = Limits::new(30_000, max_output_bytes);
    let cancel = CancelToken::new();
    let tool_call_id = turn.map(|_| ToolCallId::new());
    let ctx = CallCtx::new(turn, tool_call_id, &limits, &cancel);
    block_on_poll_once(execute_shell(
        config,
        ToolCallId::new(),
        request(&["touch", "a.txt"]),
        &ctx,
    ))
    .expect("the call returns")
}

fn visible_spill_path(output: &str) -> Option<String> {
    let start = output.find(spill::SPILL_STATUS_PREFIX)? + spill::SPILL_STATUS_PREFIX.len();
    let rest = &output[start..];
    let end = rest.find(spill::SPILL_STATUS_SUFFIX)?;
    Some(rest[..end].to_owned())
}

fn dir_entries(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| entry.expect("entry").path())
        .collect()
}

fn spill_events(audit: &RecordingAudit) -> Vec<rsia_core::tools::shell::ShellAuditEvent> {
    audit
        .take()
        .into_iter()
        .filter(|event| event.kind == ShellAuditKind::OutputSpill)
        .collect()
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::symlink_metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[cfg(unix)]
fn running_as_root() -> bool {
    rustix::process::geteuid().as_raw() == 0
}

#[test]
fn an_over_limit_output_is_spilled_and_reported() {
    let body = "a\n".repeat(300);
    let executor = Arc::new(RecordingExecutor::new(body.as_bytes(), b""));
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    let (config, _fixture) = spill_config(executor, audit.clone(), Some(dir.clone()));
    let result = run(&config, Some(TurnId::new()), MAX_OUTPUT);

    assert!(!result.is_error);
    let entries = dir_entries(&dir);
    assert_eq!(entries.len(), 1, "{entries:?}");
    let path = &entries[0];
    assert!(path.extension().is_some_and(|ext| ext == "log"));
    #[cfg(unix)]
    assert_eq!(mode(path), 0o600);
    assert_eq!(
        visible_spill_path(&result.output),
        Some(path.to_string_lossy().into_owned())
    );
    let contents = std::fs::read_to_string(path).expect("read the spill");
    assert!(contents.starts_with(STDOUT_HEADER), "{contents}");
    assert!(contents.contains(&body));
    assert!(contents.contains(STDERR_HEADER));
    let events = spill_events(&audit);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].spill,
        Some(SpillAudit::Saved(OutputSpill {
            path: path.to_string_lossy().into_owned(),
            bytes: contents.len() as u64,
        }))
    );
    let meta = result.output_meta.expect("output meta");
    assert!(meta.truncated);
    assert!(!meta.capture_truncated);
}

#[test]
fn the_spilled_file_is_the_redacted_full_output() {
    const SECRET: &str = "sk-1234567890abcdefghij";
    let stdout = format!("{}\n{SECRET}", "a\n".repeat(300));
    let executor = Arc::new(RecordingExecutor::new(stdout.as_bytes(), b""));
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    let (config, _fixture) = spill_config(executor, audit, Some(dir.clone()));
    let result = run(&config, Some(TurnId::new()), MAX_OUTPUT);

    let entries = dir_entries(&dir);
    assert_eq!(entries.len(), 1);
    let spill_text = std::fs::read_to_string(&entries[0]).expect("read the spill");
    assert!(!spill_text.contains(SECRET));
    assert!(spill_text.contains("***"));
    assert!(!result.output.contains(SECRET));
    assert!(result.output.contains("***"));

    let mut capture = StreamCapture::new(usize::MAX);
    capture.push(stdout.as_bytes());
    let stderr = StreamCapture::new(usize::MAX).finish();
    let merged = merge_captures(capture.finish(), stderr);
    let limits = OutputLimits {
        max_bytes: MAX_OUTPUT,
        max_capture_bytes: MAX_MERGED_CAPTURE_BYTES,
        max_lines: Some(DEFAULT_MAX_LINES),
        retention: Retention::Tail,
        lines: None,
    };
    let policy = default_policy(SourceKind::Terminal, RedactionMode::Mask);
    let (_processed, window) =
        process_with_window(&merged.raw, &merged.facts, &limits, &policy).expect("valid input");
    assert_eq!(spill_text, window.expect("a window is built"));
}

#[test]
fn a_call_below_the_model_limit_spills_nothing() {
    let executor = Arc::new(RecordingExecutor::new(b"tiny\n", b""));
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    let (config, _fixture) = spill_config(executor, audit.clone(), Some(dir.clone()));
    let result = run(&config, Some(TurnId::new()), 30_000);

    assert!(dir_entries(&dir).is_empty());
    assert_eq!(visible_spill_path(&result.output), None);
    assert!(spill_events(&audit).is_empty());
}

#[test]
fn a_capture_truncated_call_spills_nothing() {
    let body = "b\n".repeat(300);
    let mut executor = RecordingExecutor::new(body.as_bytes(), b"");
    executor.capture_truncated = true;
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    let (config, _fixture) = spill_config(Arc::new(executor), audit.clone(), Some(dir.clone()));
    let result = run(&config, Some(TurnId::new()), MAX_OUTPUT);

    assert!(dir_entries(&dir).is_empty());
    assert_eq!(visible_spill_path(&result.output), None);
    assert!(spill_events(&audit).is_empty());
    let meta = result.output_meta.expect("output meta");
    assert!(meta.capture_truncated);
    assert!(meta.truncated);
    assert!(result.output.contains("[truncated"), "{}", result.output);
}

#[test]
fn a_call_without_a_turn_fails_with_no_turn() {
    let body = "c\n".repeat(300);
    let executor = Arc::new(RecordingExecutor::new(body.as_bytes(), b""));
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    let (config, _fixture) = spill_config(executor, audit.clone(), Some(dir.clone()));
    let result = run(&config, None, MAX_OUTPUT);

    assert!(!result.is_error);
    assert!(dir_entries(&dir).is_empty());
    assert_eq!(visible_spill_path(&result.output), None);
    let events = spill_events(&audit);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].spill,
        Some(SpillAudit::Failed {
            kind: SpillFailure::NoTurn
        })
    );
}

#[test]
fn a_call_without_a_spill_dir_fails_with_no_turn() {
    let body = "d\n".repeat(300);
    let executor = Arc::new(RecordingExecutor::new(body.as_bytes(), b""));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _fixture) = spill_config(executor, audit.clone(), None);
    let result = run(&config, Some(TurnId::new()), MAX_OUTPUT);

    assert!(!result.is_error);
    assert_eq!(visible_spill_path(&result.output), None);
    let events = spill_events(&audit);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].spill,
        Some(SpillAudit::Failed {
            kind: SpillFailure::NoTurn
        })
    );
}

#[cfg(unix)]
#[test]
fn an_invalid_spill_dir_fails_with_private_dir() {
    let body = "e\n".repeat(300);
    let executor = Arc::new(RecordingExecutor::new(body.as_bytes(), b""));
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    set_mode(&dir, 0o755);
    let (config, _fixture) = spill_config(executor, audit.clone(), Some(dir.clone()));
    let result = run(&config, Some(TurnId::new()), MAX_OUTPUT);
    set_mode(&dir, 0o700);

    assert!(!result.is_error);
    assert!(dir_entries(&dir).is_empty());
    assert_eq!(visible_spill_path(&result.output), None);
    assert!(result.output.contains("[truncated"));
    let events = spill_events(&audit);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].spill,
        Some(SpillAudit::Failed {
            kind: SpillFailure::PrivateDir
        })
    );
}

#[cfg(unix)]
#[test]
fn a_write_failure_fails_with_write_and_leaves_no_partial_file() {
    // A privileged process ignores the directory mode; nothing to observe.
    if running_as_root() {
        return;
    }
    let body = "f\n".repeat(300);
    let executor = Arc::new(RecordingExecutor::new(body.as_bytes(), b""));
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    set_mode(&dir, 0o500);
    let (config, _fixture) = spill_config(executor, audit.clone(), Some(dir.clone()));
    let result = run(&config, Some(TurnId::new()), MAX_OUTPUT);
    set_mode(&dir, 0o700);

    assert!(!result.is_error);
    assert!(dir_entries(&dir).is_empty());
    assert_eq!(visible_spill_path(&result.output), None);
    assert!(result.output.contains("[truncated"));
    let events = spill_events(&audit);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].spill,
        Some(SpillAudit::Failed {
            kind: SpillFailure::Write
        })
    );
}

#[test]
fn the_spill_audit_event_reuses_the_executed_facts_and_reports_group_kill() {
    let body = "g\n".repeat(300);
    let mut executor = RecordingExecutor::new(body.as_bytes(), b"");
    executor.group_kill = GroupKill::Degraded;
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    let (config, _fixture) = spill_config(Arc::new(executor), audit.clone(), Some(dir.clone()));
    let _result = run(&config, Some(TurnId::new()), MAX_OUTPUT);

    let events = audit.take();
    assert_eq!(events.len(), 2, "{events:?}");
    let executed = &events[0];
    let spill_event = &events[1];
    assert_eq!(executed.kind, ShellAuditKind::Executed);
    assert_eq!(spill_event.kind, ShellAuditKind::OutputSpill);
    assert!(executed.started);
    assert_eq!(executed.group_kill, GroupKill::Ok);
    assert_eq!(executed.spill, None);
    assert!(spill_event.started);
    assert_eq!(spill_event.group_kill, GroupKill::Degraded);
    assert_eq!(executed.level, spill_event.level);
    assert_eq!(executed.ruleset, spill_event.ruleset);
    assert_eq!(executed.rule_ids, spill_event.rule_ids);
    assert_eq!(executed.fingerprint, spill_event.fingerprint);
    assert_eq!(executed.origin, spill_event.origin);
    assert_eq!(executed.backend, spill_event.backend);
    assert_eq!(executed.isolation, spill_event.isolation);
    assert_eq!(executed.approval, spill_event.approval);
    assert_eq!(executed.policy_writes, spill_event.policy_writes);
    assert_eq!(executed.run_id, spill_event.run_id);
    assert_eq!(executed.authorization, spill_event.authorization);
    assert_eq!(executed.roots_fingerprint, spill_event.roots_fingerprint);
    assert_eq!(executed.generation, spill_event.generation);

    let entries = dir_entries(&dir);
    assert_eq!(entries.len(), 1);
    let path = entries[0].to_string_lossy().into_owned();
    let bytes = std::fs::metadata(&entries[0]).expect("metadata").len();
    assert_eq!(
        spill_event.spill,
        Some(SpillAudit::Saved(OutputSpill {
            path: path.clone(),
            bytes
        }))
    );
}

#[test]
fn a_spill_path_is_absolute_and_unique_per_call() {
    let body = "h\n".repeat(300);
    let first = Arc::new(RecordingExecutor::new(body.as_bytes(), b""));
    let second = Arc::new(RecordingExecutor::new(body.as_bytes(), b""));
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    let turn = TurnId::new();
    let (first_config, _first_fixture) = spill_config(first, audit.clone(), Some(dir.clone()));
    let (second_config, _second_fixture) = spill_config(second, audit, Some(dir.clone()));
    let first_result = run(&first_config, Some(turn), MAX_OUTPUT);
    let second_result = run(&second_config, Some(turn), MAX_OUTPUT);

    let first_path = visible_spill_path(&first_result.output).expect("the first spill path");
    let second_path = visible_spill_path(&second_result.output).expect("the second spill path");
    assert_ne!(first_path, second_path);
    let dir_text = dir.to_string_lossy();
    for path in [&first_path, &second_path] {
        assert!(Path::new(path).is_absolute(), "{path}");
        assert!(path.starts_with(dir_text.as_ref()), "{path}");
        assert!(Path::new(path).exists(), "{path}");
    }
    assert_eq!(dir_entries(&dir).len(), 2);
}

#[test]
fn existing_outcome_fields_are_unchanged() {
    let body = "i\n".repeat(300);
    let executor = Arc::new(RecordingExecutor::new(body.as_bytes(), b""));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _fixture) = spill_config(executor, audit, None);
    let result = run(&config, Some(TurnId::new()), MAX_OUTPUT);

    assert!(!result.is_error);
    assert!(
        !result.output.trim_start().starts_with('{'),
        "the model-visible output is text: {}",
        result.output
    );
    assert_eq!(visible_spill_path(&result.output), None);
    assert!(result.output.contains("[truncated"), "{}", result.output);
    assert_eq!(
        serde_json::to_value(OutputSpill {
            path: "/tmp/x.log".into(),
            bytes: 7,
        })
        .expect("json"),
        serde_json::json!({"path": "/tmp/x.log", "bytes": 7})
    );
}

#[test]
fn the_spill_status_line_matches_the_golden() {
    let executor = Arc::new(RecordingExecutor::new(b"alpha\nbeta\ngamma\n", b""));
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    let (config, _fixture) = spill_config(executor, audit, Some(dir));
    let result = run(&config, Some(TurnId::new()), 12);

    let spill_path = visible_spill_path(&result.output).expect("the spill path");
    let normalized = result.output.replace(&spill_path, "<spill>");
    assert_eq!(normalized, include_str!("fixtures/shell_output_spill.txt"));
    let status_line = spill::status_line("<spill>");
    assert!(normalized.ends_with(&status_line), "{normalized}");
    assert_eq!(normalized.matches("<spill>").count(), 1);
}

#[test]
fn the_visible_text_has_no_spill_line_when_no_spill_happened() {
    let mut outputs = Vec::new();

    let executor = Arc::new(RecordingExecutor::new(b"tiny\n", b""));
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    let (config, _fixture) = spill_config(executor, audit, Some(dir));
    outputs.push(run(&config, Some(TurnId::new()), 30_000).output);

    let body = "j\n".repeat(300);
    let mut executor = RecordingExecutor::new(body.as_bytes(), b"");
    executor.capture_truncated = true;
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    let (config, _fixture) = spill_config(Arc::new(executor), audit, Some(dir));
    outputs.push(run(&config, Some(TurnId::new()), MAX_OUTPUT).output);

    let executor = Arc::new(RecordingExecutor::new(body.as_bytes(), b""));
    let audit = Arc::new(RecordingAudit::default());
    let (_temp, dir) = prepared_dir();
    let (config, _fixture) = spill_config(executor, audit, Some(dir));
    outputs.push(run(&config, None, MAX_OUTPUT).output);

    let executor = Arc::new(RecordingExecutor::new(body.as_bytes(), b""));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _fixture) = spill_config(executor, audit, None);
    outputs.push(run(&config, Some(TurnId::new()), MAX_OUTPUT).output);

    #[cfg(unix)]
    {
        let executor = Arc::new(RecordingExecutor::new(body.as_bytes(), b""));
        let audit = Arc::new(RecordingAudit::default());
        let (_temp, dir) = prepared_dir();
        set_mode(&dir, 0o755);
        let (config, _fixture) = spill_config(executor, audit, Some(dir.clone()));
        outputs.push(run(&config, Some(TurnId::new()), MAX_OUTPUT).output);
        set_mode(&dir, 0o700);

        // A privileged process ignores the directory mode; the 0500 case
        // would spill normally, so only run it where the mode is enforced.
        if !running_as_root() {
            let executor = Arc::new(RecordingExecutor::new(body.as_bytes(), b""));
            let audit = Arc::new(RecordingAudit::default());
            let (_temp, dir) = prepared_dir();
            set_mode(&dir, 0o500);
            let (config, _fixture) = spill_config(executor, audit, Some(dir.clone()));
            outputs.push(run(&config, Some(TurnId::new()), MAX_OUTPUT).output);
            set_mode(&dir, 0o700);
        }
    }

    for output in outputs {
        assert!(
            !output.contains(spill::SPILL_STATUS_PREFIX),
            "unexpected spill line: {output}"
        );
    }
}
