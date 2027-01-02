#![allow(dead_code, unused_imports)]
#![cfg(unix)]
//! `approval.rules.suggest`: read-only rule candidates from approval history
//! (spec 307 §4, §7).

use crate::support;

use std::path::PathBuf;
use std::time::Duration;

use rsia_core::EventStore;
use rsia_daemon::{ConnectionContext, Handler, RequestMeta, RulesAddHandler, RulesSuggestHandler};
use rsia_protocol::{
    ApprovalId, ApprovalStatus, ErrorCode, Event, EventId, PermissionEffect, PermissionMatcherView,
    PermissionScope, RulesAddParams, RulesSuggestResult, SessionEvent, SessionId, Timestamp,
    WorkspaceId,
};
use serde_json::json;
use support::method_fixture::Fixture;

const DOCS: &str = "docs";

fn path_matcher(path: &str, write: bool) -> PermissionMatcherView {
    PermissionMatcherView::Path {
        path: path.into(),
        access: if write {
            rsia_protocol::PathAccess::Write
        } else {
            rsia_protocol::PathAccess::Read
        },
    }
}

fn command_matcher(argv: &[&str]) -> PermissionMatcherView {
    PermissionMatcherView::CommandPrefix {
        argv: argv.iter().map(|word| (*word).to_owned()).collect(),
    }
}

fn tool_matcher(tool_id: &str) -> PermissionMatcherView {
    PermissionMatcherView::Tool {
        tool_id: tool_id.into(),
    }
}

fn now_millis(fixture: &Fixture) -> i64 {
    fixture.runtime.clock.now().as_millis()
}

fn append_approval(
    fixture: &Fixture,
    session: SessionId,
    status: ApprovalStatus,
    suggestions: Vec<PermissionMatcherView>,
    created_at: Timestamp,
) {
    let seq = fixture
        .store
        .read_from(session, 0, 4096)
        .map(|events| events.iter().map(|event| event.seq).max().unwrap_or(0))
        .unwrap_or(0)
        + 1;
    let event = Event::new(
        EventId::new(),
        session,
        seq,
        SessionEvent::Approval {
            approval_id: ApprovalId::new(),
            status,
            key: None,
            host: None,
            port: None,
            rule_ids: Vec::new(),
            reason: None,
            targets: Vec::new(),
            suggestions,
        },
        None,
        None,
        created_at,
    )
    .expect("a valid approval event");
    fixture.store.append(event).expect("append the approval");
}

fn docs(fixture: &Fixture, name: &str) -> String {
    let path = fixture.write_target(name);
    std::fs::create_dir_all(&path).expect("create the workspace directory");
    path.to_string_lossy().into_owned()
}

fn project_permissions(fixture: &Fixture, workspace: WorkspaceId) -> PathBuf {
    fixture
        .paths
        .workspaces
        .join(workspace.to_string())
        .join("PERMISSIONS.toml")
}

async fn suggest(
    fixture: &Fixture,
    conn: &ConnectionContext,
    params: serde_json::Value,
) -> Result<RulesSuggestResult, rsia_protocol::ErrorObject> {
    let value = RulesSuggestHandler::new(std::sync::Arc::clone(&fixture.runtime))
        .handle(params, &RequestMeta::default(), conn)
        .await?;
    Ok(serde_json::from_value(value).expect("a suggest result"))
}

async fn add_rule(
    fixture: &Fixture,
    conn: &ConnectionContext,
    effect: PermissionEffect,
    matcher: PermissionMatcherView,
) -> serde_json::Value {
    RulesAddHandler::new(std::sync::Arc::clone(&fixture.runtime))
        .handle(
            json!(RulesAddParams {
                scope: PermissionScope::Project,
                effect,
                matcher,
                note: None,
                expires_at: None,
            }),
            &RequestMeta::default(),
            conn,
        )
        .await
        .expect("the rule is added")
}

#[tokio::test]
async fn suggest_aggregates_across_workspace_sessions_and_sorts() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn();
    let second = fixture.add_session();
    let now = now_millis(&fixture);
    let command = command_matcher(&["cargo", "test"]);
    append_approval(
        &fixture,
        fixture.session,
        ApprovalStatus::Approved,
        vec![command.clone()],
        Timestamp::from_millis(now - 2_000),
    );
    append_approval(
        &fixture,
        second,
        ApprovalStatus::Approved,
        vec![command.clone()],
        Timestamp::from_millis(now - 1_000),
    );
    append_approval(
        &fixture,
        fixture.session,
        ApprovalStatus::Approved,
        vec![path_matcher(&docs(&fixture, DOCS), false)],
        Timestamp::from_millis(now - 500),
    );
    append_approval(
        &fixture,
        fixture.session,
        ApprovalStatus::Approved,
        vec![path_matcher(&docs(&fixture, DOCS), false)],
        Timestamp::from_millis(now - 100),
    );
    append_approval(
        &fixture,
        fixture.session,
        ApprovalStatus::Approved,
        vec![tool_matcher("mcp__docs__search")],
        Timestamp::from_millis(now - 50),
    );

    // Another workspace's approval never leaks into this result.
    let other_session = SessionId::new();
    let other_workspace = WorkspaceId::parse("workspace-other").expect("a valid workspace id");
    fixture.index.with_connection(|database| {
        database
            .execute(
                "INSERT INTO sessions (id, workspace_id) VALUES (?1, ?2)",
                rusqlite::params![other_session.to_string(), other_workspace.to_string()],
            )
            .expect("insert the other session row");
    });
    for _ in 1..=5 {
        append_approval(
            &fixture,
            other_session,
            ApprovalStatus::Approved,
            vec![command_matcher(&["other", "workspace"])],
            Timestamp::from_millis(now - 10),
        );
    }

    let result = suggest(&fixture, &conn, json!({"min_count": 1}))
        .await
        .expect("suggest works");
    let matchers: Vec<PermissionMatcherView> = result
        .candidates
        .iter()
        .map(|candidate| candidate.matcher.clone())
        .collect();
    assert_eq!(
        matchers,
        vec![path_matcher(&docs(&fixture, DOCS), false), command],
        "{result:?}"
    );
    // An MCP tool rule cannot be created (spec 341 C1), so a suggestion the
    // UI cannot store is never offered, even when the history holds one.
    assert!(
        !matchers
            .iter()
            .any(|matcher| matches!(matcher, PermissionMatcherView::Tool { .. })),
        "{matchers:?}"
    );
    assert_eq!(result.candidates[0].count, 2);
    assert_eq!(
        result.candidates[0].last_seen,
        Timestamp::from_millis(now - 100)
    );
    assert_eq!(result.candidates[1].count, 2);
    assert_eq!(
        result.candidates[1].last_seen,
        Timestamp::from_millis(now - 1_000)
    );
}

#[tokio::test]
async fn suggest_respects_days_min_count_and_limit() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn();
    let now = now_millis(&fixture);
    for offset in [3_600_000, 2_000, 1_000] {
        append_approval(
            &fixture,
            fixture.session,
            ApprovalStatus::Approved,
            vec![command_matcher(&["recent"])],
            Timestamp::from_millis(now - offset),
        );
    }
    for offset in [0, 1_000] {
        append_approval(
            &fixture,
            fixture.session,
            ApprovalStatus::Approved,
            vec![command_matcher(&["old"])],
            Timestamp::from_millis(now - 40 * 86_400_000 + offset),
        );
    }
    append_approval(
        &fixture,
        fixture.session,
        ApprovalStatus::Approved,
        vec![command_matcher(&["once"])],
        Timestamp::from_millis(now - 1_000),
    );

    let default = suggest(&fixture, &conn, json!({}))
        .await
        .expect("suggest works");
    assert_eq!(
        default
            .candidates
            .iter()
            .map(|candidate| candidate.matcher.clone())
            .collect::<Vec<_>>(),
        vec![command_matcher(&["recent"])]
    );

    let wider = suggest(&fixture, &conn, json!({"days": 90, "min_count": 1}))
        .await
        .expect("suggest works");
    let matchers: Vec<PermissionMatcherView> = wider
        .candidates
        .iter()
        .map(|candidate| candidate.matcher.clone())
        .collect();
    assert!(matchers.contains(&command_matcher(&["old"])), "{wider:?}");
    assert!(matchers.contains(&command_matcher(&["once"])), "{wider:?}");

    let min_two = suggest(&fixture, &conn, json!({"min_count": 2}))
        .await
        .expect("suggest works");
    assert_eq!(min_two.candidates.len(), 1);
    assert_eq!(min_two.candidates[0].matcher, command_matcher(&["recent"]));

    let limited = suggest(&fixture, &conn, json!({"min_count": 1, "limit": 1}))
        .await
        .expect("suggest works");
    assert_eq!(limited.candidates.len(), 1);
    assert_eq!(limited.candidates[0].matcher, command_matcher(&["recent"]));

    let zero = suggest(&fixture, &conn, json!({"min_count": 1, "limit": 0}))
        .await
        .expect("suggest works");
    assert!(zero.candidates.is_empty());
}

#[tokio::test]
async fn suggest_filters_existing_allow_rules_and_is_read_only() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn();
    let now = now_millis(&fixture);
    let covered = command_matcher(&["cargo", "test"]);
    let asked = command_matcher(&["cargo", "clippy"]);
    let allowed = command_matcher(&["cargo", "fmt"]);
    for matcher in [&covered, &asked, &allowed] {
        for _ in 0..4 {
            append_approval(
                &fixture,
                fixture.session,
                ApprovalStatus::Approved,
                vec![(*matcher).clone()],
                Timestamp::from_millis(now - 1_000),
            );
        }
    }
    add_rule(&fixture, &conn, PermissionEffect::Allow, covered.clone()).await;
    add_rule(&fixture, &conn, PermissionEffect::Ask, asked.clone()).await;

    let rules_path = project_permissions(&fixture, fixture.workspace.clone());
    let before = std::fs::read(&rules_path).expect("the rule file exists");
    let result = suggest(&fixture, &conn, json!({"min_count": 1}))
        .await
        .expect("suggest works");
    let after = std::fs::read(&rules_path).expect("the rule file still exists");
    assert_eq!(before, after, "suggest must not write rules");

    let matchers: Vec<PermissionMatcherView> = result
        .candidates
        .iter()
        .map(|candidate| candidate.matcher.clone())
        .collect();
    assert!(!matchers.contains(&covered), "{matchers:?}");
    assert!(matchers.contains(&asked), "{matchers:?}");
    assert!(matchers.contains(&allowed), "{matchers:?}");
}

#[tokio::test]
async fn suggestion_allowed_filters_unsafe_candidates() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn();
    let now = now_millis(&fixture);
    append_approval(
        &fixture,
        fixture.session,
        ApprovalStatus::Approved,
        vec![
            command_matcher(&["rtk", "python3"]),
            path_matcher("/etc", true),
            tool_matcher("cargo"),
        ],
        Timestamp::from_millis(now - 1_000),
    );
    let result = suggest(&fixture, &conn, json!({"min_count": 1}))
        .await
        .expect("suggest works");
    assert_eq!(result.candidates.len(), 1, "{result:?}");
    assert_eq!(result.candidates[0].matcher, tool_matcher("cargo"));
}

#[tokio::test]
async fn suggest_rejects_out_of_range_params() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn();
    for params in [
        json!({"days": 0}),
        json!({"days": 91}),
        json!({"min_count": 0}),
        json!({"limit": 51}),
    ] {
        let error = suggest(&fixture, &conn, params.clone())
            .await
            .expect_err("out of range is refused");
        assert_eq!(error.code_enum(), ErrorCode::Validation_, "{params}");
    }
    let boundary = suggest(
        &fixture,
        &conn,
        json!({"days": 90, "min_count": 1, "limit": 50}),
    )
    .await
    .expect("boundaries are accepted");
    assert!(boundary.candidates.is_empty());
}

#[tokio::test]
async fn suggest_requires_an_attached_session() {
    let fixture = Fixture::new(vec![]);
    let error = suggest(&fixture, &fixture.conn_unattached(), json!({}))
        .await
        .expect_err("an unattached connection is refused");
    assert_eq!(error.code_enum(), ErrorCode::NotFound_);
}

#[tokio::test]
async fn suggest_skips_missing_or_corrupt_session_logs() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn();
    let now = now_millis(&fixture);
    append_approval(
        &fixture,
        fixture.session,
        ApprovalStatus::Approved,
        vec![path_matcher(&docs(&fixture, DOCS), false)],
        Timestamp::from_millis(now - 1_000),
    );

    // A session row with an approval index row but no log file at all.
    let missing = SessionId::new();
    fixture.index.with_connection(|database| {
        database
            .execute(
                "INSERT INTO sessions (id, workspace_id) VALUES (?1, ?2)",
                rusqlite::params![missing.to_string(), fixture.workspace.to_string()],
            )
            .expect("insert the missing session row");
        database
            .execute(
                "INSERT INTO events_index \
                 (event_id, session_id, seq, kind, created_at, log_path, \"offset\") \
                 VALUES (?1, ?2, 1, 'approval', ?3, '/nonexistent/log', 0)",
                rusqlite::params![EventId::new().to_string(), missing.to_string(), now - 1_000],
            )
            .expect("insert the missing session index row");
    });

    // A session whose log has a valid approval followed by a corrupt line.
    let corrupt = SessionId::new();
    fixture.index.with_connection(|database| {
        database
            .execute(
                "INSERT INTO sessions (id, workspace_id) VALUES (?1, ?2)",
                rusqlite::params![corrupt.to_string(), fixture.workspace.to_string()],
            )
            .expect("insert the corrupt session row");
    });
    let corrupt_docs = docs(&fixture, "corrupt-docs");
    append_approval(
        &fixture,
        corrupt,
        ApprovalStatus::Approved,
        vec![path_matcher(&corrupt_docs, false)],
        Timestamp::from_millis(now - 1_000),
    );
    let log = find_log(&fixture.paths.sessions, corrupt);
    let mut text = std::fs::read_to_string(&log).expect("read the corrupt log");
    text.push_str("not json\n");
    std::fs::write(&log, text).expect("append the corrupt line");

    let result = suggest(&fixture, &conn, json!({"min_count": 1}))
        .await
        .expect("suggest works");
    let matchers: Vec<PermissionMatcherView> = result
        .candidates
        .iter()
        .map(|candidate| candidate.matcher.clone())
        .collect();
    assert!(
        matchers.contains(&path_matcher(&docs(&fixture, DOCS), false)),
        "{matchers:?}"
    );
    assert!(
        matchers.contains(&path_matcher(&corrupt_docs, false)),
        "the event before the corrupt line is kept: {matchers:?}"
    );
}

fn find_log(root: &std::path::Path, session: SessionId) -> PathBuf {
    let needle = session.to_string();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(&path).expect("read the sessions dir") {
            let entry = entry.expect("dir entry");
            if entry.file_type().expect("file type").is_dir() {
                stack.push(entry.path());
            } else if std::fs::read_to_string(entry.path()).is_ok_and(|text| text.contains(&needle))
            {
                return entry.path();
            }
        }
    }
    panic!("no log file names {needle}");
}

#[tokio::test]
async fn suggest_ignores_non_approved_or_suggestionless_events() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn();
    let now = now_millis(&fixture);
    let suggestion = command_matcher(&["cargo", "test"]);
    append_approval(
        &fixture,
        fixture.session,
        ApprovalStatus::Approved,
        Vec::new(),
        Timestamp::from_millis(now - 1_000),
    );
    append_approval(
        &fixture,
        fixture.session,
        ApprovalStatus::Pending,
        vec![suggestion.clone()],
        Timestamp::from_millis(now - 1_000),
    );
    append_approval(
        &fixture,
        fixture.session,
        ApprovalStatus::Denied,
        vec![suggestion.clone()],
        Timestamp::from_millis(now - 1_000),
    );
    append_approval(
        &fixture,
        fixture.session,
        ApprovalStatus::Expired,
        vec![suggestion],
        Timestamp::from_millis(now - 1_000),
    );
    let result = suggest(&fixture, &conn, json!({"min_count": 1}))
        .await
        .expect("suggest works");
    assert!(result.candidates.is_empty(), "{result:?}");
}
