#![allow(dead_code, unused_imports)]
//! `rsia channel approve|deny|bindings|status` (spec 110 §4.3).
//!
//! The fake daemon pins the wire contract: queries carry no idempotency key,
//! commands carry a fresh one, and the printed forms name the documented fields
//! without ever revealing a stored app secret.

#![cfg(unix)]

use crate::support;

use std::path::Path;
use std::process::Output;

use rsia_cli::cli::{self, ChannelCommand, ChannelMemberCommand, PairingReference, SecretCapture};
use rsia_protocol::{
    BindingId, BotId, ChannelId, ErrorCode, GroupToolProfile, MemberRole, MemoryInjection,
    PairingId, PeerId,
};
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");
const BINDING_A: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const BINDING_B: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1C";
const PENDING_A: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
const JUNK_PENDING: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1I";

fn binding(id: &str, peer: &str) -> Value {
    json!({
        "binding_id": id,
        "channel_id": "feishu",
        "bot_id": "pa",
        "target_kind": "direct",
        "target_id": peer,
        "label": null,
        "status": "normal",
        "memory_injection": "on",
        "tool_profile": "inherit",
        "shared_dir": null,
        "paired_at": 1_793_232_000_000_i64,
    })
}

fn group_binding(id: &str) -> Value {
    json!({
        "binding_id": id,
        "channel_id": "feishu",
        "bot_id": "pa",
        "target_kind": "group",
        "target_id": "oc_group_1",
        "label": "Team",
        "status": "normal",
        "memory_injection": "on",
        "tool_profile": "read_only",
        "shared_dir": "docs/shared",
        "paired_at": 1_793_232_000_000_i64,
    })
}

fn pending(id: &str, kind: &str, label: Value, hint: &str, created_at: i64) -> Value {
    json!({
        "pending_id": id,
        "channel_id": "feishu",
        "bot_id": "pa",
        "target_kind": kind,
        "label": label,
        "target_hint": hint,
        "requester_label": "alice",
        "created_at": created_at,
        "expires_at": created_at + 604_800_000_i64,
    })
}

fn now_millis() -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after the epoch");
    i64::try_from(now.as_millis()).expect("milliseconds fit in i64")
}

fn bot(bot_id: &str, pending_outbox: u64, active_runs: u32) -> Value {
    json!({
        "channel_id": "feishu",
        "bot_id": bot_id,
        "enabled": true,
        "health": "healthy",
        "phase": "listening",
        "agent_id": null,
        "workspace_id": null,
        "app_identity": "cli_test_app",
        "last_inbound_at": null,
        "last_outbound_at": null,
        "pending_outbox": pending_outbox,
        "active_runs": active_runs,
        "reconnect_attempts": 0,
        "degraded_reason": null,
    })
}

fn scripted(replies: Vec<(&'static str, Value)>) -> (FakeDaemon, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut script = Script::new();
    for (method, value) in replies {
        script.on(method, move |_, _| Reply::Value(value.clone()));
    }
    (script.start(dir.path()), dir)
}

async fn run_at(root: &Path, args: &[&str]) -> Output {
    let bin = BIN.to_string();
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    argv.extend(["--root".to_string(), root.display().to_string()]);
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(argv)
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn parse_channel_words(words: &[String]) -> Result<ChannelCommand, cli::UsageError> {
    let argv = std::iter::once("channel".to_string()).chain(words.iter().cloned());
    match cli::parse_args(argv) {
        Ok(cli::Command::Channel { command, .. }) => Ok(command),
        Ok(other) => panic!("expected a channel command, got {other:?}"),
        Err(error) => Err(error),
    }
}

#[test]
fn parse_channel_approve_accepts_an_optional_bot() {
    assert_eq!(
        parse_channel_words(&["approve".into(), "ABCD-EFGH".into()]).unwrap(),
        ChannelCommand::Approve {
            reference: PairingReference::Code("ABCD-EFGH".into()),
            bot_id: None,
            owner_peer_id: None,
            memory_injection: MemoryInjection::On,
            tool_profile: GroupToolProfile::Inherit,
            shared_dir: None,
        }
    );
    assert_eq!(
        parse_channel_words(&[
            "approve".into(),
            PENDING_A.into(),
            "--bot".into(),
            "pa".into()
        ])
        .unwrap(),
        ChannelCommand::Approve {
            reference: PairingReference::Pending(PairingId::parse(PENDING_A).unwrap()),
            bot_id: Some(BotId::parse("pa").unwrap()),
            owner_peer_id: None,
            memory_injection: MemoryInjection::On,
            tool_profile: GroupToolProfile::Inherit,
            shared_dir: None,
        }
    );
}

#[test]
fn parse_channel_rejects_a_missing_code() {
    assert!(parse_channel_words(&["approve".into()]).is_err());
    assert!(parse_channel_words(&["deny".into()]).is_err());
}

#[tokio::test]
async fn approve_prints_the_binding() {
    let (daemon, _dir) = scripted(vec![("channel.pair.approve", binding(BINDING_A, "peer-a"))]);
    let out = run_at(&daemon.root(), &["channel", "approve", "ABCD-EFGH"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("channel_id feishu"), "{text}");
    assert!(text.contains("bot_id pa"), "{text}");
    assert!(text.contains("target_id peer-a"), "{text}");
    assert!(text.contains("Normal"), "{text}");

    let requests = daemon.requests_named("channel.pair.approve");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].params["code"], "ABCD-EFGH");
    assert!(
        requests[0].params["idempotency_key"].is_string(),
        "a command carries a fresh key: {}",
        requests[0].params
    );
}

#[tokio::test]
async fn status_prints_one_line_per_bot() {
    let view = json!({"bots": [bot("pa", 2, 1), bot("pb", 0, 0)]});
    let (daemon, _dir) = scripted(vec![("channel.status", view)]);
    let out = run_at(&daemon.root(), &["channel", "status"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    let rows: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("channel_id "))
        .collect();
    assert_eq!(rows.len(), 2, "{text}");
    assert!(rows[0].contains("bot_id pa"), "{text}");
    assert!(rows[1].contains("bot_id pb"), "{text}");
    assert!(rows[0].contains("channel_id feishu"), "{text}");
    assert!(rows[0].contains("enabled true"), "{text}");
    assert!(rows[0].contains("phase listening"), "{text}");
    assert!(rows[0].contains("health healthy"), "{text}");
    assert!(text.contains("pending_outbox 2"), "{text}");
    assert!(text.contains("active_runs 1"), "{text}");
    assert!(!text.contains("app_secret"), "{text}");
    assert!(!text.contains("secret_ref"), "{text}");

    let requests = daemon.requests_named("channel.status");
    assert_eq!(requests.len(), 1);
    assert!(requests[0].params.get("idempotency_key").is_none());
}

#[tokio::test]
async fn bindings_prints_the_page_and_a_cursor_hint() {
    let page = json!({
        "items": [binding(BINDING_A, "peer-a"), binding(BINDING_B, "peer-b")],
        "next_cursor": "cursor-2",
        "has_more": true,
    });
    let (daemon, _dir) = scripted(vec![("channel.bindings", page)]);
    let out = run_at(&daemon.root(), &["channel", "bindings"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("binding_id "))
            .count(),
        2,
        "{text}"
    );
    assert!(text.contains("next cursor: cursor-2"), "{text}");

    let requests = daemon.requests_named("channel.bindings");
    assert_eq!(requests.len(), 1);
    assert!(requests[0].params.get("idempotency_key").is_none());
}

#[tokio::test]
async fn bindings_forwards_the_cursor() {
    let page = json!({
        "items": [binding(BINDING_B, "peer-b")],
        "next_cursor": null,
        "has_more": false,
    });
    let (daemon, _dir) = scripted(vec![("channel.bindings", page)]);
    let out = run_at(
        &daemon.root(),
        &["channel", "bindings", "--cursor", BINDING_A],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let requests = daemon.requests_named("channel.bindings");
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].params.get("cursor").and_then(Value::as_str),
        Some(BINDING_A)
    );
}

#[tokio::test]
async fn json_mode_wraps_the_raw_result() {
    let view = json!({"bots": [bot("pa", 2, 1), bot("pb", 0, 0)]});
    let (daemon, _dir) = scripted(vec![("channel.status", view)]);
    let out = run_at(&daemon.root(), &["channel", "status", "--json"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let envelope: Value = serde_json::from_str(stdout(&out).trim()).expect("one JSON envelope");
    assert_eq!(envelope["data"]["bots"][0]["bot_id"], "pa");
    assert_eq!(envelope["data"]["bots"].as_array().map(Vec::len), Some(2));
    assert!(envelope["data"]["bots"][0].get("app_secret").is_none());
}

#[test]
fn approve_accepts_a_pending_id_or_a_code_with_group_flags() {
    let parsed = parse_channel_words(&[
        "approve".into(),
        PENDING_A.into(),
        "--bot".into(),
        "pa".into(),
        "--owner".into(),
        "ou_owner".into(),
        "--group-tools".into(),
        "read_only".into(),
        "--shared-dir".into(),
        "docs".into(),
        "--memory".into(),
        "off".into(),
    ])
    .expect("both identifiers and every group flag parse");
    assert_eq!(
        parsed,
        ChannelCommand::Approve {
            reference: PairingReference::Pending(PairingId::parse(PENDING_A).unwrap()),
            bot_id: Some(BotId::parse("pa").unwrap()),
            owner_peer_id: Some(PeerId::parse("ou_owner").unwrap()),
            memory_injection: MemoryInjection::Off,
            tool_profile: GroupToolProfile::ReadOnly,
            shared_dir: Some("docs".into()),
        }
    );

    // A token that is not a ULID is a code, never a rejected pending id.
    assert!(matches!(
        parse_channel_words(&["approve".into(), "ABCD-EFGH".into()]),
        Ok(ChannelCommand::Approve {
            reference: PairingReference::Code(ref code),
            ..
        }) if code == "ABCD-EFGH"
    ));

    assert!(parse_channel_words(&["approve".into()]).is_err());
}

#[test]
fn set_tools_rejects_a_shared_dir_without_read_only() {
    let binding = BindingId::parse(BINDING_A).unwrap();
    assert_eq!(
        parse_channel_words(&[
            "set-tools".into(),
            BINDING_A.into(),
            "--group-tools".into(),
            "read_only".into(),
            "--shared-dir".into(),
            "docs".into(),
        ])
        .expect("read_only accepts a shared dir"),
        ChannelCommand::SetTools {
            binding_id: binding,
            tool_profile: GroupToolProfile::ReadOnly,
            shared_dir: Some("docs".into()),
        }
    );

    let error = parse_channel_words(&[
        "set-tools".into(),
        BINDING_A.into(),
        "--group-tools".into(),
        "inherit".into(),
        "--shared-dir".into(),
        "docs".into(),
    ])
    .expect_err("inherit cannot carry a shared dir");
    assert!(error.to_string().contains("read_only"), "{error}");

    let error = parse_channel_words(&[
        "approve".into(),
        PENDING_A.into(),
        "--shared-dir".into(),
        "/etc".into(),
    ])
    .expect_err("an absolute shared dir is refused");
    assert!(!error.to_string().contains("/etc"), "{error}");

    for parent in ["../outside", "docs/../../etc"] {
        let error = parse_channel_words(&[
            "set-tools".into(),
            BINDING_A.into(),
            "--group-tools".into(),
            "read_only".into(),
            "--shared-dir".into(),
            parent.into(),
        ])
        .expect_err("a parent component escapes the workspace root");
        assert!(!error.to_string().contains(parent), "{error}");
    }

    // set-tools needs an explicit profile.
    assert!(parse_channel_words(&["set-tools".into(), BINDING_A.into()]).is_err());
}

#[test]
fn member_set_role_rejects_an_unknown_role() {
    let binding = BindingId::parse(BINDING_A).unwrap();
    let peer = PeerId::parse("ou_member").unwrap();
    for (text, role) in [("owner", MemberRole::Owner), ("member", MemberRole::Member)] {
        assert_eq!(
            parse_channel_words(&[
                "member".into(),
                "set-role".into(),
                BINDING_A.into(),
                "ou_member".into(),
                text.into(),
            ])
            .unwrap(),
            ChannelCommand::Member {
                command: ChannelMemberCommand::SetRole {
                    binding_id: binding,
                    peer_id: peer.clone(),
                    role,
                },
            }
        );
    }

    let secret = "tok_superuser";
    let error = parse_channel_words(&[
        "member".into(),
        "set-role".into(),
        BINDING_A.into(),
        "ou_member".into(),
        secret.into(),
    ])
    .expect_err("an unknown role is refused");
    assert!(!error.to_string().contains(secret), "{error}");

    assert!(
        parse_channel_words(&[
            "member".into(),
            "add".into(),
            BINDING_A.into(),
            "ou_member".into(),
            "--display".into(),
            "Alice".into(),
        ])
        .is_ok()
    );
    assert!(parse_channel_words(&["member".into(), "list".into(), BINDING_A.into()]).is_ok());

    // An empty display is absent, not a blank label.
    assert_eq!(
        parse_channel_words(&[
            "member".into(),
            "add".into(),
            BINDING_A.into(),
            "ou_member".into(),
            "--display".into(),
            String::new(),
        ])
        .unwrap(),
        ChannelCommand::Member {
            command: ChannelMemberCommand::Add {
                binding_id: binding,
                peer_id: peer,
                display: None,
            },
        }
    );

    // A repeated flag and a second positional are usage errors.
    assert!(
        parse_channel_words(&[
            "approve".into(),
            PENDING_A.into(),
            "--memory".into(),
            "on".into(),
            "--memory".into(),
            "off".into(),
        ])
        .is_err()
    );
    assert!(
        parse_channel_words(&["approve".into(), PENDING_A.into(), "ABCD-EFGH".into()]).is_err()
    );
    assert!(parse_channel_words(&["deny".into(), PENDING_A.into(), "ABCD-EFGH".into()]).is_err());
    assert!(
        parse_channel_words(&[
            "member".into(),
            "set-role".into(),
            BINDING_A.into(),
            "ou_member".into(),
            "owner".into(),
            "extra".into(),
        ])
        .is_err()
    );
}

#[test]
fn a_twenty_six_character_non_ulid_is_a_usage_error() {
    for word in ["approve", "deny"] {
        let error = parse_channel_words(&[word.into(), JUNK_PENDING.into()])
            .expect_err("a mistyped pending id is not a code");
        assert!(!error.to_string().contains(JUNK_PENDING), "{error}");
    }

    // Eight-character codes are still accepted.
    assert!(matches!(
        parse_channel_words(&["deny".into(), "ABCD-EFGH".into()]),
        Ok(ChannelCommand::Deny {
            reference: PairingReference::Code(ref code),
            ..
        }) if code == "ABCD-EFGH"
    ));
}

#[tokio::test]
async fn an_approve_invocation_prints_the_visibility_confirmation() {
    let created = now_millis() - 3_600_000;
    let dir = tempfile::tempdir().expect("a temp root");
    let pending_seen = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut script = Script::new();
    let pending_flag = std::sync::Arc::clone(&pending_seen);
    script.on("channel.pair.pending", move |_, _| {
        pending_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        Reply::Value(json!({"pending": [pending(
            PENDING_A,
            "group",
            json!("Team"),
            "hint-1234",
            created
        )]}))
    });
    // The approve handler fails unless the pending query already ran, so a
    // green run proves the warning decision precedes the approve request.
    let approve_flag = std::sync::Arc::clone(&pending_seen);
    script.on("channel.pair.approve", move |_, _| {
        if approve_flag.load(std::sync::atomic::Ordering::SeqCst) {
            Reply::Value(group_binding(BINDING_A))
        } else {
            Reply::Error {
                code: ErrorCode::Conflict_,
                message: "approve ran before the pending query".into(),
            }
        }
    });
    let daemon = script.start(dir.path());
    let out = run_at(&daemon.root(), &["channel", "approve", PENDING_A]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let notice = stderr(&out);
    assert_eq!(
        notice.matches("group members can see").count(),
        1,
        "{notice}"
    );
    assert!(notice.contains("group members can see"), "{notice}");
    assert!(notice.contains("tool results"), "{notice}");
    assert!(notice.contains("memory content"), "{notice}");
    assert!(notice.contains("any file"), "{notice}");
    assert!(notice.contains("whole workspace"), "{notice}");
    assert!(notice.contains("--group-tools read_only"), "{notice}");
    assert!(notice.contains("--shared-dir"), "{notice}");
    assert!(notice.contains("--group-tools none"), "{notice}");
    assert!(!notice.contains("/Users"), "{notice}");

    let requests = daemon.requests_named("channel.pair.approve");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].params["pending_id"], PENDING_A);
    assert!(
        requests[0].params.get("code").is_none(),
        "{}",
        requests[0].params
    );
}

#[tokio::test]
async fn a_pending_query_error_blocks_a_group_approve() {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut script = Script::new();
    script.on("channel.pair.pending", |_, _| Reply::Error {
        code: ErrorCode::NotFound_,
        message: "pending list unavailable".into(),
    });
    script.on("channel.pair.approve", |_, _| {
        Reply::Value(group_binding(BINDING_A))
    });
    let daemon = script.start(dir.path());
    let out = run_at(&daemon.root(), &["channel", "approve", PENDING_A]).await;
    assert_ne!(out.status.code(), Some(0), "stdout: {}", stdout(&out));
    let notice = stderr(&out);
    assert!(notice.contains("pending list unavailable"), "{notice}");
    assert!(!notice.contains("group members can see"), "{notice}");
    assert!(daemon.requests_named("channel.pair.approve").is_empty());
}

#[tokio::test]
async fn deny_of_a_malformed_pending_id_sends_no_request() {
    let (daemon, _dir) = scripted(vec![]);
    let out = run_at(&daemon.root(), &["channel", "deny", JUNK_PENDING]).await;
    assert_eq!(out.status.code(), Some(2), "stdout: {}", stdout(&out));
    assert!(!stderr(&out).contains(JUNK_PENDING), "{}", stderr(&out));
    assert!(daemon.requests_named("channel.pair.deny").is_empty());
}

#[tokio::test]
async fn a_direct_approve_prints_no_visibility_confirmation() {
    let (daemon, _dir) = scripted(vec![("channel.pair.approve", binding(BINDING_A, "peer-a"))]);
    let out = run_at(&daemon.root(), &["channel", "approve", "ABCD-EFGH"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        !stderr(&out).contains("group members can see"),
        "a direct binding needs no group warning: {}",
        stderr(&out)
    );

    let requests = daemon.requests_named("channel.pair.approve");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].params["code"], "ABCD-EFGH");
    assert!(requests[0].params.get("pending_id").is_none());
}

#[tokio::test]
async fn a_direct_pending_id_approve_sends_the_request_without_a_warning() {
    let created = now_millis() - 60_000;
    let (daemon, _dir) = scripted(vec![
        (
            "channel.pair.pending",
            json!({"pending": [pending(
                PENDING_A,
                "direct",
                json!(null),
                "peer-hash-9",
                created
            )]}),
        ),
        ("channel.pair.approve", binding(BINDING_A, "peer-a")),
    ]);
    let out = run_at(&daemon.root(), &["channel", "approve", PENDING_A]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!stderr(&out).contains("group members can see"));

    let requests = daemon.requests_named("channel.pair.approve");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].params["pending_id"], PENDING_A);
}

#[tokio::test]
async fn pending_prints_the_group_and_direct_rows() {
    let created = now_millis() - 7_200_000;
    let view = json!({"pending": [
        pending(PENDING_A, "group", json!("Team"), "hint-1234", created),
        pending(BINDING_A, "direct", json!(null), "peer-hash-9", created),
        pending(BINDING_B, "direct", json!(null), "", created),
    ]});
    let (daemon, _dir) = scripted(vec![("channel.pair.pending", view)]);
    let out = run_at(&daemon.root(), &["channel", "pending"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("type group"), "{text}");
    assert!(text.contains("type direct"), "{text}");
    assert!(text.contains("label Team"), "{text}");
    assert!(text.contains("target_hint peer-hash-9"), "{text}");
    assert!(text.contains("target_hint -"), "{text}");
    assert!(text.contains("requester alice"), "{text}");
    assert!(text.contains("age "), "{text}");
    assert!(text.contains(PENDING_A), "{text}");
    assert!(!text.contains("code "), "{text}");
}

#[tokio::test]
async fn bindings_and_members_render_the_new_fields() {
    let (daemon, _dir) = scripted(vec![
        (
            "channel.bindings",
            json!({
                "items": [group_binding(BINDING_A), binding(BINDING_B, "peer-b")],
                "next_cursor": null,
                "has_more": false,
            }),
        ),
        (
            "channel.member.list",
            json!({"members": [{
                "peer_id": "ou_member",
                "role": "owner",
                "state": "active",
                "display": "Alice",
                "added_at": 1_793_232_000_000_i64,
            }]}),
        ),
    ]);
    let out = run_at(&daemon.root(), &["channel", "bindings"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("target_kind group"), "{text}");
    assert!(text.contains("label Team"), "{text}");
    assert!(text.contains("label -"), "{text}");
    assert!(text.contains("memory_injection on"), "{text}");
    assert!(text.contains("tool_profile read_only"), "{text}");
    assert!(text.contains("shared_dir docs/shared"), "{text}");
    assert!(!text.contains("/Users"), "{text}");

    let out = run_at(&daemon.root(), &["channel", "member", "list", BINDING_A]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("peer_id ou_member"), "{text}");
    assert!(text.contains("role owner"), "{text}");
    assert!(text.contains("state active"), "{text}");
    assert!(text.contains("display Alice"), "{text}");
    assert!(text.contains("added_at 1793232000000"), "{text}");
}

#[tokio::test]
async fn set_tools_and_members_send_the_documented_params() {
    let (daemon, _dir) = scripted(vec![
        ("channel.bindings.set_tools", group_binding(BINDING_A)),
        ("channel.bindings.set_memory", group_binding(BINDING_A)),
        (
            "channel.member.add",
            json!({
                "peer_id": "ou_member",
                "role": "member",
                "state": "active",
                "display": "Alice",
                "added_at": 1_793_232_000_000_i64,
            }),
        ),
        (
            "channel.member.remove",
            json!({"accepted": true, "idempotent_replay": false}),
        ),
    ]);
    let out = run_at(
        &daemon.root(),
        &[
            "channel",
            "set-tools",
            BINDING_A,
            "--group-tools",
            "read_only",
            "--shared-dir",
            "docs/shared",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("shared_dir docs/shared"),
        "{}",
        stdout(&out)
    );

    let out = run_at(
        &daemon.root(),
        &["channel", "set-memory", BINDING_A, "--memory", "off"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let out = run_at(
        &daemon.root(),
        &[
            "channel",
            "member",
            "add",
            BINDING_A,
            "ou_member",
            "--display",
            "Alice",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("display Alice"), "{}", stdout(&out));

    let out = run_at(
        &daemon.root(),
        &["channel", "member", "remove", BINDING_A, "ou_member"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let tools = daemon.requests_named("channel.bindings.set_tools");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].params["binding_id"], BINDING_A);
    assert_eq!(tools[0].params["tool_profile"], "read_only");
    assert_eq!(tools[0].params["shared_dir"], "docs/shared");

    let memory = daemon.requests_named("channel.bindings.set_memory");
    assert_eq!(memory.len(), 1);
    assert_eq!(memory[0].params["memory_injection"], "off");

    let added = daemon.requests_named("channel.member.add");
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].params["peer_id"], "ou_member");
    assert_eq!(added[0].params["display"], "Alice");

    let removed = daemon.requests_named("channel.member.remove");
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].params["binding_id"], BINDING_A);
    assert_eq!(removed[0].params["peer_id"], "ou_member");

    // A command carries a fresh idempotency key; the list query does not.
    for request in [&tools[0], &memory[0], &added[0], &removed[0]] {
        assert!(
            request.params["idempotency_key"].is_string(),
            "{}: {}",
            request.method,
            request.params
        );
    }
}

#[test]
fn parse_channel_set_key_accepts_one_capture_source() {
    let words: Vec<String> = ["set-key", "feishu", "work", "--from-env", "FEISHU_SECRET"]
        .iter()
        .map(|word| (*word).to_string())
        .collect();
    assert_eq!(
        parse_channel_words(&words).unwrap(),
        ChannelCommand::SetKey {
            channel: ChannelId::new("feishu"),
            bot_id: BotId::new("work"),
            capture: SecretCapture::FromEnv("FEISHU_SECRET".into()),
        }
    );
}

#[test]
fn parse_channel_set_key_rejects_two_capture_sources() {
    let words: Vec<String> = [
        "set-key",
        "feishu",
        "work",
        "--value",
        "inline",
        "--from-env",
        "OTHER",
    ]
    .iter()
    .map(|word| (*word).to_string())
    .collect();
    assert!(parse_channel_words(&words).is_err());
}

#[test]
fn parse_channel_key_verbs_require_both_words() {
    for words in [
        &["set-key", "feishu"][..],
        &["clear-key", "feishu"][..],
        &["clear-key"][..],
        &["set-key"][..],
    ] {
        let words: Vec<String> = words.iter().map(|word| (*word).to_string()).collect();
        assert!(parse_channel_words(&words).is_err(), "{words:?}");
    }
}

#[test]
fn parse_channel_set_key_rejects_a_repeated_capture_flag() {
    let words: Vec<String> = [
        "set-key", "feishu", "work", "--value", "one", "--value", "two",
    ]
    .iter()
    .map(|word| (*word).to_string())
    .collect();
    assert!(parse_channel_words(&words).is_err());
}

async fn run_at_env(root: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let bin = BIN.to_string();
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    argv.extend(["--root".to_string(), root.display().to_string()]);
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let mut command = std::process::Command::new(bin);
        command.args(argv);
        for (key, value) in env {
            command.env(key, value);
        }
        command.output().expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

/// The `credential.*` methods the CLI sent, in wire order.
fn credential_methods(daemon: &FakeDaemon) -> Vec<String> {
    daemon
        .requests()
        .into_iter()
        .map(|request| request.method)
        .filter(|method| method.starts_with("credential."))
        .collect()
}

/// A `credential.status` reply declaring `entries`.
fn status_with(
    entries: Value,
) -> impl Fn(&support::fake_daemon::WireRequest, &support::fake_daemon::Conn) -> Reply {
    move |_, _| Reply::Value(json!({ "entries": entries.clone() }))
}

#[tokio::test]
async fn channel_set_key_sends_one_put_and_never_writes_the_value_locally() {
    let mut script = Script::new();
    script.on("credential.status", status_with(json!([])));
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "store:channels/feishu/work", "state": "present"}))
    });
    let dir = tempfile::tempdir().expect("a temp root");
    let daemon = script.start(dir.path());
    let value = "first-secret-p334";

    let out = run_at_env(
        &daemon.root(),
        &[
            "channel",
            "set-key",
            "feishu",
            "work",
            "--from-env",
            "RSIA_P334_SECRET",
        ],
        &[("RSIA_P334_SECRET", value)],
    )
    .await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("secret_ref = store:channels/feishu/work"));
    assert!(!stdout(&out).contains(value));
    assert!(!stderr(&out).contains(value));

    let puts = daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1, "one daemon write");
    assert_eq!(puts[0].params["secret_ref"], "store:channels/feishu/work");
    assert_eq!(puts[0].params["value"], value);
    assert_eq!(
        credential_methods(&daemon),
        vec!["credential.status", "credential.put"],
        "only the resolution read and one write"
    );
    assert!(
        !dir.path().join("secrets").exists(),
        "the daemon owns the write; the CLI must not create a local secret store"
    );
}

#[tokio::test]
async fn channel_set_key_targets_the_declared_keychain_reference() {
    let mut script = Script::new();
    script.on(
        "credential.status",
        status_with(json!([{
            "consumer": "channel:feishu/work",
            "secret_ref": "keychain:channel-feishu-work",
            "state": "absent",
        }])),
    );
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "keychain:channel-feishu-work", "state": "present"}))
    });
    let dir = tempfile::tempdir().expect("a temp root");
    let daemon = script.start(dir.path());
    let value = "keychain-secret-p334";

    let out = run_at(
        &daemon.root(),
        &["channel", "set-key", "feishu", "work", "--value", value],
    )
    .await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let printed = stdout(&out);
    assert!(
        printed.contains("secret_ref = keychain:channel-feishu-work"),
        "{printed}"
    );
    assert!(!printed.contains("store:channels"), "{printed}");
    assert!(!printed.contains(value), "{printed}");

    let puts = daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].params["secret_ref"], "keychain:channel-feishu-work");
    assert_eq!(puts[0].params["value"], value);
    assert_eq!(
        credential_methods(&daemon),
        vec!["credential.status", "credential.put"]
    );
}

#[tokio::test]
async fn channel_set_key_fails_when_put_reports_a_non_present_state() {
    let mut script = Script::new();
    script.on("credential.status", status_with(json!([])));
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "store:channels/feishu/work", "state": "unavailable"}))
    });
    let dir = tempfile::tempdir().expect("a temp root");
    let daemon = script.start(dir.path());

    let out = run_at(
        &daemon.root(),
        &[
            "channel", "set-key", "feishu", "work", "--value", "tok-p334",
        ],
    )
    .await;

    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let message = stderr(&out);
    assert!(message.contains("unavailable"), "{message}");
    assert!(message.contains("not stored"), "{message}");
    assert!(!message.contains("tok-p334"), "{message}");
    assert!(!stdout(&out).contains("secret_ref ="), "{}", stdout(&out));
}

#[tokio::test]
async fn channel_set_key_falls_back_when_status_declares_another_consumer() {
    let mut script = Script::new();
    script.on(
        "credential.status",
        status_with(json!([{
            "consumer": "provider:main",
            "secret_ref": "keychain:main",
            "state": "present",
        }])),
    );
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "store:channels/feishu/work", "state": "present"}))
    });
    let dir = tempfile::tempdir().expect("a temp root");
    let daemon = script.start(dir.path());

    let out = run_at(
        &daemon.root(),
        &[
            "channel", "set-key", "feishu", "work", "--value", "tok-p334",
        ],
    )
    .await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let puts = daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].params["secret_ref"], "store:channels/feishu/work");
}

#[tokio::test]
async fn channel_set_key_never_echoes_an_inline_value() {
    let mut script = Script::new();
    script.on("credential.status", status_with(json!([])));
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "store:channels/telegram/pa", "state": "present"}))
    });
    let dir = tempfile::tempdir().expect("a temp root");
    let daemon = script.start(dir.path());
    let value = "123:inline-token";

    let out = run_at(
        &daemon.root(),
        &["channel", "set-key", "telegram", "pa", "--value", value],
    )
    .await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains("inline-token"));
    assert!(!stderr(&out).contains("inline-token"));
    let puts = daemon.requests_named("credential.put");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].params["secret_ref"], "store:channels/telegram/pa");
    assert_eq!(puts[0].params["value"], value);
    assert!(daemon.requests_named("credential.delete").is_empty());
}

#[tokio::test]
async fn channel_clear_key_sends_one_delete_and_a_missing_entry_is_success() {
    let mut script = Script::new();
    script.on("credential.status", status_with(json!([])));
    script.on("credential.delete", |_, _| {
        Reply::Value(json!({"secret_ref": "store:channels/feishu/work", "removed": false}))
    });
    let dir = tempfile::tempdir().expect("a temp root");
    let daemon = script.start(dir.path());

    let out = run_at(&daemon.root(), &["channel", "clear-key", "feishu", "work"]).await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("removed false"), "{}", stdout(&out));
    let deletes = daemon.requests_named("credential.delete");
    assert_eq!(deletes.len(), 1);
    assert_eq!(
        deletes[0].params["secret_ref"],
        "store:channels/feishu/work"
    );
    assert!(
        daemon.requests_named("credential.put").is_empty(),
        "a clear never writes"
    );
    assert_eq!(
        credential_methods(&daemon),
        vec!["credential.status", "credential.delete"],
        "only the resolution read and one delete"
    );
    assert!(
        !dir.path().join("secrets").exists(),
        "the daemon owns the delete; the CLI must not create a local secret store"
    );
}

#[tokio::test]
async fn channel_clear_key_reports_a_removed_entry() {
    let mut script = Script::new();
    script.on("credential.status", status_with(json!([])));
    script.on("credential.delete", |_, _| {
        Reply::Value(json!({"secret_ref": "store:channels/feishu/work", "removed": true}))
    });
    let dir = tempfile::tempdir().expect("a temp root");
    let daemon = script.start(dir.path());

    let out = run_at(&daemon.root(), &["channel", "clear-key", "feishu", "work"]).await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("removed true"), "{}", stdout(&out));
}

#[tokio::test]
async fn channel_clear_key_targets_the_declared_keychain_reference() {
    let mut script = Script::new();
    script.on(
        "credential.status",
        status_with(json!([{
            "consumer": "channel:feishu/work",
            "secret_ref": "keychain:channel-feishu-work",
            "state": "present",
        }])),
    );
    script.on("credential.delete", |_, _| {
        Reply::Value(json!({"secret_ref": "keychain:channel-feishu-work", "removed": true}))
    });
    let dir = tempfile::tempdir().expect("a temp root");
    let daemon = script.start(dir.path());

    let out = run_at(&daemon.root(), &["channel", "clear-key", "feishu", "work"]).await;

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("removed true"), "{}", stdout(&out));
    let deletes = daemon.requests_named("credential.delete");
    assert_eq!(deletes.len(), 1);
    assert_eq!(
        deletes[0].params["secret_ref"],
        "keychain:channel-feishu-work"
    );
    assert!(daemon.requests_named("credential.put").is_empty());
}

#[tokio::test]
async fn channel_key_verbs_fail_closed_when_status_fails() {
    let mut script = Script::new();
    script.on("credential.status", |_, _| Reply::Error {
        code: ErrorCode::NotFound_,
        message: "status unavailable p334".into(),
    });
    let dir = tempfile::tempdir().expect("a temp root");
    let daemon = script.start(dir.path());

    for args in [
        &[
            "channel", "set-key", "feishu", "work", "--value", "tok-p334",
        ][..],
        &["channel", "clear-key", "feishu", "work"][..],
    ] {
        let out = run_at(&daemon.root(), args).await;
        assert_ne!(
            out.status.code(),
            Some(0),
            "{args:?} stderr: {}",
            stderr(&out)
        );
        assert!(
            stderr(&out).contains("status unavailable p334"),
            "{args:?} stderr: {}",
            stderr(&out)
        );
        assert!(
            !dir.path().join("secrets").exists(),
            "{args:?} must not fall back to a local store"
        );
    }
    assert!(daemon.requests_named("credential.put").is_empty());
    assert!(daemon.requests_named("credential.delete").is_empty());
}

#[tokio::test]
async fn channel_key_verbs_fail_closed_when_the_daemon_is_unreachable() {
    let dir = tempfile::tempdir().expect("a temp root");

    for args in [
        &["channel", "set-key", "feishu", "work", "--value", "tok"][..],
        &["channel", "clear-key", "feishu", "work"][..],
    ] {
        let out = run_at(dir.path(), args).await;
        assert_eq!(
            out.status.code(),
            Some(3),
            "{args:?} stderr: {}",
            stderr(&out)
        );
        assert!(
            stderr(&out).contains("rsia daemon start"),
            "{args:?} stderr: {}",
            stderr(&out)
        );
        assert!(
            !dir.path().join("secrets").exists(),
            "{args:?} must not fall back to a local store"
        );
    }
}

#[tokio::test]
async fn channel_set_key_reports_an_unset_variable_without_a_value() {
    let dir = tempfile::tempdir().expect("a temp root");
    let out = run_at(
        dir.path(),
        &[
            "channel",
            "set-key",
            "feishu",
            "work",
            "--from-env",
            "RSIA_P334_UNSET",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(2));
    let text = stderr(&out);
    assert!(text.contains("RSIA_P334_UNSET"), "{text}");
    assert!(text.contains("--from-env"), "{text}");
    assert!(
        text.contains("prompt"),
        "a channel error points at its own alternative: {text}"
    );
    assert!(
        !text.contains("--api-key"),
        "that flag belongs to provider add: {text}"
    );
}
