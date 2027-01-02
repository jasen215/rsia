#![allow(dead_code)]
use std::collections::BTreeSet;

use rsia_protocol::methods::*;
use rsia_protocol::{
    AgentId, BlobRef, Disposition, ErrorCode, ErrorObject, MessageId, MessageRole, PresetId,
    Request, SessionId, SessionMessage, SkillName, SkillsList, TurnId, WorkspaceId,
};
use serde_json::{Value, json};

const METHODS_TXT: &str = include_str!("contract/methods/methods.txt");
const METHODS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/contract/methods");

fn read_text(dir: &str, file: &str) -> String {
    std::fs::read_to_string(format!("{dir}/{file}"))
        .unwrap()
        .trim_end_matches('\n')
        .to_string()
}

fn read_json(dir: &str, file: &str) -> Value {
    serde_json::from_str(&read_text(dir, file)).unwrap()
}

fn expected_notifications() -> Vec<&'static str> {
    vec![
        "turn.started",
        "message.created",
        "message.delta",
        "message.completed",
        "tool.call",
        "tool.result",
        "turn.finished",
        "session.warning",
        "approval.requested",
        "approval.decided",
        "todo.updated",
        "notice.appended",
        "compaction.created",
        "event.appended",
        "attachment.opened",
        "attachment.closed",
        "daemon.warning",
        "security.state_changed",
        "cron.changed",
        "session.model",
        "session.effort",
        "shell.user_finished",
    ]
}

fn user_message() -> SessionMessage {
    serde_json::from_value(json!({
        "id": "01JCE7Y8Z6QK4M2N8V3T5B9X1M",
        "role": "user",
        "content": [{"type": "text", "text": "hello"}],
        "source": {"producer": "client"},
        "is_error": false,
        "created_at": 1793232000000i64
    }))
    .unwrap()
}

#[test]
fn ac3_a_missing_required_field_names_the_field_path() {
    let error = validate_params::<SessionIdParams>(&json!({})).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidParams);
    assert_eq!(error.details.unwrap()["path"], "params.session_id");
}

#[test]
fn unknown_key_is_invalid_params_naming_the_key() {
    let error = validate_params::<SessionIdParams>(&json!({"sessionId": "x"})).unwrap_err();
    assert_eq!(error.details.unwrap()["path"], "params.sessionId");
}

#[test]
fn reserved_keys_are_removed_before_unknown_key_checks() {
    let value = json!({
        "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        "protocol_version": "1.0",
        "idempotency_key": "k"
    });
    validate_params::<SessionIdParams>(&value).unwrap();
    let (reserved, body) = split_reserved(&value);
    assert_eq!(reserved.protocol_version.as_deref(), Some("1.0"));
    assert_eq!(reserved.idempotency_key.as_deref(), Some("k"));
    assert!(body.get("idempotency_key").is_none());
    assert!(body.get("protocol_version").is_none());
}

#[test]
fn daemon_capabilities_accepts_an_optional_client_name() {
    let named: DaemonCapabilitiesParams =
        validate_params(&json!({"client_name": "rsia-cli"})).unwrap();
    assert_eq!(named.client_name.as_deref(), Some("rsia-cli"));
    assert_eq!(
        validate_params::<DaemonCapabilitiesParams>(&json!({}))
            .unwrap()
            .client_name,
        None
    );
}

#[test]
fn workspace_methods_match_the_new_catalog() {
    let names = Method::names();
    assert!(names.contains(&"workspace.remove"));
    assert!(names.contains(&"workspace.reorder"));
    assert!(!names.contains(&"workspace.delete"));
    let list = Method::find("workspace.list").unwrap();
    assert_eq!(list.result_type, "WorkspaceListValue");
    let reorder = Method::find("workspace.reorder").unwrap();
    assert_eq!(reorder.params_type, "WorkspaceReorderParams");
}

#[test]
fn workspace_list_params_have_no_include_archived() {
    let canonical =
        canonical_params::<WorkspaceListParams>(&json!({"include_archived": true})).unwrap_err();
    assert_eq!(canonical.code, ErrorCode::InvalidParams);
    let canonical = canonical_params::<WorkspaceListParams>(&json!({})).unwrap();
    assert_eq!(canonical, json!({}));
}

#[test]
fn session_create_accepts_cwd_without_workspace_id() {
    let parsed = validate_params::<SessionCreateParams>(&json!({
        "agent_id": "agent-a",
        "cwd": "/Users/me/rsia",
        "client_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1X"
    }))
    .unwrap();
    assert_eq!(parsed.workspace_id, None);
    assert_eq!(parsed.cwd.as_deref(), Some("/Users/me/rsia"));
}

#[test]
fn workspace_summary_has_only_display_fields() {
    let value = serde_json::to_value(WorkspaceSummary {
        handle: "workspace-a".into(),
        name: "rsia".into(),
        path: "/w/rsia".into(),
    })
    .unwrap();
    assert!(value.get("archived").is_none());
    assert!(value.get("roots").is_none());
    assert!(value.get("trust").is_none());
    assert_eq!(value.as_object().unwrap().len(), 3);
}

#[test]
fn session_handle_carries_workspace_id() {
    let handle = SessionHandle {
        session_id: SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        preset_id: PresetId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1P").unwrap(),
        preset_generation: 1,
        preset_prompt_hash: BlobRef::parse(&"0".repeat(64)).unwrap(),
        workspace_generation: 1,
        last_seq: 0,
        security_profile: None,
    };
    let value = serde_json::to_value(&handle).unwrap();
    assert_eq!(value["workspace_id"], "workspace-a");
}

#[test]
fn turn_input_rejects_a_non_user_role() {
    let mut message = user_message();
    message.role = MessageRole::Assistant;
    let error = validate_params::<TurnInput>(&json!({
        "request_id": "r", "message": message, "attachments": []
    }))
    .unwrap_err();
    assert_eq!(error.code, crate::ErrorCode::Validation_);
    assert_eq!(error.details.unwrap()["reason"], "input_not_user");
}

#[test]
fn skill_names_validate_and_skills_list_has_one_wire_shape() {
    assert!(SkillName::parse("foo").is_ok());
    assert!(SkillName::parse("foo-bar2").is_ok());
    for bad in [
        "",
        "Foo",
        "foo_bar",
        "-foo",
        "foo-",
        "foo--bar",
        "foo bar",
        &"a".repeat(65),
    ] {
        assert!(SkillName::parse(bad).is_err(), "{bad:?}");
    }
    let list = SkillsList {
        names: vec![
            SkillName::parse("alpha").unwrap(),
            SkillName::parse("beta").unwrap(),
        ],
    };
    assert_eq!(
        serde_json::to_value(&list).unwrap(),
        json!({"names": ["alpha", "beta"]})
    );
    let back: SkillsList = serde_json::from_value(json!({"names": ["alpha", "beta"]})).unwrap();
    assert_eq!(back, list);
    assert!(serde_json::from_value::<SkillsList>(json!({"names": ["Bad"]})).is_err());
    let method = Method::find("skills.list").unwrap();
    assert_eq!(method.kind, MethodKind::Query);
    assert_eq!(method.params_type, "NoParams");
    assert_eq!(method.result_type, "SkillsList");
}

#[test]
fn method_names_match_the_spec_table_in_order() {
    let expected = [
        "daemon.health",
        "daemon.capabilities",
        "client.capabilities",
        "agent.list",
        "agent.get",
        "agent.create",
        "workspace.list",
        "workspace.trust_get",
        "workspace.trust_set",
        "workspace.rename",
        "workspace.add",
        "workspace.remove",
        "workspace.reorder",
        "preset.list",
        "preset.get",
        "preset.resolve",
        "session.create",
        "session.attach",
        "session.detach",
        "session.list",
        "session.ui_page",
        "session.cancel",
        "session.rewind",
        "session.delete",
        "session.restore",
        "blob.put",
        "blob.get",
        "stream.close",
        "turn.start",
        "turn.cancel",
        "config.get",
        "config.status",
        "config.models",
        "config.apply",
        "provider.test",
        "credential.put",
        "credential.delete",
        "credential.status",
        "security.status",
        "security.estop",
        "security.resume",
        "approval.respond",
        "approval.rules.list",
        "approval.rules.add",
        "approval.rules.revoke",
        "approval.rules.suggest",
        "approval.baseline.confirm",
        "audit.query",
        "skills.list",
        "channel.status",
        "channel.bindings",
        "channel.bindings.set_memory",
        "channel.bindings.set_tools",
        "channel.pair.pending",
        "channel.pair.approve",
        "channel.pair.deny",
        "channel.unbind",
        "channel.member.list",
        "channel.member.add",
        "channel.member.remove",
        "channel.member.set_role",
        "cron.list",
        "cron.get",
        "cron.create",
        "cron.update",
        "cron.delete",
        "cron.run",
        "cron.runs",
        "cron.status",
        "session.model",
        "session.effort",
        "session.goal.get",
        "session.goal.clear",
        "mcp.login",
        "shell.user_exec",
        "shell.user_cancel",
        "log.record",
    ];
    assert_eq!(Method::names(), expected);
}

#[test]
fn retired_write_authorization_method_is_not_registered() {
    let name = "workspace.write_authorization";
    assert!(Method::find(name).is_none());
    assert!(!Method::names().contains(&name));
    assert!(!METHODS_TXT.contains(name));
}

#[test]
fn methods_txt_is_byte_stable() {
    let generated: String = Method::ALL
        .iter()
        .map(|m| {
            format!(
                "{}\t{}\t{}\t{}\n",
                m.name,
                m.kind.as_str(),
                m.params_type,
                m.result_type
            )
        })
        .collect();
    assert_eq!(generated, METHODS_TXT);
}

#[test]
fn ac1_every_method_has_a_fixture_directory() {
    let on_disk: BTreeSet<String> = std::fs::read_dir(METHODS_DIR)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect();
    let catalogued: BTreeSet<String> = Method::names().into_iter().map(str::to_string).collect();
    assert_eq!(on_disk, catalogued);
}

#[test]
fn ac5_request_and_result_fixtures_are_canonical() {
    for method in Method::ALL {
        let dir = format!("{METHODS_DIR}/{}", method.name);
        let request_text = read_text(&dir, "request.json");
        let parsed = Request::parse(&format!("{request_text}\n")).unwrap();
        assert_eq!(parsed.method, method.name);
        assert_eq!(
            serde_json::to_string(&parsed).unwrap(),
            request_text,
            "{} request bytes",
            method.name
        );
        let (_, body) = split_reserved(&parsed.params);
        let canonical = (method.params_canonical)(&body).unwrap();
        assert_eq!(canonical, body, "{} params", method.name);
        let ok_text = read_text(&dir, "ok.json");
        let ok = read_json(&dir, "ok.json");
        assert_eq!(
            serde_json::to_string(&ok).unwrap(),
            ok_text,
            "{} result bytes",
            method.name
        );
        assert_eq!(
            (method.result_canonical)(&ok).unwrap(),
            ok,
            "{} result",
            method.name
        );
        let error = read_json(&dir, "error.json");
        let error: ErrorObject = serde_json::from_value(error).unwrap();
        assert_ne!(
            error.code_enum(),
            ErrorCode::InternalError,
            "{}",
            method.name
        );
    }
}

#[test]
fn ac6_turn_start_result_is_a_receipt_only() {
    let ok = read_json(&format!("{METHODS_DIR}/turn.start"), "ok.json");
    let keys: BTreeSet<&str> = ok.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, BTreeSet::from(["disposition", "turn_id"]));
}

#[test]
fn ac8_list_results_are_pages() {
    for method in Method::ALL
        .iter()
        .filter(|method| method.result_type.starts_with("Page<"))
    {
        let ok = read_json(&format!("{METHODS_DIR}/{}", method.name), "ok.json");
        let keys: BTreeSet<&str> = ok.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            BTreeSet::from(["has_more", "items", "next_cursor"]),
            "{}",
            method.name
        );
    }
}

#[test]
fn daemon_capabilities_lists_every_method_and_notification() {
    let caps = daemon_capabilities("1.0");
    assert_eq!(caps.methods, Method::names());
    assert_eq!(caps.notifications, expected_notifications());
    assert_eq!(caps.capabilities, Capability::ALL.to_vec());
}

#[test]
fn daemon_capabilities_golden_lists_the_catalog_methods() {
    let golden = read_json(&format!("{METHODS_DIR}/daemon.capabilities"), "ok.json");
    assert_eq!(
        golden["methods"],
        serde_json::to_value(daemon_capabilities("1.0").methods).unwrap()
    );
}

#[test]
fn unknown_method_is_method_not_found() {
    assert!(Method::find("workspace.get").is_none());
    assert!(Method::find("workspace.update").is_none());
    assert_eq!(ErrorCode::MethodNotFound.number(), -32601);
}

#[test]
fn ac9_ack_replay_differs_only_in_idempotent_replay() {
    let first = Ack {
        accepted: true,
        idempotent_replay: false,
    };
    let replay = Ack {
        accepted: true,
        idempotent_replay: true,
    };
    let a = serde_json::to_value(first).unwrap();
    let b = serde_json::to_value(replay).unwrap();
    assert_eq!(a["accepted"], b["accepted"]);
    assert_eq!(a["idempotent_replay"], false);
    assert_eq!(b["idempotent_replay"], true);
    assert_eq!(a.as_object().unwrap().len(), 2);
}

#[test]
fn ac9_turn_start_replay_uses_disposition() {
    let first = TurnReceipt {
        turn_id: TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1T").unwrap(),
        disposition: Disposition::Started,
        provider: None,
        model: None,
        message_id: None,
        queue_depth: 0,
    };
    let replay = TurnReceipt {
        turn_id: first.turn_id,
        disposition: Disposition::Replayed,
        provider: None,
        model: None,
        message_id: None,
        queue_depth: 0,
    };
    let a = serde_json::to_value(&first).unwrap();
    let b = serde_json::to_value(&replay).unwrap();
    assert_eq!(a["turn_id"], b["turn_id"]);
    assert_eq!(a["disposition"], "started");
    assert_eq!(b["disposition"], "replayed");
}

#[test]
fn ac12_cursor_is_opaque_and_both_cursor_errors_exist() {
    let error =
        validate_params::<AgentListParams>(&json!({"cursor": {"tampered": true}})).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidParams);
    assert_eq!(ErrorCode::CursorInvalid.number(), 1036);
    assert_eq!(ErrorCode::ResyncRequired.number(), 1034);
    assert_ne!(
        ErrorCode::CursorInvalid.as_str(),
        ErrorCode::ResyncRequired.as_str()
    );
}

#[test]
fn a_null_result_is_an_internal_error() {
    let error = canonical_result::<Ack>(&json!(null)).unwrap_err();
    assert_eq!(error.code, ErrorCode::InternalError);
    assert_eq!(error.details.unwrap()["path"], "result");
}

#[test]
fn session_list_accepts_include_archived() {
    let params = json!({
        "agent_id": "agent-a",
        "include_archived": true
    });
    validate_params::<SessionListParams>(&params).unwrap();
    let parsed: SessionListParams = serde_json::from_value(params).unwrap();
    assert_eq!(parsed.include_archived, Some(true));
}

#[test]
fn session_list_omits_include_archived_when_absent() {
    let params = json!({ "agent_id": "agent-a" });
    let parsed: SessionListParams = validate_params(&params).unwrap();
    assert_eq!(parsed.include_archived, None);
    let wire = serde_json::to_value(&parsed).unwrap();
    assert!(wire.get("include_archived").is_none());
}

#[test]
fn every_command_accepts_an_idempotency_key() {
    for method in Method::ALL
        .iter()
        .filter(|method| method.kind == MethodKind::Command)
    {
        let request = read_json(&format!("{METHODS_DIR}/{}", method.name), "request.json");
        let mut parsed = Request::parse(&format!("{request}\n")).unwrap();
        parsed.params["idempotency_key"] = json!("idem-extra");
        let (_, body) = split_reserved(&parsed.params);
        (method.params_canonical)(&body).unwrap();
    }
}

#[test]
fn no_catalog_method_renames_an_id() {
    assert!(
        Method::ALL
            .iter()
            .all(|method| method.name != "agent.rename"),
        "agent ids are immutable; agent.rename must not enter the catalog"
    );
}

#[test]
fn turn_input_defaults_steer_when_busy_to_false() {
    let value = json!({
        "request_id": "r",
        "message": user_message(),
        "attachments": []
    });
    let input = validate_params::<TurnInput>(&value).unwrap();
    assert!(!input.steer_when_busy);
    let explicit = json!({
        "request_id": "r",
        "message": user_message(),
        "attachments": [],
        "steer_when_busy": true
    });
    assert!(
        validate_params::<TurnInput>(&explicit)
            .unwrap()
            .steer_when_busy
    );
}

#[test]
fn turn_receipt_omits_empty_queue_fields_and_decodes_old_payloads() {
    let receipt = TurnReceipt {
        turn_id: TurnId::new(),
        disposition: Disposition::Started,
        provider: None,
        model: None,
        message_id: None,
        queue_depth: 0,
    };
    let wire = serde_json::to_value(&receipt).unwrap();
    assert!(wire.get("message_id").is_none());
    assert!(wire.get("queue_depth").is_none());

    let old: TurnReceipt =
        serde_json::from_value(json!({"turn_id": TurnId::new(), "disposition": "started"}))
            .unwrap();
    assert!(old.message_id.is_none());
    assert_eq!(old.queue_depth, 0);

    let queued = TurnReceipt {
        turn_id: TurnId::new(),
        disposition: Disposition::Queued,
        provider: None,
        model: None,
        message_id: Some(MessageId::new()),
        queue_depth: 3,
    };
    let wire = serde_json::to_value(&queued).unwrap();
    assert_eq!(wire["disposition"], "queued");
    assert_eq!(wire["queue_depth"], 3);
    assert!(wire.get("message_id").is_some());
}

#[test]
fn mcp_login_binds_its_params_and_view() {
    let m = Method::find("mcp.login").unwrap();
    assert_eq!(m.kind, MethodKind::Command);
    assert_eq!(m.params_type, "McpLoginParams");
    assert_eq!(m.result_type, "McpLoginView");
}

#[test]
fn mcp_login_rejects_a_callback_without_login_id() {
    let error = validate_params::<McpLoginParams>(
        &json!({"server": "s", "callback_url": "http://127.0.0.1:1455/callback?code=c&state=s"}),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Validation_);
}

#[test]
fn the_alias_request_golden_is_canonical() {
    let text = read_text(
        &format!("{METHODS_DIR}/session.model"),
        "request-alias.json",
    );
    let request = Request::parse(&format!("{text}\n")).unwrap();
    assert_eq!(serde_json::to_string(&request).unwrap(), text);
    let (_, body) = split_reserved(&request.params);
    assert_eq!(canonical_params::<SessionModelParams>(&body).unwrap(), body);
}

#[test]
fn credential_methods_are_in_the_catalog() {
    let put = Method::find("credential.put").unwrap();
    assert_eq!(put.kind, MethodKind::Command);
    assert_eq!(put.params_type, "CredentialPutParams");
    assert_eq!(put.result_type, "CredentialPutView");
    let delete = Method::find("credential.delete").unwrap();
    assert_eq!(delete.kind, MethodKind::Command);
    let status = Method::find("credential.status").unwrap();
    assert_eq!(status.kind, MethodKind::Query);
    assert_eq!(status.params_type, "NoParams");
    assert_eq!(status.result_type, "CredentialStatusView");
}

#[test]
fn credential_states_are_the_eight_frozen_words() {
    for (state, word) in [
        (CredentialStateView::Present, "present"),
        (CredentialStateView::Absent, "absent"),
        (CredentialStateView::Unsupported, "unsupported"),
        (CredentialStateView::Unavailable, "unavailable"),
        (CredentialStateView::Denied, "denied"),
        (CredentialStateView::Corrupt, "corrupt"),
        (CredentialStateView::Insecure, "insecure"),
        (CredentialStateView::Backend, "backend"),
    ] {
        assert_eq!(state.as_str(), word);
        assert_eq!(serde_json::to_value(state).unwrap(), word);
    }
}

#[test]
fn credential_put_rejects_an_empty_or_oversized_value_without_echoing_it() {
    // `CredentialPutParams` deliberately has no `Debug`, so `unwrap_err` cannot
    // be used here: its `T: Debug` bound would leak the value into the panic.
    let empty = validate_params::<CredentialPutParams>(&json!({
        "secret_ref": "keychain:main", "value": ""
    }))
    .err()
    .expect("empty credential value must be rejected");
    assert_eq!(empty.code, ErrorCode::InvalidParams);
    let oversized = "x".repeat(MAX_CREDENTIAL_BYTES + 1);
    let error = validate_params::<CredentialPutParams>(&json!({
        "secret_ref": "keychain:main", "value": oversized
    }))
    .err()
    .expect("oversized credential value must be rejected");
    assert_eq!(error.code, ErrorCode::InvalidParams);
    assert_eq!(error.details.unwrap()["path"], "params.value");
}

#[test]
fn workspace_add_rejects_the_removed_marker_key() {
    // `validate_params` rejects a key that is not in `FIELDS` before deserialising,
    // so the marker value never reaches serde and one value covers all three.
    let error = validate_params::<WorkspaceAddParams>(&json!({"path": "/tmp/x", "marker": false}))
        .expect_err("marker is not a field");
    assert_eq!(error.code, ErrorCode::InvalidParams);
    assert_eq!(error.details.unwrap()["path"], "params.marker");
    let parsed: WorkspaceAddParams =
        validate_params(&json!({"path": "/tmp/x"})).expect("omitting marker is the new shape");
    assert_eq!(parsed.path, "/tmp/x");
}

#[test]
fn session_create_accepts_a_security_profile() {
    let parsed = validate_params::<SessionCreateParams>(&json!({
        "agent_id": "agent-a",
        "client_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1X",
        "security_profile": "read-only"
    }))
    .unwrap();
    assert_eq!(parsed.security_profile.as_deref(), Some("read-only"));
}

#[test]
fn session_create_accepts_an_optional_client_env() {
    let full = validate_params::<SessionCreateParams>(&json!({
        "agent_id": "agent-a", "client_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1X",
        "client_env": { "path": "/opt/homebrew/bin:/usr/bin", "ssh_auth_sock": "/var/run/agent.sock" }
    })).unwrap();
    let env = full.client_env.expect("client_env parses");
    assert_eq!(env.path.as_deref(), Some("/opt/homebrew/bin:/usr/bin"));
    assert_eq!(env.ssh_auth_sock.as_deref(), Some("/var/run/agent.sock"));

    let partial = validate_params::<SessionCreateParams>(&json!({
        "agent_id": "agent-a", "client_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1X",
        "client_env": { "path": "/usr/bin" }
    }))
    .unwrap();
    assert_eq!(partial.client_env.unwrap().ssh_auth_sock, None);

    let absent = validate_params::<SessionCreateParams>(&json!({
        "agent_id": "agent-a", "client_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1X"
    }))
    .unwrap();
    assert!(absent.client_env.is_none());
}

#[test]
fn a_present_client_env_is_serialized_and_an_absent_one_is_skipped() {
    let mut params: SessionCreateParams = serde_json::from_value(json!({
        "agent_id": "agent-a", "client_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1X"
    }))
    .unwrap();
    assert!(
        serde_json::to_value(&params)
            .unwrap()
            .get("client_env")
            .is_none()
    );
    params.client_env = Some(ClientEnvParams {
        path: Some("/usr/bin".into()),
        ssh_auth_sock: None,
    });
    let value = serde_json::to_value(&params).unwrap();
    assert_eq!(value["client_env"]["path"], "/usr/bin");
    assert!(value["client_env"].get("ssh_auth_sock").is_none());
}

#[test]
fn security_status_accepts_an_optional_session_id() {
    let method = Method::find("security.status").unwrap();
    assert_eq!(method.params_type, "SecurityStatusParams");
    let parsed = validate_params::<SecurityStatusParams>(&json!({})).unwrap();
    assert_eq!(parsed.session_id, None);
}

#[test]
fn workspace_add_rejects_removed_trust_field() {
    let err = validate_params::<WorkspaceAddParams>(&json!({
        "path": "/w/proj",
        "trust": "trusted"
    }))
    .expect_err("trust removed from workspace.add");
    assert_eq!(err.code, ErrorCode::InvalidParams);
    assert_eq!(err.details.unwrap()["reason"], "unknown_field");
}

#[test]
fn agent_create_contract_is_validated_and_round_trips() {
    let method = Method::find("agent.create").expect("agent.create must be catalogued");
    assert_eq!(method.kind, MethodKind::Command);
    assert_eq!(method.params_type, "AgentCreateParams");
    assert_eq!(method.result_type, "AgentCreateView");

    let minimal: AgentCreateParams =
        validate_params(&json!({"agent_id": "agent-a"})).expect("minimal params are valid");
    assert_eq!(minimal.agent_id.as_str(), "agent-a");
    assert_eq!(minimal.name, None);
    assert_eq!(minimal.workspace, None);
    assert!(!minimal.personal);
    assert_eq!(minimal.provider, None);
    assert_eq!(minimal.model, None);
    assert_eq!(minimal.preset, None);
    let defaults: AgentCreateParams =
        validate_params(&json!({"agent_id": "rsia-pa", "personal": true}))
            .expect("personal defaults are valid");
    assert!(defaults.personal);
    assert_eq!(defaults.workspace, None);
    assert_eq!(defaults.provider, None);
    assert_eq!(defaults.model, None);
    assert_eq!(defaults.preset, None);
    validate_params::<AgentCreateParams>(&json!({
        "agent_id": "agent-a", "workspace": "./project"
    }))
    .expect("ordinary workspace binding is valid");
    assert!(validate_params::<AgentCreateParams>(&json!({"personal": true})).is_err());
    for payload in [
        json!({"agent_id": "Agent-a"}),
        json!({"agent_id": "Agent-a", "personal": true}),
        json!({"agent_id": "agent-a", "personal": "true"}),
        json!({"agent_id": "agent-a", "unknown": true}),
    ] {
        assert!(
            validate_params::<AgentCreateParams>(&payload).is_err(),
            "{payload}"
        );
    }
    assert_eq!(
        canonical_params::<AgentCreateParams>(&json!({"agent_id": "agent-a"})).unwrap(),
        json!({"agent_id": "agent-a", "personal": false})
    );

    let personal: AgentCreateParams = validate_params(&json!({
        "agent_id": "rsia-pa",
        "name": "Personal Assistant",
        "personal": true,
        "provider": "openai",
        "model": "gpt-5",
        "preset": "01JCE7Y8Z6QK4M2N8V3T5B9X1P"
    }))
    .expect("personal agent create params are valid");
    assert!(personal.personal);
    assert_eq!(personal.workspace, None);
    assert_eq!(personal.provider.as_deref(), Some("openai"));
    assert_eq!(personal.model.as_deref(), Some("gpt-5"));
    assert_eq!(
        personal.preset,
        Some(PresetId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1P").unwrap())
    );

    let invalid_cases = [
        (
            json!({"agent_id": "rsia-pa", "personal": true, "workspace": "/tmp/ws"}),
            "workspace",
        ),
        (
            json!({"agent_id": "agent-a", "provider": "openai"}),
            "model",
        ),
        (json!({"agent_id": "agent-a", "model": "gpt-5"}), "model"),
        (
            json!({"agent_id": "agent-a", "provider": "", "model": "gpt-5"}),
            "provider",
        ),
        (
            json!({"agent_id": "agent-a", "provider": "openai", "model": ""}),
            "model",
        ),
        (json!({"agent_id": "agent-a", "workspace": ""}), "workspace"),
        (json!({"agent_id": "agent-a", "name": ""}), "name"),
        (json!({"agent_id": "agent-a", "name": " lead"}), "name"),
        (json!({"agent_id": "agent-a", "name": "trail "}), "name"),
        (json!({"agent_id": "agent-a", "name": "a\nb"}), "name"),
        (json!({"agent_id": "agent-a", "name": "a\0b"}), "name"),
    ];
    for (payload, expected_field) in invalid_cases {
        let error = validate_params::<AgentCreateParams>(&payload)
            .expect_err("invalid agent.create params must be rejected");
        assert_eq!(error.code, ErrorCode::InvalidParams, "{payload}");
        let details = error.details.expect("invalid_params carries details");
        assert_eq!(details["field"], expected_field, "{payload}");
        assert_eq!(
            details["path"],
            format!("params.{expected_field}"),
            "{payload}"
        );
    }

    let view = AgentCreateView {
        agent_id: AgentId::parse("rsia-pa").unwrap(),
        workspace_id: Some(WorkspaceId::parse("rsia-pa").unwrap()),
        bot_id: Some("rsia-pa".into()),
        enabled: false,
        generation: "1".into(),
        config_path: "/tmp/config.toml".into(),
        master_disabled: false,
        soul_written: Some(false),
    };
    let view_json = serde_json::to_value(&view).unwrap();
    assert_eq!(view_json["generation"], "1");
    assert_eq!(view_json["soul_written"], false);
    assert!(view_json.get("workspace_path").is_none());
    assert_eq!(
        serde_json::from_value::<AgentCreateView>(view_json).unwrap(),
        view
    );

    let minimal_view = AgentCreateView {
        agent_id: AgentId::parse("article").unwrap(),
        workspace_id: None,
        bot_id: None,
        enabled: false,
        generation: "2".into(),
        config_path: "/tmp/config.toml".into(),
        master_disabled: false,
        soul_written: None,
    };
    let minimal_json = serde_json::to_value(&minimal_view).unwrap();
    let obj = minimal_json.as_object().unwrap();
    assert!(!obj.contains_key("workspace_id"));
    assert!(!obj.contains_key("bot_id"));
    assert!(!obj.contains_key("soul_written"));
    assert!(!obj.contains_key("workspace_path"));
    assert_eq!(
        serde_json::from_value::<AgentCreateView>(minimal_json).unwrap(),
        minimal_view
    );
}
