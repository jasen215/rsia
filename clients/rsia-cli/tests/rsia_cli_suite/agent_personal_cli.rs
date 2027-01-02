//! Real-binary personal create contract; the fake daemon does not write assets.
#![cfg(unix)]
use crate::support;
use rsia_protocol::ErrorCode;
use serde_json::{Value, json};
use support::{agent_create::*, fake_daemon::Reply};

#[tokio::test]
async fn personal_create_uses_one_typed_request_and_preserves_envelope() {
    let fx = start();
    let out = run_against(&fx, &["agent", "create", "article", "--personal", "--json"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        fx.request(),
        json!({"agent_id":"article","personal":true,"preset":"01JCE7Y8Z6QK4M2N8V3T5B9X20"})
    );
    assert_eq!(
        std::fs::read_to_string(fx.config_path()).unwrap(),
        "daemon-owned fixture\n"
    );
    assert!(!fx.root().join("workspaces").exists());
    let data = &serde_json::from_slice::<Value>(&out.stdout).unwrap()["data"];
    assert_eq!(
        data,
        &json!({"agent_id":"article","workspace_id":"article","bot_id":"article","enabled":false,"generation":"7","config_path":std::path::absolute(fx.config_path()).unwrap(),"personal":true})
    );
    assert!(data.get("soul_written").is_none());
}

#[tokio::test]
async fn personal_text_preserves_binding_note_and_next_steps() {
    let fx = start();
    let out = run_against(&fx, &["agent", "create", "article", "--personal"]).await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        stdout(&out),
        format!(
            "agent article\nworkspace article\npersonal yes (workspace_mode fixed)\nbot article disabled\nconfig {}\nnote channels.feishu.enabled is false; enable it too\nnext:\n  1. set [channels.feishu.article].app_id\n  2. set [channels.feishu.article].app_secret_ref (default store:channels/feishu/article)\n  3. set [channels.feishu.article].enabled = true\n  4. run: rsia config apply\n",
            std::path::absolute(fx.config_path()).unwrap().display()
        )
    );
    assert_eq!(fx.request()["personal"], true);
}

#[tokio::test]
async fn existing_soul_is_reported_only_from_typed_false() {
    let fx = start_with(|params, root| {
        Reply::Value(
            json!({"agent_id":params["agent_id"],"workspace_id":"article","bot_id":"article","enabled":false,"generation":"0007","config_path":root.join("config.toml").display().to_string(),"master_disabled":false,"soul_written":false}),
        )
    });
    let out = run_against(&fx, &["agent", "create", "article", "--personal"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("note SOUL.md already exists; not overwritten"));
    assert!(!stdout(&out).contains("channels.feishu.enabled is false"));
    assert!(!stdout(&out).contains("generation"));
    assert_eq!(fx.request()["personal"], true);
    let out = run_against(
        &fx,
        &["agent", "create", "article", "--personal", "--quiet"],
    )
    .await;
    assert!(out.stdout.is_empty());
}

#[tokio::test]
async fn personal_and_workspace_are_rejected_before_connection() {
    for args in [
        vec![
            "agent",
            "create",
            "article",
            "--personal",
            "--bind-workspace",
            "x",
            "--root",
            "/x",
            "--socket",
            "/x",
        ],
        vec![
            "agent",
            "create",
            "article",
            "--bind-workspace",
            "x",
            "--personal",
            "--root",
            "/x",
            "--socket",
            "/x",
        ],
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_rsia"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("unknown argument: --bind-workspace")
        );
        assert!(out.stdout.is_empty());
    }
}

#[tokio::test]
async fn personal_server_errors_are_not_rewritten_and_storage_maps_one() {
    for (code, exit) in [
        (ErrorCode::Forbidden, 4),
        (ErrorCode::ConfigInvalid, 5),
        (ErrorCode::ConfigApplyFailed, 5),
        (ErrorCode::Conflict_, 6),
        (ErrorCode::StorageFull, 1),
        (ErrorCode::InternalError, 1),
        (ErrorCode::Validation_, 2),
    ] {
        let message = format!("daemon message {code:?}; keep this recovery");
        let fx = failing(code, &message);
        let out = run_against(&fx, &["agent", "create", "article", "--personal", "--json"]).await;
        assert_eq!(out.status.code(), Some(exit));
        let envelope: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(
            envelope["error"]["message"]
                .as_str()
                .unwrap()
                .contains(&message)
        );
        if matches!(
            code,
            ErrorCode::ConfigInvalid | ErrorCode::ConfigApplyFailed
        ) {
            assert!(
                envelope["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("rsia config status")
            );
        }
        assert_eq!(fx.request()["personal"], true);
        assert_eq!(
            std::fs::read_to_string(fx.config_path()).unwrap(),
            "daemon-owned fixture\n"
        );
        assert!(!fx.root().join("workspaces").exists());
    }
}

#[tokio::test]
async fn daemon_unavailable_personal_create_exits_three() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("sentinel"), b"unchanged").unwrap();
    let before: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args([
            "agent",
            "create",
            "article",
            "--personal",
            "--root",
            dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    let after: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before, after);
    assert_eq!(
        std::fs::read(dir.path().join("sentinel")).unwrap(),
        b"unchanged"
    );
    for name in [
        "agents",
        "USER.md",
        "workspaces",
        "drafts",
        "workspaces/workspace_list.json",
    ] {
        assert!(!dir.path().join(name).exists(), "{name}");
    }
}
