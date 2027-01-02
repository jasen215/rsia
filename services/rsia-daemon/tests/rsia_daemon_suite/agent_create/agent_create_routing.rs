#[test]
fn unbound_create_appends_only_agent_table() {
    let e = Env::new(Some(CONFIG));
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let v = e
            .create(json!({"agent_id":"scout","provider":"test","model":"test-model"}))
            .await
            .unwrap();
        assert_eq!(v["agent_id"], "scout");
        let bytes = e.bytes().unwrap();
        assert!(bytes.starts_with(CONFIG.as_bytes()));
        assert!(!String::from_utf8(bytes).unwrap().contains("channels"));
        assert!(
            String::from_utf8(e.bytes().unwrap())
                .unwrap()
                .contains(&format!(
                    "default_preset_id = \"{}\"",
                    rsia_protocol::PresetId::standard()
                ))
        );
    });
}
#[test]
fn direct_workspace_binding_ignores_corrupt_display_list() {
    let e = Env::new(Some(CONFIG));
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let list = e.shared.paths.root.join("workspaces/workspace_list.json");
        std::fs::create_dir_all(list.parent().unwrap()).unwrap();
        std::fs::write(&list, "corrupt").unwrap();
        let d = e.dir();
        let v = e
            .create(json!({"agent_id":"scout","workspace":d}))
            .await
            .unwrap();
        let id = v["workspace_id"].as_str().unwrap();
        let doc = e.shared.config.snapshot().0.deployment.clone();
        let agent = &doc.agents[&rsia_protocol::AgentId::parse("scout").unwrap()];
        assert_eq!(
            agent.workspace_mode,
            rsia_core::domain::WorkspaceMode::Follow
        );
        assert_eq!(Path::new(agent.default_workspace.as_deref().unwrap()), d);
        assert_eq!(agent.default_workspace_id, None);
        let bot_id = v["bot_id"].as_str().unwrap();
        let bot = &doc.channels.unwrap().feishu.unwrap().bots[bot_id];
        assert_eq!(bot.enabled, Some(false));
        assert_eq!(bot.agent_id.as_str(), "scout");
        assert_eq!(bot.workspace_id.as_str(), id);
        assert_eq!(bot.app_id, format!("replace-me-{bot_id}"));
        let before = entries(&e);
        let config_before = e.bytes();
        assert_eq!(
            e.create(json!({"agent_id":"b","workspace":"work"}))
                .await
                .unwrap_err()
                .code,
            wire(ErrorCode::Validation_)
        );
        assert_eq!(before, entries(&e));
        assert_eq!(config_before, e.bytes());
        assert_eq!(std::fs::read_to_string(list).unwrap(), "corrupt");
    });
}
#[test]
fn the_bot_skeleton_defaults_to_the_store() {
    let e = Env::new(Some(CONFIG));
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let d = e.dir();
        let v = e
            .create(json!({"agent_id":"scout","workspace":d}))
            .await
            .unwrap();
        let bot_id = v["bot_id"].as_str().unwrap();
        let doc = e.shared.config.snapshot().0.deployment.clone();
        let bot = &doc.channels.unwrap().feishu.unwrap().bots[bot_id];
        assert_eq!(
            bot.app_secret_ref,
            format!("store:channels/feishu/{bot_id}")
        );
    });
}
#[test]
fn bound_create_uses_listed_id_or_unique_name() {
    let e = Env::new(Some(CONFIG));
    let d = e.dir();
    let _first = e
        .registry()
        .register_workspace(rsia_storage::registry::RegisterWorkspace {
            path: d,
            name: Some("Work".into()),
        })
        .unwrap();
    let second = e.workspace.path().join("second");
    std::fs::create_dir(&second).unwrap();
    e.registry()
        .register_workspace(rsia_storage::registry::RegisterWorkspace {
            path: second,
            name: Some("other".into()),
        })
        .unwrap();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        for (id, w) in [("a", "work"), ("b", "Work")] {
            let v = e
                .create(json!({"agent_id":id,"workspace":w}))
                .await
                .unwrap();
            assert!(v["bot_id"].is_string());
        }
    });
}
