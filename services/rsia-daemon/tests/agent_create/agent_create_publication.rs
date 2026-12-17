#[test]
fn wrong_shaped_agents_parent_is_redacted_without_writes() {
    let e = Env::new(Some(&format!("agents = \"SECRET\"\n{CONFIG}")));
    let before = entries(&e);
    let err = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(e.create(json!({"agent_id":"a"})))
        .unwrap_err();
    assert_eq!(err.code, wire(ErrorCode::ConfigInvalid));
    assert_eq!(err.data.unwrap()["message"], INVALID_TOML);
    assert!(!err.message.contains("SECRET"));
    assert_eq!(before, entries(&e));
}

#[test]
fn omitted_preset_ignores_nonstandard_default_agent_preference() {
    let standard = rsia_protocol::PresetId::standard();
    let config = CONFIG.to_owned()
        + &format!(
            "\n[agent]\ndefault_agent = \"base\"\n[agents.base]\ndefault_preset_id = '{}'\n",
            rsia_protocol::PresetId::minimal()
        );
    let e = Env::new(Some(&config));
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        e.create(json!({"agent_id":"scout","provider":"test","model":"test-model"}))
            .await
            .unwrap();
        assert_eq!(
            e.shared.config.snapshot().0.deployment.agents
                [&rsia_protocol::AgentId::parse("scout").unwrap()]
                .default_preset_id,
            Some(standard)
        );
    });
}
#[test]
fn existing_agent_id_precedes_name_and_conflict_has_no_writes() {
    let e = Env::new(Some(CONFIG));
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        e.create(json!({"agent_id":"scout","name":"Taken"}))
            .await
            .unwrap();
        for (p, reason) in [
            (json!({"agent_id":"scout","name":"Taken"}), "agent_exists"),
            (
                json!({"agent_id":"other","name":"Taken"}),
                "agent_name_taken",
            ),
        ] {
            let before = entries(&e);
            let err = e.create(p).await.unwrap_err();

            assert_eq!(err.code, wire(ErrorCode::Conflict_));
            assert_eq!(err.code, wire(ErrorCode::Conflict_));
            assert_eq!(err.data.unwrap()["details"]["reason"], reason);
            assert_eq!(before, entries(&e));
        }
    });
}
#[test]
fn model_aliases_publish_the_concrete_provider_and_model() {
    let config = format!(
        "{CONFIG}\n[model_aliases.alias]\nprovider_id = \"test\"\nmodel = \"test-model\"\n"
    );
    let e = Env::new(Some(&config));
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        e.create(json!({"agent_id":"scout","provider":"test","model":"alias"}))
            .await
            .unwrap();
        let content = String::from_utf8(e.bytes().unwrap()).unwrap();
        assert!(
            content.contains("model = { provider_id = \"test\", model = \"test-model\" }"),
            "{content}"
        );
    });
}
#[test]
fn preset_database_failure_is_internal_without_writes() {
    let e = Env::new(Some(CONFIG));
    e.shared.index.with_connection(|conn| {
        conn.execute(
            "ALTER TABLE agent_presets RENAME TO unavailable_presets",
            [],
        )
        .unwrap()
    });
    let before = entries(&e);
    let err = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(e.create(json!({"agent_id":"scout","provider":"test","model":"test-model"})))
        .unwrap_err();
    assert_eq!(err.code, wire(ErrorCode::InternalError));
    assert_eq!(before, entries(&e));
}

#[test]
fn inactive_preset_is_rejected_without_config_write() {
    let e = Env::new(Some(CONFIG));
    let id = rsia_protocol::PresetId::new();
    e.shared.index.with_connection(|conn| conn.execute("INSERT INTO agent_presets (id,name,trust,status,current_generation,created_at,updated_at) VALUES (?1,'inactive','agent-authored','inactive',1,0,0)", [id.to_string()]).unwrap());
    let before = e.bytes();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let error = e
            .create(json!({"agent_id":"scout","preset":id}))
            .await
            .unwrap_err();
        assert_eq!(error.code, wire(rsia_protocol::ErrorCode::Validation_));
        assert_eq!(before, e.bytes());
    });
}

#[test]
fn config_apply_rejects_an_unregistered_ephemeral_target() {
    let e = Env::new(Some(CONFIG));
    let candidate = format!(
        "{CONFIG}\n[agents.a]\nworkspace_mode = 'follow'\n\n[channels.feishu.bad]\nenabled = false\nagent_id = 'a'\nworkspace_id = 'e_0123456789abcdef'\napp_id = 'placeholder'\napp_secret_ref = 'keychain:channel-feishu-bad'\n"
    );
    let before = e.bytes();
    let error = e
        .shared
        .config
        .apply(rsia_daemon::ConfigApplyRequest {
            generation: None,
            dry_run: false,
            content: Some(candidate),
            expected_version: None,
        })
        .unwrap_err();
    assert_eq!(
        error.to_error_object().code,
        wire(rsia_protocol::ErrorCode::ConfigInvalid)
    );
    assert_eq!(before, e.bytes());
}

#[test]
fn create_agent_rejects_an_unrelated_unresolved_bot() {
    let candidate = format!(
        "{CONFIG}\n[agents.a]\nworkspace_mode = 'follow'\n\n[channels.feishu.bad]\nenabled = false\nagent_id = 'a'\nworkspace_id = 'e_0123456789abcdef'\napp_id = 'placeholder'\napp_secret_ref = 'keychain:channel-feishu-bad'\n"
    );
    let e = Env::new(Some(&candidate));
    let before = e.bytes();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let error = e.create(json!({"agent_id":"b"})).await.unwrap_err();
        assert_eq!(error.code, wire(rsia_protocol::ErrorCode::ConfigInvalid));
        assert_eq!(before, e.bytes());
    });
}
