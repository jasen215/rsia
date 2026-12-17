fn personal_root(e: &Env) -> std::path::PathBuf {
    e.shared.paths.root.join("workspaces").join("rsia-pa")
}

#[cfg(unix)]
fn private_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

#[cfg(unix)]
#[test]
fn personal_create_materializes_assets_without_display_list() {
    use rsia_protocol::{AgentId, ClientId, WorkspaceId, WorkspaceTrust};
    let e = Env::new(Some(&format!("channels.feishu.enabled = true\n{CONFIG}")));
    let root = personal_root(&e);
    let before = entries(&e);
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let v = e.create(json!({"agent_id":"rsia-pa","name":"Personal","personal":true})).await.unwrap();
        assert_eq!(v["workspace_id"], "rsia-pa");
        assert_eq!(v["enabled"], false);
        assert_eq!(v["soul_written"], true);
        assert!(v["generation"].is_string());
        let deployment = e.shared.config.snapshot().0.deployment.clone();
        let agent = &deployment.agents[&AgentId::parse("rsia-pa").unwrap()];
        assert_eq!(agent.workspace_mode, rsia_core::domain::WorkspaceMode::Fixed);
        assert_eq!(agent.default_workspace.as_deref(), Some(root.as_path()));
        assert_eq!(agent.default_workspace_id, None);
        let bot_id = v["bot_id"].as_str().unwrap();
        let channels = deployment.channels.unwrap().feishu.unwrap();
        assert!(channels.enabled);
        let bot = &channels.bots[bot_id];
        assert_eq!(bot.enabled, Some(false));
        assert_eq!(bot.agent_id.as_str(), "rsia-pa");
        assert_eq!(bot.workspace_id.as_str(), "rsia-pa");
        assert_eq!(bot.app_id, format!("replace-me-{bot_id}"));
        assert_eq!(bot.app_secret_ref, format!("keychain:channel-feishu-{bot_id}"));
        assert_eq!(private_mode(root.parent().unwrap()), 0o700);
        assert_eq!(private_mode(&root), 0o700);
        assert_eq!(std::fs::read_to_string(root.join("SOUL.md")).unwrap(),
            "# Soul\n\nYou are Personal (agent id: `rsia-pa`). Describe in your own words who this agent is, how it speaks, and what it will not do. Replace this paragraph with that description.\n");
        assert_eq!(std::fs::read_to_string(e.shared.paths.root.join("USER.md")).unwrap(), "# User\n");
        for path in [root.join("SOUL.md"), e.shared.paths.root.join("USER.md")] {
            assert_eq!(private_mode(&path), 0o600);
        }
        assert!(!e.shared.paths.workspace_list().exists());
        assert!(e.registry.list_workspaces(None, 100).unwrap().page.items.is_empty());
        let generation: Value = serde_json::from_slice(&std::fs::read(root.join("generations/1.json")).unwrap()).unwrap();
        assert_eq!(generation["workspace_id"], "rsia-pa");
        assert_eq!(generation["generation"], 1);
        let id = WorkspaceId::parse_user("rsia-pa").unwrap();
        assert_eq!(e.registry.get_workspace_trust(&id).unwrap(), Some(WorkspaceTrust::Trusted));
        assert_eq!(e.registry.resolve_workspace_identity(&root).unwrap().id, id);
        let context = rsia_daemon::ConnectionContext::new(1, rsia_daemon::NotificationQueue::channel().0).with_local_operator();
        let router = Router::from_catalog(e.shared.clone());
        for p in [json!({"workspace_id":"rsia-pa"}), json!({"path":root})] {
            let trust = router.dispatch("workspace.trust_get", p, &context).await.unwrap();
            assert_eq!(trust["trust"], "trusted");
            assert_eq!(trust["workspace_id"], "rsia-pa");
        }
        let session = router.dispatch("session.create", json!({"agent_id":"rsia-pa", "workspace_id":null, "cwd":std::fs::canonicalize(&root).unwrap(), "client_id":ClientId::new()}), &context).await.unwrap();
        assert_eq!(session["workspace_id"], "rsia-pa");
        assert_eq!(session["workspace_generation"], 1);
        assert!(!e.registry.get_workspace(WorkspaceId::parse_user("rsia-pa").unwrap()).unwrap().missing);
        assert!(!before.contains(&"workspaces".to_owned()));
    });
}

#[cfg(unix)]
#[test]
fn personal_ignores_external_same_name_and_corrupt_display_list() {
    for corrupt in [false, true] {
        let e = Env::new(Some(CONFIG));
        let external = e.dir();
        let list = e.shared.paths.workspace_list();
        if corrupt {
            std::fs::create_dir_all(list.parent().unwrap()).unwrap();
            std::fs::write(&list, "corrupt").unwrap();
        } else {
            let _w = e
                .registry
                .register_workspace(rsia_storage::registry::RegisterWorkspace {
                    path: external,
                    name: Some("rsia-pa".into()),
                })
                .unwrap();
            let mut file: rsia_protocol::WorkspaceListFile =
                serde_json::from_slice(&std::fs::read(&list).unwrap()).unwrap();
            file.workspaces[0].workspace_id =
                rsia_protocol::WorkspaceId::parse_user("rsia-pa").unwrap();
            file.revision += 1;
            std::fs::write(&list, serde_json::to_vec(&file).unwrap()).unwrap();
            assert_eq!(file.workspaces[0].workspace_id.as_str(), "rsia-pa");
        }
        let bytes = std::fs::read(&list).unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let v = e
                .create(json!({"agent_id":"rsia-pa","personal":true}))
                .await
                .unwrap();
            assert_eq!(v["workspace_id"], "rsia-pa");
        });
        assert_eq!(std::fs::read(&list).unwrap(), bytes);
        assert_eq!(
            std::fs::read_to_string(personal_root(&e).join("SOUL.md")).unwrap(),
            "# Soul\n\nYou are `rsia-pa`. Describe in your own words who this agent is, how it speaks, and what it will not do. Replace this paragraph with that description.\n"
        );
    }
}

#[cfg(unix)]
#[test]
fn existing_crlf_soul_is_kept_and_identity_draft_is_unchanged() {
    let e = Env::new(Some(CONFIG));
    let root = personal_root(&e);
    let user = e.shared.paths.root.join("USER.md");
    std::fs::write(&user, b"shared user bytes\r\n").unwrap();
    std::fs::create_dir_all(&root).unwrap();
    let soul = b"# Soul\r\n\r\nMy exact CRLF bytes.\r\n";
    std::fs::write(root.join("SOUL.md"), soul).unwrap();
    let view = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(e.create(json!({"agent_id":"rsia-pa","personal":true})))
        .unwrap();
    assert_eq!(view["soul_written"], false);
    assert_eq!(std::fs::read(root.join("SOUL.md")).unwrap(), soul);
    assert_eq!(std::fs::read(&user).unwrap(), b"shared user bytes\r\n");
    let generation = std::fs::read(root.join("generations/1.json")).unwrap();
    assert_eq!(
        std::fs::read(root.join("generations/1.json")).unwrap(),
        generation
    );
}

#[cfg(unix)]
#[test]
fn publication_failure_has_no_personal_assets_and_corrected_retry_succeeds() {
    struct Writer(std::sync::atomic::AtomicUsize);
    impl PublicationWriter for Writer {
        fn write(&self, path: &Path, bytes: &[u8]) -> Result<(), rsia_storage::LayoutError> {
            if self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                return Err(rsia_storage::LayoutError::Io {
                    path: path.into(),
                    detail: "injected publication failure".into(),
                });
            }
            rsia_storage::paths::PlatformFs.write(path, bytes)
        }
    }
    let e = Env::with_writer(
        Some(CONFIG),
        Arc::new(Writer(std::sync::atomic::AtomicUsize::new(0))),
    );
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        assert_eq!(
            e.create(
                json!({"agent_id":"rsia-pa","personal":true,"provider":"missing","model":"model"})
            )
            .await
            .unwrap_err()
            .code,
            wire(ErrorCode::Validation_)
        );
        assert!(!e.shared.paths.root.join("workspaces").exists());
        Env::write(
            &e.shared.paths.root,
            "[model]\ninvalid = true\n[[providers]]\n",
        );
        assert_eq!(
            e.create(json!({"agent_id":"rsia-pa","personal":true}))
                .await
                .unwrap_err()
                .code,
            wire(ErrorCode::ConfigInvalid)
        );
        assert!(!e.shared.paths.root.join("workspaces").exists());
        Env::write(&e.shared.paths.root, CONFIG);
        let original = e.bytes();
        let err = e
            .create(json!({"agent_id":"rsia-pa","personal":true}))
            .await
            .unwrap_err();
        assert_eq!(err.code, wire(ErrorCode::ConfigApplyFailed));
        assert!(err.message.contains("config unchanged"));
        assert_eq!(e.bytes(), original);
        assert!(!e.shared.paths.root.join("workspaces").exists());
        let root = personal_root(&e);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("SOUL.md"), "retry soul\r\n").unwrap();
        let view = e
            .create(json!({"agent_id":"rsia-pa","personal":true}))
            .await
            .unwrap();
        assert_eq!(view["soul_written"], false);
        assert_eq!(
            std::fs::read(root.join("SOUL.md")).unwrap(),
            b"retry soul\r\n"
        );
    });
}
