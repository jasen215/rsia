#[test]
fn workspace_handle_resolution_preserves_precedence_and_name_key() {
    let workspace = temp_root();
    let e = Env::with_writer_setup(
        Some(CONFIG),
        |_| Arc::new(rsia_storage::paths::PlatformFs),
        |paths| {
            let registry = RegistryService::open(paths.clone()).unwrap();
            for (name, suffix) in [
                ("CAFé", "first"),
                ("other", "second"),
                ("third", "third"),
                ("fourth", "fourth"),
            ] {
                let path = workspace.path().join(suffix);
                std::fs::create_dir_all(&path).unwrap();
                registry
                    .register_workspace(rsia_storage::registry::RegisterWorkspace {
                        path,
                        name: Some(name.into()),
                    })
                    .unwrap();
            }
            let index = SqliteIndex::open(&paths.db).unwrap();
            index.with_connection(|conn| {
                conn.execute("DROP INDEX idx_workspaces_name_key", [])
                    .unwrap()
            });
            let path = paths.workspace_list();
            let mut list: rsia_protocol::WorkspaceListFile =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            list.workspaces[2].name = "other".into();
            list.workspaces[3].name = "other".into();
            list.revision += 1;
            std::fs::write(path, serde_json::to_vec(&list).unwrap()).unwrap();
        },
    );
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let first = e
            .registry()
            .list_workspaces(None, 100)
            .unwrap()
            .page
            .items
            .into_iter()
            .find(|w| w.name == "CAFé")
            .unwrap()
            .id;
        let v = e
            .create(json!({"agent_id":"a","workspace":format!("Cafe{}", '\u{301}')}))
            .await
            .unwrap();
        assert_eq!(v["workspace_id"], first.as_str());
        e.registry()
            .rename_workspace(
                e.registry()
                    .list_workspaces(None, 100)
                    .unwrap()
                    .page
                    .items
                    .into_iter()
                    .find(|w| w.name == "other")
                    .unwrap()
                    .id,
                first.to_string(),
            )
            .unwrap();
        let v = e
            .create(json!({"agent_id":"b","workspace":first}))
            .await
            .unwrap();
        assert_eq!(v["workspace_id"], first.as_str());
        let before = entries(&e);
        let err = e
            .create(json!({"agent_id":"c","workspace":"other"}))
            .await
            .unwrap_err();
        assert_eq!(err.code, wire(ErrorCode::Conflict_));
        assert_eq!(err.data.unwrap()["details"]["reason"], "ambiguous_handle");
        assert_eq!(before, entries(&e));
        assert_eq!(
            e.create(json!({"agent_id":"unknown","workspace":"missing"}))
                .await
                .unwrap_err()
                .code,
            wire(ErrorCode::Validation_)
        );
    });
}
#[test]
fn malformed_config_is_redacted_without_writes() {
    let e = Env::new(Some(
        "[[providers]]\nbase_url = \"https://user:SECRET@example\n",
    ));
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let before = e.bytes();
        let roots = entries(&e);
        let err = e.create(json!({"agent_id":"a"})).await.unwrap_err();
        assert_eq!(
            err.code,
            rsia_protocol::ErrorObject::from_code(rsia_protocol::ErrorCode::ConfigInvalid, "").code
        );
        assert!(!err.message.contains("SECRET"));
        assert_eq!(err.data.unwrap()["message"], INVALID_TOML);
        assert_eq!(before, e.bytes());
        assert_eq!(roots, entries(&e));
    });
}
#[test]
fn concurrent_manual_config_edit_is_preserved() {
    struct Writer {
        entered: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }
    impl PublicationWriter for Writer {
        fn write(&self, path: &Path, bytes: &[u8]) -> Result<(), rsia_storage::LayoutError> {
            self.entered
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .send(())
                .unwrap();
            self.release.lock().unwrap().take().unwrap().recv().unwrap();
            rsia_storage::paths::PlatformFs.write(path, bytes)
        }
    }
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let e = Env::with_writer_setup(
        Some(CONFIG),
        |_| {
            Arc::new(Writer {
                entered: std::sync::Mutex::new(Some(entered_tx)),
                release: std::sync::Mutex::new(Some(release_rx)),
            })
        },
        |_| {},
    );
    let generation = e.shared.config.snapshot().1;
    let create = std::thread::spawn({
        let shared = e.shared.clone();
        move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let context = rsia_daemon::ConnectionContext::new(
                    1,
                    rsia_daemon::NotificationQueue::channel().0,
                )
                .with_local_operator();
                Router::from_catalog(shared)
                    .dispatch("agent.create", json!({"agent_id":"a"}), &context)
                    .await
            })
        }
    });
    entered_rx.recv().unwrap();
    let competing = std::thread::spawn({
        let shared = e.shared.clone();
        let content = format!("{CONFIG}\n[agents.other]\nworkspace_mode = 'follow'\n");
        move || {
            shared.config.apply(rsia_daemon::ConfigApplyRequest {
                generation: Some(generation),
                dry_run: false,
                content: Some(content),
                expected_version: None,
            })
        }
    });
    release_tx.send(()).unwrap();
    assert_eq!(
        competing
            .join()
            .unwrap()
            .unwrap_err()
            .to_error_object()
            .code,
        wire(ErrorCode::VersionConflict)
    );
    let created = create.join().unwrap().unwrap();
    let bytes = String::from_utf8(e.bytes().unwrap()).unwrap();
    assert!(bytes.starts_with(CONFIG));
    assert!(bytes.contains("[agents.a]"));
    assert!(!bytes.contains("[agents.other]"));
    assert_eq!(
        e.shared.config.snapshot().1.to_string(),
        created["generation"]
    );
}
#[test]
fn non_local_agent_create_is_forbidden() {
    let e = Env::new(Some(CONFIG));
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let before = entries(&e);
        let config_before = e.bytes();
        assert_eq!(
            e.create_meta(json!({"agent_id":"a"}), false)
                .await
                .unwrap_err()
                .code,
            wire(rsia_protocol::ErrorCode::Forbidden)
        );
        assert_eq!(before, entries(&e));
        assert_eq!(config_before, e.bytes());
    });
}
