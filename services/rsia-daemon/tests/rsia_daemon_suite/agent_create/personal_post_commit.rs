#[cfg(unix)]
#[test]
fn post_commit_failure_keeps_config_and_existing_soul() {
    struct Writer {
        paths: rsia_storage::DataPaths,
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
            self.release
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let root = self.paths.root.join("workspaces/rsia-pa");
            std::fs::create_dir_all(&root).unwrap();
            let registry = RegistryService::open(self.paths.clone()).unwrap();
            let identity = registry.resolve_workspace_identity(&root).unwrap();
            assert_eq!(identity.id.as_str(), "rsia-pa");
            assert_eq!(identity.generation, 1);
            let generation = root.join("generations/1.json");
            let mut definition: Value =
                serde_json::from_slice(&std::fs::read(&generation).unwrap()).unwrap();
            assert_eq!(
                definition["roots"][0]["path"],
                identity.primary_root.to_str().unwrap()
            );
            definition["schema"] = "unsupported-fixture-schema".into();
            rsia_storage::paths::PlatformFs::write_atomic(
                &generation,
                &serde_json::to_vec(&definition).unwrap(),
            )
            .unwrap();
            rsia_storage::paths::PlatformFs::write_atomic(path, bytes)
        }
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let existing_soul = b"# Soul\r\n\r\nKeep this pre-existing CRLF draft.\r\n";
    let e = Env::with_writer_setup(
        Some(CONFIG),
        |paths| {
            Arc::new(Writer {
                paths: paths.clone(),
                entered: Some(tx).into(),
                release: Some(release_rx).into(),
            })
        },
        |paths| {
            let root = paths.root.join("workspaces/rsia-pa");
            std::fs::create_dir_all(&root).unwrap();
            assert!(std::fs::symlink_metadata(&root).unwrap().is_dir());
            std::fs::write(root.join("SOUL.md"), existing_soul).unwrap();
            let metadata = std::fs::symlink_metadata(root.join("SOUL.md")).unwrap();
            assert!(metadata.is_file() && !metadata.file_type().is_symlink());
        },
    );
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
                    .dispatch(
                        "agent.create",
                        json!({"agent_id":"rsia-pa","personal":true}),
                        &context,
                    )
                    .await
            })
        }
    });
    rx.recv().unwrap();
    release_tx.send(()).unwrap();
    let error = create.join().unwrap().unwrap_err();
    assert!(matches!(
        error.data.as_ref().unwrap()["class"].as_str(),
        Some("storage" | "internal")
    ));
    assert!(error.message.contains("config remains published"));
    assert!(
        error
            .message
            .contains("personal workspace preparation failed")
    );
    let committed = String::from_utf8(e.bytes().unwrap()).unwrap();
    assert!(committed.contains("[agents.rsia-pa]"));
    assert_eq!(e.shared.config.snapshot().1, 2);
    assert_eq!(
        std::fs::read(personal_root(&e).join("SOUL.md")).unwrap(),
        existing_soul
    );
    assert!(!e.shared.paths.root.join("USER.md").exists());
    assert_eq!(
        e.registry
            .get_workspace_trust(&rsia_protocol::WorkspaceId::parse_user("rsia-pa").unwrap())
            .unwrap(),
        None
    );
    let definition: Value = serde_json::from_slice(
        &std::fs::read(personal_root(&e).join("generations/1.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(definition["schema"], "unsupported-fixture-schema");
    assert_eq!(definition["workspace_id"], "rsia-pa");
    assert_eq!(definition["generation"], 1);
}
