use std::sync::Mutex;

static CWD_LOCK: Mutex<()> = Mutex::new(());

struct CwdGuard(std::path::PathBuf);

impl CwdGuard {
    fn enter(dir: &Path) -> Self {
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(dir).unwrap();
        Self(prev)
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

fn direct_generation_path(e: &Env, id: &str) -> std::path::PathBuf {
    e.shared
        .paths
        .root
        .join("workspaces")
        .join(id)
        .join("generations/1.json")
}

#[test]
fn direct_create_absolute_edit_bot_apply_and_second_create() {
    for (list_mode, git_mode) in [("absent", false), ("corrupt", false), ("absent", true)] {
        let e = Env::new(Some(CONFIG));
        let list = e.shared.paths.workspace_list();
        if list_mode == "corrupt" {
            std::fs::create_dir_all(list.parent().unwrap()).unwrap();
            std::fs::write(&list, "corrupt").unwrap();
        }
        let list_before = std::fs::read(&list).ok();
        let d = e.dir();
        if git_mode {
            std::fs::write(e.workspace.path().join(".git"), "gitdir: fixture\n").unwrap();
        }
        let keep = d.join("keep.txt");
        std::fs::write(&keep, b"external bytes\n").unwrap();
        let expected_id = rsia_protocol::WorkspaceId::ephemeral(&d.to_string_lossy());
        let gen_path = direct_generation_path(&e, expected_id.as_str());

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let v = e
                .create(json!({"agent_id": "scout", "workspace": d}))
                .await
                .unwrap();
            assert_eq!(v["agent_id"], "scout");
            assert_eq!(v["workspace_id"], expected_id.as_str());
            assert_eq!(v["enabled"], false);
            let bot_id = v["bot_id"].as_str().unwrap().to_owned();

            let doc = e.shared.config.snapshot().0.deployment.clone();
            let agent = &doc.agents[&rsia_protocol::AgentId::parse("scout").unwrap()];
            assert_eq!(
                agent.workspace_mode,
                rsia_core::domain::WorkspaceMode::Follow
            );
            assert_eq!(agent.default_workspace.as_deref(), Some(d.as_path()));
            assert_eq!(agent.default_workspace_id, None);

            assert_eq!(std::fs::read(&list).ok(), list_before, "{list_mode}");
            assert_eq!(std::fs::read(&keep).unwrap(), b"external bytes\n");
            assert!(!d.join("SOUL.md").exists());
            assert!(!e.shared.paths.root.join("USER.md").exists());
            assert_eq!(e.registry.get_workspace_trust(&expected_id).unwrap(), None);

            let gen_bytes = std::fs::read(&gen_path).unwrap();
            let gen_doc: Value = serde_json::from_slice(&gen_bytes).unwrap();
            assert_eq!(gen_doc["workspace_id"], expected_id.as_str());
            assert_eq!(gen_doc["generation"], 1);
            assert_eq!(gen_doc["roots"].as_array().unwrap().len(), 1);
            assert_eq!(gen_doc["roots"][0]["primary"], true);
            assert_eq!(gen_doc["roots"][0]["mode"], "rw");
            assert_eq!(gen_doc["roots"][0]["path"], d.to_str().unwrap());
            assert_eq!(gen_doc["git_root"], Value::Null);

            // Edit only the generated bot's app_id and run real config.apply.
            let current_gen: u64 = v["generation"].as_str().unwrap().parse().unwrap();
            let edited = String::from_utf8(e.bytes().unwrap())
                .unwrap()
                .replace(&format!("replace-me-{bot_id}"), "cli-edited-app-id");
            assert!(edited.contains("cli-edited-app-id"));
            let context = rsia_daemon::ConnectionContext::new(
                2,
                rsia_daemon::NotificationQueue::channel().0,
            )
            .with_local_operator();
            let router = Router::from_catalog(e.shared.clone());
            let applied = router
                .dispatch(
                    "config.apply",
                    json!({
                        "generation": current_gen.to_string(),
                        "content": edited,
                    }),
                    &context,
                )
                .await
                .unwrap();
            let next_gen: u64 = applied["generation"].as_str().unwrap().parse().unwrap();
            assert_eq!(next_gen, current_gen + 1);
            let updated_doc = e.shared.config.snapshot().0.deployment.clone();
            assert_eq!(std::fs::read(&gen_path).unwrap(), gen_bytes);
            assert_eq!(std::fs::read(&list).ok(), list_before);
            assert_eq!(std::fs::read(&keep).unwrap(), b"external bytes\n");
            let updated_bot =
                &updated_doc.channels.unwrap().feishu.unwrap().bots[bot_id.as_str()];
            assert_eq!(updated_bot.app_id, "cli-edited-app-id");

            // Second agent.create must succeed.
            let second = e.create(json!({"agent_id": "second"})).await.unwrap();
            assert_eq!(second["agent_id"], "second");

            // Idempotent repeat direct create reuses generation 1 bytes and leaves list untouched.
            let third = e
                .create(json!({"agent_id": "third", "workspace": d}))
                .await
                .unwrap();
            assert_eq!(third["workspace_id"], expected_id.as_str());
            assert_eq!(std::fs::read(&gen_path).unwrap(), gen_bytes);
            assert_eq!(std::fs::read(&list).ok(), list_before);
            assert_eq!(std::fs::read(&keep).unwrap(), b"external bytes\n");
        });
    }
}

#[test]
fn direct_create_relative_paths_anchor_to_cwd_and_support_subsequent_apply() {
    let _lock = CWD_LOCK.lock().unwrap();
    for (handle, make_cwd) in [
        ("./", None),
        ("../", Some("sub")),
    ] {
        let e = Env::new(Some(CONFIG));
        let d = e.dir();
        let cwd = if let Some(sub) = make_cwd {
            let sub_dir = d.join(sub);
            std::fs::create_dir_all(&sub_dir).unwrap();
            sub_dir.canonicalize().unwrap()
        } else {
            d.clone()
        };
        let expected_id = rsia_protocol::WorkspaceId::ephemeral(&d.to_string_lossy());
        let gen_path = direct_generation_path(&e, expected_id.as_str());

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let v = {
                let _guard = CwdGuard::enter(&cwd);
                e.create(json!({"agent_id": "scout", "workspace": handle}))
                    .await
                    .unwrap()
            };
            assert_eq!(v["workspace_id"], expected_id.as_str());
            let bot_id = v["bot_id"].as_str().unwrap();
            let doc = e.shared.config.snapshot().0.deployment.clone();
            let agent = &doc.agents[&rsia_protocol::AgentId::parse("scout").unwrap()];
            assert_eq!(agent.default_workspace.as_deref(), Some(d.as_path()));
            assert!(gen_path.exists(), "{handle}");

            let current_gen = v["generation"].as_str().unwrap();
            let edited = String::from_utf8(e.bytes().unwrap())
                .unwrap()
                .replace(&format!("replace-me-{bot_id}"), "cli-rel-app-id");
            let context = rsia_daemon::ConnectionContext::new(
                2,
                rsia_daemon::NotificationQueue::channel().0,
            )
            .with_local_operator();
            let router = Router::from_catalog(e.shared.clone());
            let applied = router
                .dispatch(
                    "config.apply",
                    json!({"generation": current_gen, "content": edited}),
                    &context,
                )
                .await
                .unwrap();
            assert_ne!(applied["generation"].as_str().unwrap(), current_gen);

            let second = e.create(json!({"agent_id": "second"})).await.unwrap();
            assert_eq!(second["agent_id"], "second");
            assert!(!e.shared.paths.workspace_list().exists());
        });
    }
}

#[test]
fn direct_gate_rejects_unsafe_malformed_or_conflicting_state_without_mutation() {
    for case in [
        "non-dir",
        "generations-file",
        #[cfg(unix)]
        "generations-symlink",
        #[cfg(unix)]
        "gen1-symlink",
        "malformed-json",
        "bad-schema",
        "wrong-workspace-id",
        "wrong-generation",
        "conflicting-root",
        "git-conflicting-checkout-root",
    ] {
        let e = Env::new(Some(CONFIG));
        let d = e.dir();
        if case == "git-conflicting-checkout-root" {
            std::fs::write(e.workspace.path().join(".git"), "gitdir: fixture\n").unwrap();
        }
        let other = if case == "git-conflicting-checkout-root" {
            e.workspace.path().canonicalize().unwrap()
        } else {
            e.workspace.path().join("other")
        };
        std::fs::create_dir_all(&other).unwrap();
        let other = other.canonicalize().unwrap();
        let expected_id = rsia_protocol::WorkspaceId::ephemeral(&d.to_string_lossy());
        let gen_dir = e
            .shared
            .paths
            .root
            .join("workspaces")
            .join(expected_id.as_str())
            .join("generations");
        let gen_path = gen_dir.join("1.json");

        let handle = match case {
            "non-dir" => {
                let file = e.workspace.path().join("plain.txt");
                std::fs::write(&file, b"plain").unwrap();
                file
            }
            "generations-file" => {
                std::fs::create_dir_all(gen_dir.parent().unwrap()).unwrap();
                std::fs::write(&gen_dir, b"not a dir").unwrap();
                d.clone()
            }
            "generations-symlink" => {
                let target = e.workspace.path().join("ext-gens");
                std::fs::create_dir_all(&target).unwrap();
                std::fs::create_dir_all(gen_dir.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(&target, &gen_dir).unwrap();
                d.clone()
            }
            "gen1-symlink" => {
                let target = e.workspace.path().join("ext-gen1.json");
                std::fs::write(&target, b"{}").unwrap();
                std::fs::create_dir_all(&gen_dir).unwrap();
                std::os::unix::fs::symlink(&target, &gen_path).unwrap();
                d.clone()
            }
            "malformed-json" => {
                std::fs::create_dir_all(&gen_dir).unwrap();
                std::fs::write(&gen_path, b"not valid json").unwrap();
                d.clone()
            }
            "bad-schema" => {
                std::fs::create_dir_all(&gen_dir).unwrap();
                std::fs::write(
                    &gen_path,
                    serde_json::to_vec(&json!({
                        "schema": "wrong",
                        "workspace_id": expected_id.as_str(),
                        "generation": 1,
                        "roots": [{"path": d.to_str().unwrap(), "mode": "rw", "primary": true}],
                        "created_at": 1,
                    }))
                    .unwrap(),
                )
                .unwrap();
                d.clone()
            }
            "wrong-workspace-id" => {
                std::fs::create_dir_all(&gen_dir).unwrap();
                std::fs::write(
                    &gen_path,
                    serde_json::to_vec(&json!({
                        "schema": "rsia.workspace-generation/v1",
                        "workspace_id": "other-id",
                        "generation": 1,
                        "roots": [{"path": d.to_str().unwrap(), "mode": "rw", "primary": true}],
                        "created_at": 1,
                    }))
                    .unwrap(),
                )
                .unwrap();
                d.clone()
            }
            "wrong-generation" => {
                std::fs::create_dir_all(&gen_dir).unwrap();
                std::fs::write(
                    &gen_path,
                    serde_json::to_vec(&json!({
                        "schema": "rsia.workspace-generation/v1",
                        "workspace_id": expected_id.as_str(),
                        "generation": 2,
                        "roots": [{"path": d.to_str().unwrap(), "mode": "rw", "primary": true}],
                        "created_at": 1,
                    }))
                    .unwrap(),
                )
                .unwrap();
                d.clone()
            }
            "conflicting-root" | "git-conflicting-checkout-root" => {
                std::fs::create_dir_all(&gen_dir).unwrap();
                std::fs::write(
                    &gen_path,
                    serde_json::to_vec(&json!({
                        "schema": "rsia.workspace-generation/v1",
                        "workspace_id": expected_id.as_str(),
                        "generation": 1,
                        "roots": [{"path": other.to_str().unwrap(), "mode": "rw", "primary": true}],
                        "created_at": 1,
                    }))
                    .unwrap(),
                )
                .unwrap();
                d.clone()
            }
            _ => unreachable!(),
        };

        let config_before = e.bytes();
        let list_before = std::fs::read(e.shared.paths.workspace_list()).ok();
        let gen_before = std::fs::read(&gen_path).ok();
        let entries_before = entries(&e);
        if case != "non-dir" && case != "gen1-symlink" {
            assert!(gen_dir.symlink_metadata().is_ok(), "{case}: gen_dir={gen_dir:?}");
        }

        let res = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(e.create(json!({"agent_id": "scout", "workspace": handle})));
        let err = match res {
            Ok(v) => panic!("{case}: unexpected Ok({v:?}), after gen_dir meta={:?}", gen_dir.symlink_metadata()),
            Err(e) => e,
        };
        let expected_code = match case {
            "non-dir" => wire(ErrorCode::Validation_),
            "wrong-workspace-id" | "wrong-generation" | "conflicting-root"
            | "git-conflicting-checkout-root" => {
                wire(ErrorCode::Conflict_)
            }
            #[cfg(unix)]
            "generations-symlink" | "gen1-symlink" => wire(ErrorCode::Conflict_),
            "generations-file" => wire(ErrorCode::Conflict_),
            "malformed-json" | "bad-schema" => wire(ErrorCode::StorageFull),
            _ => unreachable!(),
        };
        assert_eq!(err.code, expected_code, "{case}");
        assert_eq!(e.bytes(), config_before, "{case}");
        assert_eq!(
            std::fs::read(e.shared.paths.workspace_list()).ok(),
            list_before,
            "{case}"
        );
        assert_eq!(std::fs::read(&gen_path).ok(), gen_before, "{case}");
        assert_eq!(entries(&e), entries_before, "{case}");
    }
}

#[test]
#[cfg(unix)]
fn direct_gate_rejects_symlinked_managed_root_without_external_writes() {
    let e = Env::with_writer_setup(Some(CONFIG), |_| Arc::new(rsia_storage::paths::PlatformFs), |paths| {
        let root = paths.root.clone();
        let target = root.with_file_name(format!(
            "managed-target-{}", root.file_name().unwrap().to_string_lossy()
        ));
        std::fs::rename(&root, &target).unwrap();
        std::os::unix::fs::symlink(&target, &root).unwrap();
    });
    let target = e.shared.paths.root.canonicalize().unwrap();
    let external_generation = target.join("workspaces/external/generations/1.json");
    let before = std::fs::read(&external_generation).ok();
    let config_before = e.bytes();
    let err = tokio::runtime::Runtime::new().unwrap().block_on(
        e.create(json!({"agent_id": "scout", "workspace": e.dir()})),
    ).unwrap_err();
    assert_eq!(err.code, wire(ErrorCode::Conflict_));
    assert_eq!(e.bytes(), config_before);
    assert_eq!(std::fs::read(&external_generation).ok(), before);
}

#[test]
fn direct_gate_rejects_unknown_ephemeral_identity_without_writes() {
    let e = Env::new(Some(CONFIG));
    let d = e.dir();
    let unknown = rsia_protocol::WorkspaceId::ephemeral(&d.to_string_lossy());
    let known = e.workspace.path().join("known");
    std::fs::create_dir_all(&known).unwrap();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        e.create(json!({"agent_id": "scout", "workspace": known}))
            .await
            .unwrap();
        let edited = String::from_utf8(e.bytes().unwrap())
            .unwrap()
            .lines()
            .map(|line| {
                if line.trim_start()
                    .starts_with("workspace_id = ") {
                    format!("workspace_id = \"{unknown}\"")
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let before = e.bytes();
        let entries_before = entries(&e);
        let context = rsia_daemon::ConnectionContext::new(
            2,
            rsia_daemon::NotificationQueue::channel().0,
        )
        .with_local_operator();
        let err = Router::from_catalog(e.shared.clone())
            .dispatch(
                "config.apply",
                json!({"generation": e.shared.config.snapshot().1.to_string(), "content": edited}),
                &context,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, wire(ErrorCode::ConfigInvalid), "{err:?}");
        assert_eq!(e.bytes(), before);
        assert_eq!(entries(&e), entries_before);
        assert!(!e.shared.paths.root.join("workspaces").join(unknown.as_str()).exists());
        assert!(!e.shared.paths.workspace_list().exists());
    });
}

#[test]
fn direct_post_commit_failure_preserves_published_config_files_and_list() {
    struct Writer {
        expected_id: String,
    }
    impl PublicationWriter for Writer {
        fn write(&self, path: &Path, bytes: &[u8]) -> Result<(), rsia_storage::LayoutError> {
            let gen_dir = path
                .parent()
                .unwrap()
                .join("workspaces")
                .join(&self.expected_id)
                .join("generations");
            std::fs::create_dir_all(&gen_dir).unwrap();
            std::fs::write(gen_dir.join("1.json"), b"corrupt-in-post-commit").unwrap();
            rsia_storage::paths::PlatformFs.write(path, bytes)
        }
    }

    let workspace = temp_root();
    let d = workspace.path().join("direct-ws");
    std::fs::create_dir_all(&d).unwrap();
    let d = d.canonicalize().unwrap();
    let keep = d.join("keep.txt");
    std::fs::write(&keep, b"preserved\n").unwrap();
    let expected_id = rsia_protocol::WorkspaceId::ephemeral(&d.to_string_lossy());

    let e = Env::with_writer(
        Some(CONFIG),
        Arc::new(Writer {
            expected_id: expected_id.as_str().to_owned(),
        }),
    );

    let err = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(e.create(json!({"agent_id": "scout", "workspace": d})))
        .unwrap_err();
    assert!(matches!(
        err.data.as_ref().unwrap()["class"].as_str(),
        Some("storage" | "internal")
    ));
    assert!(err.message.contains("config remains published"));
    assert!(err.message.contains("direct workspace preparation failed"));

    let committed = String::from_utf8(e.bytes().unwrap()).unwrap();
    assert!(committed.contains("[agents.scout]"));
    assert_eq!(e.shared.config.snapshot().1, 2);
    assert!(!e.shared.paths.workspace_list().exists());
    assert_eq!(std::fs::read(&keep).unwrap(), b"preserved\n");
    assert_eq!(
        std::fs::read(direct_generation_path(&e, expected_id.as_str())).unwrap(),
        b"corrupt-in-post-commit"
    );
    let context = rsia_daemon::ConnectionContext::new(
        1,
        rsia_daemon::NotificationQueue::channel().0,
    )
    .with_local_operator();
    let retry = tokio::runtime::Runtime::new().unwrap().block_on(
        Router::from_catalog(e.shared.clone()).dispatch(
            "agent.create",
            json!({"agent_id": "retry", "workspace": d}),
            &context,
        ),
    );
    assert!(retry.is_err());
    assert_eq!(
        std::fs::read(direct_generation_path(&e, expected_id.as_str())).unwrap(),
        b"corrupt-in-post-commit"
    );
    assert!(!e.shared.paths.workspace_list().exists());
}
