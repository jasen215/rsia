#[cfg(unix)]
#[test]
fn personal_gate_rejects_unsafe_entries_and_preserves_bytes() {
    use std::os::unix::fs::symlink;
    for case in [
        "parent-symlink",
        "parent-file",
        "root-file",
        "root-symlink",
        "extra",
        "nested",
        "soul-symlink",
        "generation",
        "generations",
    ] {
        let e = Env::new(Some(CONFIG));
        let parent = e.shared.paths.root.join("workspaces");
        let root = personal_root(&e);
        let external = e.dir();
        let keep = external.join("keep");
        std::fs::write(&keep, "original bytes").unwrap();
        match case {
            "parent-symlink" => symlink(&external, &parent).unwrap(),
            "parent-file" => std::fs::write(&parent, "parent bytes").unwrap(),
            "root-file" => {
                std::fs::create_dir(&parent).unwrap();
                std::fs::write(&root, "root bytes").unwrap();
            }
            "root-symlink" => {
                std::fs::create_dir(&parent).unwrap();
                symlink(&external, &root).unwrap();
            }
            "extra" => {
                std::fs::create_dir_all(&root).unwrap();
                std::fs::write(root.join("keep.txt"), "extra bytes").unwrap();
            }
            "nested" => {
                std::fs::create_dir_all(root.join("nested")).unwrap();
                std::fs::write(root.join("nested/keep"), "nested bytes").unwrap();
            }
            "soul-symlink" => {
                std::fs::create_dir_all(&root).unwrap();
                symlink(&keep, root.join("SOUL.md")).unwrap();
            }
            "generation" => {
                std::fs::create_dir_all(root.join("generations")).unwrap();
                // A valid identity for this exact root, created by real RegistryService.
                assert_eq!(
                    e.registry
                        .resolve_workspace_identity(&root)
                        .unwrap()
                        .id
                        .as_str(),
                    "rsia-pa"
                );
                std::fs::write(root.join("generations/keep"), "generation bytes").unwrap();
            }
            "generations" => {
                std::fs::create_dir_all(root.join("generations")).unwrap();
                std::fs::write(root.join("generations/1.json"), "old generation").unwrap();
            }
            _ => unreachable!(),
        }
        let config = e.bytes();
        let list = e.shared.paths.workspace_list();
        let list_bytes = std::fs::read(&list).ok();
        let err = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(e.create(json!({"agent_id":"rsia-pa","personal":true})))
            .unwrap_err();
        assert_eq!(err.code, wire(ErrorCode::Conflict_), "{case}");
        assert_eq!(
            err.data.unwrap()["details"]["reason"],
            "workspace_dir_not_empty",
            "{case}"
        );
        assert_eq!(e.bytes(), config, "{case}");
        assert_eq!(std::fs::read(&keep).unwrap(), b"original bytes", "{case}");
        assert_eq!(std::fs::read(&list).ok(), list_bytes, "{case}");
        assert!(!e.shared.paths.root.join("USER.md").exists(), "{case}");
        match case {
            "extra" => assert_eq!(
                std::fs::read(root.join("keep.txt")).unwrap(),
                b"extra bytes"
            ),
            "nested" => assert_eq!(
                std::fs::read(root.join("nested/keep")).unwrap(),
                b"nested bytes"
            ),
            "generation" => {
                assert_eq!(
                    std::fs::read(root.join("generations/keep")).unwrap(),
                    b"generation bytes"
                );
                assert_eq!(
                    e.registry
                        .resolve_workspace_identity(&root)
                        .unwrap()
                        .generation,
                    1
                );
            }
            "generations" => assert_eq!(
                std::fs::read(root.join("generations/1.json")).unwrap(),
                b"old generation"
            ),
            _ => {}
        }
    }
}
