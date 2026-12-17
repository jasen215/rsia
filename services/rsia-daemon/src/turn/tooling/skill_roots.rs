use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{OneShotRoot, internal_workspace_id};
use rsia_core::tools::policy::{Access, PathDenySet};
use rsia_extension::{SkillSnapshot, SkillSource};
use rsia_protocol::{RootMode, WorkspaceId};

pub(super) struct SkillReadRoots {
    pub(super) mounts: Vec<OneShotRoot>,
    pub(super) allowed_data_read_dirs: Vec<PathBuf>,
}

pub(super) fn select_skill_read_roots(
    snapshot: &SkillSnapshot,
    workspace_id: WorkspaceId,
    workspace_roots: &[WorkspaceRoot],
    add_dirs: &[OneShotRoot],
    data_root: &Path,
    home: Option<&Path>,
) -> SkillReadRoots {
    let data_root_canon = canonical_root(data_root);
    let home_canon = home.map(canonical_root);
    let workspace_root_canons: Vec<PathBuf> = workspace_roots
        .iter()
        .map(|r| canonical_root(&r.path))
        .collect();
    let add_dir_canons: Vec<PathBuf> = add_dirs.iter().map(|r| canonical_root(&r.path)).collect();

    let central_targets: BTreeSet<PathBuf> = snapshot
        .entries
        .iter()
        .filter(|entry| entry.source == SkillSource::Central)
        .filter_map(|entry| canonical_existing_dir(entry.canonical_dir.as_deref()))
        .collect();

    let candidates: Vec<(SkillSource, PathBuf)> = snapshot
        .entries
        .iter()
        .filter_map(|entry| {
            if (entry.source == SkillSource::Global && !snapshot.include_global)
                || entry.source == SkillSource::ProjectRoot
            {
                return None;
            }
            let target = canonical_existing_dir(entry.canonical_dir.as_deref())?;
            if home_canon.as_ref().is_some_and(|home| target == *home) {
                return None;
            }
            if let Some(other_ws) = workspace_id_for_path(&target, &data_root_canon)
                && other_ws != workspace_id
            {
                let exempt =
                    entry.source == SkillSource::Global && central_targets.contains(&target);
                if !exempt {
                    return None;
                }
            }
            Some((entry.source, target))
        })
        .collect();

    let internal_candidates: Vec<PathBuf> = candidates
        .iter()
        .filter(|(_, target)| target.starts_with(&data_root_canon))
        .map(|(_, target)| target.clone())
        .collect();

    let base_deny = PathDenySet::from_environment(&data_root_canon, home_canon.as_deref());
    let read_deny = base_deny
        .clone()
        .with_allowed_data_read_dirs(&internal_candidates);

    let mut out = SkillReadRoots {
        mounts: Vec::new(),
        allowed_data_read_dirs: Vec::new(),
    };
    // Only structural validation is cached within this selection. Every
    // candidate is freshly canonicalized before consulting this cache.
    let mut validated_targets = BTreeMap::new();
    let mut seen = BTreeSet::new();

    for (_, target) in candidates {
        let is_internal = target.starts_with(&data_root_canon);
        let denied = validated_targets.entry(target.clone()).or_insert_with(|| {
            if is_internal {
                read_deny.denies_for(&target, Access::Read)
            } else {
                base_deny.denies(&target)
            }
        });
        if *denied || !seen.insert(target.clone()) {
            continue;
        }
        if is_internal {
            out.allowed_data_read_dirs.push(target.clone());
        }

        let covered = workspace_root_canons
            .iter()
            .any(|root| target.starts_with(root))
            || add_dir_canons.iter().any(|root| target.starts_with(root));
        if !covered {
            out.mounts.push(OneShotRoot {
                path: target,
                mode: RootMode::Ro,
            });
        }
    }

    out
}

fn canonical_existing_dir(path: Option<&Path>) -> Option<PathBuf> {
    let canonical = fs::canonicalize(path?).ok()?;
    if !canonical.is_absolute()
        || canonical.parent().is_none()
        || !canonical.is_dir()
        || canonical == Path::new("/")
    {
        return None;
    }
    Some(canonical)
}

fn canonical_root(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| normalize_lexical(path))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn workspace_id_for_path(path: &Path, data_root: &Path) -> Option<WorkspaceId> {
    path.ancestors()
        .find_map(|ancestor| internal_workspace_id(ancestor, data_root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_core::context::skills::{SkillRoots, scan_skills};
    use rsia_extension::{SkillEntry, SkillScope, SkillSkip, SkillSkipReason};

    fn write_skill(dir: &Path, name: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join("SKILL.md"),
            format!("---\nname: {name}\ndescription: d\n---\nbody"),
        )
        .unwrap();
    }

    fn snapshot_for(
        central: Option<&Path>,
        global: Option<&Path>,
        project_root: Option<&Path>,
        include_global: bool,
    ) -> SkillSnapshot {
        scan_skills(&SkillRoots {
            workspace: central.map(Path::to_path_buf),
            global: global.map(Path::to_path_buf),
            project_root: project_root.map(Path::to_path_buf),
            include_global,
        })
    }

    fn synthetic_entry(
        name: &str,
        scope: SkillScope,
        source: SkillSource,
        canonical_dir: Option<PathBuf>,
    ) -> SkillEntry {
        SkillEntry {
            name: name.to_owned(),
            description: "d".to_owned(),
            scope,
            source,
            body: "body".to_owned(),
            canonical_dir,
        }
    }

    #[test]
    fn selects_global_and_current_central_only() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let data = base.join("data");
        let central_root = data.join("workspaces/current/skills");
        let global_root = data.join("skills");
        let project_root = base.join("project/.agents/skills");

        let central_skill = central_root.join("central-skill");
        let global_skill = global_root.join("global-skill");
        let project_skill = project_root.join("project-skill");
        let missing_dir = base.join("does-not-exist");

        write_skill(&central_skill, "central-skill");
        write_skill(&global_skill, "global-skill");
        write_skill(&project_skill, "project-skill");

        let current = WorkspaceId::parse("current").unwrap();
        let snapshot = snapshot_for(
            Some(&central_root),
            Some(&global_root),
            Some(&project_root),
            true,
        );
        let mut snapshot = snapshot;
        snapshot.entries.push(synthetic_entry(
            "duplicate-central",
            SkillScope::Workspace,
            SkillSource::Central,
            Some(central_skill.clone()),
        ));
        let result = select_skill_read_roots(&snapshot, current.clone(), &[], &[], &data, None);
        assert_eq!(result.mounts.len(), 2);
        assert_eq!(
            result
                .mounts
                .iter()
                .filter(|mount| mount.path == central_skill)
                .count(),
            1
        );
        assert!(result.mounts.contains(&OneShotRoot {
            path: central_skill.clone(),
            mode: RootMode::Ro,
        }));
        assert!(result.mounts.contains(&OneShotRoot {
            path: global_skill.clone(),
            mode: RootMode::Ro,
        }));
        assert!(
            !result
                .mounts
                .iter()
                .any(|m| m.path == fs::canonicalize(&project_skill).unwrap())
        );
        assert_eq!(result.allowed_data_read_dirs.len(), 2);
        assert!(result.allowed_data_read_dirs.contains(&central_skill));
        assert!(result.allowed_data_read_dirs.contains(&global_skill));

        // ProjectRoot, canonical_dir = None, missing canonical_dir, and skipped entries do not expand mounts.
        let mut filtered_snap = snapshot.clone();
        filtered_snap.entries.push(synthetic_entry(
            "none-dir",
            SkillScope::Workspace,
            SkillSource::Central,
            None,
        ));
        filtered_snap.entries.push(synthetic_entry(
            "missing-dir",
            SkillScope::Global,
            SkillSource::Global,
            Some(missing_dir),
        ));
        filtered_snap.skipped.push(SkillSkip {
            path: project_skill.display().to_string(),
            reason: SkillSkipReason::OutsideRoot,
        });
        let filtered_res =
            select_skill_read_roots(&filtered_snap, current.clone(), &[], &[], &data, None);
        assert_eq!(filtered_res.mounts, result.mounts);

        // include_global = false excludes Global while retaining current Central.
        let no_global = snapshot_for(
            Some(&central_root),
            Some(&global_root),
            Some(&project_root),
            false,
        );
        let no_global_res = select_skill_read_roots(&no_global, current, &[], &[], &data, None);
        assert_eq!(no_global_res.mounts.len(), 1);
        assert_eq!(no_global_res.mounts[0].path, central_skill);
        assert_eq!(no_global_res.mounts[0].mode, RootMode::Ro);
        assert_eq!(no_global_res.allowed_data_read_dirs, vec![central_skill]);
    }

    #[test]
    fn accepts_safe_external_targets_from_both_trusted_sources() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let data = base.join("data");
        let home = base.join("home");
        let central_skills = data.join("workspaces/current/skills");
        let global_skills = data.join("skills");

        let ext_central = home.join(".agents/skills/central-ext");
        let ext_global = home.join(".agents/skills/global-ext");
        write_skill(&ext_central, "central-ext");
        write_skill(&ext_global, "global-ext");
        fs::create_dir_all(&central_skills).unwrap();
        fs::create_dir_all(&global_skills).unwrap();
        std::os::unix::fs::symlink(&ext_central, central_skills.join("central-ext")).unwrap();
        std::os::unix::fs::symlink(&ext_global, global_skills.join("global-ext")).unwrap();

        let snapshot = snapshot_for(Some(&central_skills), Some(&global_skills), None, true);
        let result = select_skill_read_roots(
            &snapshot,
            WorkspaceId::parse("current").unwrap(),
            &[],
            &[],
            &data,
            Some(&home),
        );
        assert_eq!(result.mounts.len(), 2);
        assert!(result.mounts.contains(&OneShotRoot {
            path: ext_central,
            mode: RootMode::Ro,
        }));
        assert!(result.mounts.contains(&OneShotRoot {
            path: ext_global,
            mode: RootMode::Ro,
        }));
        // External safe targets are mounted RO and do not pollute internal data read allow-set.
        assert!(result.allowed_data_read_dirs.is_empty());
    }

    #[test]
    fn rejects_cross_workspace_targets_even_when_global() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let data = base.join("data");
        let ws_ok = data.join("workspaces/current/skills/ok");
        let other_shared = data.join("workspaces/other/skills/shared");
        let other_unrelated = data.join("workspaces/other/skills/unrelated");
        let fake_ws_external = base.join("external/workspaces/fake/skills/ext");
        write_skill(&ws_ok, "ok");
        write_skill(&other_shared, "shared");
        write_skill(&other_unrelated, "unrelated");
        write_skill(&fake_ws_external, "ext");

        let current = WorkspaceId::parse("current").unwrap();
        let base_snap = snapshot_for(
            Some(&data.join("workspaces/current/skills")),
            Some(&data.join("skills")),
            None,
            true,
        );

        // 1. Unrelated other-workspace target is rejected for Global and Central; external path
        // containing `/workspaces/` substring is not misclassified as an internal workspace.
        let mut unrelated_snap = base_snap.clone();
        unrelated_snap.entries.push(synthetic_entry(
            "g_other_unrelated",
            SkillScope::Global,
            SkillSource::Global,
            Some(other_unrelated.clone()),
        ));
        unrelated_snap.entries.push(synthetic_entry(
            "c_other",
            SkillScope::Workspace,
            SkillSource::Central,
            Some(other_shared.clone()),
        ));
        unrelated_snap.entries.push(synthetic_entry(
            "g_fake_ws",
            SkillScope::Global,
            SkillSource::Global,
            Some(fake_ws_external.clone()),
        ));
        let unrelated_res =
            select_skill_read_roots(&unrelated_snap, current.clone(), &[], &[], &data, None);
        assert!(unrelated_res.mounts.iter().any(|m| m.path == ws_ok));
        assert!(
            unrelated_res
                .mounts
                .iter()
                .any(|m| m.path == fake_ws_external)
        );
        assert!(
            !unrelated_res
                .mounts
                .iter()
                .any(|m| m.path == other_unrelated)
        );
        assert!(!unrelated_res.mounts.iter().any(|m| m.path == other_shared));

        // 2. Narrow Global-only exception: Global matching a frozen Central target is exempt,
        // while unrelated targets in the same other workspace stay rejected and Central other-workspace is rejected.
        let mut exc_snap = base_snap;
        exc_snap.entries.push(synthetic_entry(
            "c_other",
            SkillScope::Workspace,
            SkillSource::Central,
            Some(other_shared.clone()),
        ));
        exc_snap.entries.push(synthetic_entry(
            "g_shared",
            SkillScope::Global,
            SkillSource::Global,
            Some(other_shared.clone()),
        ));
        exc_snap.entries.push(synthetic_entry(
            "g_unrelated",
            SkillScope::Global,
            SkillSource::Global,
            Some(other_unrelated.clone()),
        ));
        let exc_res = select_skill_read_roots(&exc_snap, current, &[], &[], &data, None);
        assert!(exc_res.mounts.iter().any(|m| m.path == ws_ok));
        assert!(exc_res.mounts.iter().any(|m| m.path == other_shared));
        assert!(!exc_res.mounts.iter().any(|m| m.path == other_unrelated));
        assert!(exc_res.allowed_data_read_dirs.contains(&ws_ok));
        assert!(exc_res.allowed_data_read_dirs.contains(&other_shared));
        assert!(!exc_res.allowed_data_read_dirs.contains(&other_unrelated));
    }

    #[test]
    fn rejects_sensitive_and_unsafe_targets() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let data = base.join("data");
        let home = base.join("home");
        let home_alias = base.join("home-alias");
        let data_alias = base.join("data-alias");
        std::os::unix::fs::symlink(&home, &home_alias).unwrap();
        std::os::unix::fs::symlink(&data, &data_alias).unwrap();

        let safe_external = home.join("safe-skills/safe-external");
        let safe_internal = data.join("workspaces/current/skills/safe-internal");
        let ssh_root = home.join(".ssh");
        let ssh_sub = ssh_root.join("nested");
        let secrets_root = data.join("secrets");
        let secrets_sub = secrets_root.join("nested");
        let ws_root = data.join("workspaces/current");
        let ws_perms = ws_root.join("PERMISSIONS.toml");
        let ws_gen_root = ws_root.join("generations");
        let ws_gen_file = ws_gen_root.join("1.json");

        write_skill(&safe_external, "safe-external");
        write_skill(&safe_internal, "safe-internal");
        fs::create_dir_all(&ssh_sub).unwrap();
        fs::create_dir_all(&secrets_sub).unwrap();
        fs::create_dir_all(&ws_gen_root).unwrap();
        for file in [
            data.join("db"),
            data.join("lock"),
            data.join("config.toml"),
            data.join("permissions.toml"),
            ws_perms.clone(),
            ws_gen_file.clone(),
        ] {
            if let Some(parent) = file.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&file, b"protected\n").unwrap();
        }

        let current = WorkspaceId::parse("current").unwrap();
        let unsafe_targets = [
            Path::new("/").to_path_buf(),
            home.clone(),
            ssh_root.clone(),
            ssh_sub.clone(),
            Path::new("/etc").to_path_buf(),
            Path::new("/etc/ssh").to_path_buf(),
            secrets_root.clone(),
            secrets_sub.clone(),
            data.join("db"),
            data.join("lock"),
            data.join("config.toml"),
            data.join("permissions.toml"),
            ws_perms,
            ws_gen_root,
            ws_gen_file,
        ];

        // Canonical home/data_root forms.
        let mut snap = snapshot_for(
            Some(&data.join("workspaces/current/skills")),
            Some(&home.join("safe-skills")),
            None,
            true,
        );
        for (idx, target) in unsafe_targets.iter().enumerate() {
            snap.entries.push(synthetic_entry(
                &format!("unsafe-canonical-{idx}"),
                SkillScope::Global,
                SkillSource::Global,
                Some(target.clone()),
            ));
        }
        let res = select_skill_read_roots(&snap, current.clone(), &[], &[], &data, Some(&home));
        assert_eq!(res.mounts.len(), 2);
        assert!(res.mounts.iter().any(|m| m.path == safe_internal));
        assert!(res.mounts.iter().any(|m| m.path == safe_external));
        assert_eq!(res.allowed_data_read_dirs, vec![safe_internal.clone()]);

        // Configured aliases for home and data_root must enforce identical denials while accepting safe targets.
        let mut alias_snap = snapshot_for(
            Some(&data_alias.join("workspaces/current/skills")),
            Some(&home_alias.join("safe-skills")),
            None,
            true,
        );
        alias_snap.entries.push(synthetic_entry(
            "unsafe-ssh-alias",
            SkillScope::Global,
            SkillSource::Global,
            Some(ssh_sub),
        ));
        alias_snap.entries.push(synthetic_entry(
            "unsafe-secrets-alias",
            SkillScope::Workspace,
            SkillSource::Central,
            Some(secrets_sub),
        ));
        alias_snap.entries.push(synthetic_entry(
            "unsafe-home-alias",
            SkillScope::Global,
            SkillSource::Global,
            Some(home_alias.clone()),
        ));
        let alias_res = select_skill_read_roots(
            &alias_snap,
            current.clone(),
            &[],
            &[],
            &data_alias,
            Some(&home_alias),
        );
        assert_eq!(alias_res.mounts.len(), 2);
        assert!(alias_res.mounts.iter().any(|m| m.path == safe_internal));
        assert!(alias_res.mounts.iter().any(|m| m.path == safe_external));
        assert_eq!(
            alias_res.allowed_data_read_dirs,
            vec![safe_internal.clone()]
        );

        // Missing configured data_root / home fall back lexically and never mount missing unsafe paths.
        let missing_data = base.join("missing-data");
        let missing_home = base.join("missing-home");
        let mut missing_snap = SkillSnapshot {
            entries: vec![synthetic_entry(
                "safe-ext",
                SkillScope::Global,
                SkillSource::Global,
                Some(safe_external.clone()),
            )],
            skipped: Vec::new(),
            include_global: true,
        };
        missing_snap.entries.push(synthetic_entry(
            "missing-target",
            SkillScope::Global,
            SkillSource::Global,
            Some(missing_data.join("skills/missing")),
        ));
        let missing_res = select_skill_read_roots(
            &missing_snap,
            current,
            &[WorkspaceRoot {
                path: missing_data.clone(),
                mode: RootMode::Rw,
                primary: true,
            }],
            &[OneShotRoot {
                path: missing_home,
                mode: RootMode::Ro,
            }],
            &missing_data,
            Some(&base.join("missing-home-alias")),
        );
        assert_eq!(
            missing_res.mounts,
            vec![OneShotRoot {
                path: safe_external,
                mode: RootMode::Ro,
            }]
        );
        assert!(missing_res.allowed_data_read_dirs.is_empty());
    }

    #[test]
    fn dedupes_canonical_targets_and_preserves_existing_modes() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let data = base.join("data");
        let real_skill = data.join("skills/shared");
        let sibling_skill = data.join("skills/shared-sibling");
        let link_a = base.join("links/a");
        let link_b = base.join("links/b");
        write_skill(&real_skill, "shared");
        write_skill(&sibling_skill, "shared-sibling");
        fs::create_dir_all(base.join("links")).unwrap();
        std::os::unix::fs::symlink(&real_skill, &link_a).unwrap();
        std::os::unix::fs::symlink(&real_skill, &link_b).unwrap();

        let current = WorkspaceId::parse("current").unwrap();
        let mut snap = SkillSnapshot {
            entries: vec![
                synthetic_entry(
                    "link-a",
                    SkillScope::Global,
                    SkillSource::Global,
                    Some(link_a),
                ),
                synthetic_entry(
                    "link-b",
                    SkillScope::Global,
                    SkillSource::Global,
                    Some(link_b),
                ),
                synthetic_entry(
                    "sibling",
                    SkillScope::Global,
                    SkillSource::Global,
                    Some(sibling_skill.clone()),
                ),
            ],
            skipped: Vec::new(),
            include_global: true,
        };

        // Two distinct symlinks to the same canonical dir deduplicate to 1 mount without any covering root.
        let dedup_res = select_skill_read_roots(&snap, current.clone(), &[], &[], &data, None);
        assert_eq!(
            dedup_res.mounts,
            vec![
                OneShotRoot {
                    path: real_skill.clone(),
                    mode: RootMode::Ro,
                },
                OneShotRoot {
                    path: sibling_skill.clone(),
                    mode: RootMode::Ro,
                },
            ]
        );
        assert_eq!(
            dedup_res.allowed_data_read_dirs,
            vec![real_skill.clone(), sibling_skill.clone()]
        );

        // Ro workspace root (via symlink alias) covers real_skill, while path-prefix sibling still mounts.
        let ro_alias = base.join("ro-alias");
        std::os::unix::fs::symlink(&real_skill, &ro_alias).unwrap();
        let ro_ws_roots = [WorkspaceRoot {
            path: ro_alias,
            mode: RootMode::Ro,
            primary: true,
        }];
        let ro_ws_res =
            select_skill_read_roots(&snap, current.clone(), &ro_ws_roots, &[], &data, None);
        assert_eq!(
            ro_ws_res.mounts,
            vec![OneShotRoot {
                path: sibling_skill.clone(),
                mode: RootMode::Ro,
            }]
        );
        assert_eq!(ro_ws_roots[0].mode, RootMode::Ro);

        // Rw workspace root covers real_skill without mutating or downgrading its mode.
        let rw_ws_roots = [WorkspaceRoot {
            path: real_skill.clone(),
            mode: RootMode::Rw,
            primary: true,
        }];
        let rw_ws_res =
            select_skill_read_roots(&snap, current.clone(), &rw_ws_roots, &[], &data, None);
        assert_eq!(
            rw_ws_res.mounts,
            vec![OneShotRoot {
                path: sibling_skill.clone(),
                mode: RootMode::Ro,
            }]
        );
        assert_eq!(rw_ws_roots[0].mode, RootMode::Rw);

        // Ro add-dir and Rw add-dir cover real_skill while preserving existing mode.
        for mode in [RootMode::Ro, RootMode::Rw] {
            let add_dirs = [OneShotRoot {
                path: real_skill.clone(),
                mode,
            }];
            let res = select_skill_read_roots(&snap, current.clone(), &[], &add_dirs, &data, None);
            assert_eq!(
                res.mounts,
                vec![OneShotRoot {
                    path: sibling_skill.clone(),
                    mode: RootMode::Ro,
                }]
            );
            assert_eq!(add_dirs[0].mode, mode);
        }

        // Path-prefix sibling workspace root / add-dir must NOT cover real_skill.
        snap.entries.truncate(2);
        let prefix_root = [WorkspaceRoot {
            path: sibling_skill.clone(),
            mode: RootMode::Rw,
            primary: true,
        }];
        let prefix_add = [OneShotRoot {
            path: sibling_skill,
            mode: RootMode::Rw,
        }];
        let prefix_res =
            select_skill_read_roots(&snap, current, &prefix_root, &prefix_add, &data, None);
        assert_eq!(
            prefix_res.mounts,
            vec![OneShotRoot {
                path: real_skill,
                mode: RootMode::Ro,
            }]
        );
    }

    #[test]
    fn data_read_allow_set_survives_workspace_mount_deduplication() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let data = base.join("data");
        let ws = data.join("workspaces/current");
        let skill_dir = ws.join("skills/x");
        write_skill(&skill_dir, "x");

        let current = WorkspaceId::parse("current").unwrap();
        let snapshot = snapshot_for(Some(&ws.join("skills")), None, None, true);

        // Covered by Rw workspace root: no new mount, but allowed_data_read_dirs retains exact skill dir.
        let rw_roots = [WorkspaceRoot {
            path: ws.clone(),
            mode: RootMode::Rw,
            primary: true,
        }];
        let rw_res =
            select_skill_read_roots(&snapshot, current.clone(), &rw_roots, &[], &data, None);
        assert!(rw_res.mounts.is_empty());
        assert_eq!(rw_res.allowed_data_read_dirs, vec![skill_dir.clone()]);

        // Covered by Ro add-dir: no new mount, and allowed_data_read_dirs still retains exact skill dir.
        let ro_add = [OneShotRoot {
            path: ws,
            mode: RootMode::Ro,
        }];
        let ro_res = select_skill_read_roots(&snapshot, current, &[], &ro_add, &data, None);
        assert!(ro_res.mounts.is_empty());
        assert_eq!(ro_res.allowed_data_read_dirs, vec![skill_dir]);
    }

    #[test]
    fn selectors_never_add_one_root_for_the_entire_data_root() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let data = base.join("data");
        write_skill(&data.join("workspaces/other/skills/x"), "x");

        let current = WorkspaceId::parse("current").unwrap();
        let empty_res = select_skill_read_roots(
            &snapshot_for(None, None, None, true),
            current.clone(),
            &[],
            &[],
            &data,
            None,
        );
        assert!(empty_res.mounts.is_empty());
        assert!(empty_res.allowed_data_read_dirs.is_empty());

        // When every candidate is rejected, both vectors remain empty and data_root is never mounted.
        let all_rejected = snapshot_for(
            None,
            Some(&data.join("workspaces/other/skills")),
            None,
            true,
        );
        let rejected_res = select_skill_read_roots(&all_rejected, current, &[], &[], &data, None);
        assert!(rejected_res.mounts.is_empty());
        assert!(rejected_res.allowed_data_read_dirs.is_empty());
    }
}
