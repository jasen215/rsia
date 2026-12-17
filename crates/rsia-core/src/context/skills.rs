//! Skill directory discovery (spec 34 rule 22).
//!
//! `scan_skills` freezes the skill catalog once per turn: it reads each skill
//! root one level deep, following symbolic links to directories, parses every
//! `SKILL.md`, enforces the name, size, count, and body-budget caps, and
//! records every unreadable or truncated source in `skipped`. Discovery never
//! fails the turn.
//!
//! The work is split so a daemon-level cache can rescan one partition at a
//! time: [`scan_skill_root`] reads a single root, and [`merge_skill_snapshots`]
//! applies workspace-over-global shadowing and the combined body budget.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use rsia_extension::snapshot::{
    SkillEntry, SkillScope, SkillSkip, SkillSkipReason, SkillSnapshot, SkillSource,
};
use serde_yaml_ng::{Mapping, Value};

use crate::context::strip_bom;

/// Where to look for skills, in discovery order: central, global, then project
/// root. A name found in an earlier root shadows the same name in a later one.
pub struct SkillRoots {
    /// The global skill directory, read only when `include_global` is set.
    pub global: Option<PathBuf>,
    /// The central skill directory.
    pub workspace: Option<PathBuf>,
    /// A project's `.agents/skills` directory, read for projects under the
    /// primary root only.
    pub project_root: Option<PathBuf>,
    /// Whether the global directory participates in this turn.
    pub include_global: bool,
}

/// The size and count caps applied while scanning (spec 34 rule 22).
pub struct SkillLimits {
    /// Per-`SKILL.md` byte cap, checked before BOM strip and UTF-8.
    pub max_file_bytes: usize,
    /// Per-`description` byte cap, applied after CR/LF folding.
    pub max_description_bytes: usize,
    /// Max valid entries per root, excess dropped in directory-name order.
    pub max_per_root: usize,
    /// Sum of merged bodies, excess dropped in `name` order.
    pub max_total_body_bytes: usize,
}

impl Default for SkillLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 48 * 1024,   // 48 KiB
            max_description_bytes: 1024, // 1 KiB
            max_per_root: 256,
            max_total_body_bytes: 8 * 1024 * 1024, // 8 MiB
        }
    }
}

/// Discover the skills in `roots` with the default limits.
pub fn scan_skills(roots: &SkillRoots) -> SkillSnapshot {
    scan_skills_with_limits(roots, &SkillLimits::default())
}

/// Discover the skills in `roots` with explicit limits.
///
/// The returned snapshot is frozen: callers read it directly rather than
/// touching disk again this turn.
pub fn scan_skills_with_limits(roots: &SkillRoots, limits: &SkillLimits) -> SkillSnapshot {
    // Central first, then global (only when requested), then the project root.
    // Parts keep this order: the merge shadows every later name. Each root is
    // scanned on its own; the merge applies shadowing and the body budget.
    let mut snapshots: Vec<SkillSnapshot> = Vec::new();
    let mut roots_used: Vec<Option<&Path>> = Vec::new();

    if let Some(root) = &roots.workspace {
        snapshots.push(scan_skill_root(
            root,
            SkillScope::Workspace,
            SkillSource::Central,
            limits,
        ));
        roots_used.push(Some(root.as_path()));
    }

    if roots.include_global
        && let Some(root) = &roots.global
    {
        snapshots.push(scan_skill_root(
            root,
            SkillScope::Global,
            SkillSource::Global,
            limits,
        ));
        roots_used.push(Some(root.as_path()));
    }

    if let Some(root) = &roots.project_root {
        snapshots.push(scan_skill_root(
            root,
            SkillScope::Workspace,
            SkillSource::ProjectRoot,
            limits,
        ));
        roots_used.push(Some(root.as_path()));
    }

    let parts: Vec<(&SkillSnapshot, Option<&Path>)> = snapshots.iter().zip(roots_used).collect();
    merge_skill_snapshots_with_roots(&parts, roots.include_global, limits)
}

/// Scan one skill root into a snapshot holding only that root's entries and
/// skips.
///
/// Shadowing and the combined body budget belong to [`merge_skill_snapshots`],
/// so the returned snapshot carries `include_global: false`.
pub fn scan_skill_root(
    root: &Path,
    scope: SkillScope,
    source: SkillSource,
    limits: &SkillLimits,
) -> SkillSnapshot {
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    scan_root(root, scope, source, limits, &mut entries, &mut skipped);
    skipped.sort_by(|a, b| a.path.cmp(&b.path));
    SkillSnapshot {
        entries: entries.into_iter().map(|scanned| scanned.entry).collect(),
        skipped,
        include_global: false,
    }
}

/// Merge per-root snapshots into the frozen catalog.
///
/// The first part to hold a name wins: parts are expected in discovery order
/// (central, global, project root), so central entries shadow same-named global
/// ones, which shadow same-named project-root ones. Global-scoped entries
/// participate only when `include_global` is set; the combined body budget is
/// applied in `name` order.
///
/// A body-budget skip names the source path as `<name>/SKILL.md` because a
/// [`SkillSnapshot`] carries no root; callers that know the source root call
/// [`merge_skill_snapshots_with_roots`] so skips keep the exact path. A
/// same-named entry from a later source is recorded as a `Shadowed` skip with
/// the same path rule.
pub fn merge_skill_snapshots(
    parts: &[SkillSnapshot],
    include_global: bool,
    limits: &SkillLimits,
) -> SkillSnapshot {
    let borrowed: Vec<(&SkillSnapshot, Option<&Path>)> =
        parts.iter().map(|part| (part, None)).collect();
    merge_skill_snapshots_with_roots(&borrowed, include_global, limits)
}

/// Merge per-root snapshots into the frozen catalog, keeping each part's
/// source root for skip paths.
///
/// The first part to hold a name wins: parts are expected in discovery order
/// (central, global, project root), so central entries shadow same-named global
/// ones, which shadow same-named project-root ones. Global-scoped entries
/// participate only when `include_global` is set; the combined body budget is
/// applied in `name` order.
///
/// Each part's root, when known, makes a body-budget or shadowed skip name the
/// exact `<root>/<name>/SKILL.md` source path rather than the
/// directory-name-relative `<name>/SKILL.md` form. Callers that scanned their
/// parts (the daemon's skill cache) should pass the root so the skip path stays
/// user-visible and exact.
///
/// Callers must pass only the parts that participate in the turn: every part's
/// `skipped` records are collected regardless of `include_global`, so a global
/// part passed here contributes its skips even while its entries are excluded.
/// The scan path and the daemon's skill cache already filter their parts before
/// calling.
pub fn merge_skill_snapshots_with_roots(
    parts: &[(&SkillSnapshot, Option<&Path>)],
    include_global: bool,
    limits: &SkillLimits,
) -> SkillSnapshot {
    let mut skipped: Vec<SkillSkip> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut merged: Vec<(&SkillEntry, Option<&Path>)> = Vec::new();

    // Parts arrive in discovery order, so the first entry to claim a name wins
    // and every later same-named entry is recorded as a shadowed skip. A global
    // part participates only when the turn includes it.
    for (snapshot, root) in parts {
        for entry in &snapshot.entries {
            if entry.scope == SkillScope::Global && !include_global {
                continue;
            }
            if !seen.insert(entry.name.clone()) {
                skipped.push(SkillSkip {
                    path: merge_skip_path(*root, &entry.name),
                    reason: SkillSkipReason::Shadowed,
                });
                continue;
            }
            merged.push((entry, *root));
        }
    }

    for (snapshot, _) in parts {
        skipped.extend(snapshot.skipped.iter().cloned());
    }

    // Sort merged entries by name.
    merged.sort_by(|a, b| a.0.name.cmp(&b.0.name));

    // Apply the body budget in name order; dropped entries are recorded as
    // `BodyBudget` skips and never resurrect a shadowed entry.
    let mut total = 0usize;
    let mut budget_exhausted = false;
    let mut entries: Vec<SkillEntry> = Vec::with_capacity(merged.len());
    for (entry, root) in merged {
        if budget_exhausted || total.saturating_add(entry.body.len()) > limits.max_total_body_bytes
        {
            budget_exhausted = true;
            skipped.push(SkillSkip {
                path: merge_skip_path(root, &entry.name),
                reason: SkillSkipReason::BodyBudget,
            });
            continue;
        }
        total += entry.body.len();
        entries.push(entry.clone());
    }

    skipped.sort_by(|a, b| a.path.cmp(&b.path));

    SkillSnapshot {
        entries,
        skipped,
        include_global,
    }
}

/// The skip path for any merge-level skip: exact when the merge knows the
/// root, otherwise the directory-name-relative form.
fn merge_skip_path(root: Option<&Path>, name: &str) -> String {
    match root {
        Some(root) => skill_file(&root.join(name)).to_string_lossy().into_owned(),
        None => format!("{name}/SKILL.md"),
    }
}

/// The `SKILL.md` file inside one skill directory.
fn skill_file(dir: &Path) -> PathBuf {
    dir.join("SKILL.md")
}

/// A skill whose `SKILL.md` was read successfully, kept with its source path
/// while the per-root scan counts entries against the cap.
struct Scanned {
    entry: SkillEntry,
    path: String,
}

/// Scan one skill root: one level deep, directory names sorted.
///
/// A directory entry may be a symbolic link to a directory, which is how a
/// user shares a skill from another checkout without copying it. The link is
/// followed when `SKILL.md` is read; a dangling or looping link is recorded as
/// `Unreadable` rather than dropped without a trace.
///
/// Whether a link may resolve outside its root depends on the source, not on
/// the target (spec 34.4 §3.1): `Central` and `Global` live under the data root
/// and have no rsia writer, so only the user puts content there and the link is
/// the user's own path choice. `ProjectRoot` lives inside a user repository,
/// where a clone alone can plant a link, so a target outside the root is still
/// recorded as `OutsideRoot` and never read.
fn scan_root(
    root: &Path,
    scope: SkillScope,
    source: SkillSource,
    limits: &SkillLimits,
    out: &mut Vec<Scanned>,
    skipped: &mut Vec<SkillSkip>,
) {
    // A missing or unreadable root is not a diagnostic: it contributes no
    // entries, matching the previous `read_dir` failure behavior. The boundary
    // is the canonical root, so a root reached through a symlink resolves to
    // the same boundary as its target.
    let fs_root = match fs::canonicalize(root) {
        Ok(root) => root,
        Err(_) => return,
    };

    let read = match fs::read_dir(root) {
        Ok(read) => read,
        Err(_) => return, // an unreadable root contributes nothing
    };

    let mut dirs: Vec<(String, PathBuf, bool)> = Vec::new();
    for entry in read.flatten() {
        let path = entry.path();
        // `file_type` does not follow the link, so it tells a real directory
        // from a symbolic one. A dangling or looping link fails both reads and
        // is kept as a candidate so `SKILL.md` records `Unreadable`.
        let (is_candidate, is_link) = match entry.file_type() {
            Ok(file_type) => (
                fs::metadata(&path)
                    .map(|meta| meta.is_dir())
                    .unwrap_or(true),
                file_type.is_symlink(),
            ),
            Err(_) => (true, true),
        };
        if !is_candidate {
            continue;
        }
        dirs.push((
            entry.file_name().to_string_lossy().into_owned(),
            path,
            is_link,
        ));
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut valid: Vec<Scanned> = Vec::new();
    for (dir_name, dir_path, is_link) in dirs {
        // Only a symbolic link can resolve outside its root, and only a
        // project root has no trusted writer, so the guard applies to that
        // source alone (spec 34.4 §3.1). Skip an escaping link without reading
        // its target. A canonicalize failure stays a candidate so the
        // `SKILL.md` read records `Unreadable`.
        if is_link
            && source == SkillSource::ProjectRoot
            && let Ok(canonical) = fs::canonicalize(&dir_path)
            && !canonical.starts_with(&fs_root)
        {
            skipped.push(SkillSkip {
                path: skill_file(&dir_path).to_string_lossy().into_owned(),
                reason: SkillSkipReason::OutsideRoot,
            });
            continue;
        }

        let skill_path = skill_file(&dir_path);
        let path = skill_path.to_string_lossy().into_owned();

        let bytes = match fs::read(&skill_path) {
            Ok(bytes) => bytes,
            Err(_) => {
                skipped.push(SkillSkip {
                    path,
                    reason: SkillSkipReason::Unreadable,
                });
                continue;
            }
        };

        if bytes.len() > limits.max_file_bytes {
            skipped.push(SkillSkip {
                path,
                reason: SkillSkipReason::TooLarge,
            });
            continue;
        }

        let text = match std::str::from_utf8(strip_bom(&bytes)) {
            Ok(text) => text,
            Err(_) => {
                skipped.push(SkillSkip {
                    path,
                    reason: SkillSkipReason::InvalidUtf8,
                });
                continue;
            }
        };

        let Some((front_matter, body)) = crate::config::split_front_matter(text) else {
            skipped.push(SkillSkip {
                path,
                reason: SkillSkipReason::InvalidYaml,
            });
            continue;
        };

        let value: Value = match serde_yaml_ng::from_str(front_matter) {
            Ok(value) => value,
            Err(_) => {
                skipped.push(SkillSkip {
                    path,
                    reason: SkillSkipReason::InvalidYaml,
                });
                continue;
            }
        };

        let Some((name, description)) = extract_name_description(&value) else {
            skipped.push(SkillSkip {
                path,
                reason: SkillSkipReason::MissingField,
            });
            continue;
        };

        if rsia_protocol::SkillName::parse(&name).is_err() {
            skipped.push(SkillSkip {
                path,
                reason: SkillSkipReason::InvalidName,
            });
            continue;
        }

        if name != dir_name {
            skipped.push(SkillSkip {
                path,
                reason: SkillSkipReason::NameMismatch,
            });
            continue;
        }

        let description = fold_description(&description);
        if description.len() > limits.max_description_bytes {
            skipped.push(SkillSkip {
                path,
                reason: SkillSkipReason::DescriptionTooLong,
            });
            continue;
        }

        valid.push(Scanned {
            entry: SkillEntry {
                name,
                description,
                scope,
                source,
                body: body.to_string(),
                // Compute provenance only after the entry has passed validation.
                canonical_dir: match source {
                    SkillSource::Global | SkillSource::Central => fs::canonicalize(&dir_path).ok(),
                    SkillSource::ProjectRoot => None,
                },
            },
            path,
        });
    }

    if valid.len() > limits.max_per_root {
        for skill in valid.split_off(limits.max_per_root) {
            skipped.push(SkillSkip {
                path: skill.path,
                reason: SkillSkipReason::TooMany,
            });
        }
    }

    out.extend(valid);
}

/// Pull the required `name` and `description` strings out of front matter.
fn extract_name_description(value: &Value) -> Option<(String, String)> {
    let mapping: &Mapping = value.as_mapping()?;
    let name = mapping
        .get(Value::String("name".into()))?
        .as_str()?
        .to_string();
    let description = mapping
        .get(Value::String("description".into()))?
        .as_str()?
        .to_string();
    Some((name, description))
}

/// Fold CR/LF in a description to single spaces (spec 34 rule 22).
pub(crate) fn fold_description(description: &str) -> String {
    let mut folded = String::with_capacity(description.len());
    let mut chars = description.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                folded.push(' ');
            }
            '\n' => folded.push(' '),
            _ => folded.push(c),
        }
    }
    folded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_sources_record_canonical_skill_directory() {
        let root = tempfile::tempdir().unwrap();
        let shared = tempfile::tempdir().unwrap();
        for (name, source) in [
            ("global", SkillSource::Global),
            ("central", SkillSource::Central),
        ] {
            write_skill(&root.path().join(name), name, "d", "body");
            let scope = if source == SkillSource::Global {
                SkillScope::Global
            } else {
                SkillScope::Workspace
            };
            let snap = scan_skill_root(root.path(), scope, source, &SkillLimits::default());
            assert_eq!(
                snap.entries[0].canonical_dir,
                Some(fs::canonicalize(root.path().join(name)).unwrap())
            );
            write_skill(&shared.path().join(name), name, "d", "body");
            #[cfg(unix)]
            {
                fs::remove_dir_all(root.path().join(name)).unwrap();
                std::os::unix::fs::symlink(shared.path().join(name), root.path().join(name))
                    .unwrap();
                let snap = scan_skill_root(root.path(), scope, source, &SkillLimits::default());
                assert_eq!(
                    snap.entries[0].canonical_dir,
                    Some(fs::canonicalize(shared.path().join(name)).unwrap())
                );
            }
        }
        write_skill(&root.path().join("project"), "project", "d", "body");
        #[cfg(unix)]
        {
            write_skill(&root.path().join("shared/linked"), "linked", "d", "body");
            std::os::unix::fs::symlink(
                root.path().join("shared/linked"),
                root.path().join("linked"),
            )
            .unwrap();
        }
        let snap = scan_skill_root(
            root.path(),
            SkillScope::Workspace,
            SkillSource::ProjectRoot,
            &SkillLimits::default(),
        );
        assert!(
            snap.entries
                .iter()
                .all(|entry| entry.canonical_dir.is_none())
        );
        #[cfg(unix)]
        assert!(
            snap.entries.iter().any(|entry| entry.name == "linked"),
            "project discovery snapshot: {snap:?}"
        );
    }

    #[test]
    fn provenance_preserves_skips_order_and_body_budget() {
        let root = tempfile::tempdir().unwrap();
        write_skill(&root.path().join("mismatch"), "other", "d", "body");
        write_skill(&root.path().join("yaml"), "yaml", "d", "body");
        fs::write(root.path().join("yaml/SKILL.md"), "not yaml").unwrap();
        fs::create_dir(root.path().join("bad.name")).unwrap();
        fs::write(
            root.path().join("bad.name/SKILL.md"),
            "---\nname: bad.name\ndescription: d\n---\nbody",
        )
        .unwrap();
        write_skill(&root.path().join("large"), "large", "d", &"x".repeat(128));
        let limits = SkillLimits {
            max_file_bytes: 80,
            ..SkillLimits::default()
        };
        let snap = scan_skill_root(
            root.path(),
            SkillScope::Global,
            SkillSource::Global,
            &limits,
        );
        assert!(snap.entries.is_empty());
        let reasons: Vec<_> = snap.skipped.iter().map(|skip| skip.reason).collect();
        assert_eq!(
            reasons,
            [
                SkillSkipReason::InvalidName,
                SkillSkipReason::TooLarge,
                SkillSkipReason::NameMismatch,
                SkillSkipReason::InvalidYaml
            ]
        );
    }

    fn write_skill(dir: &Path, name: &str, description: &str, body: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join("SKILL.md"),
            format!("---\nname: {name}\ndescription: \"{description}\"\n---\n{body}"),
        )
        .unwrap();
    }

    /// A workspace root holding a single skill directory with the given content.
    fn root_with(name: &str, content: &str) -> SkillRoots {
        let root = tempfile::tempdir().unwrap().keep();
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("SKILL.md"), content).unwrap();
        SkillRoots {
            global: None,
            workspace: Some(root),
            project_root: None,
            include_global: false,
        }
    }

    /// A workspace and a global root each holding a same-named `foo` skill.
    fn both_roots(workspace_description: &str, global_description: &str) -> SkillRoots {
        let ws = tempfile::tempdir().unwrap().keep();
        let gl = tempfile::tempdir().unwrap().keep();
        write_skill(&ws.join("foo"), "foo", workspace_description, "body");
        write_skill(&gl.join("foo"), "foo", global_description, "body");
        SkillRoots {
            global: Some(gl),
            workspace: Some(ws),
            project_root: None,
            include_global: true,
        }
    }

    #[test]
    fn missing_description_records_skip() {
        let snap = scan_skills(&root_with("foo", "---\nname: foo\n---\nbody"));
        assert!(snap.entries.is_empty());
        assert_eq!(snap.skipped[0].reason, SkillSkipReason::MissingField);
    }

    #[test]
    fn workspace_shadows_global_and_global_returns_when_shadow_is_dropped() {
        // Normal limits: workspace foo wins, global foo is recorded as shadowed.
        let snap = scan_skills(&both_roots("workspace", "global"));
        assert_eq!(snap.entries[0].scope, SkillScope::Workspace);
        assert!(
            snap.skipped.iter().any(|skip| {
                skip.reason == SkillSkipReason::Shadowed && skip.path.ends_with("foo/SKILL.md")
            }),
            "the shadowed global entry is recorded as a skip"
        );
        // Tiny max_file_bytes: the workspace entry is skipped and global foo is
        // visible.
        let snap = scan_skills_with_limits(
            &both_roots(&"w".repeat(100), "global"),
            &SkillLimits {
                max_file_bytes: 64,
                ..SkillLimits::default()
            },
        );
        assert_eq!(snap.entries[0].scope, SkillScope::Global);
    }

    /// Three roots in discovery order, the central one described `central` and
    /// so on, each holding a same-named `same` skill.
    fn three_roots() -> SkillRoots {
        let central = tempfile::tempdir().unwrap().keep();
        let global = tempfile::tempdir().unwrap().keep();
        let project = tempfile::tempdir().unwrap().keep();
        write_skill(&central.join("same"), "same", "central", "body");
        write_skill(&global.join("same"), "same", "global", "body");
        write_skill(&project.join("same"), "same", "project", "body");
        SkillRoots {
            global: Some(global),
            workspace: Some(central),
            project_root: Some(project),
            include_global: true,
        }
    }

    #[test]
    fn three_roots_shadow_central_then_global_then_project() {
        let roots = three_roots();
        let global = roots.global.clone().expect("global root");
        let project = roots.project_root.clone().expect("project root");
        let snap = scan_skills(&roots);

        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].name, "same");
        assert_eq!(snap.entries[0].description, "central");
        assert_eq!(snap.entries[0].source, SkillSource::Central);

        let shadowed: std::collections::BTreeSet<String> = snap
            .skipped
            .iter()
            .filter(|skip| skip.reason == SkillSkipReason::Shadowed)
            .map(|skip| skip.path.clone())
            .collect();
        let expected: std::collections::BTreeSet<String> = [
            global.join("same").join("SKILL.md"),
            project.join("same").join("SKILL.md"),
        ]
        .into_iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
        assert_eq!(shadowed, expected);
    }

    #[test]
    fn a_broken_project_root_does_not_hide_central_entries() {
        let central = tempfile::tempdir().unwrap().keep();
        write_skill(&central.join("central-ok"), "central-ok", "central", "body");
        let project = tempfile::tempdir().unwrap().keep();
        fs::create_dir_all(project.join("broken")).unwrap();
        fs::write(project.join("broken/SKILL.md"), "not yaml").unwrap();

        let snap = scan_skills(&SkillRoots {
            global: None,
            workspace: Some(central),
            project_root: Some(project),
            include_global: false,
        });

        assert_eq!(
            snap.entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            ["central-ok"]
        );
        assert!(
            snap.skipped
                .iter()
                .any(|skip| skip.reason == SkillSkipReason::InvalidYaml
                    && skip.path.ends_with("broken/SKILL.md"))
        );
    }

    #[test]
    fn include_global_false_keeps_central_and_project() {
        let central = tempfile::tempdir().unwrap().keep();
        let global = tempfile::tempdir().unwrap().keep();
        let project = tempfile::tempdir().unwrap().keep();
        write_skill(&central.join("a"), "a", "central", "body");
        write_skill(&global.join("b"), "b", "global", "body");
        write_skill(&project.join("c"), "c", "project", "body");
        let roots = SkillRoots {
            global: Some(global),
            workspace: Some(central),
            project_root: Some(project),
            include_global: false,
        };

        let snap = scan_skills(&roots);
        let names: Vec<_> = snap.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a", "c"]);
    }

    #[test]
    fn project_root_entries_carry_project_root_source() {
        let project = tempfile::tempdir().unwrap().keep();
        write_skill(&project.join("solo"), "solo", "only", "body");
        let snap = scan_skills(&SkillRoots {
            global: None,
            workspace: None,
            project_root: Some(project),
            include_global: false,
        });

        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].source, SkillSource::ProjectRoot);
        assert_eq!(snap.entries[0].scope, SkillScope::Workspace);
    }

    #[test]
    fn description_newlines_are_folded() {
        let snap = scan_skills(&root_with(
            "foo",
            "---\nname: foo\ndescription: \"line1\\nline2\"\n---\nbody",
        ));
        assert_eq!(snap.entries[0].description, "line1 line2");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_skill_directory_is_discovered() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap().keep();
        let target = root.join("shared").join("linked");
        write_skill(&target, "linked", "a linked skill", "body");
        symlink(&target, root.join("linked")).unwrap();

        let snap = scan_skills(&SkillRoots {
            global: None,
            workspace: Some(root),
            project_root: None,
            include_global: false,
        });

        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].name, "linked");
        assert_eq!(snap.entries[0].body, "body");
        // The `shared` container holds no `SKILL.md`, so it is the one skip;
        // the in-root link itself must not produce an `OutsideRoot` skip.
        assert_eq!(
            snap.skipped.len(),
            1,
            "only the container directory is skipped: {:?}",
            snap.skipped
        );
        assert_eq!(snap.skipped[0].reason, SkillSkipReason::Unreadable);
        assert!(snap.skipped[0].path.ends_with("shared/SKILL.md"));
    }

    #[cfg(unix)]
    #[test]
    fn a_project_root_symlink_escaping_the_root_is_skipped() {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().unwrap().keep();
        write_skill(&outside.join("escaped"), "escaped", "outside", "body");
        let root = tempfile::tempdir().unwrap().keep();
        symlink(outside.join("escaped"), root.join("escaped")).unwrap();

        // A repository can plant this link with a clone, so this source keeps
        // the guard (spec 34.4 §3.1 rule 3, AC-3).
        let snap = scan_skills(&SkillRoots {
            global: None,
            workspace: None,
            project_root: Some(root),
            include_global: false,
        });

        assert!(snap.entries.is_empty());
        let skip = snap
            .skipped
            .iter()
            .find(|skip| skip.reason == SkillSkipReason::OutsideRoot)
            .expect("the escaping link is skipped");
        assert!(skip.path.ends_with("escaped/SKILL.md"));
    }

    #[cfg(unix)]
    #[test]
    fn a_global_symlink_reaching_outside_the_root_is_discovered() {
        use std::os::unix::fs::symlink;

        // `~/.agents/skills/<name>` behind a link in the global root: the real
        // layout that motivated spec 34.4.
        let shared = tempfile::tempdir().unwrap().keep();
        write_skill(
            &shared.join("writing-skills"),
            "writing-skills",
            "d",
            "body",
        );
        let root = tempfile::tempdir().unwrap().keep();
        symlink(shared.join("writing-skills"), root.join("writing-skills")).unwrap();

        let snap = scan_skills(&SkillRoots {
            global: Some(root),
            workspace: None,
            project_root: None,
            include_global: true,
        });

        assert_eq!(
            snap.entries
                .iter()
                .map(|entry| (entry.name.as_str(), entry.source))
                .collect::<Vec<_>>(),
            [("writing-skills", SkillSource::Global)],
            "the global root has no rsia writer, so its link is the user's choice"
        );
        assert!(
            !snap
                .skipped
                .iter()
                .any(|skip| skip.reason == SkillSkipReason::OutsideRoot),
            "no OutsideRoot skip on a trusted source: {:?}",
            snap.skipped
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_central_symlink_reaching_outside_the_root_is_discovered() {
        use std::os::unix::fs::symlink;

        let shared = tempfile::tempdir().unwrap().keep();
        write_skill(
            &shared.join("central-linked"),
            "central-linked",
            "d",
            "body",
        );
        let root = tempfile::tempdir().unwrap().keep();
        symlink(shared.join("central-linked"), root.join("central-linked")).unwrap();

        let snap = scan_skills(&SkillRoots {
            global: None,
            workspace: Some(root),
            project_root: None,
            include_global: false,
        });

        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].name, "central-linked");
        assert_eq!(snap.entries[0].source, SkillSource::Central);
        assert!(
            !snap
                .skipped
                .iter()
                .any(|skip| skip.reason == SkillSkipReason::OutsideRoot),
            "no OutsideRoot skip on a trusted source: {:?}",
            snap.skipped
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_outside_link_with_no_skill_file_is_unreadable_not_outside_root() {
        use std::os::unix::fs::symlink;

        // A trusted source drops the boundary check, so a target without a
        // `SKILL.md` falls through to the normal read failure (AC-4).
        let outside = tempfile::tempdir().unwrap().keep();
        let root = tempfile::tempdir().unwrap().keep();
        symlink(&outside, root.join("empty-target")).unwrap();

        let snap = scan_skills(&SkillRoots {
            global: Some(root),
            workspace: None,
            project_root: None,
            include_global: true,
        });

        assert!(snap.entries.is_empty());
        // The trusted source drops the boundary check, so the only record is
        // the failed read. Pin the exact count so a new skip reason would show
        // up here instead of passing silently (AC-4).
        assert_eq!(
            snap.skipped.len(),
            1,
            "expected exactly one skip: {:?}",
            snap.skipped
        );
        assert_eq!(snap.skipped[0].reason, SkillSkipReason::Unreadable);
        assert!(snap.skipped[0].path.ends_with("empty-target/SKILL.md"));
    }

    #[cfg(unix)]
    #[test]
    fn dangling_skill_symlink_is_recorded_unreadable() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap().keep();
        symlink(root.join("missing"), root.join("broken")).unwrap();

        let snap = scan_skills(&SkillRoots {
            global: None,
            workspace: Some(root),
            project_root: None,
            include_global: false,
        });

        assert!(snap.entries.is_empty());
        assert_eq!(snap.skipped.len(), 1);
        assert_eq!(snap.skipped[0].reason, SkillSkipReason::Unreadable);
        assert!(snap.skipped[0].path.ends_with("broken/SKILL.md"));
    }

    #[test]
    fn caps_are_recorded_not_fatal() {
        // Limits: 1 entry per root, 4 bytes description.
        let root = tempfile::tempdir().unwrap().keep();
        write_skill(&root.join("alpha"), "alpha", "abcd", "body");
        write_skill(&root.join("beta"), "beta", "wxyz", "body");
        write_skill(&root.join("gamma"), "gamma", "toolong", "body");
        let roots = SkillRoots {
            global: None,
            workspace: Some(root),
            project_root: None,
            include_global: false,
        };
        let snap = scan_skills_with_limits(
            &roots,
            &SkillLimits {
                max_per_root: 1,
                max_description_bytes: 4,
                ..SkillLimits::default()
            },
        );
        assert!(
            snap.skipped
                .iter()
                .any(|s| s.reason == SkillSkipReason::TooMany)
        );
        assert!(
            snap.skipped
                .iter()
                .any(|s| s.reason == SkillSkipReason::DescriptionTooLong)
        );
        assert!(!snap.entries.is_empty());
    }

    #[test]
    fn single_file_over_cap_is_too_large() {
        let snap = scan_skills_with_limits(
            &root_with("foo", "---\nname: foo\ndescription: \"d\"\n---\nbody"),
            &SkillLimits {
                max_file_bytes: 20,
                ..SkillLimits::default()
            },
        );
        assert!(snap.entries.is_empty());
        assert!(
            snap.skipped
                .iter()
                .any(|s| s.reason == SkillSkipReason::TooLarge)
        );
    }

    #[test]
    fn a_single_root_scan_keeps_only_that_root_and_its_skips() {
        let root = tempfile::tempdir().unwrap().keep();
        write_skill(&root.join("alpha"), "alpha", "a", "A");
        write_skill(&root.join("broken"), "different", "b", "B");
        let snap = scan_skill_root(
            &root,
            SkillScope::Workspace,
            SkillSource::Central,
            &SkillLimits::default(),
        );
        let names: Vec<_> = snap.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["alpha"]);
        assert_eq!(snap.entries[0].scope, SkillScope::Workspace);
        assert!(
            snap.skipped
                .iter()
                .any(|s| s.reason == SkillSkipReason::NameMismatch)
        );
    }

    #[test]
    fn merging_shadows_globals_and_reapplies_the_body_budget() {
        let ws = tempfile::tempdir().unwrap().keep();
        write_skill(&ws.join("foo"), "foo", "ws", "W");
        let gl = tempfile::tempdir().unwrap().keep();
        write_skill(&gl.join("foo"), "foo", "gl", "G");
        write_skill(&gl.join("bar"), "bar", "gl", "B");
        let parts = [
            scan_skill_root(
                &ws,
                SkillScope::Workspace,
                SkillSource::Central,
                &SkillLimits::default(),
            ),
            scan_skill_root(
                &gl,
                SkillScope::Global,
                SkillSource::Global,
                &SkillLimits::default(),
            ),
        ];
        let merged = merge_skill_snapshots(&parts, true, &SkillLimits::default());
        let names: Vec<_> = merged.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["bar", "foo"]);
        assert_eq!(
            merged
                .entries
                .iter()
                .find(|e| e.name == "foo")
                .unwrap()
                .scope,
            SkillScope::Workspace
        );
        assert!(
            merged
                .skipped
                .iter()
                .any(|skip| skip.reason == SkillSkipReason::Shadowed),
            "the same-named global entry is recorded as a skip"
        );
    }

    #[test]
    fn merging_without_globals_ignores_global_parts() {
        let ws = tempfile::tempdir().unwrap().keep();
        write_skill(&ws.join("alpha"), "alpha", "ws", "A");
        let gl = tempfile::tempdir().unwrap().keep();
        write_skill(&gl.join("beta"), "beta", "gl", "B");
        let parts = [
            scan_skill_root(
                &ws,
                SkillScope::Workspace,
                SkillSource::Central,
                &SkillLimits::default(),
            ),
            scan_skill_root(
                &gl,
                SkillScope::Global,
                SkillSource::Global,
                &SkillLimits::default(),
            ),
        ];
        let merged = merge_skill_snapshots(&parts, false, &SkillLimits::default());
        let names: Vec<_> = merged.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["alpha"]);
        assert!(!merged.include_global);
    }

    #[test]
    fn roots_aware_merge_keeps_absolute_body_budget_paths() {
        let root = tempfile::tempdir().unwrap().keep();
        write_skill(&root.join("alpha"), "alpha", "a", "AAAA");
        write_skill(&root.join("beta"), "beta", "b", "BBBB");
        let part = scan_skill_root(
            &root,
            SkillScope::Workspace,
            SkillSource::Central,
            &SkillLimits::default(),
        );
        let merged = merge_skill_snapshots_with_roots(
            &[(&part, Some(root.as_path()))],
            false,
            &SkillLimits {
                max_total_body_bytes: 5,
                ..SkillLimits::default()
            },
        );
        let skip = merged
            .skipped
            .iter()
            .find(|s| s.reason == SkillSkipReason::BodyBudget)
            .expect("beta exceeds the body budget");
        assert!(
            skip.path.starts_with(root.to_str().unwrap()),
            "expected an absolute source path, got {:?}",
            skip.path
        );
        assert!(skip.path.ends_with("beta/SKILL.md"));
    }

    #[test]
    fn body_budget_truncates_by_name_order() {
        let root = tempfile::tempdir().unwrap().keep();
        write_skill(&root.join("alpha"), "alpha", "a", "AAAA");
        write_skill(&root.join("beta"), "beta", "b", "BBBB");
        let roots = SkillRoots {
            global: None,
            workspace: Some(root),
            project_root: None,
            include_global: false,
        };
        let snap = scan_skills_with_limits(
            &roots,
            &SkillLimits {
                max_total_body_bytes: 5,
                ..SkillLimits::default()
            },
        );
        let names: Vec<_> = snap.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["alpha"]);
        assert!(
            snap.skipped
                .iter()
                .any(|s| s.reason == SkillSkipReason::BodyBudget
                    && s.path.ends_with("beta/SKILL.md"))
        );
    }
}
