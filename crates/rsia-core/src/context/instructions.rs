//! Instruction file discovery (spec 34 rules 7, 17, 18).
//!
//! `scan_instructions` builds the ordered candidate list: the workspace
//! `SOUL.md`, the data-root `AGENTS.md`, then each `AGENTS.md` of the project
//! chain. It reads each file, strips a UTF-8 BOM and front matter, trims,
//! dedupes by canonical path and by trimmed content, and records every
//! unreadable, non-UTF-8, or empty file in `skipped`. Discovery never fails
//! the turn: every error is folded into the snapshot.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use rsia_extension::snapshot::{InstructionFile, InstructionScope, InstructionSnapshot};
use rsia_protocol::WorkspaceId;

use crate::context::strip_bom;

/// The workspace side of an instruction binding.
pub struct WorkspaceInstructionBinding<'a> {
    pub id: &'a WorkspaceId,
    /// The primary workspace root that anchors the project chain.
    pub primary_root: Option<&'a Path>,
}

/// Everything discovery needs to locate instruction files for one turn.
pub struct InstructionBinding<'a> {
    /// `RSIA_HOME`.
    pub home: &'a Path,
    pub workspace: Option<WorkspaceInstructionBinding<'a>>,
    pub cwd: &'a Path,
    /// Whether the checkout's `AGENTS.md` chain may enter the prompt.
    ///
    /// The workspace `SOUL.md` and the data-root `AGENTS.md` stay regardless:
    /// they are operator-owned, not checkout content. `false` must not be
    /// implemented by clearing `primary_root`, because `chain_dirs` then falls
    /// back to `cwd` and still reads the checkout.
    pub include_workspace_context: bool,
}

/// Discover the instruction files for `binding`, in discovery order.
///
/// The returned snapshot is frozen: callers read it directly rather than
/// touching disk again this turn.
pub fn scan_instructions(binding: &InstructionBinding<'_>) -> InstructionSnapshot {
    // `(absolute candidate path, logical path, scope)`, pushed in discovery
    // order: the workspace `SOUL.md`, the data-root `AGENTS.md`, then the
    // chain from its root to `cwd`. The order is the merge order (spec 34.2
    // §3.2 rule 1): no sort, and dedupe's "first wins" therefore keeps the
    // SOUL or user copy over a chain copy with the same content or path. The
    // logical path is lexical: it never resolves a symlink and never leaks the
    // install root.
    let mut candidates: Vec<(PathBuf, String, InstructionScope)> = Vec::new();

    if let Some(ws) = binding.workspace.as_ref() {
        candidates.push((
            binding
                .home
                .join("workspaces")
                .join(ws.id.to_string())
                .join("SOUL.md"),
            format!("workspaces/{}/SOUL.md", ws.id),
            InstructionScope::Workspace,
        ));
    }
    candidates.push((
        binding.home.join("AGENTS.md"),
        "AGENTS.md".to_string(),
        InstructionScope::User,
    ));
    // `AGENTS.md` only: `AGENTS.override.md`, `AGENT.md`, and a SOUL at the
    // chain root are never candidates.
    if binding.include_workspace_context {
        for (dir, logical_dir) in chain_dirs(binding) {
            let file = "AGENTS.md";
            let logical_path = match &logical_dir {
                Some(prefix) if !prefix.is_empty() => format!("{prefix}/{file}"),
                _ => file.to_string(),
            };
            candidates.push((dir.join(file), logical_path, InstructionScope::Chain));
        }
    }

    let mut files: Vec<InstructionFile> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut seen_contents: HashSet<String> = HashSet::new();

    for (path, logical_path, scope) in candidates {
        let canonical = match fs::canonicalize(&path) {
            Ok(canonical) => canonical,
            // A missing optional file is simply absent, never a skip record.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                skipped.push(path.to_string_lossy().into_owned());
                continue;
            }
        };
        if !seen_paths.insert(canonical.clone()) {
            continue;
        }
        let bytes = match fs::read(&canonical) {
            Ok(bytes) => bytes,
            Err(_) => {
                skipped.push(canonical.to_string_lossy().into_owned());
                continue;
            }
        };
        let text = match String::from_utf8(strip_bom(&bytes).to_vec()) {
            Ok(text) => text,
            Err(_) => {
                skipped.push(canonical.to_string_lossy().into_owned());
                continue;
            }
        };
        let body = match crate::config::split_front_matter(&text) {
            Some((_, body)) => body,
            None => text.as_str(),
        };
        let trimmed = body.trim();
        if trimmed.is_empty() {
            skipped.push(canonical.to_string_lossy().into_owned());
            continue;
        }
        if !seen_contents.insert(trimmed.to_string()) {
            continue;
        }
        files.push(InstructionFile {
            path: canonical.to_string_lossy().into_owned(),
            logical_path,
            content: trimmed.to_string(),
            scope,
        });
    }

    InstructionSnapshot { files, skipped }
}

/// The directories of the project chain, primary root first down to `cwd`.
///
/// Both `root` and `cwd` are canonicalized first so a non-canonical `cwd`
/// containing `..` cannot produce a directory above the primary root. When
/// canonicalization fails, the lexical path is used instead: discovery never
/// fails the turn.
///
/// Each directory carries its logical prefix relative to the canonical primary
/// root: `Some("")` for the root itself and `Some("sub")` for a child
/// directory. A directory with no primary root, or a `cwd` outside it, carries
/// `None`, so its logical path is just the file name.
fn chain_dirs(binding: &InstructionBinding<'_>) -> Vec<(PathBuf, Option<String>)> {
    let cwd = binding.cwd;
    match binding.workspace.as_ref() {
        Some(ws) => match ws.primary_root {
            Some(root) => {
                let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
                let cwd = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
                match cwd.strip_prefix(&root) {
                    Ok(relative) => {
                        let mut dirs = vec![(root.clone(), logical_prefix(&root, &root))];
                        let mut current = root.clone();
                        for component in relative.components() {
                            current.push(component.as_os_str());
                            dirs.push((current.clone(), logical_prefix(&root, &current)));
                        }
                        dirs
                    }
                    Err(_) => vec![(root.clone(), logical_prefix(&root, &root))],
                }
            }
            None => vec![(cwd.to_path_buf(), None)],
        },
        None => vec![(cwd.to_path_buf(), None)],
    }
}

/// The `/`-separated logical form of `dir` relative to `root`.
///
/// Returns `None` when `dir` is not lexically under `root` or contains a
/// non-normal component, so the caller falls back to a bare file name.
fn logical_prefix(root: &Path, dir: &Path) -> Option<String> {
    let relative = dir.strip_prefix(root).ok()?;
    let mut parts: Vec<String> = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn write_bytes(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn scan_with(
        home: &Path,
        ws: &WorkspaceId,
        primary_root: Option<&Path>,
        cwd: &Path,
    ) -> InstructionSnapshot {
        scan_instructions(&InstructionBinding {
            home,
            workspace: Some(WorkspaceInstructionBinding {
                id: ws,
                primary_root,
            }),
            cwd,
            include_workspace_context: true,
        })
    }

    #[test]
    fn soul_precedes_user_and_chain() {
        let home = tempfile::tempdir().unwrap();
        let ws = WorkspaceId::parse("workspace-a").unwrap();
        let root = home.path().join("proj");

        write(
            &home
                .path()
                .join("workspaces")
                .join(ws.to_string())
                .join("SOUL.md"),
            "soul",
        );
        write(&home.path().join("AGENTS.md"), "home");
        write(&root.join("AGENTS.md"), "root");
        write(&root.join("sub").join("AGENTS.md"), "sub");

        let snap = scan_with(home.path(), &ws, Some(&root), &root.join("sub"));
        let bodies: Vec<_> = snap.files.iter().map(|f| f.content.as_str()).collect();
        assert_eq!(bodies, ["soul", "home", "root", "sub"]);
        let logical: Vec<_> = snap.files.iter().map(|f| f.logical_path.as_str()).collect();
        assert_eq!(
            logical,
            [
                "workspaces/workspace-a/SOUL.md",
                "AGENTS.md",
                "AGENTS.md",
                "sub/AGENTS.md",
            ]
        );
    }

    #[test]
    fn same_content_keeps_the_first_discovered_copy() {
        let home = tempfile::tempdir().unwrap();
        let ws = WorkspaceId::parse("workspace-a").unwrap();
        let root = home.path().join("proj");

        write(
            &home
                .path()
                .join("workspaces")
                .join(ws.to_string())
                .join("SOUL.md"),
            "same",
        );
        write(&home.path().join("AGENTS.md"), "same");
        write(&root.join("AGENTS.md"), "same");

        let snap = scan_with(home.path(), &ws, Some(&root), &root);
        let bodies: Vec<_> = snap.files.iter().map(|f| f.content.as_str()).collect();
        assert_eq!(bodies, ["same"]);
        assert_eq!(snap.files[0].logical_path, "workspaces/workspace-a/SOUL.md");
    }

    #[test]
    fn override_is_not_read() {
        let home = tempfile::tempdir().unwrap();
        let ws = WorkspaceId::parse("workspace-a").unwrap();
        let root = home.path().join("proj");

        write(&root.join("AGENTS.md"), "regular");
        write(&root.join("AGENTS.override.md"), "override");
        write(&root.join("sub").join("AGENTS.override.md"), "override");

        let snap = scan_with(home.path(), &ws, Some(&root), &root.join("sub"));
        let bodies: Vec<_> = snap.files.iter().map(|f| f.content.as_str()).collect();
        assert_eq!(bodies, ["regular"]);
    }

    #[test]
    fn an_external_root_soul_is_not_read() {
        let home = tempfile::tempdir().unwrap();
        let ws = WorkspaceId::parse("workspace-a").unwrap();
        let root = home.path().join("proj");

        write(&root.join("SOUL.md"), "external");
        write(
            &home
                .path()
                .join("workspaces")
                .join(ws.to_string())
                .join("SOUL.md"),
            "soul",
        );

        let snap = scan_with(home.path(), &ws, Some(&root), &root);
        let logical: Vec<_> = snap.files.iter().map(|f| f.logical_path.as_str()).collect();
        assert_eq!(logical, ["workspaces/workspace-a/SOUL.md"]);
        assert_eq!(snap.files[0].content, "soul");
    }

    #[test]
    fn logical_paths_are_relative_and_installation_independent() {
        let home_a = tempfile::tempdir().unwrap();
        let home_b = tempfile::tempdir().unwrap();
        let ws = WorkspaceId::parse("workspace-a").unwrap();
        let root_a = home_a.path().join("proj");
        let root_b = home_b.path().join("elsewhere").join("proj");
        for root in [&root_a, &root_b] {
            write(&root.join("AGENTS.md"), "root");
            write(&root.join("sub").join("AGENTS.md"), "sub");
        }
        let snap_a = scan_instructions(&InstructionBinding {
            home: home_a.path(),
            workspace: Some(WorkspaceInstructionBinding {
                id: &ws,
                primary_root: Some(&root_a),
            }),
            cwd: &root_a.join("sub"),
            include_workspace_context: true,
        });
        let snap_b = scan_instructions(&InstructionBinding {
            home: home_b.path(),
            workspace: Some(WorkspaceInstructionBinding {
                id: &ws,
                primary_root: Some(&root_b),
            }),
            cwd: &root_b.join("sub"),
            include_workspace_context: true,
        });
        let logical = |snap: &InstructionSnapshot| {
            snap.files
                .iter()
                .map(|f| (f.logical_path.clone(), f.content.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(logical(&snap_a), logical(&snap_b));
        assert!(logical(&snap_a).iter().all(|(p, _)| !p.starts_with('/')));
        assert!(snap_a.files.iter().all(|f| f.path.starts_with('/')));
    }

    #[test]
    fn identity_files_are_never_read() {
        let home = tempfile::tempdir().unwrap();
        let ws = WorkspaceId::parse("workspace-a").unwrap();
        let root = home.path().join("proj");

        write(
            &home.path().join("agents").join("agent-a").join("SOUL.md"),
            "soul",
        );
        write(&home.path().join("USER.md"), "user");
        write(
            &home.path().join("agents").join("agent-a").join("AGENT.md"),
            "agent",
        );
        write(&home.path().join("AGENTS.md"), "home");
        write(
            &home
                .path()
                .join("workspaces")
                .join(ws.to_string())
                .join("AGENTS.md"),
            "workspace",
        );
        write(&root.join("AGENTS.md"), "root");
        write(&root.join("sub").join("AGENTS.md"), "sub");

        let cwd = root.join("sub");
        let binding = InstructionBinding {
            home: home.path(),
            workspace: Some(WorkspaceInstructionBinding {
                id: &ws,
                primary_root: Some(&root),
            }),
            cwd: &cwd,
            include_workspace_context: true,
        };

        let snap = scan_instructions(&binding);
        let bodies: Vec<_> = snap.files.iter().map(|f| f.content.as_str()).collect();
        assert_eq!(bodies, ["home", "root", "sub"]);
        let logical: Vec<_> = snap.files.iter().map(|f| f.logical_path.clone()).collect();
        assert_eq!(
            logical,
            [
                "AGENTS.md".to_string(),
                "AGENTS.md".to_string(),
                "sub/AGENTS.md".to_string(),
            ]
        );
    }

    #[test]
    fn chain_stops_at_root() {
        let home = tempfile::tempdir().unwrap();
        let ws = WorkspaceId::parse("workspace-a").unwrap();
        let root = home.path().join("proj");

        write(&root.join("AGENTS.md"), "regular");
        write(&root.join("AGENTS.override.md"), "override");
        write(&root.parent().unwrap().join("AGENTS.md"), "above-root");

        let binding = InstructionBinding {
            home: home.path(),
            workspace: Some(WorkspaceInstructionBinding {
                id: &ws,
                primary_root: Some(&root),
            }),
            cwd: &root,
            include_workspace_context: true,
        };

        let snap = scan_instructions(&binding);
        assert_eq!(
            snap.files
                .iter()
                .filter(|f| f.scope == InstructionScope::Chain)
                .count(),
            1
        );
        assert_eq!(snap.files.last().unwrap().content, "regular");
    }

    #[test]
    fn outside_cwd_reads_only_primary_root() {
        let home = tempfile::tempdir().unwrap();
        let ws = WorkspaceId::parse("workspace-a").unwrap();
        let root = home.path().join("proj");

        write(&root.join("AGENTS.md"), "root");

        let elsewhere = home.path().join("elsewhere");
        let binding = InstructionBinding {
            home: home.path(),
            workspace: Some(WorkspaceInstructionBinding {
                id: &ws,
                primary_root: Some(&root),
            }),
            cwd: &elsewhere,
            include_workspace_context: true,
        };

        let snap = scan_instructions(&binding);
        assert_eq!(snap.files.last().unwrap().content, "root");
        // A cwd outside the primary root keeps only the bare file name.
        assert_eq!(snap.files.last().unwrap().logical_path, "AGENTS.md");
    }

    #[cfg(unix)]
    #[test]
    fn bom_front_matter_and_invalid_utf8_are_skipped() {
        let home = tempfile::tempdir().unwrap();
        let ws = WorkspaceId::parse("workspace-a").unwrap();
        let root = home.path().join("proj");

        // Chain file with a UTF-8 BOM and front matter: only the body remains.
        write(&root.join("AGENTS.md"), "\u{feff}---\ntitle: x\n---\nbody");

        // A data-root candidate that is a symlink to an invalid UTF-8 file.
        let bad = home.path().join("bad.md");
        write_bytes(&bad, &[0xff, 0xfe, 0xfd]);
        std::os::unix::fs::symlink(&bad, home.path().join("AGENTS.md")).unwrap();

        let binding = InstructionBinding {
            home: home.path(),
            workspace: Some(WorkspaceInstructionBinding {
                id: &ws,
                primary_root: Some(&root),
            }),
            cwd: &root,
            include_workspace_context: true,
        };

        let snap = scan_instructions(&binding);
        assert_eq!(snap.files.last().unwrap().content, "body");
        assert!(snap.skipped.iter().any(|p| p.ends_with("bad.md")));
    }

    #[test]
    fn front_matter_only_file_is_skipped() {
        let home = tempfile::tempdir().unwrap();
        let ws = WorkspaceId::parse("workspace-a").unwrap();
        let root = home.path().join("proj");

        // Only front matter, no body: produces no segment but is recorded.
        write(&root.join("AGENTS.md"), "---\ntitle: empty\n---\n");

        let binding = InstructionBinding {
            home: home.path(),
            workspace: Some(WorkspaceInstructionBinding {
                id: &ws,
                primary_root: Some(&root),
            }),
            cwd: &root,
            include_workspace_context: true,
        };

        let snap = scan_instructions(&binding);
        assert!(snap.files.is_empty());
        assert!(snap.skipped.iter().any(|p| p.ends_with("AGENTS.md")));
    }

    #[test]
    fn non_canonical_cwd_stays_within_root() {
        let home = tempfile::tempdir().unwrap();
        let base = tempfile::tempdir().unwrap();
        let ws = WorkspaceId::parse("workspace-a").unwrap();
        let root = base.path().join("proj");

        write(&root.join("AGENTS.md"), "root");
        write(&root.join("sub").join("AGENTS.md"), "sub");
        // One level above the primary root; must never be read by the chain.
        write(&base.path().join("AGENTS.md"), "above-root");

        // A non-canonical cwd whose lexical components would walk above `root`.
        let cwd = root.join("sub").join("..").join("sub");
        let binding = InstructionBinding {
            home: home.path(),
            workspace: Some(WorkspaceInstructionBinding {
                id: &ws,
                primary_root: Some(&root),
            }),
            cwd: &cwd,
            include_workspace_context: true,
        };

        let snap = scan_instructions(&binding);
        let chain: Vec<_> = snap
            .files
            .iter()
            .filter(|f| f.scope == InstructionScope::Chain)
            .map(|f| f.content.as_str())
            .collect();
        assert_eq!(chain, ["root", "sub"]);
        assert!(snap.files.iter().all(|f| f.content != "above-root"));
    }

    #[test]
    fn bound_workspace_without_primary_root_reads_cwd_only() {
        let home = tempfile::tempdir().unwrap();
        let ws = WorkspaceId::parse("workspace-a").unwrap();
        let cwd = home.path().join("somewhere");

        write(&cwd.join("AGENTS.md"), "cwd");

        let binding = InstructionBinding {
            home: home.path(),
            workspace: Some(WorkspaceInstructionBinding {
                id: &ws,
                primary_root: None,
            }),
            cwd: &cwd,
            include_workspace_context: true,
        };

        let snap = scan_instructions(&binding);
        let chain: Vec<_> = snap
            .files
            .iter()
            .filter(|f| f.scope == InstructionScope::Chain)
            .map(|f| f.content.as_str())
            .collect();
        assert_eq!(chain, ["cwd"]);
        assert_eq!(snap.files.last().unwrap().logical_path, "AGENTS.md");
    }

    #[test]
    fn ac4_a_closed_binding_skips_the_checkout_chain_but_keeps_user_files() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("data");
        let root = dir.path().join("project");
        write(&home.join("AGENTS.md"), "user rules");
        write(&root.join("AGENTS.md"), "checkout rules");
        let binding = InstructionBinding {
            home: &home,
            workspace: Some(WorkspaceInstructionBinding {
                id: &WorkspaceId::parse("proj").unwrap(),
                primary_root: Some(&root),
            }),
            cwd: &root,
            include_workspace_context: false,
        };
        let snap = scan_instructions(&binding);
        assert!(
            snap.files.iter().any(|file| file.content == "user rules"),
            "{:?}",
            snap.files
        );
        assert!(
            !snap
                .files
                .iter()
                .any(|file| file.scope == InstructionScope::Chain),
            "{:?}",
            snap.files
        );
    }
}
