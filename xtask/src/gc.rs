//! `clean-gc`: collect orphaned build artifacts from the target directory.
//!
//! An artifact file in `<profile>/deps` belongs to the unit whose fingerprint
//! directory `<profile>/.fingerprint/<name>-<hash>` carries the same 16-hex
//! hash. When cargo invalidates a unit, it rebuilds it under a new hash and
//! never deletes the dead generation's files. Matching each file's hash
//! against the fingerprint set finds exactly those dead files. An mtime-based
//! sweep cannot do this: it cannot tell a dead generation from a live
//! artifact that has not been rebuilt in a while.
//!
//! The same directory also accumulates `*.rcgu.o` files, rustc's
//! per-codegen-unit object files left behind after linking. They are pure
//! scratch once a build has finished, so a build-free moment is enough to
//! remove them.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const USAGE: &str = "\
usage: cargo xtask clean-gc [--dry-run] [--target-dir <path>]

options:
  --dry-run              list what would be removed instead of removing it
  --target-dir <path>    target directory (default: $CARGO_TARGET_DIR or <workspace>/target)";

/// One removable artifact file and its size in bytes.
#[derive(Debug, PartialEq, Eq)]
struct Orphan {
    path: PathBuf,
    bytes: u64,
}

/// The 16-hex unit hash at the tail of an artifact or fingerprint name, if any.
///
/// `libadler2-6d7e8f41a4ed4221.rlib`, `channel_startup-6790a3a0b9068974`, and
/// the fingerprint directory `adler2-6d7e8f41a4ed4221` all parse; a name
/// without a `-<16 hex>` tail does not.
fn unit_hash(name: &str) -> Option<&str> {
    let stem = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => stem,
        _ => name,
    };
    let (front, hash) = stem.rsplit_once('-')?;
    if front.is_empty() || hash.len() != 16 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(hash)
}

/// Dead files in `deps_dir`: artifacts whose unit hash matches no fingerprint
/// directory, plus `*.rcgu.o` codegen scratch.
///
/// Other files without a hash tail are skipped: the tool removes only what it
/// can attribute to a dead generation or positively identify as scratch.
fn collect(deps_dir: &Path, fingerprint_dir: &Path) -> io::Result<Vec<Orphan>> {
    let mut live = HashSet::new();
    for entry in fs::read_dir(fingerprint_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && let Some(hash) = unit_hash(&file_name(&entry)?)
        {
            live.insert(hash.to_owned());
        }
    }
    let mut orphans = Vec::new();
    for entry in fs::read_dir(deps_dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = file_name(&entry)?;
        if name.ends_with(".rcgu.o") {
            let bytes = entry.metadata()?.len();
            orphans.push(Orphan {
                path: entry.path(),
                bytes,
            });
            continue;
        }
        let Some(hash) = unit_hash(&name) else {
            continue;
        };
        if !live.contains(hash) {
            let bytes = entry.metadata()?.len();
            orphans.push(Orphan {
                path: entry.path(),
                bytes,
            });
        }
    }
    orphans.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(orphans)
}

/// Directories under `root` that hold both `deps` and `.fingerprint`: the
/// standard `target/<profile>`, the cross layout `target/<triple>/<profile>`,
/// and any custom profile, at up to two levels below the root.
fn profile_dirs(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut candidates = vec![root.to_path_buf()];
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let child = entry.path();
        candidates.push(child.clone());
        for grandchild in fs::read_dir(&child)? {
            let grandchild = grandchild?;
            if grandchild.file_type()?.is_dir() {
                candidates.push(grandchild.path());
            }
        }
    }
    candidates.sort();
    Ok(candidates
        .into_iter()
        .filter(|dir| dir.join("deps").is_dir() && dir.join(".fingerprint").is_dir())
        .collect())
}

/// True while any `rustc` process is running. `cargo xtask` itself never
/// compiles while the subcommand executes, so a sighting means a real build
/// is in flight. A missing `pgrep` fails open: the task-end gate in AGENTS.md
/// is the primary safeguard.
fn build_in_progress() -> bool {
    let Ok(output) = Command::new("pgrep").args(["-x", "rustc"]).output() else {
        return false;
    };
    !output.stdout.is_empty()
}

/// `--target-dir`, else `$CARGO_TARGET_DIR`, else the workspace `target`.
fn resolve_target_dir(flag: Option<&PathBuf>) -> PathBuf {
    let raw = match flag {
        Some(path) => path.clone(),
        None => match std::env::var("CARGO_TARGET_DIR") {
            Ok(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => {
                return Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("..")
                    .join("target");
            }
        },
    };
    if raw.is_absolute() {
        raw
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(raw),
            Err(_) => raw,
        }
    }
}

fn file_name(entry: &fs::DirEntry) -> io::Result<String> {
    Ok(entry.file_name().to_string_lossy().into_owned())
}

/// `clean-gc [--dry-run] [--target-dir <path>]`.
pub fn run(args: &[String]) -> ExitCode {
    let mut dry_run = false;
    let mut target_dir: Option<PathBuf> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--dry-run" => dry_run = true,
            "--target-dir" => {
                let Some(path) = args.get(index + 1) else {
                    eprintln!("clean-gc: --target-dir needs a path");
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                };
                target_dir = Some(PathBuf::from(path));
                index += 1;
            }
            other => {
                eprintln!("xtask: unknown flag `{other}`");
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
        index += 1;
    }

    if build_in_progress() {
        eprintln!("clean-gc: rustc is running; refusing to collect while a build may be in flight");
        return ExitCode::from(2);
    }

    let root = resolve_target_dir(target_dir.as_ref());
    let profiles = match profile_dirs(&root) {
        Ok(profiles) => profiles,
        Err(error) => {
            eprintln!("clean-gc: {}: {error}", root.display());
            return ExitCode::from(2);
        }
    };
    if profiles.is_empty() {
        eprintln!(
            "clean-gc: no profile directory found under {}",
            root.display()
        );
        return ExitCode::from(2);
    }

    let mut any_failure = false;
    for profile in &profiles {
        let deps_dir = profile.join("deps");
        let fingerprint_dir = profile.join(".fingerprint");
        let orphans = match collect(&deps_dir, &fingerprint_dir) {
            Ok(orphans) => orphans,
            Err(error) => {
                eprintln!("clean-gc: {}: {error}", deps_dir.display());
                return ExitCode::from(2);
            }
        };
        let total_bytes: u64 = orphans.iter().map(|orphan| orphan.bytes).sum();
        if dry_run {
            println!(
                "clean-gc (dry run): would remove {} files, {} bytes from {}",
                orphans.len(),
                total_bytes,
                deps_dir.display()
            );
            continue;
        }
        let mut removed_files = 0usize;
        let mut removed_bytes = 0u64;
        for orphan in &orphans {
            match fs::remove_file(&orphan.path) {
                Ok(()) => {
                    removed_files += 1;
                    removed_bytes += orphan.bytes;
                }
                Err(error) => {
                    any_failure = true;
                    eprintln!("clean-gc: {}: {error}", orphan.path.display());
                }
            }
        }
        println!(
            "clean-gc: removed {} files, {} bytes from {}",
            removed_files,
            removed_bytes,
            deps_dir.display()
        );
    }
    if any_failure {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_hash_parses_artifact_names() {
        assert_eq!(
            unit_hash("libadler2-6d7e8f41a4ed4221.rlib"),
            Some("6d7e8f41a4ed4221")
        );
        assert_eq!(
            unit_hash("libadler2-6d7e8f41a4ed4221.rmeta"),
            Some("6d7e8f41a4ed4221")
        );
        assert_eq!(
            unit_hash("libadler2-6d7e8f41a4ed4221.d"),
            Some("6d7e8f41a4ed4221")
        );
        assert_eq!(
            unit_hash("channel_startup-6790a3a0b9068974"),
            Some("6790a3a0b9068974")
        );
        assert_eq!(
            unit_hash("adler2-6d7e8f41a4ed4221"),
            Some("6d7e8f41a4ed4221")
        );
    }

    #[test]
    fn unit_hash_rejects_names_without_a_hash_tail() {
        assert_eq!(unit_hash("libplain.rlib"), None);
        assert_eq!(unit_hash("nohash-123"), None);
        assert_eq!(unit_hash("short-6d7e8f41"), None);
        assert_eq!(unit_hash("x-6d7e8f41a4ed422z"), None);
        assert_eq!(unit_hash("-6d7e8f41a4ed4221"), None);
    }

    #[test]
    fn collect_finds_only_unattributed_files() {
        let tmp = tempfile::tempdir().unwrap();
        let fingerprint = tmp.path().join(".fingerprint");
        let deps = tmp.path().join("deps");
        fs::create_dir_all(&fingerprint).unwrap();
        fs::create_dir_all(&deps).unwrap();
        fs::create_dir_all(fingerprint.join("adler2-6d7e8f41a4ed4221")).unwrap();
        fs::create_dir_all(fingerprint.join("daemon-e0769f7377c9f074")).unwrap();
        fs::write(deps.join("libadler2-6d7e8f41a4ed4221.rlib"), b"live rlib").unwrap();
        fs::write(deps.join("libadler2-6d7e8f41a4ed4221.rmeta"), b"live rmeta").unwrap();
        fs::write(deps.join("daemon-e0769f7377c9f074"), b"live bin").unwrap();
        fs::write(deps.join("libdead-1111111111111111.rlib"), b"dead").unwrap();
        fs::write(deps.join("libdead-1111111111111111.d"), b"dead d").unwrap();
        fs::write(deps.join("adler2-6d7e8f41a4ed4221.x.1.rcgu.o"), b"scratch").unwrap();
        fs::write(deps.join("libunattributed.rlib"), b"kept").unwrap();

        let orphans = collect(&deps, &fingerprint).unwrap();
        assert_eq!(
            orphans,
            vec![
                Orphan {
                    path: deps.join("adler2-6d7e8f41a4ed4221.x.1.rcgu.o"),
                    bytes: 7
                },
                Orphan {
                    path: deps.join("libdead-1111111111111111.d"),
                    bytes: 6
                },
                Orphan {
                    path: deps.join("libdead-1111111111111111.rlib"),
                    bytes: 4
                },
            ]
        );
    }

    #[test]
    fn profile_dirs_finds_nested_profiles() {
        let tmp = tempfile::tempdir().unwrap();
        for rel in ["debug", "aarch64-apple-darwin/release"] {
            let dir = tmp.path().join(rel);
            fs::create_dir_all(dir.join("deps")).unwrap();
            fs::create_dir_all(dir.join(".fingerprint")).unwrap();
        }
        fs::create_dir_all(tmp.path().join("empty")).unwrap();
        assert_eq!(
            profile_dirs(tmp.path()).unwrap(),
            vec![
                tmp.path().join("aarch64-apple-darwin/release"),
                tmp.path().join("debug"),
            ]
        );
    }
}
