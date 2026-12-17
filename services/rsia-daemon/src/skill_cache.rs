//! Process-wide skill catalog cache.
//!
//! Scanning every skill root on every turn would re-read the same `SKILL.md`
//! files over and over. The cache scans each root at most once per filesystem
//! signature change and merges the cached partitions into the frozen snapshot a
//! turn consumes.
//!
//! Signatures are filesystem metadata only (mtime, ctime, size, inode), so the
//! cache never holds a scan across a signature check. When a skill file is
//! rewritten without changing any of those fields the change is invisible, which
//! matches the "one scan per changed partition" contract; a same-size rewrite
//! still moves ctime.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rsia_core::context::{SkillLimits, SkillRoots, merge_skill_snapshots_with_roots};
use rsia_core::domain::ResolvedWorkspace;
use rsia_extension::snapshot::{SkillScope, SkillSnapshot, SkillSource};
use rsia_protocol::WorkspaceId;
use rsia_storage::DataPaths;

/// One workspace the process has observed and `skills.list` serves.
///
/// `primary_root` is the workspace's primary root (`W.root`); `skills.list`
/// scans its `.agents/skills` directory. `listed` records whether the workspace
/// is registered in the workspace list: only a listed workspace contributes its
/// central skill root, while every known workspace (ephemeral or not) has its
/// primary root scanned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownWorkspace {
    /// The workspace the entry describes.
    pub id: WorkspaceId,
    /// The workspace's primary root, whose `.agents/skills` is the third source.
    pub primary_root: PathBuf,
    /// Whether the workspace is in the workspace list.
    pub listed: bool,
}

impl KnownWorkspace {
    /// The cache entry for one resolved workspace generation.
    ///
    /// `None` when the generation declares no root: such a workspace has no
    /// `.agents/skills` to scan, and a turn for it fails before reaching the
    /// cache, so attach records nothing rather than inventing a root.
    #[must_use]
    pub fn from_generation(generation: &ResolvedWorkspace, listed: bool) -> Option<Self> {
        Some(Self {
            id: generation.workspace_id.clone(),
            primary_root: generation.primary_root()?.to_path_buf(),
            listed,
        })
    }
}

/// The global skill root alone.
///
/// A turn reads the global partition through [`skill_roots`], which composes it
/// with the workspace roots. An unbound `skills.list` reads it once here and
/// then adds each workspace's [`workspace_skill_roots`], so the global
/// partition is stat-ed and merged once rather than once per known workspace.
#[must_use]
pub fn global_skill_roots(paths: &DataPaths) -> SkillRoots {
    SkillRoots {
        global: Some(paths.skills.clone()),
        workspace: None,
        project_root: None,
        include_global: true,
    }
}

/// The roots a turn, or a bound session's `skills.list`, reads: the global
/// root, and — when the workspace is listed — its central skills. The project
/// root's third source is scanned either way (spec 34.3 §3.1 rule 4, v2.1).
///
/// `project_root` is the workspace's primary root (`W.root`); the third source
/// lives in its `.agents/skills` directory, the cross-tool shared convention.
/// An unlisted or ephemeral workspace has no central source, so the workspace
/// id is ignored, but the project root is still scanned.
#[must_use]
pub fn skill_roots(
    paths: &DataPaths,
    workspace: Option<WorkspaceId>,
    project_root: Option<&Path>,
) -> SkillRoots {
    SkillRoots {
        global: Some(paths.skills.clone()),
        workspace: workspace
            .as_ref()
            .map(|id| paths.workspace_skills(id.clone())),
        project_root: project_root.map(|root| root.join(".agents").join("skills")),
        include_global: true,
    }
}

/// The roots one known workspace contributes beyond the global partition: its
/// central skills when `workspace` is `Some`, and its primary root's
/// `.agents/skills` third source.
///
/// `skills.list` reads the global partition once through
/// [`global_skill_roots`] and then adds these per workspace, so the global
/// partition is not re-stat and re-merged once per workspace.
#[must_use]
pub fn workspace_skill_roots(
    paths: &DataPaths,
    workspace: Option<WorkspaceId>,
    project_root: Option<&Path>,
) -> SkillRoots {
    SkillRoots {
        global: None,
        workspace: workspace
            .as_ref()
            .map(|id| paths.workspace_skills(id.clone())),
        project_root: project_root.map(|root| root.join(".agents").join("skills")),
        include_global: false,
    }
}

/// Scans one skill root into a snapshot of just that root.
///
/// The trait exists so tests can observe and replace the disk scan; production
/// code uses the default implementation through [`SkillCache::new`].
pub trait SkillScan: Send + Sync {
    /// Scan `root` for skills in `scope`, tagged with `source`.
    ///
    /// Two roots can share a scope (central and project root are both
    /// `Workspace`), so the source is part of a partition's identity.
    fn scan_root(&self, root: &Path, scope: SkillScope, source: SkillSource) -> SkillSnapshot;
}

/// The production scanner: the core root scan with the default limits.
struct DiskScan;

impl SkillScan for DiskScan {
    fn scan_root(&self, root: &Path, scope: SkillScope, source: SkillSource) -> SkillSnapshot {
        rsia_core::context::scan_skill_root(root, scope, source, &SkillLimits::default())
    }
}

/// One root's cache identity.
#[derive(Clone, PartialEq, Eq, Hash)]
struct PartitionKey {
    root: PathBuf,
    scope: SkillScope,
    source: SkillSource,
}

/// The cached scan of one root and the signature it was taken under.
struct PartitionEntry {
    signature: u64,
    snapshot: Arc<SkillSnapshot>,
}

/// The merge identity: all three roots plus whether the global one participates.
#[derive(Clone, PartialEq, Eq, Hash)]
struct SkillCacheKey {
    global: Option<PathBuf>,
    workspace: Option<PathBuf>,
    project_root: Option<PathBuf>,
    include_global: bool,
}

/// The cached merge of the partitions named by a [`SkillCacheKey`].
struct MergedEntry {
    signature: u64,
    snapshot: Arc<SkillSnapshot>,
}

/// A process-wide cache of per-root skill scans and their merged catalog.
///
/// `snapshot` recomputes the filesystem signature of each requested partition,
/// rescans only the changed roots, and returns the same `Arc` while nothing
/// changed, so downstream turn snapshots stay cheap.
///
/// The cache applies [`SkillLimits::default`] both while scanning and while
/// merging, so a cached snapshot is exactly what
/// [`rsia_core::context::scan_skills`] would have produced.
pub struct SkillCache {
    scanner: Arc<dyn SkillScan>,
    partitions: Mutex<HashMap<PartitionKey, PartitionEntry>>,
    merged: Mutex<HashMap<SkillCacheKey, MergedEntry>>,
    known: Mutex<BTreeMap<WorkspaceId, KnownWorkspace>>,
}

impl Default for SkillCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SkillCache {
    /// A cache over real filesystem scans.
    #[must_use]
    pub fn new() -> Self {
        Self::with_scanner(Arc::new(DiskScan))
    }

    /// A cache over the supplied scanner.
    #[must_use]
    pub fn with_scanner(scanner: Arc<dyn SkillScan>) -> Self {
        Self {
            scanner,
            partitions: Mutex::new(HashMap::new()),
            merged: Mutex::new(HashMap::new()),
            known: Mutex::new(BTreeMap::new()),
        }
    }

    /// Record a workspace and its primary root, so `skills.list` can enumerate
    /// the roots the process serves without a scan. A later note for the same
    /// id replaces the earlier entry, so the map grows with the number of
    /// distinct workspaces the daemon has served, not with sessions or turns.
    pub fn note_workspace(&self, workspace: KnownWorkspace) {
        crate::sync::lock(&self.known).insert(workspace.id.clone(), workspace);
    }

    /// The workspaces noted so far, ascending by id.
    #[must_use]
    pub fn known_workspaces(&self) -> Vec<KnownWorkspace> {
        crate::sync::lock(&self.known).values().cloned().collect()
    }

    /// The frozen merged catalog for `roots`, reusing cached partitions and the
    /// cached merge while every signature matches.
    #[must_use]
    pub fn snapshot(&self, roots: &SkillRoots) -> Arc<SkillSnapshot> {
        // The partition order is central, global, then project root, matching
        // the shadowing contract of the merge.
        let mut requested: Vec<(PathBuf, SkillScope, SkillSource)> = Vec::new();
        if let Some(root) = &roots.workspace {
            requested.push((root.clone(), SkillScope::Workspace, SkillSource::Central));
        }
        if roots.include_global
            && let Some(root) = &roots.global
        {
            requested.push((root.clone(), SkillScope::Global, SkillSource::Global));
        }
        if let Some(root) = &roots.project_root {
            requested.push((
                root.clone(),
                SkillScope::Workspace,
                SkillSource::ProjectRoot,
            ));
        }

        // Signatures touch the disk but no lock; scans below take the lock only
        // to read or insert an entry.
        let signatures: Vec<u64> = requested
            .iter()
            .map(|(root, _, _)| partition_signature(root))
            .collect();

        let mut parts: Vec<(Arc<SkillSnapshot>, Option<PathBuf>)> =
            Vec::with_capacity(requested.len());
        let mut partition_signatures: Vec<(SkillSource, u64)> = Vec::with_capacity(requested.len());
        for ((root, scope, source), signature) in requested.into_iter().zip(signatures) {
            let key = PartitionKey {
                root: root.clone(),
                scope,
                source,
            };
            let cached = crate::sync::lock(&self.partitions)
                .get(&key)
                .and_then(|entry| (entry.signature == signature).then(|| entry.snapshot.clone()));
            let snapshot = match cached {
                Some(snapshot) => snapshot,
                None => {
                    let scanned = Arc::new(self.scanner.scan_root(&root, scope, source));
                    crate::sync::lock(&self.partitions).insert(
                        key,
                        PartitionEntry {
                            signature,
                            snapshot: scanned.clone(),
                        },
                    );
                    scanned
                }
            };
            parts.push((snapshot, Some(root)));
            partition_signatures.push((source, signature));
        }

        let signature_of = |source: SkillSource| {
            partition_signatures
                .iter()
                .find(|(candidate, _)| *candidate == source)
                .map(|(_, signature)| *signature)
        };
        let signature = combined_signature(
            roots.include_global,
            signature_of(SkillSource::Central),
            signature_of(SkillSource::Global),
            signature_of(SkillSource::ProjectRoot),
        );

        let key = SkillCacheKey {
            global: roots.global.clone(),
            workspace: roots.workspace.clone(),
            project_root: roots.project_root.clone(),
            include_global: roots.include_global,
        };

        let cached = crate::sync::lock(&self.merged)
            .get(&key)
            .and_then(|entry| (entry.signature == signature).then(|| entry.snapshot.clone()));
        if let Some(snapshot) = cached {
            return snapshot;
        }

        let borrowed: Vec<(&SkillSnapshot, Option<&Path>)> = parts
            .iter()
            .map(|(snapshot, root)| (snapshot.as_ref(), root.as_deref()))
            .collect();
        let merged = Arc::new(merge_skill_snapshots_with_roots(
            &borrowed,
            roots.include_global,
            &SkillLimits::default(),
        ));
        crate::sync::lock(&self.merged).insert(
            key,
            MergedEntry {
                signature,
                snapshot: merged.clone(),
            },
        );
        merged
    }

    /// The merged catalog's skill names, sorted by name.
    #[must_use]
    pub fn names(&self, roots: &SkillRoots) -> Vec<String> {
        self.snapshot(roots)
            .entries
            .iter()
            .map(|entry| entry.name.clone())
            .collect()
    }
}

/// A filesystem signature of one skill root and its `SKILL.md` files.
///
/// Only metadata is hashed, so the check is cheap and never reads file bodies.
/// The root's own metadata catches a directory being added or removed; each
/// child's `SKILL.md` metadata catches edits and replacements.
pub(crate) fn partition_signature(root: &Path) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    let mut fields: Vec<(String, u64, u64, u64, u64)> = Vec::new();
    if let Ok(meta) = fs::metadata(root) {
        fields.push((
            String::new(),
            mtime_ns(&meta),
            ctime_ns(&meta),
            meta.len(),
            inode(&meta),
        ));
    }
    if let Ok(read) = fs::read_dir(root) {
        for entry in read.flatten() {
            let path = entry.path().join("SKILL.md");
            if let Ok(meta) = fs::metadata(&path) {
                fields.push((
                    entry.file_name().to_string_lossy().into_owned(),
                    mtime_ns(&meta),
                    ctime_ns(&meta),
                    meta.len(),
                    inode(&meta),
                ));
            }
        }
    }
    fields.sort();
    fields.hash(&mut hasher);
    hasher.finish()
}

/// Hash the merge inputs into one signature.
fn combined_signature(
    include_global: bool,
    central: Option<u64>,
    global: Option<u64>,
    project_root: Option<u64>,
) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    include_global.hash(&mut hasher);
    central.hash(&mut hasher);
    global.hash(&mut hasher);
    project_root.hash(&mut hasher);
    hasher.finish()
}

/// Nanoseconds since the epoch from `mtime`.
#[cfg(unix)]
fn mtime_ns(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    timestamp_ns(meta.mtime(), meta.mtime_nsec())
}

/// Nanoseconds since the epoch from `ctime`.
#[cfg(unix)]
fn ctime_ns(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    timestamp_ns(meta.ctime(), meta.ctime_nsec())
}

/// The inode number, which changes when a file is replaced rather than edited.
#[cfg(unix)]
fn inode(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

/// Combine whole seconds and nanoseconds; pre-epoch times wrap, which only
/// changes the signature.
#[cfg(unix)]
fn timestamp_ns(secs: i64, nanos: i64) -> u64 {
    (secs as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(nanos as u64)
}

/// Non-unix platforms expose no ctime, so the signature relies on mtime and
/// size and reports ctime as zero.
#[cfg(not(unix))]
fn mtime_ns(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_nanos() as u64)
}

/// Non-unix platforms expose no ctime; see [`mtime_ns`].
#[cfg(not(unix))]
fn ctime_ns(_meta: &fs::Metadata) -> u64 {
    0
}

/// Non-unix platforms expose no inode; see [`mtime_ns`].
#[cfg(not(unix))]
fn inode(_meta: &fs::Metadata) -> u64 {
    0
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use rsia_core::context::{SkillLimits, SkillRoots, scan_skill_root};
    use rsia_extension::snapshot::{
        SkillEntry, SkillScope, SkillSkipReason, SkillSnapshot, SkillSource,
    };
    use rsia_protocol::WorkspaceId;

    use super::{KnownWorkspace, SkillCache, SkillScan};

    /// Writes `<dir>/SKILL.md`; the skill name is the directory name and the
    /// second argument is the body, so a rewrite of the same directory keeps a
    /// valid name while changing the signature.
    fn write_skill(dir: &Path, body: &str) {
        let name = dir.file_name().unwrap().to_string_lossy();
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join("SKILL.md"),
            format!("---\nname: {name}\ndescription: \"d\"\n---\n{body}"),
        )
        .unwrap();
    }

    struct CountingScan {
        calls: Mutex<Vec<PathBuf>>,
    }

    impl SkillScan for CountingScan {
        fn scan_root(&self, root: &Path, scope: SkillScope, source: SkillSource) -> SkillSnapshot {
            self.calls.lock().unwrap().push(root.to_path_buf());
            scan_skill_root(root, scope, source, &SkillLimits::default())
        }
    }

    fn roots(ws: &Path, gl: &Path, project: Option<&Path>, include_global: bool) -> SkillRoots {
        SkillRoots {
            global: Some(gl.to_path_buf()),
            workspace: Some(ws.to_path_buf()),
            project_root: project.map(Path::to_path_buf),
            include_global,
        }
    }

    #[test]
    fn an_unchanged_signature_reuses_the_same_arc() {
        let ws = tempfile::tempdir().unwrap().keep();
        write_skill(&ws.join("alpha"), "alpha");
        let cache = SkillCache::new();
        let first = cache.snapshot(&roots(&ws, &ws.join("absent"), None, false));
        let second = cache.snapshot(&roots(&ws, &ws.join("absent"), None, false));
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn a_changed_partition_is_rescanned_and_the_other_is_not() {
        let ws = tempfile::tempdir().unwrap().keep();
        let gl = tempfile::tempdir().unwrap().keep();
        write_skill(&ws.join("alpha"), "alpha");
        write_skill(&gl.join("beta"), "beta");
        let scan = Arc::new(CountingScan {
            calls: Mutex::new(Vec::new()),
        });
        let cache = SkillCache::with_scanner(scan.clone());
        drop(cache.snapshot(&roots(&ws, &gl, None, true)));
        scan.calls.lock().unwrap().clear();
        write_skill(&ws.join("alpha"), "alpha-with-longer-body");
        let snap = cache.snapshot(&roots(&ws, &gl, None, true));
        let calls = scan.calls.lock().unwrap().clone();
        assert_eq!(calls, vec![ws.clone()]);
        assert_eq!(
            snap.entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            ["alpha", "beta"]
        );
    }

    #[test]
    fn include_global_keys_do_not_share_entries() {
        let ws = tempfile::tempdir().unwrap().keep();
        let gl = tempfile::tempdir().unwrap().keep();
        write_skill(&ws.join("alpha"), "alpha");
        write_skill(&gl.join("beta"), "beta");
        let cache = SkillCache::new();
        let with = cache.names(&roots(&ws, &gl, None, true));
        let without = cache.names(&roots(&ws, &gl, None, false));
        assert_eq!(with, ["alpha", "beta"]);
        assert_eq!(without, ["alpha"]);
    }

    /// Returns a body large enough that the default merge budget drops it.
    struct HugeBodyScan;

    impl SkillScan for HugeBodyScan {
        fn scan_root(&self, _root: &Path, scope: SkillScope, source: SkillSource) -> SkillSnapshot {
            SkillSnapshot {
                entries: vec![SkillEntry {
                    name: "alpha".to_string(),
                    description: "d".to_string(),
                    scope,
                    source,
                    body: "b".repeat(9 * 1024 * 1024),
                    canonical_dir: None,
                }],
                skipped: Vec::new(),
                include_global: false,
            }
        }
    }

    #[test]
    fn body_budget_skip_keeps_the_absolute_source_path() {
        let ws = tempfile::tempdir().unwrap().keep();
        fs::create_dir_all(ws.join("alpha")).unwrap();
        let cache = SkillCache::with_scanner(Arc::new(HugeBodyScan));
        let snap = cache.snapshot(&roots(&ws, &ws.join("absent"), None, false));
        let skip = snap
            .skipped
            .iter()
            .find(|s| s.reason == SkillSkipReason::BodyBudget)
            .expect("the huge body exceeds the default merge budget");
        assert!(
            skip.path.starts_with(ws.to_str().unwrap()),
            "expected an absolute source path, got {:?}",
            skip.path
        );
        assert!(skip.path.ends_with("alpha/SKILL.md"));
    }

    #[test]
    fn the_cache_merges_central_global_and_project_roots() {
        let central = tempfile::tempdir().unwrap().keep();
        let global = tempfile::tempdir().unwrap().keep();
        let project = tempfile::tempdir().unwrap().keep();
        write_skill(&central.join("same"), "central");
        write_skill(&global.join("same"), "global");
        write_skill(&project.join("same"), "project");

        let scan = Arc::new(CountingScan {
            calls: Mutex::new(Vec::new()),
        });
        let cache = SkillCache::with_scanner(scan.clone());
        let snap = cache.snapshot(&roots(&central, &global, Some(&project), true));

        assert_eq!(
            snap.entries
                .iter()
                .map(|entry| (entry.name.as_str(), entry.source))
                .collect::<Vec<_>>(),
            [("same", SkillSource::Central)]
        );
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

        // Only the project partition carries the changed `SKILL.md`, so only it
        // is rescanned: its key includes the source, not just the scope.
        scan.calls.lock().unwrap().clear();
        write_skill(&project.join("same"), "project-with-a-longer-body");
        // A skill that exists only under the project root: a stale merged
        // snapshot would omit it, so this pins `combined_signature` covering
        // the project partition.
        write_skill(&project.join("only-project"), "project-only");
        let rescanned = cache.snapshot(&roots(&central, &global, Some(&project), true));
        let calls = scan.calls.lock().unwrap().clone();
        assert_eq!(calls, vec![project.clone()]);
        assert_eq!(
            rescanned
                .entries
                .iter()
                .find(|entry| entry.name == "same")
                .map(|entry| entry.source),
            Some(SkillSource::Central)
        );
        assert!(
            rescanned
                .entries
                .iter()
                .any(|entry| entry.name == "only-project"
                    && entry.source == SkillSource::ProjectRoot),
            "the merged snapshot is invalidated by a project-root change"
        );

        // Without the project root the same cache returns no project entries:
        // the merge key carries the path, not just the other two roots.
        let without = cache.snapshot(&roots(&central, &global, None, true));
        assert!(
            !without
                .entries
                .iter()
                .any(|entry| entry.name == "only-project"),
            "a merge without the project root cannot carry its entries"
        );
    }

    #[test]
    fn include_global_false_still_scans_the_central_and_project_roots() {
        let central = tempfile::tempdir().unwrap().keep();
        let global = tempfile::tempdir().unwrap().keep();
        let project = tempfile::tempdir().unwrap().keep();
        write_skill(&central.join("c"), "central");
        write_skill(&global.join("g"), "global");
        write_skill(&project.join("p"), "project");
        let cache = SkillCache::new();

        let names = cache.names(&roots(&central, &global, Some(&project), false));
        assert_eq!(names, ["c", "p"]);
    }

    #[test]
    fn known_workspaces_are_sorted_and_deduplicated() {
        let cache = SkillCache::new();
        let first = WorkspaceId::parse("workspace-a").unwrap();
        let second = WorkspaceId::parse("workspace-b").unwrap();
        let first_root = PathBuf::from("/roots/a");
        cache.note_workspace(KnownWorkspace {
            id: second.clone(),
            primary_root: PathBuf::from("/roots/b"),
            listed: false,
        });
        cache.note_workspace(KnownWorkspace {
            id: first.clone(),
            primary_root: first_root.clone(),
            listed: true,
        });
        // A second write for the same id replaces its primary root.
        cache.note_workspace(KnownWorkspace {
            id: second.clone(),
            primary_root: PathBuf::from("/roots/b-updated"),
            listed: true,
        });
        assert_eq!(
            cache.known_workspaces(),
            vec![
                KnownWorkspace {
                    id: first,
                    primary_root: first_root,
                    listed: true,
                },
                KnownWorkspace {
                    id: second,
                    primary_root: PathBuf::from("/roots/b-updated"),
                    listed: true,
                },
            ],
            "ascending by id, one entry per id, latest root wins"
        );
    }
}
