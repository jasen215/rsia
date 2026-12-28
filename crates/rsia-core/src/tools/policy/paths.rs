//! Path authorization against the frozen workspace roots (spec 45 rule 3, 45.2 §3.3).

use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use rsia_protocol::RootMode;

use crate::context::turn_context::TurnContext;
use crate::domain::WorkspaceRoot;
use crate::permissions::{CREDENTIAL_PATHS, internal_workspace_id, is_internal_workspace_root};
use crate::permissions::{ClassifiedPath, PathClass, is_protected_data_path};
use crate::tools::shell::spill::{is_private_metadata, spill_base};

use super::error::{PathEscapeCause, PolicyError};
use super::hook::{Access, PathCheck};

/// The platform system directories no tool may touch, whatever the rules say.
///
/// `/` and `/Users` are ancestors rather than targets and are absent on
/// purpose: denying them would deny every workspace below them.
const SYSTEM_DENY_ROOTS: &[&str] = &[
    "/etc", "/usr", "/bin", "/sbin", "/boot", "/System", "/Library",
];

/// The frozen workspace roots a gate authorises paths against.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceRoots {
    roots: Vec<WorkspaceRoot>,
}

impl WorkspaceRoots {
    /// Roots from the pinned workspace generation.
    #[must_use]
    pub fn new(roots: Vec<WorkspaceRoot>) -> Self {
        Self { roots }
    }

    /// The underlying roots, in workspace order.
    #[must_use]
    pub fn as_slice(&self) -> &[WorkspaceRoot] {
        &self.roots
    }
}

impl From<Vec<WorkspaceRoot>> for WorkspaceRoots {
    fn from(roots: Vec<WorkspaceRoot>) -> Self {
        Self::new(roots)
    }
}

/// The paths no tool may touch regardless of the workspace roots or rules
/// (spec 45.2 §3.3).
///
/// This is the hardline deny set of the older 07/52 checks: the data root, the
/// home credential paths (including the macOS keychain store), the
/// Windows system directory, and the platform system directories.
#[derive(Debug, Clone, Default)]
pub struct PathDenySet {
    paths: Vec<PathBuf>,
    /// Platform system directories, denied for writes and (strictly) reads.
    system: Vec<PathBuf>,
    /// The data-root entry among `paths`, so the internal-workspace carve-out
    /// can be applied without matching a credential or system entry.
    data_root: Option<PathBuf>,
    /// The turn's frozen internal roots. Only a target inside one of these is
    /// allowed below the data root.
    internal_roots: Vec<PathBuf>,
    /// Canonical skill directories below `data_root` that are exempted for
    /// read-only access (`Access::Read`).
    allowed_data_read_dirs: Vec<PathBuf>,
    /// Canonical per-turn spill directories below `<data_root>/tmp/spill`
    /// that are exempted for read-only access (`Access::Read`).
    allowed_spill_dirs: Vec<PathBuf>,
    /// Whether `with_bound_workspace_roots` has already explicitly bound this
    /// set to a turn's frozen workspace roots.
    bound: bool,
}

impl PathDenySet {
    /// A set that denies nothing.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// A set denying the data root, the home credential paths, the macOS
    /// keychain store, the Windows system directory, and the platform system
    /// directories.
    ///
    /// Every entry is canonicalized when it exists; a missing directory
    /// contributes nothing.
    #[must_use]
    pub fn from_environment(data_root: &Path, home: Option<&Path>) -> Self {
        let mut paths = Vec::new();
        let mut system = Vec::new();
        let data_root = fs::canonicalize(data_root).ok();
        if let Some(root) = &data_root {
            paths.push(root.clone());
        }
        if let Some(home) = home {
            for credential in CREDENTIAL_PATHS {
                push_existing(&mut paths, &home.join(credential));
            }
            #[cfg(target_os = "macos")]
            push_existing(&mut paths, &home.join("Library/Keychains"));
        }
        if let Some(system_root) = std::env::var_os("SystemRoot") {
            push_existing(&mut system, &Path::new(&system_root).join("System32"));
        }
        for root in SYSTEM_DENY_ROOTS {
            push_existing(&mut system, Path::new(root));
        }
        Self {
            paths,
            system,
            data_root,
            internal_roots: Vec::new(),
            allowed_data_read_dirs: Vec::new(),
            allowed_spill_dirs: Vec::new(),
            bound: false,
        }
    }

    /// Bind the turn's frozen workspace roots. Only an exact internal root
    /// (`<data_root>/workspaces/<valid user id>`) is recorded, so a symlinked
    /// root or an external root never opens a data-root path.
    #[must_use]
    pub fn with_bound_workspace_roots(mut self, roots: &[WorkspaceRoot]) -> Self {
        self.bound = true;
        let Some(data_root) = self.data_root.as_deref() else {
            return self;
        };
        self.internal_roots = roots
            .iter()
            .filter(|root| is_internal_workspace_root(&root.path, data_root))
            .filter_map(|root| fs::canonicalize(&root.path).ok())
            .collect();
        let bound = self.internal_roots.clone();
        self.allowed_data_read_dirs.retain(|dir| {
            let Ok(relative) = dir.strip_prefix(data_root) else {
                return false;
            };
            let mut components = relative.components();
            match (components.next(), components.next(), components.next()) {
                (
                    Some(Component::Normal(first)),
                    Some(Component::Normal(ws_id)),
                    Some(Component::Normal(_)),
                ) if first == "workspaces" => {
                    let ws_root = data_root.join("workspaces").join(ws_id);
                    bound.iter().any(|root| root == &ws_root)
                }
                _ => true,
            }
        });
        self
    }

    /// Allow read-only access (`Access::Read`) inside validated, canonical
    /// internal skill directories under `data_root`.
    ///
    /// Entries that are missing, relative, symlinked, not directories, under
    /// system/credential/protected paths, or outside the exact skill directory
    /// shape (`<data_root>/skills/<skill>` or
    /// `<data_root>/workspaces/<valid user id>/skills/<skill>`) are ignored.
    #[must_use]
    pub fn with_allowed_data_read_dirs(mut self, canonical_dirs: &[PathBuf]) -> Self {
        let Some(data_root) = self.data_root.as_deref() else {
            return self;
        };
        for candidate in canonical_dirs {
            if let Some(resolved) = self.allowed_read_dir(candidate, data_root, |resolved, _| {
                is_allowed_skill_dir(resolved, data_root)
            }) && !self.allowed_data_read_dirs.contains(&resolved)
            {
                self.allowed_data_read_dirs.push(resolved);
            }
        }
        self
    }

    /// Allow read-only access (`Access::Read`) inside validated per-turn spill
    /// directories below `<data_root>/tmp/spill` (spec 52.3 §3.4 item 2).
    ///
    /// Entries that are relative, contain `.` or `..`, are symlinks or not
    /// real owner-only directories, whose parent is not the spill base, or
    /// that sit under system, credential, or protected paths are ignored.
    #[must_use]
    pub fn with_allowed_spill_dirs(mut self, canonical_dirs: &[PathBuf]) -> Self {
        let Some(data_root) = self.data_root.as_deref() else {
            return self;
        };
        let base = spill_base(data_root);
        for candidate in canonical_dirs {
            if let Some(resolved) =
                self.allowed_read_dir(candidate, data_root, |resolved, metadata| {
                    resolved.parent() == Some(base.as_path()) && is_private_metadata(metadata)
                })
                && !self.allowed_spill_dirs.contains(&resolved)
            {
                self.allowed_spill_dirs.push(resolved);
            }
        }
        self
    }

    /// Validates one read-exception candidate and returns its canonical path.
    fn allowed_read_dir(
        &self,
        candidate: &Path,
        data_root: &Path,
        shape: impl FnOnce(&Path, &fs::Metadata) -> bool,
    ) -> Option<PathBuf> {
        if !candidate.is_absolute()
            || candidate.parent().is_none()
            || candidate
                .components()
                .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
        {
            return None;
        }
        let metadata = fs::symlink_metadata(candidate).ok()?;
        if !metadata.file_type().is_dir() {
            return None;
        }
        let resolved = fs::canonicalize(candidate).ok()?;
        if resolved != *candidate {
            return None;
        }
        if self.in_system(&resolved)
            || self.denied_by_credentials_only(&resolved)
            || is_protected_data_path(&resolved, data_root)
            || !shape(&resolved, &metadata)
        {
            return None;
        }
        Some(resolved)
    }

    /// Whether `canonical` is denied by the strict rule (spec 45.2).
    ///
    /// The strict rule denies a system directory for both accesses.
    #[must_use]
    pub fn denies(&self, canonical: &Path) -> bool {
        self.denies_for(canonical, Access::Write)
    }

    /// Whether `canonical` is denied for the given `access` mode under the
    /// strict rule (spec 45.2).
    ///
    /// Precedence is fixed: system, credential, and protected-data paths deny
    /// every access. Only `Access::Read` inside `allowed_data_read_dirs` or
    /// `allowed_spill_dirs` bypasses the data-root fallback deny; internal-root
    /// carve-outs and `Write`/`Both` never widen into either read exemption.
    #[must_use]
    pub fn denies_for(&self, canonical: &Path, access: Access) -> bool {
        if self.in_system(canonical) || self.denied_by_credentials_only(canonical) {
            return true;
        }
        let Some(data_root) = self.data_root.as_deref() else {
            return false;
        };
        if !canonical.starts_with(data_root) {
            return false;
        }
        if is_protected_data_path(canonical, data_root) {
            return true;
        }
        if access == Access::Read
            && (self
                .allowed_data_read_dirs
                .iter()
                .any(|dir| canonical.starts_with(dir))
                || self
                    .allowed_spill_dirs
                    .iter()
                    .any(|dir| canonical.starts_with(dir)))
        {
            return false;
        }
        !self.allows_inside_internal_root(canonical)
    }

    /// Whether `canonical` is denied for a model-declared escalation root.
    ///
    /// Credentials and the data root deny both accesses; a system directory
    /// denies writes only, so `/etc/hosts` can be asked for a read (spec 45.7
    /// §3.1).
    #[must_use]
    pub fn denies_escalation(&self, canonical: &Path, access: Access) -> bool {
        self.denied_by_credentials(canonical)
            || (access == Access::Write && self.in_system(canonical))
    }

    /// Whether `canonical` is one of the platform system directories.
    fn in_system(&self, canonical: &Path) -> bool {
        self.system.iter().any(|root| canonical.starts_with(root))
    }

    /// Whether `canonical` is under a home credential path or the keychain store.
    fn denied_by_credentials_only(&self, canonical: &Path) -> bool {
        self.paths.iter().any(|denied| {
            self.data_root.as_ref().is_none_or(|root| denied != root)
                && canonical.starts_with(denied)
        })
    }

    /// The data root, credential paths, and the keychain store.
    fn denied_by_credentials(&self, canonical: &Path) -> bool {
        if self
            .data_root
            .as_ref()
            .is_some_and(|root| canonical.starts_with(root))
            && !self.allows_inside_internal_root(canonical)
        {
            return true;
        }
        self.denied_by_credentials_only(canonical)
    }

    /// Whether `canonical` is a content path inside a bound internal root.
    ///
    /// This governs reads and writes: both must not reach the registry-owned
    /// `PERMISSIONS.toml` or `generations/`. The agent must not grant itself a
    /// rule or rewrite a generation definition.
    fn allows_inside_internal_root(&self, canonical: &Path) -> bool {
        self.internal_roots.iter().any(|root| {
            canonical.starts_with(root)
                && canonical != root.join("PERMISSIONS.toml")
                && !canonical.starts_with(root.join("generations"))
        })
    }
}

/// Records `path` in its canonical form when it exists.
fn push_existing(paths: &mut Vec<PathBuf>, path: &Path) {
    if let Ok(canonical) = fs::canonicalize(path) {
        paths.push(canonical);
    }
}

/// Classifies the paths a tool call touches before it runs.
pub trait PathGuard: Send + Sync {
    /// Classifies every target, or refuses one the hardline deny set covers.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PathEscaped`] for a target that cannot be
    /// canonicalized, a hardline deny hit, or a symlink escape.
    fn classify(
        &self,
        checks: &[PathCheck],
        ctx: &TurnContext,
    ) -> Result<Vec<ClassifiedPath>, PolicyError>;
}

/// The reference roots-containment guard (spec 45 rule 3).
///
/// Canonicalizes each target and classifies it as inside the most specific
/// workspace root or as external. It only refuses a target it cannot
/// canonicalize, one the hardline deny set covers, or one that escapes its
/// workspace root through a symlink.
pub struct RootsGuard {
    roots: WorkspaceRoots,
    deny: PathDenySet,
}

impl RootsGuard {
    /// A guard over the given workspace roots with no hardline deny set.
    #[must_use]
    pub fn new(roots: WorkspaceRoots) -> Self {
        Self {
            roots,
            deny: PathDenySet::empty(),
        }
    }

    /// A guard over the given roots that also refuses `deny`.
    #[must_use]
    pub fn with_deny_set(roots: WorkspaceRoots, deny: PathDenySet) -> Self {
        let deny = if deny.bound {
            deny
        } else {
            deny.with_bound_workspace_roots(roots.as_slice())
        };
        Self { roots, deny }
    }

    /// The most specific workspace root whose canonical form contains
    /// `canonical`, and its mode.
    fn owner(&self, canonical: &Path) -> Option<(PathBuf, RootMode)> {
        self.roots
            .as_slice()
            .iter()
            .filter_map(|root| {
                let canonical_root = canonical_root(&root.path);
                canonical
                    .starts_with(&canonical_root)
                    .then_some((canonical_root, root.mode))
            })
            .max_by_key(|(root, _)| root.components().count())
    }

    /// Whether `candidate` sits lexically inside a root but its canonical form
    /// falls outside, which means a symlink redirected it.
    fn escapes_through_symlink(&self, candidate: &Path, canonical: &Path) -> bool {
        let lexical = normalize_lexical(candidate);
        self.roots.as_slice().iter().any(|root| {
            lexical.starts_with(normalize_lexical(&root.path))
                && !canonical.starts_with(canonical_root(&root.path))
        })
    }
}

impl PathGuard for RootsGuard {
    fn classify(
        &self,
        checks: &[PathCheck],
        ctx: &TurnContext,
    ) -> Result<Vec<ClassifiedPath>, PolicyError> {
        let mut classified = Vec::with_capacity(checks.len());
        for check in checks {
            // Tool arguments are relative to the turn's frozen cwd, not to the
            // daemon process. Resolving here keeps the check and the tool's own
            // resolution on the same base.
            let raw = Path::new(&check.path);
            let candidate = if raw.is_absolute() {
                raw.to_path_buf()
            } else {
                Path::new(ctx.cwd()).join(raw)
            };
            let Some(canonical) = canonical_target(&candidate) else {
                return Err(PolicyError::PathEscaped {
                    path: check.path.clone(),
                    cause: PathEscapeCause::Unresolvable,
                });
            };
            let denied = if check.escalated {
                self.deny.denies_escalation(&canonical, check.access)
            } else {
                self.deny.denies_for(&canonical, check.access)
            };
            if denied {
                return Err(PolicyError::PathEscaped {
                    path: check.path.clone(),
                    cause: PathEscapeCause::Hardline,
                });
            }
            let class = match self.owner(&canonical) {
                Some((root, mode)) => PathClass::Workspace { root, mode },
                None if self.escapes_through_symlink(&candidate, &canonical) => {
                    return Err(PolicyError::PathEscaped {
                        path: check.path.clone(),
                        cause: PathEscapeCause::Unresolvable,
                    });
                }
                None => PathClass::External,
            };
            classified.push(ClassifiedPath {
                check: check.clone(),
                canonical,
                class,
            });
        }
        Ok(classified)
    }
}

/// The canonical path of `path`, keeping a not-yet-existing tail.
///
/// The deepest existing ancestor is canonicalized, so every symlink on the way
/// is resolved, and the missing components are appended unchanged. A target
/// that shares no existing ancestor cannot be classified.
fn canonical_target(path: &Path) -> Option<PathBuf> {
    let mut suffix: Vec<OsString> = Vec::new();
    let mut current = Some(path);
    while let Some(candidate) = current {
        match fs::canonicalize(candidate) {
            Ok(mut canonical) => {
                for component in suffix.iter().rev() {
                    canonical.push(component);
                }
                return Some(canonical);
            }
            Err(_) => {
                suffix.push(candidate.file_name()?.to_os_string());
                current = candidate.parent();
            }
        }
    }
    None
}

/// The canonical path of a root, falling back to its configured path.
fn canonical_root(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Resolves `.` and `..` textually without touching the filesystem.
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

/// Whether `canonical` is an exact, non-protected internal skill directory
/// below `data_root`:
/// - `<data_root>/skills/<skill>`
/// - `<data_root>/workspaces/<valid user id>/skills/<skill>`
fn is_allowed_skill_dir(canonical: &Path, data_root: &Path) -> bool {
    if is_protected_data_path(canonical, data_root) {
        return false;
    }
    let Ok(relative) = canonical.strip_prefix(data_root) else {
        return false;
    };
    let mut components = relative.components();
    match (
        components.next(),
        components.next(),
        components.next(),
        components.next(),
        components.next(),
    ) {
        (Some(Component::Normal(first)), Some(Component::Normal(_skill)), None, None, None) => {
            first == "skills"
        }
        (
            Some(Component::Normal(first)),
            Some(Component::Normal(ws_id)),
            Some(Component::Normal(third)),
            Some(Component::Normal(_skill)),
            None,
        ) if first == "workspaces" && third == "skills" => {
            let ws_root = data_root.join("workspaces").join(ws_id);
            internal_workspace_id(&ws_root, data_root).is_some()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::config::{EffectiveCapabilities, PromptUpdate, ReasoningFormat};
    use crate::context::budget::ContextBudget;
    use crate::context::model_limits::{
        CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
    };
    use crate::context::prefix::PrefixTracker;
    use crate::context::turn_context::{
        ProviderConfigDigest, RuntimeFacts, TurnContext, TurnContextInput, build_turn_context,
    };
    use crate::domain::SessionBinding;
    use rsia_extension::{InstructionSnapshot, MemorySnapshot, SkillSnapshot};
    use rsia_protocol::{
        AgentId, ApprovalPolicy, BlobRef, Budget, PresetId, PromptMode, PromptRole, RootMode,
        SandboxMode, SessionId, Timestamp, TurnContextId, TurnId, WorkspaceId, WorkspaceTrust,
    };

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn test_ctx() -> Arc<TurnContext> {
        let agent_id = AgentId::parse("agent-a").expect("agent id");
        let workspace_id = WorkspaceId::parse("workspace-a").expect("workspace id");
        let preset_id = PresetId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAX").expect("preset id");
        let hash = BlobRef::parse(EMPTY_SHA256).expect("blob");
        build_turn_context(TurnContextInput {
            id: TurnContextId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAY").expect("ctx id"),
            session_id: SessionId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAZ").expect("session id"),
            turn_id: TurnId::parse("01ARZ3NDEKTSV4RRFFQ69G5FB0").expect("turn id"),
            session: SessionBinding {
                agent_id,
                workspace_id,
                workspace_generation: 1,
                preset_id,
                preset_generation: 1,
                preset_prompt_hash: hash.clone(),
                security_profile: None,
            },
            cwd: "/work".to_string(),
            provider: "openai".to_string(),
            model: "gpt-test".to_string(),
            reasoning_effort: None,
            model_limits: ModelLimits::from_config(128_000, 4_096),
            effective_capabilities: EffectiveCapabilities::default(),
            model_calibration: Arc::new(
                ModelCalibrationCell::detached(ModelCalibration::default()),
            ),
            catalog_status: CatalogStatus::NotConfigured,
            prefix_tracker: Arc::new(PrefixTracker::detached()),
            prefix_route: "test|model".into(),
            wire_format: ReasoningFormat::OpenRouter,
            sandbox_mode: SandboxMode::WorkspaceWrite,
            workspace_trust: WorkspaceTrust::Trusted,
            local_operator: true,
            sandbox_facts: None,
            approval_policy: ApprovalPolicy::Ask,
            permission_preset: "standard".to_string(),
            config_generation: 1,
            prompt_update: PromptUpdate::InPlace,
            prompt_mode: PromptMode::Composed,
            prompt_role: PromptRole::Parent,
            tools: Vec::new(),
            provider_config_digest: ProviderConfigDigest {
                compat: hash.clone(),
                reasoning: hash.clone(),
                timeouts: hash.clone(),
                retry: hash,
            },
            instructions: Arc::new(InstructionSnapshot {
                files: vec![],
                skipped: vec![],
            }),
            skills: Arc::new(SkillSnapshot {
                entries: vec![],
                skipped: vec![],
                include_global: true,
            }),
            memory: Arc::new(MemorySnapshot::default()),
            user: None,
            memory_scope: None,
            group_backlog: Vec::new(),
            group_paths: None,
            group_scope: None,
            runtime: RuntimeFacts {
                date: "2026-12-17".into(),
                timezone: "UTC".into(),
                platform: "macos/aarch64".into(),
                version: "0.1.0".into(),
                roots: vec![],
            },
            context_budget: ContextBudget::default(),
            budget_limits: Budget::default(),
            plan_mode: false,
            route: None,
            created_at: Timestamp::from_millis(0),
        })
        .expect("turn context")
        .context
    }

    fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("temp dir");
        let canonical = fs::canonicalize(dir.path()).expect("canonical temp dir");
        (dir, canonical)
    }

    fn read_check(path: &Path) -> PathCheck {
        PathCheck {
            path: path.display().to_string(),
            access: Access::Read,
            escalated: false,
        }
    }

    fn access_check(path: &Path, access: Access) -> PathCheck {
        PathCheck {
            path: path.display().to_string(),
            access,
            escalated: false,
        }
    }

    #[test]
    fn classify_reports_hardline_for_a_denied_target() {
        let (_dir, base) = canonical_tempdir();
        let data_root = base.join("data");
        fs::create_dir_all(&data_root).expect("data root");
        fs::write(data_root.join("config.toml"), b"secret\n").expect("config");
        let deny = PathDenySet::from_environment(&data_root, None);
        let guard = RootsGuard::with_deny_set(WorkspaceRoots::default(), deny);
        let ctx = test_ctx();

        let denied = data_root.join("config.toml");
        let error = guard
            .classify(&[read_check(&denied)], &ctx)
            .expect_err("a data-root path stays refused");
        assert!(
            matches!(
                &error,
                PolicyError::PathEscaped {
                    cause: PathEscapeCause::Hardline,
                    ..
                }
            ),
            "{error:?}"
        );
        assert_eq!(
            error.details(),
            serde_json::json!({ "path": denied.display().to_string() })
        );
    }

    #[test]
    #[cfg(unix)]
    fn classify_reports_unresolvable_for_a_symlink_escape() {
        let (_dir, base) = canonical_tempdir();
        let ws = base.join("ws");
        let outside = base.join("outside");
        fs::create_dir_all(&ws).expect("workspace");
        fs::create_dir_all(&outside).expect("outside");
        fs::write(outside.join("secret.txt"), b"x").expect("outside file");
        std::os::unix::fs::symlink(&outside, ws.join("link")).expect("symlink");
        let root = WorkspaceRoot {
            path: ws.clone(),
            mode: RootMode::Rw,
            primary: true,
        };
        let guard = RootsGuard::new(WorkspaceRoots::new(vec![root]));
        let ctx = test_ctx();

        let escaped = ws.join("link").join("secret.txt");
        let error = guard
            .classify(&[read_check(&escaped)], &ctx)
            .expect_err("a symlink escape stays refused");
        assert!(
            matches!(
                &error,
                PolicyError::PathEscaped {
                    cause: PathEscapeCause::Unresolvable,
                    ..
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn path_escaped_code_and_details_are_unchanged_by_the_cause() {
        for cause in [PathEscapeCause::Hardline, PathEscapeCause::Unresolvable] {
            let error = PolicyError::PathEscaped {
                path: "x".into(),
                cause,
            };
            assert_eq!(error.code(), rsia_protocol::ErrorCode::PathEscaped);
            assert_eq!(error.details(), serde_json::json!({ "path": "x" }));
        }
    }

    #[test]
    fn a_selected_skill_dir_is_readable_but_not_writable() {
        let (_dir, base) = canonical_tempdir();
        let data_root = base.join("data");
        let skill_a = data_root.join("skills").join("a");
        let skill_b = data_root.join("skills").join("b");
        let skill_ab = data_root.join("skills").join("ab");
        fs::create_dir_all(skill_a.join("scripts")).expect("skill a");
        fs::create_dir_all(skill_a.join("state")).expect("skill state");
        fs::create_dir_all(&skill_b).expect("skill b");
        fs::create_dir_all(&skill_ab).expect("skill ab");
        let skill_md = skill_a.join("SKILL.md");
        let script_py = skill_a.join("scripts").join("run.py");
        let other_md = skill_b.join("SKILL.md");
        let neighbor_md = skill_ab.join("SKILL.md");
        fs::write(&skill_md, b"# a\n").expect("skill md");
        fs::write(&script_py, b"print('a')\n").expect("script py");
        fs::write(skill_a.join("scripts/db.py"), b"print('db')\n").expect("db script");
        fs::write(skill_a.join("lock"), b"#!/bin/sh\n").expect("lock script");
        fs::write(skill_a.join("state/value"), b"state\n").expect("state");
        fs::write(&other_md, b"# b\n").expect("other md");
        fs::write(&neighbor_md, b"# ab\n").expect("neighbor md");

        let deny = PathDenySet::from_environment(&data_root, None)
            .with_allowed_data_read_dirs(std::slice::from_ref(&skill_a));
        let guard = RootsGuard::with_deny_set(WorkspaceRoots::default(), deny);
        let ctx = test_ctx();

        assert!(guard.classify(&[read_check(&skill_md)], &ctx).is_ok());
        assert!(guard.classify(&[read_check(&script_py)], &ctx).is_ok());
        for allowed in [
            skill_a.join("scripts/db.py"),
            skill_a.join("lock"),
            skill_a.join("state/value"),
        ] {
            assert!(
                guard.classify(&[read_check(&allowed)], &ctx).is_ok(),
                "{}",
                allowed.display()
            );
            assert!(matches!(
                guard.classify(&[access_check(&allowed, Access::Write)], &ctx),
                Err(PolicyError::PathEscaped { .. })
            ));
        }
        assert!(matches!(
            guard.classify(&[access_check(&skill_md, Access::Write)], &ctx),
            Err(PolicyError::PathEscaped { .. })
        ));
        assert!(matches!(
            guard.classify(&[access_check(&script_py, Access::Write)], &ctx),
            Err(PolicyError::PathEscaped { .. })
        ));
        assert!(matches!(
            guard.classify(
                &[
                    access_check(&script_py, Access::Read),
                    access_check(&script_py, Access::Write)
                ],
                &ctx
            ),
            Err(PolicyError::PathEscaped { .. })
        ));
        for denied in [&other_md, &neighbor_md, &data_root] {
            assert!(matches!(
                guard.classify(&[read_check(denied)], &ctx),
                Err(PolicyError::PathEscaped { .. })
            ));
        }
    }

    #[test]
    fn skill_read_exemption_does_not_open_protected_descendants() {
        let (_dir, base) = canonical_tempdir();
        let data_root = base.join("data");
        let home = base.join("home");
        let ssh = home.join(".ssh");
        let ws_a = data_root.join("workspaces").join("alice");
        let ws_b = data_root.join("workspaces").join("bob");
        let skill_a = ws_a.join("skills").join("a");
        let skill_b = ws_b.join("skills").join("b");
        for name in crate::permissions::DATA_DENY_DIRS {
            fs::create_dir_all(data_root.join(name)).expect("root sensitive directory");
            fs::write(data_root.join(name).join("value"), b"protected\n")
                .expect("root sensitive value");
        }
        for name in crate::permissions::DATA_DENY_FILES {
            fs::write(data_root.join(name), b"protected\n").expect("root sensitive file");
        }
        fs::write(data_root.join("config.toml"), b"").expect("root config");
        fs::write(data_root.join("permissions.toml"), b"").expect("root permissions");
        fs::create_dir_all(&skill_a).expect("skill a");
        fs::create_dir_all(&skill_b).expect("skill b");
        fs::create_dir_all(ws_a.join("generations")).expect("ws a generations");
        fs::create_dir_all(&ssh).expect("ssh");
        fs::write(ssh.join("id_rsa"), b"key\n").expect("id_rsa");
        fs::write(ws_a.join("PERMISSIONS.toml"), b"").expect("ws perms");
        fs::write(ws_a.join("generations").join("1.json"), b"{}").expect("gen");
        fs::write(skill_b.join("SKILL.md"), b"# b\n").expect("b md");
        #[cfg(unix)]
        std::os::unix::fs::symlink(data_root.join("secrets/value"), skill_a.join("root-secret"))
            .expect("secret link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(ssh.join("id_rsa"), skill_a.join("credential"))
            .expect("credential link");

        let canonical_home = fs::canonicalize(&home).expect("canonical home");
        let deny = PathDenySet::from_environment(&data_root, Some(&canonical_home))
            .with_allowed_data_read_dirs(&[skill_a.clone(), skill_b.clone()]);
        let bound = WorkspaceRoot {
            path: ws_a.clone(),
            mode: RootMode::Rw,
            primary: true,
        };
        assert!(deny.denies_escalation(&skill_a, Access::Read));
        assert!(deny.denies_escalation(&ssh.join("id_rsa"), Access::Read));
        assert!(deny.denies_escalation(&ssh.join("id_rsa"), Access::Write));
        let mut system_precedence = deny.clone();
        system_precedence.system.push(skill_a.clone());
        assert!(system_precedence.denies_for(&skill_a, Access::Read));
        assert!(system_precedence.denies(&skill_a));
        let guard = RootsGuard::with_deny_set(WorkspaceRoots::new(vec![bound]), deny);
        let ctx = test_ctx();

        for denied in [
            #[cfg(unix)]
            skill_a.join("root-secret"),
            #[cfg(unix)]
            skill_a.join("credential"),
            ssh.join("id_rsa"),
            ws_a.join("PERMISSIONS.toml"),
            ws_a.join("generations").join("1.json"),
            skill_b.join("SKILL.md"),
        ] {
            assert!(matches!(
                guard.classify(&[read_check(&denied)], &ctx),
                Err(PolicyError::PathEscaped { .. })
            ));
        }
        for name in crate::permissions::DATA_DENY_DIRS {
            let protected = data_root.join(name).join("value");
            for access in [Access::Read, Access::Write] {
                assert!(matches!(
                    guard.classify(&[access_check(&protected, access)], &ctx),
                    Err(PolicyError::PathEscaped { .. })
                ));
            }
            assert!(
                guard
                    .classify(
                        &[
                            access_check(&protected, Access::Read),
                            access_check(&protected, Access::Write)
                        ],
                        &ctx
                    )
                    .is_err()
            );
        }
        for name in ["db", "lock", "config.toml", "permissions.toml"] {
            let protected = data_root.join(name);
            for access in [Access::Read, Access::Write] {
                assert!(matches!(
                    guard.classify(&[access_check(&protected, access)], &ctx),
                    Err(PolicyError::PathEscaped { .. })
                ));
            }
            assert!(
                guard
                    .classify(
                        &[
                            access_check(&protected, Access::Read),
                            access_check(&protected, Access::Write)
                        ],
                        &ctx
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn empty_workspace_binding_prunes_workspace_skills_but_keeps_global() {
        let (_dir, base) = canonical_tempdir();
        let data_root = base.join("data");
        let workspace_skill = data_root.join("workspaces/alice/skills/a");
        let global_skill = data_root.join("skills/global");
        fs::create_dir_all(&workspace_skill).expect("workspace skill");
        fs::create_dir_all(&global_skill).expect("global skill");
        fs::write(workspace_skill.join("SKILL.md"), b"workspace").expect("workspace resource");
        fs::write(global_skill.join("SKILL.md"), b"global").expect("global resource");
        let deny = PathDenySet::from_environment(&data_root, None)
            .with_allowed_data_read_dirs(&[workspace_skill.clone(), global_skill.clone()])
            .with_bound_workspace_roots(&[]);
        assert!(deny.denies_for(&workspace_skill.join("SKILL.md"), Access::Read));
        assert!(!deny.denies_for(&global_skill.join("SKILL.md"), Access::Read));
        assert!(deny.denies(&global_skill.join("SKILL.md")));
    }

    #[test]
    fn external_only_workspace_binding_prunes_workspace_skills_and_keeps_global_and_protected() {
        let (_dir, base) = canonical_tempdir();
        let data_root = base.join("data");
        let external_ws = base.join("external_ws");
        let ws_root = data_root.join("workspaces").join("e_0123456789abcdef");
        let workspace_skill = ws_root.join("skills").join("central-a");
        let global_skill = data_root.join("skills").join("global-a");
        fs::create_dir_all(&external_ws).expect("external ws");
        fs::create_dir_all(&workspace_skill).expect("workspace skill");
        fs::create_dir_all(&global_skill).expect("global skill");
        fs::write(workspace_skill.join("SKILL.md"), b"workspace").expect("workspace skill md");
        fs::write(global_skill.join("SKILL.md"), b"global").expect("global skill md");

        let external_root = WorkspaceRoot {
            path: external_ws,
            mode: RootMode::Rw,
            primary: true,
        };
        let deny = PathDenySet::from_environment(&data_root, None)
            .with_allowed_data_read_dirs(&[workspace_skill.clone(), global_skill.clone()])
            .with_bound_workspace_roots(&[external_root]);
        let guard = RootsGuard::with_deny_set(WorkspaceRoots::default(), deny);
        let ctx = test_ctx();

        assert!(matches!(
            guard.classify(&[read_check(&workspace_skill.join("SKILL.md"))], &ctx),
            Err(PolicyError::PathEscaped { .. })
        ));
        assert!(
            guard
                .classify(&[read_check(&global_skill.join("SKILL.md"))], &ctx)
                .is_ok()
        );
        assert!(matches!(
            guard.classify(
                &[access_check(&global_skill.join("SKILL.md"), Access::Write)],
                &ctx
            ),
            Err(PolicyError::PathEscaped { .. })
        ));
        assert!(matches!(
            guard.classify(&[read_check(&ws_root.join("PERMISSIONS.toml"))], &ctx),
            Err(PolicyError::PathEscaped { .. })
        ));
    }

    #[test]
    fn internal_workspace_write_exception_still_denies_protected_content() {
        let (_dir, base) = canonical_tempdir();
        let data_root = base.join("data");
        let ws = data_root.join("workspaces").join("alice");
        let skill = data_root.join("skills").join("a");
        fs::create_dir_all(ws.join("generations")).expect("generations");
        fs::create_dir_all(&skill).expect("skill");
        fs::write(ws.join("PERMISSIONS.toml"), b"").expect("perms");
        fs::write(ws.join("generations").join("2.json"), b"{}").expect("gen");

        let deny =
            PathDenySet::from_environment(&data_root, None).with_allowed_data_read_dirs(&[skill]);
        let bound = WorkspaceRoot {
            path: ws.clone(),
            mode: RootMode::Rw,
            primary: true,
        };
        let guard = RootsGuard::with_deny_set(WorkspaceRoots::new(vec![bound]), deny);
        let ctx = test_ctx();

        assert!(
            guard
                .classify(&[access_check(&ws.join("MEMORY.md"), Access::Write)], &ctx)
                .is_ok()
        );
        for protected in [
            ws.join("PERMISSIONS.toml"),
            ws.join("generations").join("2.json"),
        ] {
            for access in [Access::Read, Access::Write] {
                assert!(matches!(
                    guard.classify(&[access_check(&protected, access)], &ctx),
                    Err(PolicyError::PathEscaped { .. })
                ));
            }
        }
    }

    #[test]
    fn skill_exemption_cannot_widen_by_path_prefix_or_symlink() {
        let (_dir, base) = canonical_tempdir();
        let data_root = base.join("data");
        let home = base.join("home");
        let secrets = data_root.join("secrets");
        let skill_a = data_root.join("skills").join("a");
        let skill_b = data_root.join("skills").join("b");
        let real_target = base.join("outside_dir");
        fs::create_dir_all(&secrets).expect("secrets");
        fs::create_dir_all(&skill_a).expect("skill a");
        fs::create_dir_all(&skill_b).expect("skill b");
        fs::create_dir_all(&real_target).expect("real target");
        fs::create_dir_all(&home).expect("home");
        fs::write(secrets.join("key"), b"secret\n").expect("secret key");
        fs::write(skill_b.join("SKILL.md"), b"# b\n").expect("skill b md");
        fs::write(real_target.join("file.txt"), b"outside\n").expect("outside file");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secrets, skill_a.join("link_secrets"))
                .expect("symlink to secrets");
            std::os::unix::fs::symlink(&skill_b, skill_a.join("link_b"))
                .expect("symlink to sibling skill");
            std::os::unix::fs::symlink(&skill_b, data_root.join("skills").join("linked"))
                .expect("symlinked skill dir");
        }

        let deny = PathDenySet::from_environment(&data_root, Some(&home))
            .with_allowed_data_read_dirs(&[
                data_root.join("skills").join("a"),
                data_root.join("skills").join("a").join(".."),
                data_root.join("skills").join("linked"),
                real_target.clone(),
            ]);
        let guard = RootsGuard::with_deny_set(WorkspaceRoots::default(), deny);
        let ctx = test_ctx();

        #[cfg(unix)]
        {
            assert!(matches!(
                guard.classify(
                    &[read_check(&skill_a.join("link_secrets").join("key"))],
                    &ctx
                ),
                Err(PolicyError::PathEscaped { .. })
            ));
            assert!(matches!(
                guard.classify(
                    &[read_check(&skill_a.join("link_b").join("SKILL.md"))],
                    &ctx
                ),
                Err(PolicyError::PathEscaped { .. })
            ));
            assert!(matches!(
                guard.classify(
                    &[read_check(
                        &data_root.join("skills").join("linked").join("SKILL.md")
                    )],
                    &ctx
                ),
                Err(PolicyError::PathEscaped { .. })
            ));
        }
    }

    #[test]
    fn empty_skill_read_allow_set_keeps_legacy_deny_semantics() {
        let (_dir, base) = canonical_tempdir();
        let data_root = base.join("data");
        let skill_a = data_root.join("skills").join("a");
        fs::create_dir_all(&skill_a).expect("skill a");
        fs::write(skill_a.join("SKILL.md"), b"# a\n").expect("skill md");

        let deny = PathDenySet::from_environment(&data_root, None).with_allowed_data_read_dirs(&[]);
        let guard = RootsGuard::with_deny_set(WorkspaceRoots::default(), deny);
        let ctx = test_ctx();

        for access in [Access::Read, Access::Write] {
            assert!(matches!(
                guard.classify(&[access_check(&skill_a.join("SKILL.md"), access)], &ctx),
                Err(PolicyError::PathEscaped { .. })
            ));
        }
    }

    #[test]
    fn constructor_rejects_invalid_and_deduplicates_dirs() {
        let (_dir, base) = canonical_tempdir();
        let data_root = base.join("data");
        let skill_a = data_root.join("skills").join("a");
        let file_entry = data_root.join("skills").join("not_a_dir");
        let invalid_ws_skill = data_root
            .join("workspaces")
            .join("e_0123456789abcdef")
            .join("skills")
            .join("a");
        fs::create_dir_all(&skill_a).expect("skill a");
        fs::create_dir_all(&invalid_ws_skill).expect("invalid ws skill");
        fs::write(&file_entry, b"file\n").expect("file entry");

        let deny = PathDenySet::from_environment(&data_root, None).with_allowed_data_read_dirs(&[
            PathBuf::from("relative/path"),
            data_root.join("skills").join("missing"),
            file_entry.clone(),
            data_root.join("skills"),
            skill_a.join("nested"),
            invalid_ws_skill.clone(),
            data_root.clone(),
            skill_a.clone(),
            skill_a.clone(),
        ]);

        // Valid skill_a is deduplicated and allowed for Read only.
        assert!(!deny.denies_for(&skill_a.join("SKILL.md"), Access::Read));
        assert!(deny.denies_for(&skill_a.join("SKILL.md"), Access::Write));
        assert!(deny.denies(&skill_a.join("SKILL.md")));

        // Invalid entries fail closed.
        for rejected in [
            file_entry,
            invalid_ws_skill.join("SKILL.md"),
            data_root.join("skills").join("missing").join("SKILL.md"),
        ] {
            assert!(deny.denies_for(&rejected, Access::Read));
        }
    }

    #[cfg(unix)]
    fn private_dir(path: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        fs::create_dir_all(path).expect("private dir");
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("dir mode");
    }

    #[cfg(unix)]
    fn named_spill_dir(data_root: &Path, name: &str) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::tools::shell::spill::spill_base(data_root).join(name);
        private_dir(&dir);
        let file = dir.join("note.log");
        fs::write(&file, b"spill-body\n").expect("spill file");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("file mode");
        (dir, file)
    }

    #[cfg(unix)]
    #[test]
    fn an_allowed_spill_dir_is_read_only_outside_the_data_root_deny() {
        let (_dir, base) = canonical_tempdir();
        let data_root = base.join("data");
        fs::create_dir_all(&data_root).expect("data root");
        let (turn_dir, file) = named_spill_dir(&data_root, "turn");
        let deny = PathDenySet::from_environment(&data_root, None)
            .with_allowed_spill_dirs(std::slice::from_ref(&turn_dir));

        assert!(!deny.denies_for(&file, Access::Read));
        assert!(deny.denies_for(&file, Access::Write));
        assert!(deny.denies_for(&data_root.join("state").join("x"), Access::Read));
        assert!(deny.denies(&file));
    }

    #[cfg(unix)]
    #[test]
    fn invalid_spill_dirs_are_ignored() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_dir, base) = canonical_tempdir();
        let data_root = base.join("data");
        fs::create_dir_all(&data_root).expect("data root");
        let spill_base = crate::tools::shell::spill::spill_base(&data_root);

        let (valid_dir, valid_file) = named_spill_dir(&data_root, "valid");
        let valid = PathDenySet::from_environment(&data_root, None)
            .with_allowed_spill_dirs(&[valid_dir.clone(), valid_dir.clone()]);
        assert!(!valid.denies_for(&valid_file, Access::Read));

        let (open_dir, open_file) = named_spill_dir(&data_root, "open");
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o755)).expect("open mode");
        let (target_dir, target_file) = named_spill_dir(&data_root, "real");
        let link = spill_base.join("link");
        std::os::unix::fs::symlink(&target_dir, &link).expect("spill symlink");
        let plain = spill_base.join("plain");
        fs::write(&plain, b"not a directory\n").expect("plain file");
        let (nested_dir, nested_file) = {
            let dir = spill_base.join("a").join("b");
            private_dir(&dir);
            let file = dir.join("note.log");
            fs::write(&file, b"spill-body\n").expect("nested file");
            (dir, file)
        };
        let (exec_dir, exec_file) = {
            let dir = data_root.join("tmp").join("exec").join("turn");
            private_dir(&dir);
            let file = dir.join("note.log");
            fs::write(&file, b"spill-body\n").expect("exec file");
            (dir, file)
        };
        let (_relative_dir, relative_file) = named_spill_dir(&data_root, "relative");
        let (dotdot_dir, dotdot_file) = named_spill_dir(&data_root, "turn2");
        let relative = PathBuf::from("tmp/spill/relative");
        let dotdot = dotdot_dir.join("..").join("turn2");

        let cases = [
            (open_dir, open_file),
            (link, target_file),
            (plain.clone(), plain),
            (nested_dir, nested_file),
            (exec_dir, exec_file),
            (relative, relative_file),
            (dotdot, dotdot_file),
        ];
        for (candidate, file) in cases {
            let deny = PathDenySet::from_environment(&data_root, None)
                .with_allowed_spill_dirs(std::slice::from_ref(&candidate));
            assert!(
                deny.denies_for(&file, Access::Read),
                "{} must not be accepted",
                candidate.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_spill_dir_does_not_open_other_access_or_change_internal_roots() {
        let (_dir, base) = canonical_tempdir();
        let data_root = base.join("data");
        let skill = data_root.join("skills").join("a");
        fs::create_dir_all(&skill).expect("skill");
        fs::write(skill.join("SKILL.md"), b"# a\n").expect("skill md");
        let (turn_dir, file) = named_spill_dir(&data_root, "turn");

        let deny = PathDenySet::from_environment(&data_root, None)
            .with_allowed_data_read_dirs(std::slice::from_ref(&skill))
            .with_allowed_spill_dirs(std::slice::from_ref(&turn_dir));
        assert!(!deny.denies_for(&file, Access::Read));
        assert!(!deny.denies_for(&skill.join("SKILL.md"), Access::Read));
        assert!(deny.denies_for(&file, Access::Write));
        assert!(deny.denies_for(&skill.join("SKILL.md"), Access::Write));
        assert!(deny.denies_for(&data_root.join("state").join("x"), Access::Read));

        let spill_only = PathDenySet::from_environment(&data_root, None)
            .with_allowed_spill_dirs(std::slice::from_ref(&skill));
        assert!(spill_only.denies_for(&skill.join("SKILL.md"), Access::Read));

        let skill_only = PathDenySet::from_environment(&data_root, None)
            .with_allowed_data_read_dirs(std::slice::from_ref(&turn_dir));
        assert!(skill_only.denies_for(&file, Access::Read));
    }
}
