//! Reading and writing one rule file (spec 45.2 §3.2).
//!
//! `PermissionRule` is pure data and deliberately does not implement serde, so
//! the on-disk shape is spelled by private wire types here and converted
//! explicitly. Loading never fails: a bad file is reported in
//! `PermissionSnapshot::errors` and contributes no rules.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fs4::FileExt;
use rsia_core::permissions::{
    PathAccess, PermissionEffect, PermissionMatcher, PermissionRule, PermissionScope,
    PermissionSnapshot, RuleAuthor, RuleEnvironment, RuleFileError, ToolId, covers_credential_path,
    loaded_credential_rejection, loaded_rule_rejection, statically_forbidden, validate_loaded_rule,
    validate_rule,
};
use rsia_protocol::{PermissionRuleId, SessionId, Timestamp, WorkspaceId};
use serde::{Deserialize, Serialize};

use crate::paths::PlatformFs;
use crate::paths::fs::create_dir_all_private;

/// The only accepted schema marker.
const SCHEMA: &str = "rsia.permissions/v1";

/// The only top-level keys, in the order the file writes them.
const TOP_LEVEL_KEYS: &[&str] = &["schema", "revision", "updated_at", "rules"];

/// The file name of a project rule file.
const PROJECT_FILE: &str = "PERMISSIONS.toml";

/// Files a stale write rule may not cover.
const PROTECTED_FILES: &[&str] = &["WORKSPACE.md", "AGENT.md", "PERMISSIONS.toml"];

/// An owned rule environment, so the store does not borrow its caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleEnvironmentOwned {
    pub data_root: PathBuf,
    pub home: Option<PathBuf>,
    pub workspace_roots: Vec<PathBuf>,
}

impl RuleEnvironmentOwned {
    /// Borrow the environment for [`validate_rule`].
    #[must_use]
    pub fn as_borrowed(&self) -> RuleEnvironment<'_> {
        RuleEnvironment {
            data_root: &self.data_root,
            home: self.home.as_deref(),
            workspace_roots: &self.workspace_roots,
        }
    }
}

/// A rule store failure. Rule *file* problems at load are recorded, not fatal;
/// these errors only cover a write that must not proceed.
#[derive(Debug, thiserror::Error)]
pub enum RuleStoreError {
    /// A project rule was requested without a workspace identity.
    #[error("a project rule requires a workspace id")]
    MissingProject,
    /// The new rule failed validation.
    #[error("rule is not storable: {detail}")]
    InvalidRule { detail: String },
    /// An existing file cannot be read as a rule file, so replacing it would
    /// discard rules this writer did not understand.
    #[error("rule file {} cannot be updated: {detail}", path.display())]
    UnusableFile { path: PathBuf, detail: String },
    /// The file or its parent could not be written.
    #[error("i/o error at {}: {detail}", path.display())]
    Io { path: PathBuf, detail: String },
}

/// The bytes one rule-file write published (spec 325 §3.3.2).
///
/// The digest covers exactly the bytes written, so a caller that accepts the
/// write into a baseline does not read the file back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleFileWrite {
    /// The canonical path of the file that was written.
    pub path: PathBuf,
    /// Size in bytes of the bytes written.
    pub size: u64,
    /// Lowercase hex SHA-256 of the bytes written.
    pub digest: String,
}

/// The rule file store for one data root.
#[derive(Debug)]
pub struct RuleFileStore {
    user: PathBuf,
    projects: PathBuf,
    env: RuleEnvironmentOwned,
    generation: AtomicU64,
    cache: Mutex<HashMap<PathBuf, CachedFile>>,
}

impl RuleFileStore {
    /// A store writing the user file at `user` and project files below
    /// `projects` (the `<root>/workspaces` directory).
    #[must_use]
    pub fn new(user: PathBuf, projects: PathBuf, env: RuleEnvironmentOwned) -> Self {
        Self {
            user,
            projects,
            env,
            generation: AtomicU64::new(0),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The user-scope rule file path, for tests and diagnostics.
    #[must_use]
    pub fn user_path(&self) -> PathBuf {
        self.user.clone()
    }

    /// The project-scope rule file path for one workspace.
    #[must_use]
    pub fn project_path(&self, project: WorkspaceId) -> PathBuf {
        self.projects.join(project.to_string()).join(PROJECT_FILE)
    }

    /// Every rule visible to a gate evaluation for `project`.
    ///
    /// A missing file is an empty set. A file that cannot be parsed, names an
    /// unknown key or matcher, or fails validation is inert and reported under
    /// `errors`.
    #[must_use]
    pub fn load(&self, project: Option<WorkspaceId>) -> PermissionSnapshot {
        let user = self.load_file(&self.user);
        let project_loaded = match project {
            Some(workspace) => self.load_file(&self.project_path(workspace)),
            None => LoadOutcome::empty(),
        };

        let errors = user.fatal.into_iter().chain(project_loaded.fatal).collect();
        let warnings = user
            .warnings
            .into_iter()
            .chain(project_loaded.warnings)
            .collect();
        PermissionSnapshot {
            generation: self.generation.load(Ordering::Relaxed),
            user: user.rules,
            project: project_loaded.rules,
            errors,
            warnings,
        }
    }

    /// Validate, then add or update a rule in one scope.
    ///
    /// A rule with the same matcher as an existing rule in the same scope
    /// replaces it and keeps the old id; its `created_at` is refreshed.
    ///
    /// # Errors
    ///
    /// Returns [`RuleStoreError::MissingProject`] when `scope` is `Project` and
    /// `project` is `None`, [`RuleStoreError::InvalidRule`] when validation
    /// refuses the rule, and an I/O error when the file cannot be published.
    pub fn add(
        &self,
        scope: PermissionScope,
        project: Option<WorkspaceId>,
        rule: PermissionRule,
    ) -> Result<PermissionSnapshot, RuleStoreError> {
        self.add_with_roots(scope, project, rule, &[])
            .map(|(snapshot, _written)| snapshot)
    }

    /// [`Self::add`] validated against the project's live workspace roots.
    ///
    /// The roots make the protected-file check (`WORKSPACE.md`, `AGENT.md`,
    /// `PERMISSIONS.toml`) real: a write rule that would cover one of them is
    /// refused at creation. A caller that does not know the roots keeps the
    /// name-only check.
    ///
    /// Returns the snapshot and the bytes the write published
    /// (spec 325 §3.3.2).
    ///
    /// # Errors
    ///
    /// See [`Self::add`].
    pub fn add_with_roots(
        &self,
        scope: PermissionScope,
        project: Option<WorkspaceId>,
        rule: PermissionRule,
        workspace_roots: &[PathBuf],
    ) -> Result<(PermissionSnapshot, RuleFileWrite), RuleStoreError> {
        let path = self.path_for(scope, project.clone())?;
        let borrowed = self.env.as_borrowed();
        let env = RuleEnvironment {
            data_root: borrowed.data_root,
            home: borrowed.home,
            workspace_roots,
        };
        let normalized =
            validate_rule(&rule, &env).map_err(|error| RuleStoreError::InvalidRule {
                detail: error.to_string(),
            })?;

        let written = self.with_lock(&path, || {
            let mut rules = self.read_for_write(&path)?;
            let entry = PermissionRule {
                id: rule.id,
                effect: normalized.effect,
                matcher: normalized.matcher,
                scope,
                created_at: Timestamp::from_millis(now_millis()),
                created_by: RuleAuthor::User,
                source_session: rule.source_session,
                expires_at: rule.expires_at,
            };
            match rules.iter_mut().find(|old| old.matcher == entry.matcher) {
                Some(old) => {
                    *old = PermissionRule {
                        id: old.id,
                        ..entry
                    }
                }
                None => rules.push(entry),
            }
            self.persist(&path, &rules)
        })?;

        Ok((self.load(project), written))
    }

    /// Remove one rule id from one scope. Returns the bytes the write published,
    /// or `None` when no rule matched.
    ///
    /// # Errors
    ///
    /// Returns [`RuleStoreError::MissingProject`] for a project scope without a
    /// workspace, or an I/O error when the file cannot be published.
    pub fn revoke(
        &self,
        scope: PermissionScope,
        project: Option<WorkspaceId>,
        id: PermissionRuleId,
    ) -> Result<Option<RuleFileWrite>, RuleStoreError> {
        let path = self.path_for(scope, project)?;
        self.with_lock(&path, || {
            let mut rules = self.read_for_write(&path)?;
            let before = rules.len();
            rules.retain(|rule| rule.id != id);
            if rules.len() == before {
                return Ok(None);
            }
            self.persist(&path, &rules).map(Some)
        })
    }

    /// Remove every rule in one scope. Returns the number removed and the bytes
    /// the write published, if any.
    ///
    /// # Errors
    ///
    /// Returns [`RuleStoreError::MissingProject`] for a project scope without a
    /// workspace, or an I/O error when the file cannot be published.
    pub fn revoke_all(
        &self,
        scope: PermissionScope,
        project: Option<WorkspaceId>,
    ) -> Result<(u32, Option<RuleFileWrite>), RuleStoreError> {
        let path = self.path_for(scope, project)?;
        self.with_lock(&path, || {
            let mut rules = self.read_for_write(&path)?;
            let removed = u32::try_from(rules.len()).unwrap_or(u32::MAX);
            if removed == 0 {
                return Ok((0, None));
            }
            rules.clear();
            let written = self.persist(&path, &rules)?;
            Ok((removed, Some(written)))
        })
    }

    /// The file a scope writes.
    fn path_for(
        &self,
        scope: PermissionScope,
        project: Option<WorkspaceId>,
    ) -> Result<PathBuf, RuleStoreError> {
        match scope {
            PermissionScope::User => Ok(self.user.clone()),
            PermissionScope::Project => project
                .map(|workspace| self.project_path(workspace))
                .ok_or(RuleStoreError::MissingProject),
        }
    }

    /// Run `operation` holding the advisory lock for `path`.
    fn with_lock<T>(
        &self,
        path: &Path,
        operation: impl FnOnce() -> Result<T, RuleStoreError>,
    ) -> Result<T, RuleStoreError> {
        let parent = path.parent().ok_or_else(|| RuleStoreError::Io {
            path: path.to_path_buf(),
            detail: "path has no parent directory".to_owned(),
        })?;
        if let Err(error) = create_dir_all_private(parent) {
            // Two writers may race to create the same private directory; the
            // loser sees `File exists` even though the directory is usable.
            if !parent.is_dir() {
                return Err(RuleStoreError::Io {
                    path: parent.to_path_buf(),
                    detail: error.to_string(),
                });
            }
        }

        let lock_path = lock_path(path);
        let lock = open_lock(&lock_path)?;
        FileExt::lock(&lock).map_err(|error| RuleStoreError::Io {
            path: lock_path.clone(),
            detail: error.to_string(),
        })?;
        let result = operation();
        let _ = FileExt::unlock(&lock);
        result
    }

    /// Read the rules already in `path` under the lock, ready to be replaced.
    fn read_for_write(&self, path: &Path) -> Result<Vec<PermissionRule>, RuleStoreError> {
        match fs::read(path) {
            Ok(bytes) => {
                let outcome = self.parse_file(path, &bytes);
                match outcome.fatal {
                    Some(error) => Err(RuleStoreError::UnusableFile {
                        path: path.to_path_buf(),
                        detail: format!("{}: {}", error.code, error.message),
                    }),
                    None => Ok(outcome.rules),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(RuleStoreError::Io {
                path: path.to_path_buf(),
                detail: error.to_string(),
            }),
        }
    }

    /// Publish `rules` with a revision one greater than the file's current one.
    ///
    /// Returns the bytes it wrote (spec 325 §3.3.2).
    fn persist(
        &self,
        path: &Path,
        rules: &[PermissionRule],
    ) -> Result<RuleFileWrite, RuleStoreError> {
        let revision = self.current_revision(path)? + 1;
        let wire = RuleFileWire {
            schema: SCHEMA.to_owned(),
            revision,
            updated_at: now_millis(),
            rules: rules.iter().map(RuleWire::from_rule).collect(),
        };
        let text = toml::to_string_pretty(&wire).map_err(|error| RuleStoreError::Io {
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?;
        let bytes = text.as_bytes();
        PlatformFs::write_atomic(path, bytes).map_err(|error| RuleStoreError::Io {
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?;
        #[cfg(unix)]
        PlatformFs::set_permissions(path, 0o600).map_err(|error| RuleStoreError::Io {
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?;

        let metadata = fs::metadata(path).map_err(|error| RuleStoreError::Io {
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?;
        self.cache().insert(
            path.to_path_buf(),
            CachedFile {
                signature: (metadata.modified().ok(), metadata.len()),
                outcome: LoadOutcome {
                    rules: rules.to_vec(),
                    fatal: None,
                    warnings: Vec::new(),
                },
            },
        );
        self.bump_generation();
        Ok(RuleFileWrite {
            path: fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()),
            size: bytes.len() as u64,
            digest: rsia_core::security::integrity::hex_digest(bytes),
        })
    }

    /// Drops the parsed-file cache so the next load reads the files again
    /// (spec 325 §3.4.3).
    ///
    /// The cache is keyed on `(mtime, length)`, so a rewrite that keeps both
    /// would otherwise stay invisible.
    pub fn invalidate_cache(&self) {
        self.cache().clear();
        self.bump_generation();
    }

    /// The revision of the file on disk, or zero when it is missing.
    fn current_revision(&self, path: &Path) -> Result<u64, RuleStoreError> {
        match fs::read(path) {
            Ok(bytes) => {
                let outcome = self.parse_file(path, &bytes);
                match outcome.fatal {
                    Some(error) => Err(RuleStoreError::UnusableFile {
                        path: path.to_path_buf(),
                        detail: format!("{}: {}", error.code, error.message),
                    }),
                    None => Ok(revision_of(&bytes)),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(error) => Err(RuleStoreError::Io {
                path: path.to_path_buf(),
                detail: error.to_string(),
            }),
        }
    }

    /// The cached or freshly parsed contents of one file.
    fn load_file(&self, path: &Path) -> LoadOutcome {
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if self.cache().remove(path).is_some() {
                    self.bump_generation();
                }
                return LoadOutcome::empty();
            }
            Err(error) => {
                return LoadOutcome::fatal(RuleFileError {
                    path: path.to_path_buf(),
                    code: "io".to_owned(),
                    message: error.to_string(),
                });
            }
        };
        let signature = (metadata.modified().ok(), metadata.len());
        if let Some(cached) = self.cache().get(path)
            && cached.signature == signature
        {
            return cached.outcome.clone();
        }

        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) => {
                return LoadOutcome::fatal(RuleFileError {
                    path: path.to_path_buf(),
                    code: "io".to_owned(),
                    message: error.to_string(),
                });
            }
        };
        let outcome = self.parse_file(path, &bytes);
        self.cache().insert(
            path.to_path_buf(),
            CachedFile {
                signature,
                outcome: outcome.clone(),
            },
        );
        self.bump_generation();
        outcome
    }

    /// Parse and validate one file. A fatal failure rejects the whole file;
    /// a legacy rule the 138 migration closes is dropped with a warning.
    fn parse_file(&self, path: &Path, bytes: &[u8]) -> LoadOutcome {
        let error = |code: &str, message: String| RuleFileError {
            path: path.to_path_buf(),
            code: code.to_owned(),
            message,
        };

        let text = match std::str::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => {
                return LoadOutcome::fatal(error("parse", "file is not UTF-8".to_owned()));
            }
        };
        let value: toml::Value = match toml::from_str(text) {
            Ok(value) => value,
            Err(cause) => return LoadOutcome::fatal(error("parse", cause.to_string())),
        };
        let Some(table) = value.as_table() else {
            return LoadOutcome::fatal(error("parse", "the document is not a table".to_owned()));
        };
        if let Some(unknown) = table
            .keys()
            .find(|key| !TOP_LEVEL_KEYS.contains(&key.as_str()))
        {
            return LoadOutcome::fatal(error(
                "schema",
                format!("unknown top-level key `{unknown}`"),
            ));
        }
        let wire: RuleFileWire = match value.try_into() {
            Ok(wire) => wire,
            Err(cause) => return LoadOutcome::fatal(error("schema", cause.to_string())),
        };
        if wire.schema != SCHEMA {
            return LoadOutcome::fatal(error(
                "schema",
                format!("unsupported schema `{}`", wire.schema),
            ));
        }

        let scope = if path == self.user {
            ScopeWire::User
        } else {
            ScopeWire::Project
        };
        let mut rules = Vec::with_capacity(wire.rules.len());
        let mut warnings = Vec::new();
        for entry in wire.rules {
            if entry.scope != scope {
                return LoadOutcome::fatal(error(
                    "schema",
                    format!(
                        "a {scope:?} rule file may not hold a {:?} rule",
                        entry.scope
                    ),
                ));
            }
            let rule = match entry.into_rule() {
                Ok(rule) => rule,
                Err(message) => return LoadOutcome::fatal(error("schema", message)),
            };
            if let Some(message) = loaded_rule_rejection(&rule) {
                warnings.push(error("validation", message));
                continue;
            }
            if let Some(message) = loaded_credential_rejection(&rule, &self.env.as_borrowed()) {
                warnings.push(error("validation", message));
                continue;
            }
            match validate_loaded(&rule, &self.env) {
                Ok(rule) => rules.push(rule),
                Err(cause) => {
                    return LoadOutcome::fatal(error("validation", cause.to_string()));
                }
            }
        }
        LoadOutcome {
            rules,
            fatal: None,
            warnings,
        }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, CachedFile>> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn bump_generation(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
    }
}

/// One parsed file as the cache holds it.
#[derive(Debug, Clone)]
struct CachedFile {
    /// The cheap file identity: mtime and length. The `revision` is not part of
    /// the cache key because every write re-reads it from disk under the lock;
    /// adding it here would mean parsing on every cache hit.
    signature: (Option<SystemTime>, u64),
    outcome: LoadOutcome,
}

/// One file's rules plus any fatal error and per-rule warnings.
#[derive(Debug, Clone, Default)]
struct LoadOutcome {
    rules: Vec<PermissionRule>,
    fatal: Option<RuleFileError>,
    warnings: Vec<RuleFileError>,
}

impl LoadOutcome {
    fn empty() -> Self {
        Self::default()
    }

    fn fatal(error: RuleFileError) -> Self {
        Self {
            rules: Vec::new(),
            fatal: Some(error),
            warnings: Vec::new(),
        }
    }
}

/// Validate a rule read from disk.
///
/// A path rule whose directory was removed after the rule was written is kept:
/// the rule is still listed (Task 8 reports it inactive) but matches nothing
/// because matching canonicalizes the target. Every other validation failure
/// rejects the whole file.
fn validate_loaded(
    rule: &PermissionRule,
    env: &RuleEnvironmentOwned,
) -> Result<PermissionRule, rsia_core::permissions::RuleValidationError> {
    match validate_loaded_rule(rule, &env.as_borrowed()) {
        Ok(normalized) => Ok(normalized),
        Err(cause) => {
            if let PermissionMatcher::Path { path, .. } = &rule.matcher
                && stale_path_is_storable(path, env)
            {
                return Ok(rule.clone());
            }
            Err(cause)
        }
    }
}

/// Whether a path that no longer canonicalizes is safe to keep as-is.
fn stale_path_is_storable(path: &Path, env: &RuleEnvironmentOwned) -> bool {
    if fs::canonicalize(path).is_ok() || !path.is_absolute() {
        return false;
    }
    if path
        .components()
        .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return false;
    }
    if statically_forbidden(path).is_some() {
        return false;
    }
    if path.file_name().is_some_and(|name| {
        PROTECTED_FILES
            .iter()
            .any(|protected| name == std::ffi::OsStr::new(protected))
    }) {
        return false;
    }
    if env.data_root.starts_with(path) {
        return false;
    }
    // A stale path below the data root is never storable, including an
    // internal workspace: the turn's root authorizes writes, not a rule.
    if path.starts_with(&env.data_root) {
        return false;
    }
    if let Some(home) = &env.home {
        if home.starts_with(path) {
            return false;
        }
        let canonical_home = fs::canonicalize(home).unwrap_or_else(|_| home.clone());
        if covers_credential_path(path, home)
            || (canonical_home != *home && covers_credential_path(path, &canonical_home))
        {
            return false;
        }
    }
    true
}

/// The revision recorded in already-validated `bytes`.
fn revision_of(bytes: &[u8]) -> u64 {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| toml::from_str::<toml::Value>(text).ok())
        .and_then(|value| value.get("revision").and_then(toml::Value::as_integer))
        .and_then(|revision| u64::try_from(revision).ok())
        .unwrap_or(0)
}

/// `<file>.lock`, the path the advisory lock is taken on.
fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// Open (creating privately) the lock file.
fn open_lock(path: &Path) -> Result<File, RuleStoreError> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|error| RuleStoreError::Io {
        path: path.to_path_buf(),
        detail: error.to_string(),
    })?;
    #[cfg(unix)]
    PlatformFs::set_permissions(path, 0o600).map_err(|error| RuleStoreError::Io {
        path: path.to_path_buf(),
        detail: error.to_string(),
    })?;
    Ok(file)
}

/// Unix milliseconds, saturating at `i64::MAX`.
fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

/// The exact on-disk document.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFileWire {
    schema: String,
    revision: u64,
    updated_at: i64,
    #[serde(default)]
    rules: Vec<RuleWire>,
}

/// One `[[rules]]` entry.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleWire {
    id: PermissionRuleId,
    effect: EffectWire,
    scope: ScopeWire,
    created_at: i64,
    #[serde(default = "default_author")]
    created_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_session: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
    matcher: MatcherWire,
}

fn default_author() -> String {
    "user".to_owned()
}

impl RuleWire {
    fn from_rule(rule: &PermissionRule) -> Self {
        Self {
            id: rule.id,
            effect: EffectWire::from(rule.effect),
            scope: ScopeWire::from(rule.scope),
            created_at: rule.created_at.as_millis(),
            created_by: "user".to_owned(),
            source_session: rule.source_session,
            expires_at: rule.expires_at.map(Timestamp::as_millis),
            matcher: MatcherWire::from(&rule.matcher),
        }
    }

    fn into_rule(self) -> Result<PermissionRule, String> {
        if self.created_by != "user" {
            return Err(format!("unknown created_by `{}`", self.created_by));
        }
        Ok(PermissionRule {
            id: self.id,
            effect: self.effect.into(),
            scope: self.scope.into(),
            created_at: Timestamp::from_millis(self.created_at),
            created_by: RuleAuthor::User,
            source_session: self.source_session,
            expires_at: self.expires_at.map(Timestamp::from_millis),
            matcher: self.matcher.into_matcher()?,
        })
    }
}

/// A rule effect on the wire.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum EffectWire {
    Allow,
    Ask,
    Deny,
}

impl From<PermissionEffect> for EffectWire {
    fn from(effect: PermissionEffect) -> Self {
        match effect {
            PermissionEffect::Allow => Self::Allow,
            PermissionEffect::Ask => Self::Ask,
            PermissionEffect::Deny => Self::Deny,
        }
    }
}

impl From<EffectWire> for PermissionEffect {
    fn from(effect: EffectWire) -> Self {
        match effect {
            EffectWire::Allow => Self::Allow,
            EffectWire::Ask => Self::Ask,
            EffectWire::Deny => Self::Deny,
        }
    }
}

/// A rule scope on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ScopeWire {
    User,
    Project,
}

impl From<PermissionScope> for ScopeWire {
    fn from(scope: PermissionScope) -> Self {
        match scope {
            PermissionScope::User => Self::User,
            PermissionScope::Project => Self::Project,
        }
    }
}

impl From<ScopeWire> for PermissionScope {
    fn from(scope: ScopeWire) -> Self {
        match scope {
            ScopeWire::User => Self::User,
            ScopeWire::Project => Self::Project,
        }
    }
}

/// The tagged `[rules.matcher]` table.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum MatcherWire {
    Tool { tool_id: String },
    CommandPrefix { argv: Vec<String> },
    Path { path: PathBuf, access: AccessWire },
}

impl MatcherWire {
    fn from(matcher: &PermissionMatcher) -> Self {
        match matcher {
            PermissionMatcher::Tool { tool_id } => Self::Tool {
                tool_id: tool_id.as_str().to_owned(),
            },
            PermissionMatcher::CommandPrefix { argv } => Self::CommandPrefix { argv: argv.clone() },
            PermissionMatcher::Path { path, access } => Self::Path {
                path: path.clone(),
                access: AccessWire::from(*access),
            },
        }
    }

    fn into_matcher(self) -> Result<PermissionMatcher, String> {
        match self {
            Self::Tool { tool_id } => Ok(PermissionMatcher::Tool {
                tool_id: ToolId::new(tool_id)?,
            }),
            Self::CommandPrefix { argv } => Ok(PermissionMatcher::CommandPrefix { argv }),
            Self::Path { path, access } => Ok(PermissionMatcher::Path {
                path,
                access: access.into(),
            }),
        }
    }
}

/// A path access on the wire.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AccessWire {
    Read,
    Write,
}

impl From<PathAccess> for AccessWire {
    fn from(access: PathAccess) -> Self {
        match access {
            PathAccess::Read => Self::Read,
            PathAccess::Write => Self::Write,
        }
    }
}

impl From<AccessWire> for PathAccess {
    fn from(access: AccessWire) -> Self {
        match access {
            AccessWire::Read => Self::Read,
            AccessWire::Write => Self::Write,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SCHEMA;

    #[test]
    fn the_schema_marker_is_the_spec_value() {
        assert_eq!(SCHEMA, "rsia.permissions/v1");
    }
}
