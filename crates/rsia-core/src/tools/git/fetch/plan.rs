//! Request, repository, clone-target, branch, and timeout validation
//! (spec 260 §3).

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use rsia_protocol::{RootMode, ToolCallId};

use crate::git::checkout_root;
use crate::host_ssh::HostErrorCategory;
use crate::permissions::EffectiveRoots;
use crate::permissions::roots::canonical_root;
use crate::tools::git::remote::{GitDestination, GitEndpoint, RemoteSource};

use super::spec::GitFetchOperation;
pub use crate::tools::git::plan::{
    AUTHENTICATION_REQUIRED, GIT_CREDENTIAL_MISSING, GIT_INVALID_BRANCH, GIT_NOT_A_REPOSITORY,
    GIT_NOT_CONFIGURED, GIT_PATH_OUTSIDE_WORKSPACE, GIT_UNSUPPORTED, HOST_KEY_REJECTED,
};

/// The operation is not one of `fetch`, `ls_remote`, or `clone`.
pub const GIT_INVALID_OPERATION: &str = "git_invalid_operation";
/// The clone target already exists.
pub const GIT_TARGET_EXISTS: &str = "git_target_exists";
/// The fetch exceeded its deadline.
pub const GIT_FETCH_TIMEOUT: &str = "git_fetch_timeout";
/// The fetch failed for any other reason.
pub const GIT_FETCH_FAILED: &str = "git_fetch_failed";

/// One `git.fetch` refusal or execution failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitFetchError {
    /// The stable tool subcode.
    pub code: &'static str,
    /// A secret-free explanation.
    pub message: String,
    /// The argument that caused the refusal, when one does.
    pub field: Option<&'static str>,
    /// The captured stderr tail, when the failure came from git.
    pub stderr: Option<String>,
    /// The shared host error category.
    pub category: HostErrorCategory,
}

impl GitFetchError {
    /// Build an error with a code, category, and message.
    #[must_use]
    pub fn new(
        code: &'static str,
        category: HostErrorCategory,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            field: None,
            stderr: None,
            category,
        }
    }

    /// Name the argument that caused the refusal.
    #[must_use]
    pub fn field(mut self, field: &'static str) -> Self {
        self.field = Some(field);
        self
    }

    /// Attach a captured stderr tail.
    #[must_use]
    pub fn with_stderr(mut self, stderr: impl Into<String>) -> Self {
        self.stderr = Some(stderr.into());
        self
    }

    /// Render the error as the tool's JSON output.
    #[must_use]
    pub fn to_tool_output(&self) -> String {
        let mut output = serde_json::Map::new();
        output.insert("code".into(), self.code.into());
        output.insert("message".into(), self.message.clone().into());
        if let Some(field) = self.field {
            output.insert("field".into(), field.into());
        }
        if let Some(stderr) = &self.stderr {
            output.insert("stderr".into(), stderr.clone().into());
        }
        output.insert("category".into(), self.category.as_str().into());
        serde_json::Value::Object(output).to_string()
    }
}

/// One approved clone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitFetchPlan {
    /// The remote id.
    pub remote_id: String,
    /// Where the remote came from.
    pub source: RemoteSource,
    /// The fetch endpoint.
    pub endpoint: GitEndpoint,
    /// The canonical, still-absent clone target.
    pub repo: PathBuf,
    /// The optional branch.
    pub branch: Option<String>,
    /// The request deadline.
    pub timeout_ms: u64,
}

impl GitFetchPlan {
    /// The approval summary the operator sees.
    #[must_use]
    pub fn approval_summary(&self) -> String {
        if let Some(destination) = self.endpoint.discovery_facts() {
            return format!(
                "clone into {} remote {} url {} ssh {} -> {}:{} user {} source {}",
                self.repo.display(),
                self.remote_id,
                self.endpoint.url.text,
                destination.alias,
                destination.hostname,
                destination.port,
                destination.user,
                RemoteSource::Discovered.as_str()
            );
        }
        if let GitDestination::Profile(profile) = &self.endpoint.destination {
            return format!(
                "clone {} into {} from {} (ssh_host={})",
                self.endpoint.url.text,
                self.repo.display(),
                self.remote_id,
                profile.id
            );
        }
        format!(
            "clone {} into {} from {}",
            self.endpoint.url.text,
            self.repo.display(),
            self.remote_id
        )
    }
}

/// What one `git.fetch` call froze at approval time.
#[allow(
    clippy::large_enum_variant,
    reason = "one decision lives in the freeze slot per turn"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitFetchDecision {
    /// The operation needs no approval; the executor resolves it directly.
    NotRequired,
    /// The plan the executor may run.
    Planned(GitFetchPlan),
    /// The refusal the executor reports.
    Refused(GitFetchError),
}

/// The single approval-time slot for one clone.
#[derive(Debug, Default)]
pub struct GitFetchFreeze {
    slot: Mutex<Option<(ToolCallId, GitFetchDecision)>>,
}

impl GitFetchFreeze {
    /// Replace the slot with this call's decision.
    pub fn store(&self, call_id: ToolCallId, decision: GitFetchDecision) {
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        *slot = Some((call_id, decision));
    }

    /// Take the decision only when it belongs to `call_id`.
    #[must_use]
    pub fn take(&self, call_id: ToolCallId) -> Option<GitFetchDecision> {
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        match slot.as_ref() {
            Some((stored, _)) if *stored == call_id => {}
            _ => return None,
        }
        slot.take().map(|(_, decision)| decision)
    }
}

/// Whether a repository path must be writable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoAccess {
    /// The operation only reads the repository.
    Read,
    /// The operation writes refs or objects.
    Write,
}

/// Parse the closed operation vocabulary.
///
/// # Errors
///
/// Returns [`GIT_INVALID_OPERATION`] with field `"operation"`.
pub fn parse_operation(raw: &str) -> Result<GitFetchOperation, GitFetchError> {
    GitFetchOperation::parse(raw).ok_or_else(|| {
        GitFetchError::new(
            GIT_INVALID_OPERATION,
            HostErrorCategory::InvalidRequest,
            format!("unknown git.fetch operation {raw:?}"),
        )
        .field("operation")
    })
}

/// Reject a branch name that is not a short, simple `refs/heads/` name.
///
/// # Errors
///
/// Returns [`GIT_INVALID_BRANCH`] with field `"branch"`.
pub fn validate_branch_syntax(branch: &str) -> Result<(), GitFetchError> {
    let invalid = || {
        GitFetchError::new(
            GIT_INVALID_BRANCH,
            HostErrorCategory::InvalidRequest,
            format!("invalid branch name: {branch:?}"),
        )
        .field("branch")
    };
    if branch.is_empty()
        || branch.starts_with('-')
        || branch.starts_with("refs/")
        || branch
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        || branch.contains("..")
        || branch.contains("@{")
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.ends_with(".lock")
        || branch
            .chars()
            .any(|ch| matches!(ch, '~' | '^' | ':' | '?' | '*' | '[' | '\\'))
    {
        return Err(invalid());
    }
    Ok(())
}

/// Resolve a checkout root and prove its `.git` storage stays inside a root.
///
/// # Errors
///
/// Returns [`GIT_NOT_A_REPOSITORY`] for a missing or non-root path and
/// [`GIT_PATH_OUTSIDE_WORKSPACE`] when the path, its `.git` file target, or its
/// `.git` directory escapes every matching root.
pub fn resolve_existing_repo(
    cwd: &Path,
    roots: &EffectiveRoots,
    raw: &str,
    access: RepoAccess,
) -> Result<PathBuf, GitFetchError> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(not_a_repository(
            "repository path is empty or contains control characters",
        ));
    }
    let candidate = Path::new(raw);
    let candidate = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    };
    let canonical = fs::canonicalize(&candidate).map_err(|error| {
        not_a_repository(format!("repository path cannot be resolved: {error}"))
    })?;
    if checkout_root(&canonical) != Some(canonical.clone()) {
        return Err(not_a_repository("repository is not a checkout root"));
    }

    let matching = matching_roots(roots, access);
    if !matching.iter().any(|root| canonical.starts_with(root)) {
        return Err(path_outside("repository is outside every allowed root"));
    }
    validate_git_storage(&canonical, &matching)?;
    Ok(canonical)
}

/// Resolve a clone target that must be absent and inside a writable root.
///
/// # Errors
///
/// Returns [`GIT_TARGET_EXISTS`] when the target exists, and
/// [`GIT_NOT_A_REPOSITORY`] or [`GIT_PATH_OUTSIDE_WORKSPACE`] for an invalid
/// parent path.
pub fn resolve_clone_target(
    cwd: &Path,
    roots: &EffectiveRoots,
    raw: &str,
) -> Result<PathBuf, GitFetchError> {
    if raw.is_empty()
        || raw.chars().any(char::is_control)
        || raw.ends_with('/')
        || Path::new(raw)
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(not_a_repository(
            "clone target is empty, relative, or contains control characters",
        ));
    }
    let candidate = Path::new(raw);
    let candidate = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    };
    let Some(parent) = candidate.parent() else {
        return Err(not_a_repository("clone target has no parent directory"));
    };
    let Some(name) = candidate.file_name() else {
        return Err(not_a_repository("clone target has no final component"));
    };
    let parent = fs::canonicalize(parent).map_err(|error| {
        not_a_repository(format!("clone target parent cannot be resolved: {error}"))
    })?;
    let matching = matching_roots(roots, RepoAccess::Write);
    if !matching.iter().any(|root| parent.starts_with(root)) {
        return Err(path_outside(
            "clone target parent is outside every writable root",
        ));
    }
    let target = parent.join(name);
    match fs::symlink_metadata(&target) {
        Ok(_) => Err(GitFetchError::new(
            GIT_TARGET_EXISTS,
            HostErrorCategory::InvalidRequest,
            "clone target already exists",
        )
        .field("repo")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(target),
        Err(error) => Err(not_a_repository(format!(
            "clone target cannot be inspected: {error}"
        ))),
    }
}

/// Bound a request timeout by the remote endpoint.
///
/// # Errors
///
/// Returns `invalid_request` with field `"timeout_ms"` for zero or a value
/// above the endpoint limit.
pub fn resolve_timeout(requested: Option<u64>, max_ms: u64) -> Result<u64, GitFetchError> {
    let Some(timeout_ms) = requested else {
        return Ok(max_ms);
    };
    if timeout_ms == 0 {
        return Err(GitFetchError::new(
            "invalid_request",
            HostErrorCategory::InvalidRequest,
            "timeout_ms must be greater than zero",
        )
        .field("timeout_ms"));
    }
    if timeout_ms > max_ms {
        return Err(GitFetchError::new(
            "invalid_request",
            HostErrorCategory::InvalidRequest,
            format!("timeout_ms must not exceed the limit {max_ms}"),
        )
        .field("timeout_ms"));
    }
    Ok(timeout_ms)
}

fn not_a_repository(message: impl Into<String>) -> GitFetchError {
    GitFetchError::new(
        GIT_NOT_A_REPOSITORY,
        HostErrorCategory::InvalidRequest,
        message,
    )
    .field("repo")
}

fn path_outside(message: impl Into<String>) -> GitFetchError {
    GitFetchError::new(
        GIT_PATH_OUTSIDE_WORKSPACE,
        HostErrorCategory::PolicyDenied,
        message,
    )
    .field("repo")
}

fn matching_roots(roots: &EffectiveRoots, access: RepoAccess) -> Vec<PathBuf> {
    roots
        .workspace
        .iter()
        .map(|root| (root.mode, root.path.clone()))
        .chain(
            roots
                .external
                .iter()
                .map(|root| (root.mode, root.path.clone())),
        )
        .chain(
            roots
                .one_shot
                .iter()
                .map(|root| (root.mode, root.path.clone())),
        )
        .filter(|(mode, _path)| match access {
            RepoAccess::Read => matches!(mode, RootMode::Ro | RootMode::Rw),
            RepoAccess::Write => *mode == RootMode::Rw,
        })
        .map(|(_mode, path)| canonical_root(&path))
        .collect()
}

fn validate_git_storage(repo: &Path, matching: &[PathBuf]) -> Result<(), GitFetchError> {
    let git_meta = repo.join(".git");
    let metadata = fs::symlink_metadata(&git_meta).map_err(|error| {
        not_a_repository(format!("repository git metadata cannot be read: {error}"))
    })?;
    let git_dir = if metadata.file_type().is_symlink() || metadata.is_dir() {
        fs::canonicalize(&git_meta).map_err(|error| {
            path_outside(format!(
                "repository git directory cannot be resolved: {error}"
            ))
        })?
    } else if metadata.is_file() {
        let text = fs::read_to_string(&git_meta)
            .map_err(|error| path_outside(format!("repository gitfile cannot be read: {error}")))?;
        let Some(rest) = text
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("gitdir:"))
        else {
            return Err(path_outside("repository gitfile has no gitdir target"));
        };
        let target = PathBuf::from(rest.trim());
        let target = if target.is_absolute() {
            target
        } else {
            repo.join(target)
        };
        fs::canonicalize(&target).map_err(|error| {
            path_outside(format!(
                "repository gitfile target cannot be resolved: {error}"
            ))
        })?
    } else {
        return Err(not_a_repository("repository has no usable .git entry"));
    };
    if !git_dir.is_dir() {
        return Err(not_a_repository(
            "repository git directory is not a directory",
        ));
    }
    if !matching.iter().any(|root| git_dir.starts_with(root)) {
        return Err(path_outside(
            "repository git directory is outside every allowed root",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{GIT_INVALID_OPERATION, parse_operation, resolve_timeout, validate_branch_syntax};
    #[test]
    fn push_is_not_a_fetch_operation() {
        assert_eq!(
            parse_operation("push").unwrap_err().code,
            GIT_INVALID_OPERATION
        );
        assert_eq!(
            parse_operation("pull").unwrap_err().code,
            GIT_INVALID_OPERATION
        );
        assert_eq!(parse_operation("clone").unwrap().as_str(), "clone");
    }

    #[test]
    fn a_branch_with_a_wildcard_colon_or_dotdot_is_rejected() {
        for branch in [
            "",
            "-x",
            "refs/heads/x",
            "a..b",
            "a b",
            "a~b",
            "a^b",
            "a:b",
            "a?b",
            "a*b",
            "a[b",
            "a\\b",
            "a/",
            "a.",
            "a.lock",
        ] {
            assert_eq!(
                validate_branch_syntax(branch).unwrap_err().code,
                "git_invalid_branch",
                "{branch:?}"
            );
        }
        for branch in ["main", "agent/fix", "release/v1"] {
            validate_branch_syntax(branch).expect("valid branch");
        }
    }

    #[test]
    fn a_timeout_is_bounded_by_the_endpoint() {
        assert_eq!(resolve_timeout(None, 30_000).unwrap(), 30_000);
        assert_eq!(
            resolve_timeout(Some(0), 30_000).unwrap_err().field,
            Some("timeout_ms")
        );
        assert_eq!(
            resolve_timeout(Some(30_001), 30_000).unwrap_err().field,
            Some("timeout_ms")
        );
    }
}
