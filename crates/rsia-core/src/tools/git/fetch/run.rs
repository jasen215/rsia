//! Execution helpers for `git.fetch` (spec 260 §4).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rsia_extension::CallCtx;

use crate::host_ssh::{HostErrorCategory, HostExecutionStatus};
use crate::tools::git::remote::SshDestination;

use super::exec::{RunError, default_branch, repository_config, run_git};
use super::plan::{GIT_FETCH_FAILED, GIT_NOT_A_REPOSITORY, GitFetchError, GitFetchPlan};
use super::spec::GIT_FETCH_NAME;

/// The fields shared by every rendered outcome.
pub(super) struct Meta {
    pub(super) operation: String,
    pub(super) remote: String,
    pub(super) ssh_host: String,
    pub(super) repo: String,
    pub(super) approval: &'static str,
    pub(super) source: &'static str,
    pub(super) url: Option<String>,
    pub(super) discovery: Option<SshDestination>,
}

/// One completed or failed request.
pub(super) struct Outcome {
    pub(super) status: HostExecutionStatus,
    pub(super) stdout: String,
    pub(super) stderr: String,
    pub(super) exit_code: Option<i32>,
    pub(super) duration_ms: u64,
    pub(super) commit: Option<String>,
    pub(super) branch: Option<String>,
    pub(super) refname: Option<String>,
    pub(super) code: Option<&'static str>,
    pub(super) error: Option<String>,
    pub(super) remote_outcome_unknown: bool,
}

impl Outcome {
    fn succeeded(stdout: String, stderr: String, exit_code: Option<i32>, duration_ms: u64) -> Self {
        Self {
            status: HostExecutionStatus::Succeeded,
            stdout,
            stderr,
            exit_code,
            duration_ms,
            commit: None,
            branch: None,
            refname: None,
            code: None,
            error: None,
            remote_outcome_unknown: false,
        }
    }

    pub(super) fn from_error(error: GitFetchError, duration_ms: u64) -> Self {
        let timed_out = error.code == super::plan::GIT_FETCH_TIMEOUT;
        Self {
            status: if timed_out {
                HostExecutionStatus::TimedOut
            } else {
                HostExecutionStatus::Failed
            },
            stdout: String::new(),
            stderr: error.stderr.unwrap_or_default(),
            exit_code: None,
            duration_ms,
            commit: None,
            branch: None,
            refname: None,
            code: Some(error.code),
            error: Some(error.message),
            remote_outcome_unknown: timed_out,
        }
    }

    pub(super) fn cancelled(duration_ms: u64) -> Self {
        Self {
            status: HostExecutionStatus::Cancelled,
            stdout: String::new(),
            stderr: String::new(),
            exit_code: None,
            duration_ms,
            commit: None,
            branch: None,
            refname: None,
            code: None,
            error: Some("the fetch was cancelled".into()),
            remote_outcome_unknown: true,
        }
    }
}

pub(super) async fn run_ls_remote(
    git: &Path,
    url: &str,
    branch: Option<String>,
    tmp: &Path,
    environment: &[(String, String)],
    timeout_ms: u64,
    ctx: &CallCtx<'_>,
) -> Result<Outcome, RunError> {
    let args = vec![
        std::ffi::OsString::from("ls-remote"),
        std::ffi::OsString::from("--symref"),
        std::ffi::OsString::from("--"),
        std::ffi::OsString::from(url),
    ];
    let capture = run_git(git, &args, tmp, environment, timeout_ms, ctx.cancel).await?;
    if capture.timed_out || capture.status != 0 {
        return Err(RunError::Failed(super::exec::classify_failure(&capture)));
    }
    let raw = String::from_utf8_lossy(&capture.stdout.tail).into_owned();
    let mut outcome = Outcome::succeeded(
        crate::tools::git::exec::bounded_text(&capture.stdout, 64 * 1024),
        crate::tools::git::exec::bounded_text(&capture.stderr, 32 * 1024),
        Some(capture.status),
        capture.duration_ms,
    );
    outcome.branch = branch.or_else(|| default_branch(&raw));
    Ok(outcome)
}

#[allow(
    clippy::too_many_arguments,
    reason = "one call needs the frozen plan context"
)]
pub(super) async fn run_fetch(
    git: &Path,
    url: &str,
    remote_id: &str,
    repo: &Path,
    branch: Option<String>,
    tmp: &Path,
    environment: &[(String, String)],
    timeout_ms: u64,
    ctx: &CallCtx<'_>,
) -> Result<Outcome, RunError> {
    let (branch, discovered) = match branch {
        Some(branch) => (branch, false),
        None => {
            let args = vec![
                std::ffi::OsString::from("ls-remote"),
                std::ffi::OsString::from("--symref"),
                std::ffi::OsString::from("--"),
                std::ffi::OsString::from(url),
                std::ffi::OsString::from("HEAD"),
            ];
            let capture = run_git(git, &args, tmp, environment, timeout_ms, ctx.cancel).await?;
            if capture.timed_out || capture.status != 0 {
                return Err(RunError::Failed(super::exec::classify_failure(&capture)));
            }
            let raw = String::from_utf8_lossy(&capture.stdout.tail);
            (
                default_branch(&raw).ok_or_else(|| {
                    RunError::Failed(GitFetchError::new(
                        GIT_FETCH_FAILED,
                        HostErrorCategory::GitOperationFailed,
                        "the remote did not name a default branch",
                    ))
                })?,
                true,
            )
        }
    };
    let args = vec![
        std::ffi::OsString::from("--git-dir=repo.git"),
        std::ffi::OsString::from("fetch"),
        std::ffi::OsString::from("--no-tags"),
        std::ffi::OsString::from("--no-write-fetch-head"),
        std::ffi::OsString::from("--no-auto-gc"),
        std::ffi::OsString::from("--no-recurse-submodules"),
        std::ffi::OsString::from("--"),
        std::ffi::OsString::from(url),
        std::ffi::OsString::from(format!("+refs/heads/{branch}:refs/rsia/fetch/{branch}")),
    ];
    let capture = run_git(git, &args, tmp, environment, timeout_ms, ctx.cancel).await?;
    if capture.timed_out || capture.status != 0 {
        return Err(RunError::Failed(super::exec::classify_failure(&capture)));
    }
    let rev_args = vec![
        std::ffi::OsString::from("--git-dir=repo.git"),
        std::ffi::OsString::from("rev-parse"),
        std::ffi::OsString::from("--verify"),
        std::ffi::OsString::from(format!("refs/rsia/fetch/{branch}")),
    ];
    let rev = run_git(git, &rev_args, tmp, environment, timeout_ms, ctx.cancel).await?;
    if rev.timed_out || rev.status != 0 {
        return Err(RunError::Failed(super::exec::classify_failure(&rev)));
    }
    let commit = String::from_utf8_lossy(&rev.stdout.tail).trim().to_owned();
    let target_ref = format!("refs/remotes/{remote_id}/{branch}");
    let update_args = repository_config(repo)
        .into_iter()
        .chain([
            std::ffi::OsString::from("-C"),
            repo.as_os_str().to_owned(),
            std::ffi::OsString::from("update-ref"),
            std::ffi::OsString::from(&target_ref),
            std::ffi::OsString::from(&commit),
        ])
        .collect::<Vec<_>>();
    let update = run_git(git, &update_args, tmp, environment, timeout_ms, ctx.cancel).await?;
    if update.timed_out || update.status != 0 {
        return Err(RunError::Failed(super::exec::classify_failure(&update)));
    }
    if discovered {
        let head_ref = format!("refs/remotes/{remote_id}/HEAD");
        let symref_args = repository_config(repo)
            .into_iter()
            .chain([
                std::ffi::OsString::from("-C"),
                repo.as_os_str().to_owned(),
                std::ffi::OsString::from("symbolic-ref"),
                std::ffi::OsString::from(head_ref),
                std::ffi::OsString::from(&target_ref),
            ])
            .collect::<Vec<_>>();
        let symref = run_git(git, &symref_args, tmp, environment, timeout_ms, ctx.cancel).await?;
        if symref.timed_out || symref.status != 0 {
            return Err(RunError::Failed(super::exec::classify_failure(&symref)));
        }
    }
    let mut outcome = Outcome::succeeded(
        crate::tools::git::exec::bounded_text(&capture.stdout, 64 * 1024),
        crate::tools::git::exec::bounded_text(&capture.stderr, 32 * 1024),
        Some(capture.status),
        capture.duration_ms,
    );
    outcome.commit = Some(commit);
    outcome.branch = Some(branch);
    outcome.refname = Some(target_ref);
    Ok(outcome)
}

#[allow(
    clippy::too_many_arguments,
    reason = "one call needs the frozen plan context"
)]
pub(super) async fn run_clone(
    git: &Path,
    plan: &GitFetchPlan,
    tmp: &Path,
    environment: &[(String, String)],
    timeout_ms: u64,
    ctx: &CallCtx<'_>,
) -> Result<Outcome, RunError> {
    let destination = tmp.join("checkout");
    let mut args = vec![
        std::ffi::OsString::from("clone"),
        std::ffi::OsString::from(format!("--template={}", tmp.join("tmpl").display())),
        std::ffi::OsString::from("--no-recurse-submodules"),
    ];
    if let Some(branch) = &plan.branch {
        args.push(std::ffi::OsString::from("--branch"));
        args.push(std::ffi::OsString::from(branch));
    }
    args.push(std::ffi::OsString::from("--"));
    args.push(std::ffi::OsString::from(&plan.endpoint.url.text));
    args.push(destination.as_os_str().to_owned());
    let capture = run_git(git, &args, tmp, environment, timeout_ms, ctx.cancel).await?;
    if capture.timed_out || capture.status != 0 {
        return Err(RunError::Failed(super::exec::classify_failure(&capture)));
    }
    let rev = run_git(
        git,
        &[
            std::ffi::OsString::from("rev-parse"),
            std::ffi::OsString::from("HEAD"),
        ],
        &destination,
        environment,
        timeout_ms,
        ctx.cancel,
    )
    .await?;
    if rev.timed_out || rev.status != 0 {
        return Err(RunError::Failed(super::exec::classify_failure(&rev)));
    }
    let commit = String::from_utf8_lossy(&rev.stdout.tail).trim().to_owned();
    let branch = match &plan.branch {
        Some(branch) => branch.clone(),
        None => {
            let head = run_git(
                git,
                &[
                    std::ffi::OsString::from("symbolic-ref"),
                    std::ffi::OsString::from("--short"),
                    std::ffi::OsString::from("HEAD"),
                ],
                &destination,
                environment,
                timeout_ms,
                ctx.cancel,
            )
            .await?;
            if head.timed_out || head.status != 0 {
                return Err(RunError::Failed(super::exec::classify_failure(&head)));
            }
            String::from_utf8_lossy(&head.stdout.tail).trim().to_owned()
        }
    };
    let mut outcome = Outcome::succeeded(
        crate::tools::git::exec::bounded_text(&capture.stdout, 64 * 1024),
        crate::tools::git::exec::bounded_text(&capture.stderr, 32 * 1024),
        Some(capture.status),
        capture.duration_ms,
    );
    outcome.commit = Some(commit);
    outcome.branch = Some(branch);
    Ok(outcome)
}

pub(super) fn git_storage(repo: &Path) -> Result<(PathBuf, PathBuf), GitFetchError> {
    let metadata = fs::symlink_metadata(repo.join(".git")).map_err(|error| {
        GitFetchError::new(
            GIT_NOT_A_REPOSITORY,
            HostErrorCategory::InvalidRequest,
            format!("the repository git metadata cannot be read: {error}"),
        )
    })?;
    let git_dir = if metadata.is_dir() || metadata.file_type().is_symlink() {
        fs::canonicalize(repo.join(".git")).map_err(|error| {
            GitFetchError::new(
                GIT_NOT_A_REPOSITORY,
                HostErrorCategory::InvalidRequest,
                format!("the repository git directory cannot be resolved: {error}"),
            )
        })?
    } else if metadata.is_file() {
        let text = fs::read_to_string(repo.join(".git")).map_err(|error| {
            GitFetchError::new(
                GIT_NOT_A_REPOSITORY,
                HostErrorCategory::InvalidRequest,
                format!("the repository gitfile cannot be read: {error}"),
            )
        })?;
        let target = text
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("gitdir:"))
            .ok_or_else(|| {
                GitFetchError::new(
                    GIT_NOT_A_REPOSITORY,
                    HostErrorCategory::InvalidRequest,
                    "the repository gitfile has no gitdir target",
                )
            })?;
        let target = PathBuf::from(target.trim());
        let target = if target.is_absolute() {
            target
        } else {
            repo.join(target)
        };
        fs::canonicalize(target).map_err(|error| {
            GitFetchError::new(
                GIT_NOT_A_REPOSITORY,
                HostErrorCategory::InvalidRequest,
                format!("the repository gitfile target cannot be resolved: {error}"),
            )
        })?
    } else {
        return Err(GitFetchError::new(
            GIT_NOT_A_REPOSITORY,
            HostErrorCategory::InvalidRequest,
            "the repository has no usable .git entry",
        ));
    };
    let objects = super::exec::object_store(&git_dir);
    if !objects.is_dir() {
        return Err(GitFetchError::new(
            GIT_NOT_A_REPOSITORY,
            HostErrorCategory::InvalidRequest,
            "the repository object store is not a directory",
        ));
    }
    Ok((git_dir, objects))
}

pub(super) fn render(meta: &Meta, outcome: &Outcome) -> String {
    let mut value = serde_json::Map::new();
    value.insert("status".into(), outcome.status.as_str().into());
    value.insert("tool".into(), GIT_FETCH_NAME.into());
    value.insert("operation".into(), meta.operation.clone().into());
    value.insert("execution_target".into(), "host".into());
    value.insert("transport".into(), "ssh".into());
    value.insert(
        "exit_code".into(),
        outcome
            .exit_code
            .map_or(serde_json::Value::Null, |code| code.into()),
    );
    value.insert("stdout".into(), outcome.stdout.clone().into());
    value.insert("stderr".into(), outcome.stderr.clone().into());
    value.insert("duration_ms".into(), outcome.duration_ms.into());
    value.insert("redactions".into(), Vec::<String>::new().into());
    value.insert(
        "remote_outcome_unknown".into(),
        outcome.remote_outcome_unknown.into(),
    );
    value.insert("remote".into(), meta.remote.clone().into());
    value.insert("repo".into(), meta.repo.clone().into());
    if let Some(branch) = &outcome.branch {
        value.insert("branch".into(), branch.clone().into());
    }
    if let Some(commit) = &outcome.commit {
        value.insert("commit".into(), commit.clone().into());
    }
    if let Some(refname) = &outcome.refname {
        value.insert("ref".into(), refname.clone().into());
    }
    if let Some(code) = outcome.code {
        value.insert("code".into(), code.into());
    }
    if let Some(error) = &outcome.error {
        value.insert("error".into(), error.clone().into());
    }
    serde_json::Value::Object(value).to_string()
}

pub(super) fn duration_ms(started: Instant) -> u64 {
    duration_ms_from(started.elapsed())
}

pub(super) fn duration_ms_from(elapsed: std::time::Duration) -> u64 {
    u64::try_from(elapsed.as_millis())
        .unwrap_or(u64::MAX)
        .max(1)
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}
