//! Isolated Git execution for `git.fetch` (spec 260 §4).
//!
//! Every Git process runs with a cleared environment and an empty HOME/config.
//! Fetch and ls-remote run in a temporary bare repository; clone runs into a
//! temporary directory beside the target and is renamed into place.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use rsia_extension::CancelToken;
use tokio::process::Command;

use crate::host_ssh::{HostErrorCategory, classify_ssh_failure, non_interactive_git_env_with_home};
use crate::process::exec::{ProcessCapture, ProcessError};
use crate::tools::git::exec::{bounded_text, quote_alternates};

use super::plan::{
    AUTHENTICATION_REQUIRED, GIT_FETCH_FAILED, GIT_FETCH_TIMEOUT, GitFetchError, HOST_KEY_REJECTED,
};

/// The capture ceiling for one Git stream.
const STREAM_CAPTURE_BYTES: usize = 32 * 1024;
/// The SIGTERM-to-SIGKILL grace for a Git process group.
const TERMINATE_GRACE_MS: u64 = 2_000;
/// The floor for local `git init`, independent of the SSH timeout.
pub(crate) const LOCAL_INIT_TIMEOUT_MS: u64 = 30_000;

/// Why one Git process did not produce a capture.
#[derive(Debug)]
pub(crate) enum RunError {
    /// The caller cancelled the process.
    Cancelled,
    /// The process could not be started, observed, or completed.
    Failed(GitFetchError),
}

/// Build the exact environment for a Git process.
///
/// The caller clears the child environment first. `object_directory` is set
/// only for fetch, so fetched objects land in the workspace store rather than
/// in the temporary repository.
pub(crate) fn fetch_environment(
    tmp: &Path,
    ssh_command: &str,
    home: &Path,
    host_path: Option<&OsStr>,
    allowed_protocols: &str,
    object_directory: Option<&Path>,
) -> Result<Vec<(String, String)>, GitFetchError> {
    let empty = tmp.join("empty");
    let mut env = non_interactive_git_env_with_home(&empty, home, ssh_command);
    if let Some(path) = host_path {
        env.push(("PATH".into(), path.to_string_lossy().into_owned()));
    }
    env.push(("TMPDIR".into(), tmp.to_string_lossy().into_owned()));
    env.push(("LC_ALL".into(), "C".into()));
    env.push(("GIT_ALLOW_PROTOCOL".into(), allowed_protocols.to_owned()));
    if let Some(objects) = object_directory {
        let path = objects.to_path_buf();
        let quoted = quote_alternates(std::slice::from_ref(&path)).ok_or_else(|| {
            GitFetchError::new(
                GIT_FETCH_FAILED,
                HostErrorCategory::GitOperationFailed,
                "the object store path cannot be represented for Git",
            )
        })?;
        env.push(("GIT_OBJECT_DIRECTORY".into(), quoted));
    }
    Ok(env)
}

/// Create the template and empty config inside `tmp`.
pub(crate) fn prepare_temp_layout(tmp: &Path) -> Result<(), GitFetchError> {
    let template = tmp.join("tmpl");
    let empty = tmp.join("empty");
    fs::create_dir_all(&template).map_err(|error| {
        GitFetchError::new(
            GIT_FETCH_FAILED,
            HostErrorCategory::GitOperationFailed,
            format!("the temporary git template could not be created: {error}"),
        )
    })?;
    fs::write(&empty, []).map_err(|error| {
        GitFetchError::new(
            GIT_FETCH_FAILED,
            HostErrorCategory::GitOperationFailed,
            format!("the empty git config could not be created: {error}"),
        )
    })?;
    Ok(())
}

/// Initialize the temporary bare repository that receives a fetch.
pub(crate) async fn init_temp_gitdir(
    git: &Path,
    tmp: &Path,
    timeout_ms: u64,
    cancel: &CancelToken,
) -> Result<(), RunError> {
    prepare_temp_layout(tmp).map_err(RunError::Failed)?;
    let template = tmp.join("tmpl");
    let repository = tmp.join("repo.git");
    let env = init_environment(tmp);
    let args = [
        OsString::from("init"),
        OsString::from("-q"),
        OsString::from("--bare"),
        OsString::from(format!("--template={}", template.display())),
        repository.into_os_string(),
    ];
    let capture = run_git(
        git,
        &args,
        tmp,
        &env,
        timeout_ms.max(LOCAL_INIT_TIMEOUT_MS),
        cancel,
    )
    .await?;
    if capture.timed_out {
        return Err(RunError::Failed(GitFetchError::new(
            GIT_FETCH_TIMEOUT,
            HostErrorCategory::ProcessTimeout,
            "git init did not finish before the deadline",
        )));
    }
    if capture.status != 0 {
        return Err(RunError::Failed(with_stderr(
            GitFetchError::new(
                GIT_FETCH_FAILED,
                HostErrorCategory::GitOperationFailed,
                "the temporary gitdir could not be initialized",
            ),
            &capture,
        )));
    }
    Ok(())
}

/// Run one Git command and capture its bounded streams.
pub(crate) async fn run_git(
    git: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &[(String, String)],
    timeout_ms: u64,
    cancel: &CancelToken,
) -> Result<ProcessCapture, RunError> {
    let mut command = Command::new(git);
    command
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for (key, value) in env {
        command.env(key, value);
    }
    crate::process::exec::run(
        &mut command,
        timeout_ms,
        cancel.clone(),
        STREAM_CAPTURE_BYTES,
        TERMINATE_GRACE_MS,
    )
    .await
    .map_err(|error| match error {
        ProcessError::Cancelled { .. } => RunError::Cancelled,
        ProcessError::Spawn { detail } | ProcessError::Io { detail } => {
            RunError::Failed(GitFetchError::new(
                GIT_FETCH_FAILED,
                HostErrorCategory::GitOperationFailed,
                format!("the git process could not be run: {detail}"),
            ))
        }
    })
}

/// The fixed environment for `git init`.
fn init_environment(tmp: &Path) -> Vec<(String, String)> {
    let empty = tmp.join("empty");
    let mut env = vec![
        ("HOME".into(), tmp.to_string_lossy().into_owned()),
        ("TMPDIR".into(), tmp.to_string_lossy().into_owned()),
        ("LC_ALL".into(), "C".into()),
        ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
        (
            "GIT_CONFIG_GLOBAL".into(),
            empty.to_string_lossy().into_owned(),
        ),
        (
            "GIT_CONFIG_SYSTEM".into(),
            empty.to_string_lossy().into_owned(),
        ),
        ("GIT_TERMINAL_PROMPT".into(), "0".into()),
    ];
    if let Some(path) = std::env::var_os("PATH") {
        env.push(("PATH".into(), path.to_string_lossy().into_owned()));
    }
    env
}

/// Read the default branch from `git ls-remote --symref ... HEAD` output.
#[must_use]
pub(crate) fn default_branch(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let Some(rest) = line.strip_prefix("ref: ") else {
            continue;
        };
        let Some((target, name)) = rest.split_once('\t') else {
            continue;
        };
        if name != "HEAD" {
            continue;
        }
        return target
            .strip_prefix("refs/heads/")
            .map(std::string::ToString::to_string);
    }
    None
}

/// Classify a failed Git process into a fetch error.
#[must_use]
pub(crate) fn classify_failure(capture: &ProcessCapture) -> GitFetchError {
    let stderr_text = String::from_utf8_lossy(&capture.stderr.tail);
    let stderr = stderr_text.trim();
    let lower = stderr.to_ascii_lowercase();
    if capture.timed_out {
        return with_stderr(
            GitFetchError::new(
                GIT_FETCH_TIMEOUT,
                HostErrorCategory::ProcessTimeout,
                "the fetch exceeded its deadline",
            ),
            capture,
        );
    }
    if lower.contains("host key verification failed") {
        return with_stderr(
            GitFetchError::new(
                HOST_KEY_REJECTED,
                HostErrorCategory::HostKeyRejected,
                "the host key is unknown or changed",
            ),
            capture,
        );
    }
    if lower.contains("permission denied (publickey)")
        || lower.contains("no such identity")
        || lower.contains("load key")
        || lower.contains("incorrect passphrase")
        || lower.contains("bad permissions")
        || (lower.contains("permissions") && lower.contains("too open"))
    {
        return with_stderr(
            GitFetchError::new(
                AUTHENTICATION_REQUIRED,
                HostErrorCategory::AuthenticationRequired,
                "the SSH server requires an unavailable identity",
            ),
            capture,
        );
    }
    let category = classify_ssh_failure(capture.status, stderr);
    let code = match category {
        HostErrorCategory::HostKeyRejected => HOST_KEY_REJECTED,
        HostErrorCategory::AuthenticationRequired => AUTHENTICATION_REQUIRED,
        _ => GIT_FETCH_FAILED,
    };
    with_stderr(
        GitFetchError::new(code, category, "the fetch failed"),
        capture,
    )
}

fn with_stderr(mut error: GitFetchError, capture: &ProcessCapture) -> GitFetchError {
    let stderr = bounded_text(&capture.stderr, 8 * 1024);
    if !stderr.trim().is_empty() {
        error.stderr = Some(stderr.trim().to_owned());
    }
    error
}

/// Build a repository command's fixed config arguments.
pub(crate) fn repository_config(repo: &Path) -> Vec<OsString> {
    vec![
        OsString::from("-c"),
        OsString::from(format!("safe.directory={}", repo.display())),
        OsString::from("-c"),
        OsString::from("core.hooksPath=/dev/null"),
        OsString::from("-c"),
        OsString::from("core.attributesFile=/dev/null"),
    ]
}

/// The absolute object store for a checkout, including linked worktrees.
#[must_use]
pub(crate) fn object_store(git_dir: &Path) -> PathBuf {
    let common = git_dir.join("commondir");
    match fs::read_to_string(&common) {
        Ok(text) => {
            let target = PathBuf::from(text.trim());
            let target = if target.is_absolute() {
                target
            } else {
                git_dir.join(target)
            };
            target.join("objects")
        }
        Err(_) => git_dir.join("objects"),
    }
}

#[cfg(test)]
mod tests {
    use super::{default_branch, fetch_environment};
    use std::path::Path;

    #[test]
    fn the_fetch_environment_is_exact() {
        let env = fetch_environment(
            Path::new("/tmp/fetch"),
            "ssh -F /dev/null",
            Path::new("/tmp/fetch"),
            Some(std::ffi::OsStr::new("/usr/bin")),
            "ssh",
            Some(Path::new("/workspace/repo/.git/objects")),
        )
        .expect("the environment is representable");
        let get = |key: &str| {
            env.iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(get("GIT_ALLOW_PROTOCOL"), Some("ssh"));
        assert_eq!(
            get("GIT_OBJECT_DIRECTORY"),
            Some("/workspace/repo/.git/objects")
        );
        assert_eq!(get("HOME"), Some("/tmp/fetch"));
        assert_eq!(get("GIT_CONFIG_GLOBAL"), Some("/tmp/fetch/empty"));
        assert!(!env.iter().any(|(key, _)| key == "GIT_SSH"));
    }

    #[test]
    fn the_default_branch_comes_from_the_symref_line() {
        assert_eq!(
            default_branch("ref: refs/heads/main\tHEAD\nabc\tHEAD\n"),
            Some("main".into())
        );
        assert_eq!(default_branch("abc\tHEAD\n"), None);
    }
}
