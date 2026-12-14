//! Isolated push execution: environment, temporary gitdir, process, and
//! classification (spec 258 §3.4-§3.7).

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use rsia_extension::CancelToken;
use rsia_extension::tool::output::{
    CaptureEdge, CaptureFacts, DigestScope, OutputLimits, RedactionMode, Retention, SourceKind,
};
use tokio::process::Command;

use crate::host_ssh::{HostErrorCategory, classify_ssh_failure, non_interactive_git_env_with_home};
use crate::process::capture::CapturedStream;
use crate::process::exec::{ProcessCapture, ProcessError};
use crate::tools::output::{default_policy, process};

use super::plan::{
    AUTHENTICATION_REQUIRED, GIT_CREDENTIAL_MISSING, GIT_PUSH_FAILED, GIT_PUSH_REJECTED,
    GIT_PUSH_TIMEOUT, GitPushError, GitPushPlan, HOST_KEY_REJECTED, with_stderr_if_any,
};

/// The capture ceiling for one push stream, matching the tool's output ceiling.
const STREAM_CAPTURE_BYTES: usize = 32 * 1024;
/// The capture ceiling handed to the output pipeline.
const PIPELINE_CAPTURE_BYTES: usize = 64 * 1024;
/// The SIGTERM-to-SIGKILL grace for the push process group.
const PUSH_TERMINATE_GRACE_MS: u64 = 2_000;

/// Quote one `GIT_ALTERNATE_OBJECT_DIRECTORIES` value in Git's C style.
///
/// Entries that carry a colon, whitespace, a quote, a backslash, a control
/// character, or a non-ASCII byte are wrapped in double quotes; the characters
/// Git's parser treats specially are escaped. A path that does not survive
/// lossy conversion yields `None`, because Git would see a different path.
#[must_use]
pub(crate) fn quote_alternates(entries: &[PathBuf]) -> Option<String> {
    let mut quoted = Vec::with_capacity(entries.len());
    for entry in entries {
        let text = entry.to_string_lossy();
        if text.contains('\u{FFFD}') {
            return None;
        }
        if text.chars().any(|ch| {
            ch == ':'
                || ch == '"'
                || ch == '\\'
                || ch.is_whitespace()
                || ch.is_control()
                || !ch.is_ascii()
        }) {
            quoted.push(quote_one(&text));
        } else {
            quoted.push(text.into_owned());
        }
    }
    Some(quoted.join(":"))
}

/// Escape one path for a double-quoted C string.
fn quote_one(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len() + 2);
    escaped.push('"');
    for byte in text.bytes() {
        match byte {
            b'\\' => escaped.push_str("\\\\"),
            b'"' => escaped.push_str("\\\""),
            b'\n' => escaped.push_str("\\n"),
            b'\t' => escaped.push_str("\\t"),
            byte if byte.is_ascii_control() || !byte.is_ascii() => {
                escaped.push_str(&format!("\\{byte:03o}"));
            }
            byte => escaped.push(char::from(byte)),
        }
    }
    escaped.push('"');
    escaped
}

/// Build the exact environment for one push.
///
/// The caller clears the child environment first; this list is everything the
/// child sees. No user or system Git config, no SSH agent, and no `GIT_SSH`
/// wrapper can enter through it.
///
/// # Errors
///
/// Returns [`GIT_PUSH_FAILED`] when an object path cannot be represented.
pub(crate) fn push_environment(
    plan: &GitPushPlan,
    ssh_command: &str,
    tmp: &Path,
    home: &Path,
    host_path: Option<&OsStr>,
    allowed_protocols: &str,
) -> Result<Vec<(String, String)>, GitPushError> {
    let empty = tmp.join("empty");
    let mut env = non_interactive_git_env_with_home(&empty, home, ssh_command);
    if let Some(path) = host_path {
        env.push(("PATH".into(), path.to_string_lossy().into_owned()));
    }
    env.push(("TMPDIR".into(), tmp.to_string_lossy().into_owned()));
    env.push(("LC_ALL".into(), "C".into()));
    env.push(("GIT_ALLOW_PROTOCOL".into(), allowed_protocols.to_owned()));
    let alternates = quote_alternates(std::slice::from_ref(&plan.objects)).ok_or_else(|| {
        GitPushError::new(
            GIT_PUSH_FAILED,
            "the object store path cannot be represented in GIT_ALTERNATE_OBJECT_DIRECTORIES",
        )
    })?;
    env.push(("GIT_ALTERNATE_OBJECT_DIRECTORIES".into(), alternates));
    Ok(env)
}

/// Create the temporary bare gitdir that receives the push.
///
/// # Errors
///
/// Returns [`GIT_PUSH_FAILED`] when the template, empty config, or bare
/// repository cannot be created, or when `git init` fails or times out.
pub(crate) async fn init_temp_gitdir(
    git: &Path,
    tmp: &Path,
    timeout_ms: u64,
    cancel: &CancelToken,
) -> Result<(), GitPushError> {
    let template = tmp.join("tmpl");
    let empty = tmp.join("empty");
    let repository = tmp.join("repo.git");
    fs::create_dir_all(&template).map_err(|error| {
        GitPushError::new(
            GIT_PUSH_FAILED,
            format!("the temporary git template could not be created: {error}"),
        )
    })?;
    fs::write(&empty, []).map_err(|error| {
        GitPushError::new(
            GIT_PUSH_FAILED,
            format!("the empty git config could not be created: {error}"),
        )
    })?;

    let mut command = Command::new(git);
    command
        .arg("init")
        .arg("-q")
        .arg("--bare")
        .arg(format!("--template={}", template.display()))
        .arg(&repository)
        .current_dir(tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for (key, value) in init_environment(tmp) {
        command.env(key, value);
    }

    let capture = crate::process::exec::run(
        &mut command,
        timeout_ms,
        cancel.clone(),
        STREAM_CAPTURE_BYTES,
        PUSH_TERMINATE_GRACE_MS,
    )
    .await
    .map_err(|error| {
        GitPushError::new(
            GIT_PUSH_FAILED,
            format!("the temporary gitdir could not be initialized: {error}"),
        )
    })?;
    if capture.timed_out {
        return Err(GitPushError::new(
            GIT_PUSH_TIMEOUT,
            "git init did not finish before the deadline",
        ));
    }
    if capture.status != 0 {
        let stderr = String::from_utf8_lossy(&capture.stderr.tail);
        let error = GitPushError::new(
            GIT_PUSH_FAILED,
            "the temporary gitdir could not be initialized",
        );
        return Err(with_stderr_if_any(error, stderr.trim().as_bytes()));
    }
    Ok(())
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

/// Run the push itself from the temporary gitdir.
///
/// # Errors
///
/// Returns [`ProcessError`] when the child cannot start, cannot be observed,
/// or the caller cancels it.
pub(crate) async fn run_push(
    git: &Path,
    plan: &GitPushPlan,
    tmp: &Path,
    environment: &[(String, String)],
    timeout_ms: u64,
    cancel: CancelToken,
) -> Result<ProcessCapture, ProcessError> {
    let mut command = Command::new(git);
    command
        .arg(format!("--git-dir={}", tmp.join("repo.git").display()))
        .arg("push")
        .arg("--porcelain")
        .arg(&plan.endpoint.url.text)
        .arg(format!("{}:refs/heads/{}", plan.commit, plan.branch))
        .current_dir(tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for (key, value) in environment {
        command.env(key, value);
    }
    crate::process::exec::run(
        &mut command,
        timeout_ms,
        cancel,
        STREAM_CAPTURE_BYTES,
        PUSH_TERMINATE_GRACE_MS,
    )
    .await
}

/// Render one captured stream through redaction and the byte ceiling.
pub(crate) fn bounded_text(stream: &CapturedStream, max_bytes: usize) -> String {
    let capture = CaptureFacts {
        bytes_seen: usize::try_from(stream.total).unwrap_or(usize::MAX),
        bytes_seen_exact: stream.bytes_seen_exact,
        capture_truncated: stream.truncated,
        edge: CaptureEdge::Tail,
        digest: stream.sha256.clone(),
        digest_partial: stream.digest_partial,
        digest_scope: DigestScope::CapturedStream,
        selection: None,
    };
    let limits = OutputLimits {
        max_bytes,
        max_capture_bytes: PIPELINE_CAPTURE_BYTES,
        max_lines: None,
        retention: Retention::Tail,
        lines: None,
    };
    let policy = default_policy(SourceKind::Terminal, RedactionMode::Sentinel);
    match process(&stream.tail, &capture, &limits, &policy) {
        Ok(output) => output.text,
        Err(_) => bounded_lossy(&stream.tail, max_bytes),
    }
}

/// Fall back to the bounded lossy tail when the output pipeline refuses its
/// own inputs, so a broken policy cannot masquerade as a push failure.
fn bounded_lossy(bytes: &[u8], max_bytes: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    if text.len() <= max_bytes {
        return text.into_owned();
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Read the push status from `git push --porcelain` output.
#[must_use]
pub(crate) fn push_status_from_porcelain(stdout: &str, branch: &str) -> Option<&'static str> {
    let target = format!(":refs/heads/{branch}");
    for line in stdout.lines() {
        if !line.contains(&target) {
            continue;
        }
        return match line.as_bytes().first() {
            Some(b'=') => Some("up_to_date"),
            Some(b'!') => Some("rejected"),
            Some(b' ' | b'*' | b'+') => Some("pushed"),
            _ => None,
        };
    }
    None
}

/// Classify a failed push.
#[must_use]
pub(crate) fn classify_failure(capture: &ProcessCapture, branch: &str) -> GitPushError {
    let stdout_text = String::from_utf8_lossy(&capture.stdout.tail);
    let stderr_text = String::from_utf8_lossy(&capture.stderr.tail);
    let stderr = stderr_text.trim();
    let lower = stderr.to_ascii_lowercase();

    if capture.timed_out {
        return with_stderr_if_any(
            GitPushError::new(GIT_PUSH_TIMEOUT, "the push exceeded its deadline"),
            stderr.as_bytes(),
        );
    }

    let rejected = push_status_from_porcelain(&stdout_text, branch) == Some("rejected")
        || [
            "non-fast-forward",
            "fetch first",
            "remote rejected",
            "pre-receive hook declined",
            "protected branch",
            "hook declined",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
    if rejected {
        return with_stderr_if_any(
            GitPushError::new(GIT_PUSH_REJECTED, "the remote rejected the push"),
            stderr.as_bytes(),
        );
    }

    if lower.contains("bad permissions")
        || (lower.contains("permissions") && lower.contains("too open"))
    {
        return with_stderr_if_any(
            GitPushError::new(
                GIT_CREDENTIAL_MISSING,
                "the identity file permissions are unusable",
            ),
            stderr.as_bytes(),
        );
    }

    let code = match classify_ssh_failure(capture.status, stderr) {
        HostErrorCategory::HostKeyRejected => HOST_KEY_REJECTED,
        HostErrorCategory::AuthenticationRequired => AUTHENTICATION_REQUIRED,
        _ => GIT_PUSH_FAILED,
    };
    let message = match code {
        HOST_KEY_REJECTED => "the host key is unknown or changed",
        AUTHENTICATION_REQUIRED => "the SSH server requires an unavailable identity",
        _ => "the push failed",
    };
    with_stderr_if_any(GitPushError::new(code, message), stderr.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};

    use super::{classify_failure, push_environment, push_status_from_porcelain, quote_alternates};
    use crate::config::{GitUrl, ResolvedGitRemote, ResolvedSshHost};
    use crate::process::capture::StreamCapture;
    use crate::process::exec::ProcessCapture;
    use crate::tools::git::plan::{GIT_CREDENTIAL_MISSING, GIT_PUSH_REJECTED, GitPushPlan};
    use crate::tools::git::{GitDirection, HostGitRemote};

    fn plan() -> GitPushPlan {
        let remote = HostGitRemote::configured(ResolvedGitRemote {
            id: "origin".into(),
            url: GitUrl {
                text: "git@github.com:owner/repo.git".into(),
                host: "github.com".into(),
                port: 22,
                user: "git".into(),
                path: "owner/repo.git".into(),
            },
            ssh_host: ResolvedSshHost {
                id: "github".into(),
                address: "github.com".into(),
                user: "git".into(),
                port: 22,
                identity_file: PathBuf::from("/keys/id_ed25519"),
                known_hosts: PathBuf::from("/keys/known_hosts"),
                timeout_ms: 30_000,
            },
        });
        GitPushPlan {
            repo: PathBuf::from("/workspace/repo"),
            git_dir: PathBuf::from("/workspace/repo/.git"),
            objects: PathBuf::from("/workspace/repo/.git/objects"),
            remote_id: "origin".into(),
            source: remote.source,
            endpoint: remote
                .endpoint(GitDirection::Push)
                .expect("the explicit endpoint is ready")
                .clone(),
            branch: "agent/fix".into(),
            commit: "7b9954f4d90531de648538bb72a804e5f88174c1".into(),
        }
    }

    fn capture(status: i32, stdout: &[u8], stderr: &[u8]) -> ProcessCapture {
        ProcessCapture {
            status,
            timed_out: false,
            duration_ms: 1,
            stdout: StreamCapture::from_bytes(stdout.to_vec(), 32 * 1024),
            stderr: StreamCapture::from_bytes(stderr.to_vec(), 32 * 1024),
            group_kill: crate::process::lifecycle::GroupKill::Ok,
            drain_complete: true,
            identity: None,
        }
    }

    #[test]
    fn the_alternates_value_c_quotes_colon_quote_backslash_and_newline() {
        assert_eq!(
            quote_alternates(&[PathBuf::from("/tmp/a")]),
            Some("/tmp/a".into())
        );
        assert_eq!(
            quote_alternates(&[PathBuf::from("/tmp/a b")]),
            Some("\"/tmp/a b\"".into())
        );
        assert_eq!(
            quote_alternates(&[PathBuf::from("/tmp/a:b")]),
            Some("\"/tmp/a:b\"".into())
        );
        assert_eq!(
            quote_alternates(&[PathBuf::from("/tmp/a\"b")]),
            Some("\"/tmp/a\\\"b\"".into())
        );
        assert_eq!(
            quote_alternates(&[PathBuf::from("/tmp/a\\b")]),
            Some("\"/tmp/a\\\\b\"".into())
        );
        assert_eq!(
            quote_alternates(&[PathBuf::from("/tmp/a\nb")]),
            Some("\"/tmp/a\\nb\"".into())
        );
    }

    #[test]
    fn the_push_environment_is_exact() {
        let env = push_environment(
            &plan(),
            "ssh -F /dev/null",
            Path::new("/tmp/push"),
            Path::new("/tmp/push"),
            Some(OsStr::new("/usr/bin")),
            "ssh",
        )
        .expect("the environment is representable");

        let mut keys: Vec<&str> = env.iter().map(|(key, _)| key.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "GCM_INTERACTIVE",
                "GIT_ALLOW_PROTOCOL",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                "GIT_ASKPASS",
                "GIT_CONFIG_GLOBAL",
                "GIT_CONFIG_NOSYSTEM",
                "GIT_CONFIG_SYSTEM",
                "GIT_EDITOR",
                "GIT_PAGER",
                "GIT_SSH_COMMAND",
                "GIT_TERMINAL_PROMPT",
                "HOME",
                "LC_ALL",
                "PATH",
                "SSH_ASKPASS",
                "TMPDIR",
            ]
        );
        let get = |key: &str| {
            env.iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(get("GIT_ALLOW_PROTOCOL"), Some("ssh"));
        assert_eq!(
            get("GIT_ALTERNATE_OBJECT_DIRECTORIES"),
            Some("/workspace/repo/.git/objects")
        );
        assert_eq!(get("HOME"), Some("/tmp/push"));
        assert_eq!(get("TMPDIR"), Some("/tmp/push"));
        assert_eq!(get("GIT_CONFIG_GLOBAL"), Some("/tmp/push/empty"));
        assert_eq!(get("GIT_CONFIG_SYSTEM"), Some("/tmp/push/empty"));
        assert_eq!(get("GIT_SSH_COMMAND"), Some("ssh -F /dev/null"));
        assert!(!env.iter().any(|(key, _)| key == "GIT_SSH"));
        assert!(!env.iter().any(|(key, _)| key == "SSH_AUTH_SOCK"));
        assert!(
            env.iter()
                .filter(|(key, _)| key == "GIT_ASKPASS" || key == "SSH_ASKPASS")
                .all(|(_, value)| value.is_empty())
        );
    }

    #[test]
    fn porcelain_up_to_date_and_new_branch_are_classified() {
        assert_eq!(
            push_status_from_porcelain("=\trefs/heads/x:refs/heads/x\t[up to date]", "x"),
            Some("up_to_date")
        );
        assert_eq!(
            push_status_from_porcelain("*\trefs/heads/x:refs/heads/x\t[new branch]", "x"),
            Some("pushed")
        );
    }

    #[test]
    fn a_remote_rejection_is_classified() {
        let error = classify_failure(
            &capture(
                1,
                b"",
                b"! [rejected]        agent/fix -> agent/fix (non-fast-forward)\n",
            ),
            "agent/fix",
        );
        assert_eq!(error.code, GIT_PUSH_REJECTED);
    }

    #[test]
    fn ssh_and_host_key_failures_are_classified() {
        let host_key = classify_failure(
            &capture(255, b"", b"Host key verification failed."),
            "agent/fix",
        );
        assert_eq!(host_key.code, crate::tools::git::plan::HOST_KEY_REJECTED);
    }

    #[test]
    fn ssh_authentication_failures_are_classified() {
        let permission_denied = classify_failure(
            &capture(255, b"", b"git@github.com: Permission denied (publickey)."),
            "agent/fix",
        );
        assert_eq!(
            permission_denied.code,
            crate::tools::git::plan::AUTHENTICATION_REQUIRED
        );

        let passphrase = classify_failure(
            &capture(
                255,
                b"",
                b"Load key \"/keys/id\": incorrect passphrase supplied to decrypt private key",
            ),
            "agent/fix",
        );
        assert_eq!(
            passphrase.code,
            crate::tools::git::plan::AUTHENTICATION_REQUIRED
        );
    }

    #[test]
    fn an_unreadable_key_is_a_missing_credential() {
        let error = classify_failure(
            &capture(255, b"", b"Load key \"/keys/id\": bad permissions"),
            "agent/fix",
        );
        assert_eq!(error.code, GIT_CREDENTIAL_MISSING);
    }
}
