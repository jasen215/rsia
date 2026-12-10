//! Host git identity discovery and the per-execution global gitconfig (spec 234).
//!
//! The daemon reads the two values the host shell would use, field by field,
//! with `git config --get` in the request's working directory. A value that is
//! missing, unreadable, non-UTF-8, or outside the identity rules is treated as
//! unset. When no agent identity is configured, the result is rendered into the
//! execution's private `$HOME/.gitconfig`; an agent identity is instead
//! rendered into the four `GIT_AUTHOR_*`/`GIT_COMMITTER_*` variables, and the
//! host identity is neither probed nor written.

use std::path::{Path, PathBuf};

use rsia_extension::{CancelToken, GitAuthor, SeamFuture, git_author_value_is_valid};

use crate::process::exec;

/// The deadline for one `git config --get` probe.
const HOST_AUTHOR_PROBE_TIMEOUT_MS: u64 = 2_000;
/// The retained bytes per probe stream.
const HOST_AUTHOR_PROBE_MAX_BYTES: usize = 4_096;
/// The SIGTERM grace for a probe.
const HOST_AUTHOR_PROBE_GRACE_MS: u64 = 500;

/// The host identity in effect for one working directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostAuthor {
    /// The effective `user.name`, when one is set and usable.
    pub name: Option<String>,
    /// The effective `user.email`, when one is set and usable.
    pub email: Option<String>,
}

impl HostAuthor {
    /// Whether neither field is set.
    fn is_empty(&self) -> bool {
        self.name.is_none() && self.email.is_none()
    }
}

/// Reads the host identity that applies to one working directory.
pub trait HostAuthorProbe: Send + Sync {
    /// The identity `git` would use in `cwd`, field by field.
    fn probe<'a>(&'a self, cwd: &'a Path) -> SeamFuture<'a, HostAuthor>;
}

/// The production probe: two `git config --get` calls.
///
/// The probe only runs when the daemon resolved a host `git` from its startup
/// `PATH`. Without one it reports the empty identity and warns on each probe,
/// so an execution keeps the plain git block instead of searching for a bare
/// `git`.
#[derive(Debug, Clone)]
pub struct SystemHostAuthorProbe {
    git: Option<PathBuf>,
}

impl SystemHostAuthorProbe {
    /// A probe over the resolved host `git`, when one was found.
    #[must_use]
    pub fn new(git: Option<PathBuf>) -> Self {
        Self { git }
    }
}

impl HostAuthorProbe for SystemHostAuthorProbe {
    fn probe<'a>(&'a self, cwd: &'a Path) -> SeamFuture<'a, HostAuthor> {
        Box::pin(async move {
            let Some(git) = self.git.as_deref() else {
                tracing::warn!(reason = "git_missing", "git.host_identity.unavailable");
                return HostAuthor::default();
            };
            let (name, email) = tokio::join!(
                read_value(git, cwd, "user.name"),
                read_value(git, cwd, "user.email"),
            );
            HostAuthor { name, email }
        })
    }
}

/// A probe that reports no identity; the inert default for test handles.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NoHostAuthorProbe;

impl HostAuthorProbe for NoHostAuthorProbe {
    fn probe<'a>(&'a self, _cwd: &'a Path) -> SeamFuture<'a, HostAuthor> {
        Box::pin(async { HostAuthor::default() })
    }
}

/// Read one effective git config value in `cwd`.
///
/// The child receives only the host variables that locate the user's git
/// configuration and executable: real `HOME`, `XDG_CONFIG_HOME`, and `PATH`.
/// An inherited `GIT_DIR`, `GIT_CONFIG_GLOBAL`, or similar cannot change which
/// repository or config the probe reads, and unrelated host secrets do not
/// enter the probe.
async fn read_value(git: &Path, cwd: &Path, key: &str) -> Option<String> {
    let mut command = tokio::process::Command::new(git);
    command
        .arg("-C")
        .arg(cwd)
        .args(["config", "--get", key])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .env_clear();
    for name in crate::process::env::PASSTHROUGH
        .iter()
        .copied()
        .chain(std::iter::once("XDG_CONFIG_HOME"))
    {
        if super::env::is_sanitized(name) {
            continue;
        }
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command.env("GIT_TERMINAL_PROMPT", "0");
    match exec::run(
        &mut command,
        HOST_AUTHOR_PROBE_TIMEOUT_MS,
        CancelToken::new(),
        HOST_AUTHOR_PROBE_MAX_BYTES,
        HOST_AUTHOR_PROBE_GRACE_MS,
    )
    .await
    {
        Ok(capture) if capture.status == 0 => {
            let Ok(text) = String::from_utf8(capture.stdout.tail) else {
                tracing::warn!(field = key, "host git identity is not UTF-8");
                return None;
            };
            let value = text.strip_suffix('\n').unwrap_or(&text);
            let value = value.strip_suffix('\r').unwrap_or(value);
            if git_author_value_is_valid(value) {
                Some(value.to_owned())
            } else {
                None
            }
        }
        Ok(capture) if capture.status == 1 => None,
        Ok(capture) => {
            tracing::warn!(
                field = key,
                status = capture.status,
                "host git identity probe failed"
            );
            None
        }
        Err(error) => {
            tracing::warn!(field = key, %error, "host git identity probe failed");
            None
        }
    }
}

/// The `.gitconfig` body for `author`, or `None` when no field is set.
#[must_use]
pub fn gitconfig_contents(author: &HostAuthor) -> Option<String> {
    if author.is_empty() {
        return None;
    }
    let mut out = String::from("[user]\n");
    if let Some(name) = &author.name {
        out.push_str(&format!("\tname = \"{}\"\n", escape(name)));
    }
    if let Some(email) = &author.email {
        out.push_str(&format!("\temail = \"{}\"\n", escape(email)));
    }
    Some(out)
}

/// Escape one value for a double-quoted git config entry.
fn escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// The four identity variables one agent execution receives.
#[must_use]
pub fn agent_env(author: &GitAuthor) -> [(&'static str, &str); 4] {
    [
        ("GIT_AUTHOR_NAME", author.name.as_str()),
        ("GIT_AUTHOR_EMAIL", author.email.as_str()),
        ("GIT_COMMITTER_NAME", author.name.as_str()),
        ("GIT_COMMITTER_EMAIL", author.email.as_str()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_partial_host_identity_writes_only_the_present_field() {
        assert_eq!(
            gitconfig_contents(&HostAuthor {
                name: Some("Host User".to_owned()),
                email: None,
            }),
            Some("[user]\n\tname = \"Host User\"\n".to_owned())
        );
        assert_eq!(
            gitconfig_contents(&HostAuthor {
                name: None,
                email: Some("host@example.com".to_owned()),
            }),
            Some("[user]\n\temail = \"host@example.com\"\n".to_owned())
        );
        assert_eq!(gitconfig_contents(&HostAuthor::default()), None);
    }

    #[test]
    fn a_gitconfig_value_escapes_quotes_and_backslashes() {
        assert_eq!(
            gitconfig_contents(&HostAuthor {
                name: Some("A \"B\" \\ C".to_owned()),
                email: Some("e".to_owned()),
            }),
            Some("[user]\n\tname = \"A \\\"B\\\" \\\\ C\"\n\temail = \"e\"\n".to_owned())
        );
    }

    #[tokio::test]
    async fn a_missing_git_binary_yields_an_empty_host_author() {
        let probe = SystemHostAuthorProbe::new(Some(PathBuf::from("/nonexistent/rsia-test-git")));
        assert_eq!(probe.probe(Path::new("/")).await, HostAuthor::default());
    }

    #[tokio::test]
    async fn a_missing_git_tool_yields_an_empty_host_author() {
        let probe = SystemHostAuthorProbe::new(None);
        assert_eq!(probe.probe(Path::new("/")).await, HostAuthor::default());
    }

    #[tokio::test]
    async fn the_probe_reads_the_effective_repository_identity() {
        assert_eq!(
            probe_repo("Repo User", "repo@example.com").await,
            HostAuthor {
                name: Some("Repo User".to_owned()),
                email: Some("repo@example.com".to_owned()),
            }
        );
    }

    #[tokio::test]
    async fn the_probe_preserves_special_characters_and_surrounding_spaces() {
        let name = "  A \"B\" \\ # ;  ";
        assert_eq!(
            probe_repo(name, "repo@example.com").await.name.as_deref(),
            Some(name)
        );
    }

    async fn probe_repo(name: &str, email: &str) -> HostAuthor {
        let dir = tempfile::tempdir().unwrap();
        let git = crate::sandbox::HostTools::from_process_env()
            .0
            .git
            .expect("a host git for the probe test");
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.name", name],
            vec!["config", "user.email", email],
        ] {
            let status = std::process::Command::new(&git)
                .args(&args)
                .current_dir(dir.path())
                .status()
                .unwrap();
            assert!(status.success(), "{args:?}");
        }
        SystemHostAuthorProbe::new(Some(git))
            .probe(dir.path())
            .await
    }
}
