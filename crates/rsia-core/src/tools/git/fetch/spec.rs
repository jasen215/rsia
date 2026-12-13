//! The `git.fetch` tool spec and wire arguments (spec 260 §3).

use std::sync::OnceLock;

use rsia_extension::{ToolId, ToolSource, ToolSpec};
use serde::Deserialize;

/// Internal identifier of `git.fetch`.
pub const GIT_FETCH_ID: &str = "git.fetch";
/// Wire name of `git.fetch`.
pub const GIT_FETCH_NAME: &str = "git_fetch";
/// Output body budget for one `git.fetch` result.
pub const GIT_FETCH_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// The arguments `git_fetch` accepts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitFetchArgs {
    /// `fetch`, `ls_remote`, or `clone`.
    pub operation: String,
    /// The checkout root, or the destination of a clone.
    pub repo: String,
    /// A configured or automatically discovered remote id.
    pub remote: String,
    /// The optional short branch name under `refs/heads/`.
    #[serde(default)]
    pub branch: Option<String>,
    /// The request deadline; omitted uses the host profile's bound.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// The closed operation vocabulary of `git.fetch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitFetchOperation {
    /// Fetch one branch into a remote-tracking ref.
    Fetch,
    /// List remote refs without touching the local repository.
    LsRemote,
    /// Clone into a new directory inside a writable root.
    Clone,
}

impl GitFetchOperation {
    /// Parse the wire spelling.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "fetch" => Some(Self::Fetch),
            "ls_remote" => Some(Self::LsRemote),
            "clone" => Some(Self::Clone),
            _ => None,
        }
    }

    /// The frozen wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fetch => "fetch",
            Self::LsRemote => "ls_remote",
            Self::Clone => "clone",
        }
    }
}

/// Builds the `git.fetch` spec.
#[must_use]
pub fn git_fetch_spec() -> ToolSpec {
    static SPEC: OnceLock<ToolSpec> = OnceLock::new();
    SPEC.get_or_init(|| {
        let schema = serde_json::json!({
            "type": "object",
            "properties": {
                "operation": {
                    "type": "string",
                    "description": "fetch reads one branch into a remote-tracking ref, ls_remote lists remote refs, clone creates a new checkout."
                },
                "repo": {
                    "type": "string",
                    "description": "Repository path relative to the session working directory for fetch/ls_remote, or the new target path for clone."
                },
                "remote": {
                    "type": "string",
                    "description": "Configured remote id from [git.remotes]; never a URL."
                },
                "branch": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "null"}
                    ],
                    "description": "Short branch name under refs/heads/; omitted uses the remote default branch."
                },
                "timeout_ms": {
                    "type": "integer",
                    "description": "Deadline in milliseconds, bounded by the host profile."
                }
            },
            "required": ["operation", "repo", "remote"],
            "additionalProperties": false
        });
        let mut spec = ToolSpec::new(
            ToolId::new(GIT_FETCH_ID).expect("the static git.fetch id is valid"),
            GIT_FETCH_NAME,
            DESCRIPTION,
            schema,
            ToolSource::Builtin,
        );
        spec.timeout_ms = 600_000;
        spec.max_output_bytes = GIT_FETCH_MAX_OUTPUT_BYTES;
        spec
    })
    .clone()
}

/// The model-visible description.
const DESCRIPTION: &str = "\
Read a Git remote from the host over SSH. Use operation=fetch to \
fetch one branch into refs/remotes/<remote>/<branch>, operation=ls_remote to \
list remote refs, or operation=clone to create a checkout inside a writable \
workspace root. The remote may be declared under [git.remotes] or discovered \
from the repository and host OpenSSH config; never pass a URL. A declared \
remote uses the operator-registered identity file. A discovered remote uses \
the host OpenSSH config and needs per-call approval. Neither uses an agent, \
hooks, url.*.insteadOf, or credential helpers. Push with git.push \
instead.";

#[cfg(test)]
mod tests {
    use super::{GitFetchArgs, GitFetchOperation, git_fetch_spec};

    #[test]
    fn the_fetch_spec_is_frozen() {
        let spec = git_fetch_spec();
        assert_eq!(spec.id.as_str(), "git.fetch");
        assert_eq!(spec.name, "git_fetch");
        assert_eq!(spec.source, rsia_extension::ToolSource::Builtin);
        assert_eq!(spec.timeout_ms, 600_000);
        assert_eq!(spec.max_output_bytes, 65_536);
        assert_eq!(
            spec.schema["required"],
            serde_json::json!(["operation", "repo", "remote"])
        );
        assert_eq!(spec.schema["additionalProperties"], false);
        assert_eq!(
            spec.schema["properties"]["branch"]["oneOf"][1]["type"],
            "null"
        );
    }

    #[test]
    fn the_operation_vocabulary_is_closed() {
        assert_eq!(
            GitFetchOperation::parse("fetch"),
            Some(GitFetchOperation::Fetch)
        );
        assert_eq!(
            GitFetchOperation::parse("ls_remote"),
            Some(GitFetchOperation::LsRemote)
        );
        assert_eq!(
            GitFetchOperation::parse("clone"),
            Some(GitFetchOperation::Clone)
        );
        assert_eq!(GitFetchOperation::parse("push"), None);
        assert_eq!(GitFetchOperation::parse("pull"), None);
        assert_eq!(GitFetchOperation::parse("Fetch"), None);
        assert_eq!(GitFetchOperation::Fetch.as_str(), "fetch");
    }

    #[test]
    fn the_args_reject_an_unknown_field() {
        let error = serde_json::from_value::<GitFetchArgs>(serde_json::json!({
            "operation": "fetch",
            "repo": "repo",
            "remote": "origin",
            "url": "git@evil:repo"
        }))
        .expect_err("unknown fields are refused");
        assert!(error.to_string().contains("url"), "{error}");
    }
}
