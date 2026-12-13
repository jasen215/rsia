//! The `git.push` tool spec (spec 258 §3.2).

use std::sync::OnceLock;

use serde::Deserialize;

use crate::config::SSH_HOST_TIMEOUT_MAX_MS;
use rsia_extension::{ToolId, ToolSource, ToolSpec};

/// The stable internal id of the git push tool.
pub const GIT_PUSH_ID: &str = "git.push";
/// The model-facing wire name of the git push tool.
pub const GIT_PUSH_NAME: &str = "git_push";
/// The per-call output ceiling.
pub const GIT_PUSH_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// The arguments `git_push` accepts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitPushArgs {
    /// The repository path relative to the session working directory.
    pub repo: String,
    /// The configured or automatically discovered remote id.
    pub remote: String,
    /// The short branch name under `refs/heads/`.
    pub branch: String,
}

/// The frozen `git_push` contract.
#[must_use]
pub fn git_push_spec() -> ToolSpec {
    static SPEC: OnceLock<ToolSpec> = OnceLock::new();
    SPEC.get_or_init(|| {
        let schema = serde_json::json!({
            "type": "object",
            "properties": {
                "repo": {
                    "type": "string",
                    "description": "Repository path relative to the session working directory; it must canonicalize to a checkout root inside a writable workspace root."
                },
                "remote": {
                    "type": "string",
                    "description": "Configured remote id from [git.remotes]."
                },
                "branch": {
                    "type": "string",
                    "description": "Short branch name under refs/heads/; never a tag, remote-tracking ref, or a name starting with '-'."
                }
            },
            "required": ["repo", "remote", "branch"],
            "additionalProperties": false
        });
        let mut spec = ToolSpec::new(
            ToolId::new(GIT_PUSH_ID).expect("the static git.push id is valid"),
            GIT_PUSH_NAME,
            DESCRIPTION,
            schema,
            ToolSource::Builtin,
        );
        spec.timeout_ms = SSH_HOST_TIMEOUT_MAX_MS;
        spec.max_output_bytes = GIT_PUSH_MAX_OUTPUT_BYTES;
        spec
    })
    .clone()
}

/// The model-visible description (spec 258 §3.2).
const DESCRIPTION: &str = "\
Push one branch to a Git remote from the host over SSH. The repository must be a checkout root in a writable workspace root. The remote may be declared under [git.remotes] or discovered from the repository and host OpenSSH config; the branch must be a short name under refs/heads/, never a tag, a remote-tracking ref, or one starting with '-'. The commit and destination are frozen at approval. Every push needs explicit approval and cannot be remembered; a discovered remote uses the host OpenSSH config. Use shell.exec for other Git work.";

#[cfg(test)]
mod tests {
    use super::git_push_spec;

    #[test]
    fn the_push_spec_is_frozen() {
        let spec = git_push_spec();
        assert_eq!(spec.id.as_str(), "git.push");
        assert_eq!(spec.name, "git_push");
        assert_eq!(spec.source, rsia_extension::ToolSource::Builtin);
        assert_eq!(spec.timeout_ms, 600_000);
        assert_eq!(spec.max_output_bytes, 65_536);
        assert_eq!(
            spec.schema["required"],
            serde_json::json!(["repo", "remote", "branch"])
        );
        assert_eq!(
            spec.schema["additionalProperties"],
            serde_json::json!(false)
        );
        let mut properties: Vec<&str> = spec.schema["properties"]
            .as_object()
            .expect("the schema has properties")
            .keys()
            .map(String::as_str)
            .collect();
        properties.sort_unstable();
        assert_eq!(properties, ["branch", "remote", "repo"]);
    }

    #[test]
    fn the_args_reject_an_unknown_fourth_key() {
        let error = serde_json::from_value::<super::GitPushArgs>(serde_json::json!({
            "repo": "r",
            "remote": "origin",
            "branch": "b",
            "force": true
        }))
        .expect_err("deny_unknown_fields rejects a fourth key");
        assert!(error.to_string().contains("unknown field"), "{error}");
    }
}
