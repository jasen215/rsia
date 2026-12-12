//! The `ssh.exec` tool spec and wire arguments (spec 263 §2).

use rsia_extension::{Capability, ToolId, ToolSource, ToolSpec};
use serde::Deserialize;

/// Internal identifier of `ssh.exec`.
pub const SSH_EXEC_ID: &str = "ssh.exec";
/// Wire name of `ssh.exec`.
pub const SSH_EXEC_NAME: &str = "ssh_exec";
/// Output body budget for one `ssh.exec` result.
pub const SSH_EXEC_MAX_OUTPUT_BYTES: usize = 64 * 1024;
/// Default per-call deadline when a caller omits one.
pub const SSH_EXEC_DEFAULT_TIMEOUT_MS: u64 = 30_000;
/// Hard upper bound accepted by the schema; the profile bound is narrower.
pub const SSH_EXEC_MAX_TIMEOUT_MS: u64 = 600_000;

/// The arguments `ssh.exec` accepts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshExecArgs {
    /// The operator-registered `[ssh.hosts.<id>]` profile id.
    pub host: String,
    /// The structured remote argv.
    pub command: Vec<String>,
    /// The optional remote working directory.
    #[serde(default)]
    pub cwd: Option<String>,
    /// The request deadline in milliseconds.
    pub timeout_ms: u64,
}

/// Builds the `ssh.exec` spec.
#[must_use]
pub fn ssh_exec_spec() -> ToolSpec {
    let mut spec = ToolSpec::new(
        ToolId::new(SSH_EXEC_ID).expect("static ssh.exec id"),
        SSH_EXEC_NAME,
        "Run one structured command on an operator-registered SSH host. The \
         host profile supplies the address, user, port, identity file, and \
         known_hosts; this tool never uses the local shell, an SSH agent, \
         user SSH config, port forwarding, or ProxyCommand. Every call \
         requires approval. Use git.fetch or git.push for Git remotes.",
        serde_json::json!({
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "The operator-registered host profile id, not an alias or a command."
                },
                "command": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Program and arguments, executed as one remote argv. Not a shell command line."
                },
                "cwd": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "null"}
                    ],
                    "description": "Remote working directory; omitted or null uses the login directory."
                },
                "timeout_ms": {
                    "type": "integer",
                    "description": "Deadline in milliseconds, bounded by the host profile."
                }
            },
            "required": ["host", "command", "timeout_ms"],
            "additionalProperties": false
        }),
        ToolSource::Builtin,
    );
    spec.capabilities = vec![Capability::CodeExecute];
    spec.timeout_ms = SSH_EXEC_MAX_TIMEOUT_MS;
    spec.max_output_bytes = SSH_EXEC_MAX_OUTPUT_BYTES;
    spec
}

#[cfg(test)]
mod tests {
    use super::{
        SSH_EXEC_ID, SSH_EXEC_MAX_OUTPUT_BYTES, SSH_EXEC_MAX_TIMEOUT_MS, SSH_EXEC_NAME,
        SshExecArgs, ssh_exec_spec,
    };

    #[test]
    fn the_spec_has_the_frozen_id_name_and_limits() {
        let spec = ssh_exec_spec();
        assert_eq!(spec.id.as_str(), SSH_EXEC_ID);
        assert_eq!(spec.name, SSH_EXEC_NAME);
        assert_eq!(spec.timeout_ms, SSH_EXEC_MAX_TIMEOUT_MS);
        assert_eq!(spec.max_output_bytes, SSH_EXEC_MAX_OUTPUT_BYTES);
        assert_eq!(spec.source, rsia_extension::ToolSource::Builtin);
        assert_eq!(spec.capabilities, [rsia_extension::Capability::CodeExecute]);
    }

    #[test]
    fn the_schema_requires_host_command_and_timeout() {
        let schema = ssh_exec_spec().schema;
        assert_eq!(
            schema["required"],
            serde_json::json!(["host", "command", "timeout_ms"])
        );
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(schema["properties"]["command"]["items"]["type"], "string");
        assert_eq!(schema["properties"]["cwd"]["oneOf"][1]["type"], "null");
    }

    #[test]
    fn the_args_reject_an_unknown_field() {
        let error = serde_json::from_value::<SshExecArgs>(serde_json::json!({
            "host": "build",
            "command": ["uname"],
            "timeout_ms": 1000,
            "execution_target": "host"
        }))
        .expect_err("unknown fields are refused");
        assert!(error.to_string().contains("execution_target"));
    }

    #[test]
    fn cwd_may_be_omitted_or_null() {
        let omitted: SshExecArgs = serde_json::from_value(serde_json::json!({
            "host": "build",
            "command": ["uname"],
            "timeout_ms": 1000
        }))
        .expect("cwd is optional");
        assert_eq!(omitted.cwd, None);
        let null: SshExecArgs = serde_json::from_value(serde_json::json!({
            "host": "build",
            "command": ["uname"],
            "cwd": null,
            "timeout_ms": 1000
        }))
        .expect("cwd may be null");
        assert_eq!(null.cwd, None);
    }
}
