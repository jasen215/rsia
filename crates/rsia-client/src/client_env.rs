//! Capture of the local client environment sent with `session.create`.

use rsia_protocol::methods::ClientEnvParams;
use serde_json::{Map, Value};

/// Sample the client's environment from the current process.
///
/// Only `PATH` and `SSH_AUTH_SOCK` travel to the daemon; other variables are
/// never read.
pub fn capture() -> Option<ClientEnvParams> {
    capture_with(|key| std::env::var(key).ok())
}

/// Sample the client's environment through `lookup`, which is queried for
/// `PATH` and `SSH_AUTH_SOCK` only.
///
/// Returns `None` only when both keys are absent, so an agent without an SSH
/// agent socket still receives the client's `PATH`.
pub fn capture_with(lookup: impl Fn(&str) -> Option<String>) -> Option<ClientEnvParams> {
    let path = lookup("PATH");
    let ssh_auth_sock = lookup("SSH_AUTH_SOCK");
    if path.is_none() && ssh_auth_sock.is_none() {
        return None;
    }
    Some(ClientEnvParams {
        path,
        ssh_auth_sock,
    })
}

/// Attach the sampled environment to `session.create` params under
/// `client_env`.
///
/// Does nothing when the process carries neither key.
pub fn attach(params: &mut Value) {
    if let Some(env) = capture() {
        attach_params(params, env);
    }
}

/// Attach `env` to `params` under `client_env`, omitting absent keys.
pub fn attach_params(params: &mut Value, env: ClientEnvParams) {
    let mut object = Map::new();
    if let Some(path) = env.path {
        object.insert("path".into(), Value::String(path));
    }
    if let Some(socket) = env.ssh_auth_sock {
        object.insert("ssh_auth_sock".into(), Value::String(socket));
    }
    params["client_env"] = Value::Object(object);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_reads_only_path_and_ssh_auth_sock() {
        let env = capture_with(|key| match key {
            "PATH" => Some("/client/bin:/usr/bin".into()),
            "SSH_AUTH_SOCK" => Some("/var/run/agent.sock".into()),
            _ => Some("ignored".into()),
        })
        .unwrap();
        assert_eq!(env.path.as_deref(), Some("/client/bin:/usr/bin"));
        assert_eq!(env.ssh_auth_sock.as_deref(), Some("/var/run/agent.sock"));
    }

    #[test]
    fn capture_returns_none_when_neither_key_is_present() {
        assert!(capture_with(|_| None).is_none());
    }

    #[test]
    fn attach_writes_only_the_present_keys() {
        let mut params = serde_json::json!({ "agent_id": "a" });
        attach_params(
            &mut params,
            ClientEnvParams {
                path: Some("/client/bin".into()),
                ssh_auth_sock: None,
            },
        );
        assert_eq!(
            params["client_env"],
            serde_json::json!({ "path": "/client/bin" })
        );
    }
}
