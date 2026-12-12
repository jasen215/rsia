//! The `ssh.exec` host bare SSH backend (spec 263).
//!
//! The tool is a thin structured request over the shared host SSH contract in
//! [`crate::host_ssh`]: the model chooses an operator-registered host profile
//! and an argv, never a destination, identity, port, or OpenSSH option. Every
//! call is approved; the remote command is executed by one fixed `/bin/sh`
//! prefix and its exit status is verified by a one-shot marker.

pub mod audit;
pub mod hook;
pub mod outcome;
pub mod remote;
pub mod request;
pub mod spec;
pub mod tool;

pub use audit::{SshAuditSink, audit_record};
pub use hook::{SshExecPolicyHook, SshExecPreExecution};
pub use outcome::{SshExecOutcome, map_exit};
pub use remote::{
    ParsedRemote, RemoteCommand, RemoteStatus, build_remote_command, marker_nonce,
    parse_remote_status,
};
pub use request::{ValidatedRequest, resolve_host, resolve_request};
pub use spec::{
    SSH_EXEC_DEFAULT_TIMEOUT_MS, SSH_EXEC_ID, SSH_EXEC_MAX_OUTPUT_BYTES, SSH_EXEC_MAX_TIMEOUT_MS,
    SSH_EXEC_NAME, SshExecArgs, ssh_exec_spec,
};
pub use tool::{SshExecToolConfig, SshExecToolProvider, execute_ssh};
