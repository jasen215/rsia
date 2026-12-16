//! The `rsia` command line: argument parsing, exit codes, and rendering.
//!
//! v1 ships `provider list|default` (spec 143), `provider test` (spec 32),
//! `provider login|logout` (spec 33),
//! `workspace ...` (spec 40), the p41 entry commands `ask`, `chat`, `status`,
//! `doctor`, `session`, and `config path|status|validate|apply`, the
//! p41.1 first-run command `init`, the p60 `tui` frontend, and the spec 110
//! `channel` pairing and status commands.
//!
//! The declarations live in [`command`] (the semantic command tree) and
//! [`tree`] (the `clap` surface plus the subtrees that still resolve through
//! their module); [`entry::parse_args`] runs the semantic checks at the end.

mod agent;
mod channel;
mod command;
mod connection;
pub(crate) mod cron;
mod entry;
mod global;
mod goal;
mod tree;
mod trust;
mod validate;
mod value;
mod workspace;
mod write_auth;

use std::fmt;

use rsia_client::ClientError;
use rsia_protocol::{ErrorCode, ProviderTestView};
use rsia_provider::request::write_shape_tokens;

pub use agent::{AgentCommand, AgentCreateOptions};
pub use channel::{
    ChannelCommand, ChannelMemberCommand, InlineSecret, PairingReference, SecretCapture,
};
pub use command::{
    Command, ConfigCommand, DaemonCommand, InitOptions, McpCommand, ProviderCommand,
    ServiceCommand, SessionCommand, SkillsCommand,
};
pub use connection::{environment_workspace, parse_mode};
pub use cron::{CronAddOptions, CronCommand, CronEditOptions};
pub use entry::parse_args;
pub use global::{ApprovalPolicy, GlobalArgs, OutputFlags, OutputMode, default_for_tty};
pub use goal::GoalCommand;
pub use trust::TrustCommand;
pub use workspace::WorkspaceCommand;
pub use write_auth::{AuthorizationLifetimeArg, WriteAuthCommand};

/// A command line the CLI cannot parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageError {
    pub(crate) message: String,
}

impl UsageError {
    /// Build a usage error from a message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// The process exit code for a usage failure.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        2
    }
}

impl fmt::Display for UsageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for UsageError {}

/// Map a client failure to the documented exit code.
///
/// A thin delegation to [`crate::commands::CliError::from_client`] so exactly
/// one mapping lives in [`crate::commands::CliError::exit_code`] together with
/// [`exit_code_for_code`] (rule 14).
#[must_use]
pub fn exit_code_for(error: ClientError) -> u8 {
    crate::commands::CliError::from_client(error).exit_code()
}

/// Map one frozen error code to the documented exit code (spec 41 §3.1).
#[must_use]
pub fn exit_code_for_code(code: ErrorCode) -> u8 {
    match code {
        ErrorCode::VersionMismatch
        | ErrorCode::ProtocolVersionMissing
        | ErrorCode::VersionConflict
        | ErrorCode::MethodNotFound
        | ErrorCode::NotImplemented => 7,
        ErrorCode::ParseError
        | ErrorCode::InvalidRequest
        | ErrorCode::InvalidParams
        | ErrorCode::Validation_
        | ErrorCode::CursorInvalid => 2,
        ErrorCode::Unauthorized
        | ErrorCode::Forbidden
        | ErrorCode::ApprovalRequired
        | ErrorCode::ApprovalDenied => 4,
        ErrorCode::ConfigInvalid | ErrorCode::ConfigApplyFailed | ErrorCode::RestartRequired => 5,
        ErrorCode::CommandBlocked | ErrorCode::IndexRebuilding | ErrorCode::ResyncRequired => 1,
        ErrorCode::Conflict_
        | ErrorCode::EstopActive
        | ErrorCode::BindingImmutable
        | ErrorCode::WorkspaceBusy
        | ErrorCode::StaleRead => 6,
        other => match other.class() {
            rsia_protocol::ErrorClass::Protocol | rsia_protocol::ErrorClass::Validation => 2,
            rsia_protocol::ErrorClass::Auth | rsia_protocol::ErrorClass::Security => 4,
            rsia_protocol::ErrorClass::Config => 5,
            rsia_protocol::ErrorClass::Conflict => 6,
            _ => 1,
        },
    }
}

/// Render one result as a single human line.
#[must_use]
pub fn render(view: &ProviderTestView) -> String {
    let reasoning = view.reasoning_effort.as_deref().unwrap_or("none");
    let finish = match view.finish_reason {
        rsia_protocol::FinishReasonView::Stop => "stop",
        rsia_protocol::FinishReasonView::Length => "length",
        rsia_protocol::FinishReasonView::ToolCalls => "tool_calls",
        rsia_protocol::FinishReasonView::Cancelled => "cancelled",
    };
    let mut line = format!(
        "provider={} model={} latency={}ms tokens={}/{} finish={} reasoning={}",
        view.provider_id,
        view.model,
        view.latency_ms,
        view.input_tokens,
        view.output_tokens,
        finish,
        reasoning
    );
    if let Some(state) = view.secret_state {
        line.push_str(&format!(" secret_state={}", state.as_str()));
    }
    if let Some(secret_ref) = &view.secret_ref {
        line.push_str(&format!(" secret_ref={secret_ref}"));
    }
    if let Some(shape) = &view.request_shape {
        write_shape_tokens(
            &mut line,
            &shape.dialect,
            shape.effort.as_deref(),
            &shape.fields,
            shape.body_bytes,
        );
    }
    line
}
