//! Process sessions managed by `shell.exec` and `shell.session` (spec 52.1).

pub mod buffer;
pub mod error;
pub mod hook;
pub mod manager;
pub mod provider;
pub mod render;
pub(crate) mod spawn;
pub mod spec;
pub mod types;

pub use buffer::{BufferedWindow, HeadTailBuffer};
pub use error::SessionError;
pub use hook::{ShellSessionPolicyHook, ShellSessionPreExecution};
pub use manager::{
    SETTLE_WINDOW_MS, SessionLimits, SessionManager, SessionOneShot, SessionSpawn, WaitOutcome,
};
pub use provider::ShellSessionProvider;
pub use render::render_session_outcome;
pub use spec::{
    SHELL_SESSION_DESCRIPTION, SHELL_SESSION_ID, SHELL_SESSION_NAME, shell_session_spec,
};
pub use types::{
    OutputSlice, ProcessSessionId, SessionHandle, SessionOutcome, SessionStatus, SessionSummary,
    TerminationReason, WaitStop, new_session_id,
};
