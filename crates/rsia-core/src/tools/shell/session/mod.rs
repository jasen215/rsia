//! Process sessions managed by `shell.exec` and `shell.session` (spec 52.1).

pub mod ansi;
pub mod buffer;
pub mod error;
pub mod hook;
pub mod keys;
pub mod manager;
pub mod posture;
pub mod provider;
pub mod pty;
pub mod render;
pub(crate) mod spawn;
pub mod spec;
pub mod types;

pub use ansi::{AnsiState, SessionModes, strip_ansi_bytes};
pub use buffer::{BufferedWindow, HeadTailBuffer};
pub use error::SessionError;
pub use hook::{ShellSessionPolicyHook, ShellSessionPreExecution};
pub use keys::{
    BRACKETED_PASTE_END, BRACKETED_PASTE_START, CtrlLetter, KEY_NAMES, KeyName,
    MAX_WRITE_PAYLOAD_BYTES, PayloadRejection, count_payload, key_name_is_whitelisted,
    key_name_list, parse_keys, submit_byte, write_payload,
};
pub use manager::{
    FrozenWrite, SETTLE_WINDOW_MS, SessionLimits, SessionManager, SessionOneShot, SessionSpawn,
    WaitOutcome, WriteSurface,
};
pub use provider::ShellSessionProvider;
pub use render::render_session_outcome;
pub use spec::{
    SHELL_SESSION_ID, SHELL_SESSION_NAME, shell_session_description, shell_session_spec,
};
pub use types::{
    OutputSlice, ProcessSessionId, SessionHandle, SessionOutcome, SessionStatus, SessionSummary,
    TerminationReason, WaitStop, new_session_id,
};
