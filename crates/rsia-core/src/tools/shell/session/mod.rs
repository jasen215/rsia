//! Process sessions managed by `shell.exec` and `shell.session` (spec 52.1).

pub mod ansi;
pub mod buffer;
pub mod error;
pub mod handoff;
pub mod hook;
pub mod keys;
pub mod notice;
pub mod posture;
pub mod provider;
pub mod pty;
pub mod registry;
pub mod render;
pub mod scope;
pub(crate) mod spawn;
pub mod spec;
pub mod types;

pub use ansi::{AnsiState, SessionModes, strip_ansi_bytes};
pub use buffer::{BufferedWindow, HeadTailBuffer};
pub use error::SessionError;
pub use handoff::{HANDOFF_NOTE_LIMIT_CHARS, HandoffParents, handoff_excerpt};
pub use hook::{ShellSessionPolicyHook, ShellSessionPreExecution};
pub use keys::{
    BRACKETED_PASTE_END, BRACKETED_PASTE_START, CtrlLetter, KEY_NAMES, KeyName,
    MAX_WRITE_PAYLOAD_BYTES, PayloadRejection, count_payload, key_name_is_whitelisted,
    key_name_list, parse_keys, submit_byte, write_payload,
};
pub use notice::{
    NOTICE_TAIL_LIMIT_CHARS, SESSION_NOTICE_FORM, SESSION_NOTICE_PRODUCER, SessionNotice,
    render_session_notice, tail_excerpt,
};
pub use provider::ShellSessionProvider;
pub use registry::{
    DEFAULT_SESSION_TTL_MS, FrozenWrite, ResideOutcome, SESSION_TTL_MAX_MS, SESSION_TTL_MIN_MS,
    SETTLE_WINDOW_MS, SWEEP_BATCH_MAX, SessionLimits, SessionOneShot, SessionRegistry,
    SessionSpawn, SweepReport, WaitOutcome, WriteSurface,
};
pub use render::render_session_outcome;
pub use scope::SessionManager;
pub use spec::{
    SHELL_SESSION_ID, SHELL_SESSION_NAME, shell_session_description, shell_session_spec,
};
pub use types::{
    OutputSlice, ProcessSessionId, ResidentShutdown, SessionHandle, SessionOutcome, SessionStatus,
    SessionSummary, TerminationReason, TerminationSource, WaitStop, new_session_id,
    session_id_epoch,
};
