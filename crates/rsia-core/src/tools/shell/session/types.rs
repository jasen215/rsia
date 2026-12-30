//! Process session contract types (spec 52.1 §3).
//!
//! These types are the structured result of `shell.exec` session handoff and
//! `shell.session`. `shell.session` renders them to plain model-visible text
//! (spec 52.1 rule 7); clients do not parse them.

use serde::Serialize;

use crate::process::lifecycle::GroupKill;

/// An opaque process session identifier (spec 52.1 §3, D35).
///
/// Distinct from `rsia_protocol::SessionId`: a process session belongs to the
/// `shell.session` tool, never to an agent conversation.
pub type ProcessSessionId = String;

/// Generates one process session identifier carrying the daemon epoch (spec
/// 52.10 §3 rule 5, plan P-6).
#[must_use]
pub fn new_session_id(epoch: &str) -> ProcessSessionId {
    format!("ps-{epoch}-{}", ulid::Ulid::new())
}

/// The daemon epoch embedded in `id`, when `id` has the
/// `ps-<16 lowercase hex>-<non-empty>` shape (spec 52.10 §3 rule 5).
///
/// A bare `ps-<ulid>` from an older build and any other shape return `None`
/// and keep the ordinary `not_found` answer.
#[must_use]
pub fn session_id_epoch(id: &str) -> Option<&str> {
    let rest = id.strip_prefix("ps-")?;
    let (epoch, tail) = rest.split_once('-')?;
    if epoch.len() != 16
        || !epoch
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        || tail.is_empty()
    {
        return None;
    }
    Some(epoch)
}

/// The handle returned when a command is handed off as a session (spec 52.1 §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionHandle {
    /// The opaque session id.
    pub id: ProcessSessionId,
    /// Bytes appended to the session buffer so far; the next `read` offset.
    pub watermark: u64,
    /// The current session status.
    pub status: SessionStatus,
    /// Wall-clock start time in milliseconds since the Unix epoch.
    pub started_at_ms: u64,
}

/// Where a process session stands (spec 52.1 §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SessionStatus {
    /// The process is still running.
    Running,
    /// The process exited on its own with this code.
    Exited {
        /// The exit code, or `128 + signal` on Unix.
        exit_code: i32,
    },
    /// The session was terminated by timeout, cancellation, or a kill.
    Terminated {
        /// Why the process group was terminated.
        reason: TerminationReason,
    },
}

/// Why a process session was terminated (spec 52.1 §3).
///
/// Normal exit is `SessionStatus::Exited`, never a termination reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum TerminationReason {
    /// The explicit `timeout_ms` expired (spec 52.1 rule 8).
    Timeout,
    /// The turn was cancelled or stopped, including an estop.
    Cancelled,
    /// An explicit `kill`/`close` or a normal turn end terminated the group.
    Killed,
}

impl TerminationReason {
    /// The reason a turn-end shutdown reports: a cancelled or stopped turn
    /// reports `Cancelled`, a turn that simply finished reports `Killed`
    /// (spec 52.1 §3 rule 4).
    #[must_use]
    pub const fn for_turn_end(interrupted: bool) -> Self {
        if interrupted {
            Self::Cancelled
        } else {
            Self::Killed
        }
    }

    /// The frozen spelling used in fixed status lines.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Killed => "killed",
        }
    }
}

/// What ended a process session (spec 52.7 §3 rule 5).
///
/// Distinct from [`TerminationReason`]: `Timeout` covers both an explicit
/// `timeout_ms` deadline and a residency TTL. The source lives in the record
/// and the audit only, never in `SessionSummary`, and decides whether a
/// resident session sends a completion notice (spec 52.7 §3 rule 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationSource {
    /// The process exited on its own.
    Natural,
    /// The residency TTL sweep terminated it.
    TtlSweep,
    /// The explicit `timeout_ms` expired.
    ExplicitTimeout,
    /// An explicit `shell.session kill` terminated it.
    Kill,
    /// An explicit `close` or a turn boundary terminated it.
    Close,
    /// A emergency stop terminated it.
    Estop,
    /// The daemon's ordered shutdown terminated it.
    DaemonExit,
}

impl TerminationSource {
    /// The frozen audit spelling (spec 52.7 §3 rule 5).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Natural => "natural",
            Self::TtlSweep => "ttl_sweep",
            Self::ExplicitTimeout => "explicit_timeout",
            Self::Kill => "kill",
            Self::Close => "close",
            Self::Estop => "estop",
            Self::DaemonExit => "daemon_exit",
        }
    }
}

/// Which system-wide path terminates resident sessions (spec 52.7 §3 rule
/// 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidentShutdown {
    /// An emergency stop.
    Estop,
    /// The daemon's ordered shutdown.
    DaemonExit,
}

impl ResidentShutdown {
    /// The termination source recorded for this path.
    #[must_use]
    pub const fn source(self) -> TerminationSource {
        match self {
            Self::Estop => TerminationSource::Estop,
            Self::DaemonExit => TerminationSource::DaemonExit,
        }
    }

    /// The termination reason recorded for this path.
    #[must_use]
    pub const fn reason(self) -> TerminationReason {
        match self {
            Self::Estop => TerminationReason::Cancelled,
            Self::DaemonExit => TerminationReason::Killed,
        }
    }

    /// The log line tag this path writes.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::Estop => "estop",
            Self::DaemonExit => "daemon_exit",
        }
    }

    /// Whether this shutdown terminates `persist` sessions (spec 52.10 §3
    /// rule 4): estop does, an ordered daemon exit leaves them running.
    #[must_use]
    pub const fn affects_persist(self) -> bool {
        matches!(self, Self::Estop)
    }
}

/// One row of `shell.session list` (spec 52.1 §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionSummary {
    /// The opaque session id.
    pub id: ProcessSessionId,
    /// The launch command, truncated for display.
    pub command_summary: String,
    /// The working directory the command runs in.
    pub cwd: std::path::PathBuf,
    /// The current session status.
    pub status: SessionStatus,
    /// Wall-clock start time in milliseconds since the Unix epoch.
    pub started_at_ms: u64,
    /// Bytes appended to the session buffer so far, or the output file size
    /// for a persist session (spec 52.10 §3 rule 2).
    pub watermark: u64,
    /// Whether this session was declared resident across turns (spec 52.7 §3
    /// rule 9). Only resident sessions carry `expires_at_ms`.
    pub resident: bool,
    /// The residency or retention deadline in milliseconds since the Unix
    /// epoch (spec 52.7 §3 rule 1): `started_at_ms + ttl_ms` while running,
    /// `ended_at_ms + ttl_ms` once terminated.
    pub expires_at_ms: Option<u64>,
    /// Whether the session was declared `persist` (spec 52.10 §3 rule 1).
    pub persist: bool,
}

/// Why `shell.session wait` returned (spec 52.1 §3, rule 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum WaitStop {
    /// The process exited on its own.
    Exited,
    /// The process was terminated.
    Terminated,
    /// The output was silent for `idle_ms`.
    Idle,
    /// The `timeout_ms` deadline expired.
    WaitExpired,
}

impl WaitStop {
    /// The frozen spelling used in the wait status line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exited => "exited",
            Self::Terminated => "terminated",
            Self::Idle => "idle",
            Self::WaitExpired => "wait_expired",
        }
    }
}

/// One model-visible window of session output (spec 52.1 §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutputSlice {
    /// The processed, model-visible output text.
    pub output: String,
    /// Whether the output-processing pipeline truncated `output`.
    pub truncated: bool,
    /// Bytes inside the returned window that the buffer dropped.
    pub omitted_bytes: u64,
}

/// The structured result of one `shell.session` call (spec 52.1 §3, D27).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SessionOutcome {
    /// `read`: a new output window and the updated handle.
    Read {
        /// The updated session handle.
        handle: SessionHandle,
        /// The output window.
        slice: OutputSlice,
    },
    /// `write`: the written byte count and the updated handle.
    Write {
        /// The updated session handle.
        handle: SessionHandle,
        /// Bytes written to stdin, including the submit byte.
        written_bytes: u64,
    },
    /// `wait`: the returned slice, duration, and stop reason.
    Wait {
        /// The updated session handle.
        handle: SessionHandle,
        /// The output window consumed by this wait.
        slice: OutputSlice,
        /// How long the wait blocked.
        waited_ms: u64,
        /// Why the wait returned.
        stop: WaitStop,
    },
    /// `kill`: the handle after the termination attempt.
    Kill {
        /// The updated session handle.
        handle: SessionHandle,
        /// What the termination attempt observed; `None` when nothing was signalled.
        group_kill: Option<GroupKill>,
    },
    /// `close`: the released session id.
    Close {
        /// The released session id.
        session_id: ProcessSessionId,
        /// What the termination attempt observed; `None` when nothing was signalled.
        group_kill: Option<GroupKill>,
    },
    /// `reside`: the session is now resident across turns (spec 52.7 §3 rule
    /// 1).
    Reside {
        /// The updated session handle.
        handle: SessionHandle,
        /// When the residency ends if the session is still running.
        expires_at_ms: u64,
    },
    /// `list`: this session's process sessions and the active limit.
    List {
        /// One summary per owned session.
        sessions: Vec<SessionSummary>,
        /// How many sessions are `Running`.
        active: usize,
        /// The configured concurrent active limit.
        limit: usize,
    },
    /// `handoff`: the session now belongs to the parent Session (spec 52.9
    /// §3 rule 9). Only the process session id travels back; the parent's
    /// SessionId is never disclosed.
    Handoff {
        /// The handed-off process session id.
        session_id: ProcessSessionId,
    },
}
