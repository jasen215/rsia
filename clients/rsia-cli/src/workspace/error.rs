//! The display-level resolution failures (spec 40 §5).

use std::fmt;
use std::path::PathBuf;

use rsia_protocol::WorkspaceId;

/// A failure before a Workspace is chosen.
///
/// These are CLI display categories, not wire error codes (spec 40 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionError {
    InvalidPath {
        path: PathBuf,
        reason: &'static str,
    },
    UnregisteredPath {
        path: PathBuf,
    },
    UnknownHandle {
        handle: String,
    },
    AmbiguousHandle {
        handle: String,
    },
    /// Several `[agents.*]` tables exist and `[agent].default_agent` is unset,
    /// so no single Agent can be chosen without the user's decision.
    AmbiguousAgent {
        detail: String,
    },
    Forbidden {
        reason: &'static str,
        detail: String,
    },
    MarkerCorrupt {
        path: PathBuf,
        detail: String,
    },
    MarkerUnregistered {
        id: WorkspaceId,
        path: PathBuf,
    },
    MarkerMismatch {
        id: WorkspaceId,
        path: PathBuf,
    },
}

impl ResolutionError {
    /// The documented exit code (spec 41 §3).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::AmbiguousHandle { .. } | Self::AmbiguousAgent { .. } => 6,
            Self::Forbidden { .. } => 4,
            Self::InvalidPath { .. }
            | Self::UnregisteredPath { .. }
            | Self::UnknownHandle { .. }
            | Self::MarkerCorrupt { .. }
            | Self::MarkerUnregistered { .. }
            | Self::MarkerMismatch { .. } => 2,
        }
    }
}

impl fmt::Display for ResolutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath { path, reason } => match *reason {
                "no_home" => write!(
                    formatter,
                    "HOME is not set; cannot expand {}",
                    path.display()
                ),
                "not_absolute" => write!(
                    formatter,
                    "workspace path must be absolute: {}",
                    path.display()
                ),
                other => write!(
                    formatter,
                    "invalid workspace path {}: {other}",
                    path.display()
                ),
            },
            Self::UnregisteredPath { path } => write!(
                formatter,
                "`{}` is not a registered workspace root; run `rsia workspace add {}`",
                path.display(),
                path.display()
            ),
            Self::UnknownHandle { handle } => {
                write!(
                    formatter,
                    "no workspace matches `{handle}`; run `rsia workspace list`"
                )
            }
            Self::AmbiguousHandle { handle } => write!(
                formatter,
                "workspace handle `{handle}` is ambiguous; use the workspace id"
            ),
            Self::AmbiguousAgent { detail } => {
                write!(formatter, "ambiguous default agent: {detail}")
            }
            Self::Forbidden { reason, detail } => {
                write!(
                    formatter,
                    "workspace selection is forbidden ({reason}): {detail}"
                )
            }
            Self::MarkerCorrupt { path, detail } => write!(
                formatter,
                "workspace marker {} is invalid: {detail}; rebuild or remove it",
                path.display()
            ),
            Self::MarkerUnregistered { id, path } => write!(
                formatter,
                "marker points at unregistered workspace {id}; run `rsia workspace add {}`",
                path.display()
            ),
            Self::MarkerMismatch { id, path } => write!(
                formatter,
                "marker {id} belongs to another workspace; run `rsia workspace add {}`",
                path.display()
            ),
        }
    }
}

impl std::error::Error for ResolutionError {}
