//! The display-level resolution failures (spec 40 §5).

use std::fmt;
use std::path::PathBuf;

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
            | Self::UnknownHandle { .. } => 2,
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
        }
    }
}

impl std::error::Error for ResolutionError {}
