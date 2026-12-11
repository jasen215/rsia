//! The durable `workspace_write_authorizations.json` document and the shared
//! workspace write authorization wire vocabulary.
//!
//! A workspace grant is bound to a workspace identity and generation and must
//! carry an explicit expiry. Session grants live only in daemon memory, so this
//! file stores workspace grants alone.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The only `workspace_write_authorizations.json` layout this build reads.
pub const AUTHORIZATION_FILE_VERSION: u32 = 1;

/// The only workspace write grant scope this build defines, as persisted in
/// [`WriteAuthorizationRecord::scope`] and reported in
/// [`crate::WorkspaceWriteAuthorizationView::scope`].
pub const WORKSPACE_WRITE_SCOPE: &str = "workspace-write";

/// The expiry a workspace grant gets when the caller names none: seven days.
pub const DEFAULT_WORKSPACE_AUTHORIZATION_SECONDS: u64 = 7 * 24 * 60 * 60;

/// The longest workspace grant this build accepts: thirty days.
pub const MAX_WORKSPACE_AUTHORIZATION_SECONDS: u64 = 30 * 24 * 60 * 60;

/// How long a grant lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteAuthorizationLifetime {
    /// Until the session ends or the operator revokes it.
    Session,
    /// Until the explicit expiry or the operator revokes it.
    Workspace,
}

impl WriteAuthorizationLifetime {
    /// The wire spelling of the lifetime.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Workspace => "workspace",
        }
    }
}

/// Why a workspace write is or is not authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteAuthorizationOutcome {
    /// An unexpired, unrevoked grant matches the workspace.
    Authorized,
    /// No grant was ever created for the workspace.
    NotConfigured,
    /// The operator revoked the grant.
    Revoked,
    /// The grant's expiry passed.
    Expired,
    /// The workspace was recreated or its generation changed.
    IdentityMismatch,
    /// The authorization store cannot be read.
    Unavailable,
}

impl WriteAuthorizationOutcome {
    /// The stable wire spelling of the outcome.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authorized => "authorized",
            Self::NotConfigured => "not_configured",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::IdentityMismatch => "identity_mismatch",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What `workspace.write_authorization` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteAuthorizationAction {
    /// Report the current authorization without changing it.
    Status,
    /// Create a grant.
    Grant,
    /// Revoke the current grant.
    Revoke,
}

/// The persisted state of one workspace grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteAuthorizationState {
    /// Unexpired and usable.
    Active,
    /// Revoked by the operator.
    Revoked,
    /// Past its expiry.
    Expired,
}

/// One persisted workspace grant.
///
/// The record deliberately holds no command, argument, file content, token, or
/// URL. `created_at` and `expires_at` are Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteAuthorizationRecord {
    /// The grant's identifier, unique within the store.
    pub authorization_id: String,
    /// The workspace handle the grant was created for.
    pub workspace_handle: String,
    /// The workspace identity: creation time plus canonical primary root.
    pub workspace_identity: String,
    /// The workspace generation the grant was frozen against.
    pub workspace_generation: u64,
    /// The only scope this build defines: `workspace-write`.
    pub scope: String,
    /// Who created the grant; never a token.
    pub created_by: String,
    /// When the grant was created, in Unix seconds.
    pub created_at: i64,
    /// When the grant expires, in Unix seconds.
    pub expires_at: i64,
    /// The grant's lifecycle state.
    pub state: WriteAuthorizationState,
}

/// The top-level document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteAuthorizationFile {
    /// The document layout; must equal [`AUTHORIZATION_FILE_VERSION`].
    pub version: u32,
    /// Every grant ever recorded, oldest first.
    pub authorizations: Vec<WriteAuthorizationRecord>,
}

impl Default for WriteAuthorizationFile {
    fn default() -> Self {
        Self {
            version: AUTHORIZATION_FILE_VERSION,
            authorizations: Vec::new(),
        }
    }
}

/// A failure while reading or validating a [`WriteAuthorizationFile`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WriteAuthorizationFileError {
    /// The file exists but could not be read.
    #[error("cannot read write authorizations at {}: {detail}", path.display())]
    Io {
        /// The path that was read.
        path: PathBuf,
        /// The I/O kind and message.
        detail: String,
    },
    /// The file is not a valid document, including an unknown record state.
    #[error("cannot parse write authorizations at {}: {detail}", path.display())]
    Parse {
        /// The path that was read.
        path: PathBuf,
        /// The parser's message.
        detail: String,
    },
    /// The document parsed but breaks an invariant, such as a version mismatch.
    #[error("invalid write authorizations at {}: {detail}", path.display())]
    Invalid {
        /// The path that was read.
        path: PathBuf,
        /// Which invariant failed.
        detail: String,
    },
}

impl WriteAuthorizationFile {
    /// Read and validate a document.
    ///
    /// A missing file is an empty document, not an error: no grant has been
    /// created yet. Every other I/O failure, a parse failure (including an
    /// unknown record state), and a version mismatch return `Err`.
    ///
    /// # Errors
    ///
    /// Returns [`WriteAuthorizationFileError::Io`] when the file exists but
    /// cannot be read, [`WriteAuthorizationFileError::Parse`] when the bytes do
    /// not match this schema, and [`WriteAuthorizationFileError::Invalid`] when
    /// the version is not [`AUTHORIZATION_FILE_VERSION`].
    pub fn read(path: &Path) -> Result<Self, WriteAuthorizationFileError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => {
                return Err(WriteAuthorizationFileError::Io {
                    path: path.to_path_buf(),
                    detail: format!("{:?}: {error}", error.kind()),
                });
            }
        };
        let file: Self =
            serde_json::from_str(&text).map_err(|error| WriteAuthorizationFileError::Parse {
                path: path.to_path_buf(),
                detail: error.to_string(),
            })?;
        if file.version != AUTHORIZATION_FILE_VERSION {
            return Err(WriteAuthorizationFileError::Invalid {
                path: path.to_path_buf(),
                detail: format!(
                    "version must be {AUTHORIZATION_FILE_VERSION}, found {}",
                    file.version
                ),
            });
        }
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn write_temp(text: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after the epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-write-authorization-{}-{unique}.json",
            std::process::id()
        ));
        std::fs::write(&path, text).expect("write fixture");
        path
    }

    fn active_record() -> WriteAuthorizationRecord {
        WriteAuthorizationRecord {
            authorization_id: "01JCE7Y8Z6QK4M2N8V3T5B9X2A".into(),
            workspace_handle: "proj".into(),
            workspace_identity: "1793232000000:/work/proj".into(),
            workspace_generation: 3,
            scope: WORKSPACE_WRITE_SCOPE.into(),
            created_by: "local-operator".into(),
            created_at: 1793232000,
            expires_at: 1793836800,
            state: WriteAuthorizationState::Active,
        }
    }

    #[test]
    fn an_unknown_record_state_fails_the_file_parse() {
        let path = write_temp(
            r#"{"version":1,"authorizations":[{"authorization_id":"a","workspace_handle":"proj","workspace_identity":"1:/work/proj","workspace_generation":1,"scope":"workspace-write","created_by":"local-operator","created_at":1,"expires_at":2,"state":"maybe"}]}"#,
        );
        let result = WriteAuthorizationFile::read(&path);
        std::fs::remove_file(path).expect("cleanup");
        assert!(matches!(
            result,
            Err(WriteAuthorizationFileError::Parse { .. })
        ));
    }

    #[test]
    fn a_record_round_trips_without_content_fields() {
        let record = active_record();
        let text = serde_json::to_string(&record).expect("serialize");
        for forbidden in ["args", "content", "token", "url"] {
            assert!(!text.contains(forbidden), "{forbidden} leaked into {text}");
        }
        let back: WriteAuthorizationRecord = serde_json::from_str(&text).expect("round trip");
        assert_eq!(back, record);
    }

    #[test]
    fn the_outcome_spellings_are_stable() {
        assert_eq!(WriteAuthorizationOutcome::Authorized.as_str(), "authorized");
        assert_eq!(
            WriteAuthorizationOutcome::NotConfigured.as_str(),
            "not_configured"
        );
        assert_eq!(
            WriteAuthorizationOutcome::IdentityMismatch.as_str(),
            "identity_mismatch"
        );
    }

    #[test]
    fn a_missing_file_reads_as_an_empty_document() {
        let path = std::env::temp_dir().join(format!(
            "rsia-write-authorization-missing-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after the epoch")
                .as_nanos()
        ));
        let file = WriteAuthorizationFile::read(&path).expect("missing file is empty");
        assert_eq!(
            file,
            WriteAuthorizationFile {
                version: AUTHORIZATION_FILE_VERSION,
                authorizations: Vec::new(),
            }
        );
    }

    #[test]
    fn another_version_fails_the_file_parse() {
        let path = write_temp(r#"{"version":2,"authorizations":[]}"#);
        let result = WriteAuthorizationFile::read(&path);
        std::fs::remove_file(path).expect("cleanup");
        assert!(matches!(
            result,
            Err(WriteAuthorizationFileError::Invalid { .. })
        ));
    }

    #[test]
    fn a_valid_document_reads_back_in_order() {
        let file = WriteAuthorizationFile {
            version: AUTHORIZATION_FILE_VERSION,
            authorizations: vec![active_record()],
        };
        let path = write_temp(&serde_json::to_string(&file).expect("serialize"));
        let read = WriteAuthorizationFile::read(&path).expect("read");
        std::fs::remove_file(path).expect("cleanup");
        assert_eq!(read, file);
    }
}
