//! Attachment validation and blob access for `blob.put` and `turn.start`.
//!
//! The protocol carries bytes only through `blob.put`, so this service is not
//! a wire method. It enforces the single-file limit, the MIME whitelist, and
//! UTF-8 text at the one place every upload passes through.

use std::sync::Arc;

use rsia_protocol::attachment::{MAX_ATTACHMENT_BYTES, is_allowed_mime, is_text_mime};
use rsia_protocol::{BlobRef, DomainError, ErrorCode, ErrorObject};
use rsia_storage::BlobStore;
use rsia_storage::paths::DataPaths;

/// One attachment offered to the service.
#[derive(Debug, Clone)]
pub struct AttachmentInput {
    /// The human-readable name. Not persisted; the protocol path has no name.
    pub name: String,
    /// The declared MIME type.
    pub mime: String,
    /// The bytes to store.
    pub bytes: Vec<u8>,
}

/// Why an attachment could not be stored or read.
#[derive(Debug, thiserror::Error)]
pub enum AttachmentError {
    /// The file exceeds the single-file limit.
    #[error("attachment {name} is {found} bytes, limit {limit}")]
    TooLarge {
        /// The file name.
        name: String,
        /// The observed size.
        found: u64,
        /// The limit.
        limit: u64,
    },
    /// The MIME type is outside the whitelist.
    #[error("attachment MIME {mime} is not allowed")]
    UnsupportedMime {
        /// The rejected type.
        mime: String,
    },
    /// A `text/*` body is not valid UTF-8.
    #[error("attachment {name} is not valid UTF-8 text")]
    NotUtf8 {
        /// The file name.
        name: String,
    },
    /// The caller supplied no name.
    #[error("attachment name is empty")]
    InvalidName,
    /// The referenced blob does not exist.
    #[error("blob {} is missing", blob.as_str())]
    NotFound {
        /// The missing reference.
        blob: BlobRef,
    },
    /// The referenced blob does not hash to its reference.
    #[error("blob {} failed its digest check", blob.as_str())]
    Corrupt {
        /// The corrupt reference.
        blob: BlobRef,
    },
    /// The blob store failed.
    #[error(transparent)]
    Storage(#[from] rsia_core::StorageError),
}

impl AttachmentError {
    /// Project the failure onto the frozen wire error catalog.
    #[must_use]
    pub fn to_error_object(&self) -> ErrorObject {
        match self {
            Self::TooLarge { found, .. } => ErrorObject::from(
                DomainError::new(ErrorCode::Validation_, self.to_string()).with_details(
                    serde_json::json!({ "limit": MAX_ATTACHMENT_BYTES, "found": found }),
                ),
            ),
            Self::UnsupportedMime { mime } => ErrorObject::from(
                DomainError::new(ErrorCode::Validation_, self.to_string())
                    .with_details(serde_json::json!({ "mime": mime })),
            ),
            Self::NotUtf8 { .. } | Self::InvalidName => {
                ErrorObject::from(DomainError::new(ErrorCode::Validation_, self.to_string()))
            }
            Self::NotFound { blob } => ErrorObject::from(
                DomainError::new(ErrorCode::NotFound_, self.to_string())
                    .with_details(serde_json::json!({ "blob": blob.as_str() })),
            ),
            Self::Corrupt { blob } => ErrorObject::from(
                DomainError::new(ErrorCode::BlobCorrupt, self.to_string())
                    .with_details(serde_json::json!({ "blob": blob.as_str() })),
            ),
            Self::Storage(_) => ErrorObject::from_code(
                ErrorCode::InternalError,
                ErrorCode::InternalError.default_message(),
            ),
        }
    }
}

/// Store and read attachments under the daemon's data root.
pub trait AttachmentService: Send + Sync {
    /// Validate and store one attachment.
    ///
    /// # Errors
    ///
    /// Returns [`AttachmentError`] when a limit fails or the store fails.
    fn put(&self, input: AttachmentInput) -> Result<BlobRef, AttachmentError>;

    /// Read one attachment and verify its digest.
    ///
    /// # Errors
    ///
    /// Returns [`AttachmentError::NotFound`] or [`AttachmentError::Corrupt`].
    fn resolve(&self, blob: &BlobRef) -> Result<Vec<u8>, AttachmentError>;

    /// The byte length of one attachment.
    ///
    /// # Errors
    ///
    /// Returns [`AttachmentError::NotFound`] when the blob does not exist.
    fn size(&self, blob: &BlobRef) -> Result<u64, AttachmentError>;
}

/// An [`AttachmentService`] over the shared content-addressed blob store.
#[derive(Debug, Clone)]
pub struct BlobAttachmentService {
    store: BlobStore,
}

impl BlobAttachmentService {
    /// A service over resolved data paths.
    #[must_use]
    pub fn new(paths: DataPaths) -> Self {
        Self {
            store: BlobStore::new(paths),
        }
    }
}

impl AttachmentService for BlobAttachmentService {
    fn put(&self, input: AttachmentInput) -> Result<BlobRef, AttachmentError> {
        if input.name.is_empty() {
            return Err(AttachmentError::InvalidName);
        }
        let found = input.bytes.len() as u64;
        if found > MAX_ATTACHMENT_BYTES {
            return Err(AttachmentError::TooLarge {
                name: input.name,
                found,
                limit: MAX_ATTACHMENT_BYTES,
            });
        }
        if !is_allowed_mime(&input.mime) {
            return Err(AttachmentError::UnsupportedMime { mime: input.mime });
        }
        if is_text_mime(&input.mime) && std::str::from_utf8(&input.bytes).is_err() {
            return Err(AttachmentError::NotUtf8 { name: input.name });
        }
        Ok(self.store.put(&input.bytes)?)
    }

    fn resolve(&self, blob: &BlobRef) -> Result<Vec<u8>, AttachmentError> {
        self.store.get(blob).map_err(map_store_error)
    }

    fn size(&self, blob: &BlobRef) -> Result<u64, AttachmentError> {
        self.store.size(blob).map_err(map_store_error)
    }
}

fn map_store_error(error: rsia_core::StorageError) -> AttachmentError {
    match error {
        rsia_core::StorageError::BlobNotFound { blob } => AttachmentError::NotFound { blob },
        rsia_core::StorageError::BlobCorrupt { blob } => AttachmentError::Corrupt { blob },
        other => AttachmentError::Storage(other),
    }
}

/// The runtime's blob port over the daemon attachment service.
pub struct AttachmentBlobReader {
    service: Arc<dyn AttachmentService>,
}

impl AttachmentBlobReader {
    /// A reader over the service `turn.start` validates through.
    #[must_use]
    pub fn new(service: Arc<dyn AttachmentService>) -> Self {
        Self { service }
    }
}

impl rsia_runtime::BlobReader for AttachmentBlobReader {
    fn read(&self, blob: &BlobRef) -> Option<Vec<u8>> {
        self.service.resolve(blob).ok()
    }
}
