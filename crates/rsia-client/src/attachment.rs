//! Client-side attachment preparation (spec 70 §2 and §4 rule 1).
//!
//! The daemon rechecks every limit. This module exists so a client fails
//! before reading 20 MiB over a socket, and so both clients build the same
//! `ContentBlock` from one path.

use std::io::Read;
use std::path::{Path, PathBuf};

use rsia_protocol::attachment::{
    MAX_ATTACHMENT_BYTES, is_allowed_mime, is_image_mime, is_text_mime,
};
use rsia_protocol::{BlobRef, ContentBlock};
use sha2::{Digest, Sha256};

/// One locally validated attachment, ready to upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedAttachment {
    /// The human-readable file name carried in `ContentBlock::File`.
    pub name: String,
    /// The declared MIME type.
    pub mime: String,
    /// The bytes to upload.
    pub bytes: Vec<u8>,
    /// The SHA-256 of `bytes`.
    pub blob: BlobRef,
    /// The canonical local path this file was opened from; `None` when the
    /// bytes did not come from a path.
    pub source: Option<PathBuf>,
}

/// Why a local file cannot become an attachment.
#[derive(Debug, thiserror::Error)]
pub enum AttachmentError {
    /// The path could not be read, or is not a regular file.
    #[error("cannot read attachment {path}: {detail}")]
    Read {
        /// The path that failed.
        path: String,
        /// The operating-system message.
        detail: String,
    },
    /// The file name is empty or not UTF-8.
    #[error("attachment has no usable file name")]
    InvalidName,
    /// The extension is not one of the accepted types.
    #[error("attachment {name} has an unsupported type")]
    UnsupportedType {
        /// The file name.
        name: String,
    },
    /// The file is larger than one attachment may be.
    #[error("attachment {name} is {found} bytes, limit {limit}")]
    TooLarge {
        /// The file name.
        name: String,
        /// The observed size.
        found: u64,
        /// The limit.
        limit: u64,
    },
    /// A `text/*` file is not valid UTF-8.
    #[error("attachment {name} is not valid UTF-8 text")]
    NotUtf8 {
        /// The file name.
        name: String,
    },
}

/// The MIME type a file extension maps to, or `None` for an unsupported one.
#[must_use]
pub fn mime_for_path(path: &Path) -> Option<&'static str> {
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();
    let mime = match extension.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "md" | "markdown" => "text/markdown",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "txt" | "log" | "csv" | "tsv" | "ini" | "conf" | "cfg" | "sh" | "bash" | "zsh" | "rs"
        | "py" | "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "go" | "java" | "c" | "h" | "cc"
        | "cpp" | "hpp" | "rb" | "php" | "swift" | "kt" | "scala" | "sql" | "toml" | "yaml"
        | "yml" | "json" | "jsonl" | "xml" => "text/plain",
        _ => return None,
    };
    Some(mime)
}

/// Validate one local file and prepare it for upload.
///
/// The returned attachment records the canonical `source` path it was opened
/// from, so a client can grant the same directory for one turn.
///
/// # Errors
///
/// Returns [`AttachmentError::Read`] for a missing or unreadable path,
/// [`AttachmentError::UnsupportedType`] for an unknown extension,
/// [`AttachmentError::TooLarge`] above [`MAX_ATTACHMENT_BYTES`], and
/// [`AttachmentError::NotUtf8`] for a `text/*` file that is not UTF-8.
pub fn prepare_path(path: &Path) -> Result<PreparedAttachment, AttachmentError> {
    let source = std::fs::canonicalize(path).map_err(|error| AttachmentError::Read {
        path: path.display().to_string(),
        detail: error.to_string(),
    })?;
    let mut file = std::fs::File::open(&source).map_err(|error| AttachmentError::Read {
        path: path.display().to_string(),
        detail: error.to_string(),
    })?;
    let metadata = file.metadata().map_err(|error| AttachmentError::Read {
        path: path.display().to_string(),
        detail: error.to_string(),
    })?;
    if !metadata.is_file() {
        return Err(AttachmentError::Read {
            path: path.display().to_string(),
            detail: "not a regular file".into(),
        });
    }
    if metadata.len() > MAX_ATTACHMENT_BYTES {
        return Err(AttachmentError::TooLarge {
            name: path.display().to_string(),
            found: metadata.len(),
            limit: MAX_ATTACHMENT_BYTES,
        });
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or(AttachmentError::InvalidName)?
        .to_owned();
    let mime = mime_for_path(path)
        .ok_or_else(|| AttachmentError::UnsupportedType { name: name.clone() })?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)
        .map_err(|error| AttachmentError::Read {
            path: path.display().to_string(),
            detail: error.to_string(),
        })?;
    prepare_with_source(name, mime, bytes, Some(source))
}

/// Validate bytes that did not come from a path, such as a TUI clipboard read.
///
/// # Errors
///
/// Returns the same errors as [`prepare_path`] except [`AttachmentError::Read`].
pub fn prepare_bytes(
    name: impl Into<String>,
    mime: impl Into<String>,
    bytes: Vec<u8>,
) -> Result<PreparedAttachment, AttachmentError> {
    prepare_with_source(name, mime, bytes, None)
}

/// The one constructor for a prepared attachment, with or without a path.
fn prepare_with_source(
    name: impl Into<String>,
    mime: impl Into<String>,
    bytes: Vec<u8>,
    source: Option<PathBuf>,
) -> Result<PreparedAttachment, AttachmentError> {
    let name = name.into();
    let mime = mime.into();
    if name.is_empty() {
        return Err(AttachmentError::InvalidName);
    }
    if bytes.len() as u64 > MAX_ATTACHMENT_BYTES {
        return Err(AttachmentError::TooLarge {
            name,
            found: bytes.len() as u64,
            limit: MAX_ATTACHMENT_BYTES,
        });
    }
    if !is_allowed_mime(&mime) {
        return Err(AttachmentError::UnsupportedType { name });
    }
    if is_text_mime(&mime) && std::str::from_utf8(&bytes).is_err() {
        return Err(AttachmentError::NotUtf8 { name });
    }
    let digest = Sha256::digest(&bytes);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let blob = BlobRef::parse(&hex).expect("a SHA-256 digest is a valid blob reference");
    Ok(PreparedAttachment {
        name,
        mime,
        bytes,
        blob,
        source,
    })
}

impl PreparedAttachment {
    /// The content block this attachment contributes to the user message.
    #[must_use]
    pub fn content_block(&self) -> ContentBlock {
        if is_image_mime(&self.mime) {
            ContentBlock::Image {
                mime: self.mime.clone(),
                blob: self.blob.clone(),
            }
        } else {
            ContentBlock::File {
                name: self.name.clone(),
                mime: self.mime.clone(),
                blob: self.blob.clone(),
            }
        }
    }
}

/// The base64 engine every blob chunk uses.
pub(crate) const BASE64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;
