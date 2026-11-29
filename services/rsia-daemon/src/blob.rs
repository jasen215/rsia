//! `blob.put` and `blob.get`: the protocol's only way to move attachment bytes.
//!
//! Chunks are staged under `tmp/` and completed into the content-addressed
//! store. Staging survives a client reconnect inside one daemon process; a
//! daemon restart drops the in-memory `total` and `mime`, so a resumed offset
//! is refused rather than guessed.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use rsia_protocol::attachment::{
    BLOB_CHUNK_BYTES, MAX_ATTACHMENT_BYTES, MAX_BLOB_CHUNK_BYTES, is_allowed_mime,
};
use rsia_protocol::{
    BlobGetParams, BlobGetView, BlobPutParams, BlobPutView, BlobRef, ErrorCode, ErrorObject,
};
use serde_json::{Value, json};

use crate::attachment::{AttachmentInput, AttachmentService};
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use crate::sync::lock;

const BASE64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

#[derive(Debug, Clone)]
struct Staged {
    total: u64,
    mime: String,
}

/// The in-process ledger of incomplete `blob.put` uploads.
pub struct BlobUploads {
    dir: PathBuf,
    staged: Mutex<HashMap<BlobRef, Staged>>,
}

impl BlobUploads {
    /// A staging area under the daemon's `tmp/` directory.
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&dir);
        Self {
            dir,
            staged: Mutex::new(HashMap::new()),
        }
    }

    fn part_path(&self, hash: &BlobRef) -> PathBuf {
        self.dir.join(format!("blob-{}.part", hash.as_str()))
    }

    /// Accept one chunk, completing the blob when the last byte arrives.
    ///
    /// # Errors
    ///
    /// Returns `Validation_` for a bad limit, MIME, chunk size, or offset;
    /// `BlobCorrupt` when an existing blob disagrees with the declared total.
    pub fn put_chunk(
        &self,
        params: BlobPutParams,
        attachments: &dyn AttachmentService,
    ) -> Result<BlobPutView, ErrorObject> {
        if params.total > MAX_ATTACHMENT_BYTES {
            return Err(validation(json!({
                "limit": MAX_ATTACHMENT_BYTES,
                "found": params.total,
            })));
        }
        if !is_allowed_mime(&params.mime) {
            return Err(validation(json!({ "mime": params.mime })));
        }
        let chunk = BASE64
            .decode(&params.chunk_b64)
            .map_err(|_| validation(json!({ "field": "chunk_b64" })))?;
        if chunk.len() > BLOB_CHUNK_BYTES {
            return Err(validation(json!({ "limit": BLOB_CHUNK_BYTES })));
        }
        let end = params.offset.saturating_add(chunk.len() as u64);
        if end > params.total {
            return Err(validation(json!({
                "offset": params.offset,
                "total": params.total,
            })));
        }
        if let Ok(size) = attachments.size(&params.hash) {
            if size != params.total {
                return Err(ErrorObject::from_code(
                    ErrorCode::BlobCorrupt,
                    ErrorCode::BlobCorrupt.default_message(),
                ));
            }
            return Ok(BlobPutView {
                hash: params.hash,
                bytes_received: params.total,
                complete: true,
            });
        }

        let mut staged = lock(&self.staged);
        if params.offset == 0 {
            staged.insert(
                params.hash.clone(),
                Staged {
                    total: params.total,
                    mime: params.mime.clone(),
                },
            );
        } else {
            let Some(entry) = staged.get(&params.hash) else {
                return Err(validation(json!({ "expected": 0 })));
            };
            if entry.total != params.total || entry.mime != params.mime {
                return Err(validation(json!({ "field": "total_or_mime" })));
            }
        }

        let path = self.part_path(&params.hash);
        let received = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let mut retried = false;
        let received = if params.offset == 0 {
            let _ = fs::remove_file(&path);
            0
        } else {
            received
        };
        if params.offset == received {
            if !chunk.is_empty() {
                let mut file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .map_err(io_error)?;
                file.write_all(&chunk).map_err(io_error)?;
                file.sync_all().map_err(io_error)?;
            }
        } else if params.offset < received {
            let current = fs::read(&path).map_err(io_error)?;
            let prefix_end = end as usize;
            if prefix_end > current.len()
                || current[params.offset as usize..prefix_end] != chunk[..]
            {
                return Err(validation(json!({ "offset": params.offset })));
            }
            retried = true;
        } else {
            return Err(validation(json!({ "expected": received })));
        }

        let received = if retried {
            received
        } else if params.offset == 0 {
            chunk.len() as u64
        } else {
            received
                .saturating_add(chunk.len() as u64)
                .min(params.total)
        };
        if received == params.total {
            let bytes = if params.total == 0 {
                Vec::new()
            } else {
                fs::read(&path).map_err(io_error)?
            };
            let stored = attachments
                .put(AttachmentInput {
                    name: params.hash.as_str().to_owned(),
                    mime: params.mime.clone(),
                    bytes,
                })
                .map_err(|error| error.to_error_object())?;
            let _ = fs::remove_file(&path);
            staged.remove(&params.hash);
            return Ok(BlobPutView {
                hash: stored,
                bytes_received: params.total,
                complete: true,
            });
        }
        Ok(BlobPutView {
            hash: params.hash,
            bytes_received: received,
            complete: false,
        })
    }
}

/// `blob.put`.
pub struct BlobPutHandler {
    uploads: Arc<BlobUploads>,
    attachments: Arc<dyn AttachmentService>,
}

impl BlobPutHandler {
    /// A handler over the shared staging area and attachment service.
    #[must_use]
    pub fn new(uploads: Arc<BlobUploads>, attachments: Arc<dyn AttachmentService>) -> Self {
        Self {
            uploads,
            attachments,
        }
    }
}

impl Handler for BlobPutHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: BlobPutParams =
                serde_json::from_value(params).map_err(|_| crate::turn::invalid_params())?;
            let view = self.uploads.put_chunk(params, self.attachments.as_ref())?;
            serde_json::to_value(view).map_err(|_| {
                ErrorObject::from_code(
                    ErrorCode::InternalError,
                    ErrorCode::InternalError.default_message(),
                )
            })
        })
    }
}

/// `blob.get`.
pub struct BlobGetHandler {
    attachments: Arc<dyn AttachmentService>,
}

impl BlobGetHandler {
    /// A handler over the attachment service.
    #[must_use]
    pub fn new(attachments: Arc<dyn AttachmentService>) -> Self {
        Self { attachments }
    }
}

impl Handler for BlobGetHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: BlobGetParams =
                serde_json::from_value(params).map_err(|_| crate::turn::invalid_params())?;
            if params.limit == 0 || params.limit > MAX_BLOB_CHUNK_BYTES as u64 {
                return Err(validation(json!({ "limit": MAX_BLOB_CHUNK_BYTES })));
            }
            let bytes = self
                .attachments
                .resolve(&params.hash)
                .map_err(|error| error.to_error_object())?;
            if params.offset > bytes.len() as u64 {
                return Err(validation(json!({
                    "offset": params.offset,
                    "len": bytes.len(),
                })));
            }
            let start = params.offset as usize;
            let end = start.saturating_add(params.limit as usize).min(bytes.len());
            let view = BlobGetView {
                chunk_b64: BASE64.encode(&bytes[start..end]),
                bytes_remaining: (bytes.len() - end) as u64,
            };
            serde_json::to_value(view).map_err(|_| {
                ErrorObject::from_code(
                    ErrorCode::InternalError,
                    ErrorCode::InternalError.default_message(),
                )
            })
        })
    }
}

fn validation(details: Value) -> ErrorObject {
    ErrorObject::from_code(
        ErrorCode::Validation_,
        ErrorCode::Validation_.default_message(),
    )
    .with_details(details)
}

fn io_error(error: std::io::Error) -> ErrorObject {
    let _ = error;
    ErrorObject::from_code(
        ErrorCode::InternalError,
        ErrorCode::InternalError.default_message(),
    )
}
