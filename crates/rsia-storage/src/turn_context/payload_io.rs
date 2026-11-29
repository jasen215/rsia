//! The filesystem half of the turn context store: payload files and blobs.
//!
//! A payload file is the serialized [`FrozenPayload`] and lives at
//! `sessions/<session>/turn_contexts/<id>.json`. Every instruction and skill
//! body it names lives at `blobs/<hash[0..2]>/<hash>`. Writes go to the blobs
//! first, then the payload, so a payload is never published before the bodies
//! it references.
//!
//! Reads are verification reads: the payload's schema and turn context id are
//! checked, and every blob is re-hashed by [`FrozenPrompt::from_payload`]. A
//! missing body is [`TurnContextStoreError::NotFound`]; bytes that hash to
//! something else are [`TurnContextStoreError::BlobMismatch`]. Nothing falls
//! back to the workspace.

use std::fs;
use std::io;
use std::path::PathBuf;

use rsia_core::context::blob_of;
use rsia_core::context::turn_context::{
    Blob, FrozenPayload, FrozenPayloadError, FrozenPrompt, PROMPT_CONTEXT_SCHEMA, TurnBuild,
    TurnContextStoreError,
};
use rsia_protocol::{BlobRef, SessionId, TurnContextId};

use crate::blob::blob_path;
use crate::paths::fs::create_dir_all_private;
use crate::paths::{DataPaths, LayoutError, PlatformFs};

/// The directory holding one session's payload files.
pub(crate) fn payload_dir(paths: &DataPaths, session: SessionId) -> PathBuf {
    paths
        .sessions
        .join(session.to_string())
        .join("turn_contexts")
}

/// The payload file of one turn context.
pub(crate) fn payload_path(paths: &DataPaths, session: SessionId, id: TurnContextId) -> PathBuf {
    payload_dir(paths, session).join(format!("{id}.json"))
}

/// Write every blob, then the payload file.
///
/// Parent directories are created privately first. A blob write is attempted
/// before the payload is published, so a payload never references a body that
/// was not durably written.
pub(crate) fn write_payload(
    paths: &DataPaths,
    build: &TurnBuild,
) -> Result<(), TurnContextStoreError> {
    let (payload, blobs) = FrozenPayload::from_prompt(build.context.id(), &build.frozen);

    for Blob { hash, bytes } in &blobs {
        let path = blob_path(paths, hash);
        let directory = path
            .parent()
            .ok_or_else(|| io_error(&path, "blob path has no parent directory"))?;
        create_dir_all_private(directory).map_err(layout_error)?;
        // Content-addressed blobs are immutable. Re-reading an existing blob
        // and comparing its digest keeps a corrupt file repairable while
        // avoiding two fsyncs per body on every turn start.
        if fs::read(&path).is_ok_and(|current| &blob_of(&current) == hash) {
            continue;
        }
        PlatformFs::write_atomic(&path, bytes).map_err(layout_error)?;
    }

    let path = payload_path(paths, build.context.session_id(), build.context.id());
    create_dir_all_private(&payload_dir(paths, build.context.session_id()))
        .map_err(layout_error)?;
    let bytes =
        serde_json::to_vec(&payload).map_err(|error| TurnContextStoreError::Serialization {
            detail: error.to_string(),
        })?;
    PlatformFs::write_atomic(&path, &bytes).map_err(layout_error)
}

/// Read and verify the payload file of `id`, then restore its frozen prompt.
///
/// # Errors
///
/// [`TurnContextStoreError::NotFound`] when the payload or any referenced blob
/// is missing, [`TurnContextStoreError::BlobMismatch`] when a body does not
/// hash to its reference, and [`TurnContextStoreError::Serialization`] when the
/// file does not decode or does not belong to `id`.
pub(crate) fn read_payload(
    paths: &DataPaths,
    session: SessionId,
    id: TurnContextId,
) -> Result<FrozenPrompt, TurnContextStoreError> {
    let path = payload_path(paths, session, id);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(TurnContextStoreError::NotFound {
                what: "turn_context_payload",
                id: id.to_string(),
            });
        }
        Err(error) => return Err(io_error(&path, &error.to_string())),
    };
    let payload: FrozenPayload =
        serde_json::from_slice(&bytes).map_err(|error| TurnContextStoreError::Serialization {
            detail: format!("turn context payload {}: {error}", path.display()),
        })?;
    if payload.schema != PROMPT_CONTEXT_SCHEMA {
        return Err(TurnContextStoreError::Serialization {
            detail: format!(
                "turn context payload {} has schema {}, expected {PROMPT_CONTEXT_SCHEMA}",
                path.display(),
                payload.schema
            ),
        });
    }
    if payload.turn_context_id != id {
        return Err(TurnContextStoreError::Serialization {
            detail: format!(
                "turn context payload {} belongs to {}, expected {id}",
                path.display(),
                payload.turn_context_id
            ),
        });
    }

    // A blob read failure other than "missing" is an I/O failure, but the
    // payload reader can only report a `FrozenPayloadError`. Keep the first I/O
    // failure aside and report it in place of the reader's placeholder error.
    let mut read_failure = None;
    let mut read_blob = |blob: &BlobRef| -> Result<Vec<u8>, FrozenPayloadError> {
        let path = blob_path(paths, blob);
        match fs::read(&path) {
            Ok(bytes) => Ok(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Err(FrozenPayloadError::MissingBlob(blob.clone()))
            }
            Err(error) => {
                if read_failure.is_none() {
                    read_failure = Some(io_error(&path, &error.to_string()));
                }
                Err(FrozenPayloadError::InvalidPayload("blob could not be read"))
            }
        }
    };
    let restored = FrozenPrompt::from_payload(&payload, &mut read_blob);
    if let Some(error) = read_failure {
        return Err(error);
    }
    restored.map_err(payload_error)
}

/// Translate a payload verification failure into the store error.
fn payload_error(error: FrozenPayloadError) -> TurnContextStoreError {
    match error {
        FrozenPayloadError::MissingBlob(blob) => TurnContextStoreError::NotFound {
            what: "turn_context_blob",
            id: blob.as_str().to_string(),
        },
        FrozenPayloadError::BlobMismatch(blob) => TurnContextStoreError::BlobMismatch { blob },
        FrozenPayloadError::InvalidPayload(reason) => TurnContextStoreError::Serialization {
            detail: format!("invalid frozen payload: {reason}"),
        },
    }
}

/// Translate a layout error that the store reports as I/O.
///
/// `LayoutError` names the failing path in most variants but not all, so the
/// path is extracted where it exists and left empty otherwise. The message is
/// always preserved.
fn layout_error(error: LayoutError) -> TurnContextStoreError {
    let path = match &error {
        LayoutError::RelativePath { path }
        | LayoutError::ParentEscape { path }
        | LayoutError::PermissionDenied { path }
        | LayoutError::Io { path, .. }
        | LayoutError::PathIsNotDirectory { path }
        | LayoutError::UnsupportedFilesystem { path, .. }
        | LayoutError::SocketPathOccupied { path } => path.clone(),
        _ => PathBuf::new(),
    };
    TurnContextStoreError::Io {
        path,
        detail: error.to_string(),
    }
}

/// Build an I/O error that names the file it happened on.
fn io_error(path: &std::path::Path, detail: &str) -> TurnContextStoreError {
    TurnContextStoreError::Io {
        path: path.to_path_buf(),
        detail: detail.to_owned(),
    }
}
