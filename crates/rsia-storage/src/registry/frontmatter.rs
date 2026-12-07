//! The atomic writes the registry uses for its files.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use serde::Serialize;

use super::RegistryError;

/// Write `value` as JSON atomically: temp file in the same directory, `fsync`,
/// rename, then `fsync` the directory, with `0600` permissions.
pub(crate) fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), RegistryError> {
    let bytes = serde_json::to_vec(value).map_err(|error| RegistryError::Validation {
        field: "json",
        detail: error.to_string(),
    })?;
    write_bytes_atomic(path, &bytes)
}

/// The shared durability sequence: create the parent, write a temporary file in
/// it, `fsync` the file, rename it into place, then `fsync` the directory.
pub(crate) fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), RegistryError> {
    let parent = path.parent().ok_or_else(|| RegistryError::Validation {
        field: "path",
        detail: format!("{} has no parent", path.display()),
    })?;
    fs::create_dir_all(parent).map_err(|error| io_error(path, error))?;
    let mut temp =
        tempfile::NamedTempFile::new_in(parent).map_err(|error| io_error(parent, error))?;
    temp.write_all(bytes)
        .map_err(|error| io_error(path, error))?;
    temp.flush().map_err(|error| io_error(path, error))?;
    temp.as_file()
        .sync_all()
        .map_err(|error| io_error(path, error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| io_error(path, error))?;
    }
    temp.persist(path)
        .map_err(|error| io_error(path, error.error))?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|error| io_error(parent, error))?;
    Ok(())
}

fn io_error(path: &Path, error: std::io::Error) -> RegistryError {
    RegistryError::Storage(rsia_core::StorageError::Io {
        path: path.to_path_buf(),
        detail: error.to_string(),
    })
}
