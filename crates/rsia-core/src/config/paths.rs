//! Config paths: resolved once through `realpath` and kept inside the root
//! (spec 28 rule 19).

use std::fs;
use std::path::{Path, PathBuf};

use super::ConfigError;

/// Resolve `path` and require the result to stay under `root`.
///
/// A missing path is `Ok(None)`: a layer file that is not there is simply not
/// read. The root itself is canonicalized first, so a platform where the temp
/// root is a symlink (`/var` -> `/private/var` on macOS) compares correctly.
pub fn realpath_within(root: &Path, path: &Path) -> Result<Option<PathBuf>, ConfigError> {
    let root = fs::canonicalize(root)
        .map_err(|error| ConfigError::invalid("root", format!("{}: {error}", root.display())))?;
    let resolved = match fs::canonicalize(path) {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ConfigError::invalid(
                "path",
                format!("{}: {error}", path.display()),
            ));
        }
    };
    if !resolved.starts_with(&root) {
        return Err(ConfigError::path_escaped(path, "outside_root"));
    }
    Ok(Some(resolved))
}
