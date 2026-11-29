//! The prose files at the data root (spec 28 §3.6, 28.2 §1.1).
//!
//! `AGENTS.md` and `USER.md` are prose: their front matter is never parsed or
//! validated. A workspace `SOUL.md` is discovered as an instruction file, not
//! read from the data root.

use std::fs;
use std::path::Path;

use super::ConfigError;
use super::document::split_front_matter;
use super::paths::realpath_within;

/// Read `<root>/USER.md` as prose.
pub fn read_user(root: &Path) -> Result<Option<String>, ConfigError> {
    read_root_prose(root, "USER.md")
}

/// Read a prose file, returning its body and never parsing a front-matter
/// block. A missing file is `None`.
pub fn read_prose(path: &Path) -> Result<Option<String>, ConfigError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ConfigError::invalid(
                "prose",
                format!("{}: {error}", path.display()),
            ));
        }
    };
    Ok(Some(match split_front_matter(&text) {
        Some((_, body)) => body.to_string(),
        None => text,
    }))
}

fn read_root_prose(root: &Path, name: &str) -> Result<Option<String>, ConfigError> {
    let path = root.join(name);
    let Some(resolved) = realpath_within(root, &path)? else {
        return Ok(None);
    };
    read_prose(&resolved)
}
