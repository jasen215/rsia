//! Layout metadata: version stamp, migration backup, and the startup gate.
//!
//! Every root carries a `layout-version.json` file recording the layout version
//! that wrote it. [`check_or_migrate`] runs at startup, before anything else
//! touches the tree, and either initializes the file, accepts it, backs it up and
//! rewrites it for an older version, or refuses to start for a newer one.
//!
//! A newer version is a refusal rather than a migration: this binary cannot know
//! what the newer layout means, and guessing at it would write into a tree it
//! does not understand. A corrupt file is likewise reported and left byte-for-byte
//! unchanged, so an operator can inspect it.

use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::fs::PlatformFs;
use super::{LAYOUT_VERSION, LayoutError, io_error, now_millis};

/// The name of the layout metadata file, directly under the root.
pub const LAYOUT_META_FILE: &str = "layout-version.json";

/// What the layout metadata file holds.
///
/// `migrated_from` is recorded only after a migration, so a fresh or simply
/// current root serializes to `{"layout_version":2}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutMeta {
    pub layout_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migrated_from: Option<u32>,
}

/// What [`check_or_migrate`] did to the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutStatus {
    /// No metadata existed; the current version was written.
    Initialized,
    /// The metadata already named the current version; nothing was written.
    Current,
    /// An older version was backed up and the metadata rewritten.
    Migrated { from: u32 },
}

/// Read the layout metadata, or `None` when the file does not exist.
///
/// A missing file is not an error: a fresh root has no metadata yet. Any other
/// read failure is an [`LayoutError::Io`] or
/// [`LayoutError::PermissionDenied`].
pub fn read_layout_meta(root: &Path) -> Result<Option<LayoutMeta>, LayoutError> {
    let path = root.join(LAYOUT_META_FILE);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error(&path, error)),
    };
    match serde_json::from_slice(&bytes) {
        Ok(meta) => Ok(Some(meta)),
        Err(error) => Err(LayoutError::LayoutMetaCorrupt {
            detail: error.to_string(),
        }),
    }
}

/// Write `meta` to the layout metadata file, atomically.
///
/// The file ends with a newline so a text editor and `diff` treat it well.
pub fn write_layout_meta(root: &Path, meta: &LayoutMeta) -> Result<(), LayoutError> {
    let path = root.join(LAYOUT_META_FILE);
    let mut bytes = serde_json::to_vec(meta).map_err(|error| LayoutError::Io {
        path: path.clone(),
        detail: error.to_string(),
    })?;
    bytes.push(b'\n');
    PlatformFs::write_atomic(&path, &bytes)
}

/// Gate startup on the layout version, stamping `now_ms` into a backup path.
///
/// The timestamp is a parameter so tests are deterministic; production calls
/// [`check_or_migrate`].
pub fn check_or_migrate_at(root: &Path, now_ms: i64) -> Result<LayoutStatus, LayoutError> {
    let Some(meta) = read_layout_meta(root)? else {
        write_current(root, None)?;
        return Ok(LayoutStatus::Initialized);
    };
    if meta.layout_version == LAYOUT_VERSION {
        return Ok(LayoutStatus::Current);
    }
    if meta.layout_version > LAYOUT_VERSION {
        return Err(LayoutError::LayoutTooNew {
            found: meta.layout_version,
            supported: LAYOUT_VERSION,
        });
    }
    backup_meta(root, now_ms)?;
    write_current(root, Some(meta.layout_version))?;
    Ok(LayoutStatus::Migrated {
        from: meta.layout_version,
    })
}

/// Gate startup on the layout version, using the current time for a backup.
pub fn check_or_migrate(root: &Path) -> Result<LayoutStatus, LayoutError> {
    check_or_migrate_at(root, now_millis())
}

/// Write the current version, recording where a migration came from.
fn write_current(root: &Path, migrated_from: Option<u32>) -> Result<(), LayoutError> {
    write_layout_meta(
        root,
        &LayoutMeta {
            layout_version: LAYOUT_VERSION,
            migrated_from,
        },
    )
}

/// Copy the metadata file verbatim into `backups/layout/<now_ms>/`.
///
/// The original bytes are copied rather than the parsed value re-serialized: a
/// backup exists to show what was there, including any formatting or fields this
/// binary does not model.
fn backup_meta(root: &Path, now_ms: i64) -> Result<(), LayoutError> {
    let original_path = root.join(LAYOUT_META_FILE);
    let original = fs::read(&original_path).map_err(|error| io_error(&original_path, error))?;
    let layout_dir = root.join("backups").join("layout");
    let backup_dir = layout_dir.join(now_ms.to_string());
    PlatformFs::create_dir_private(&layout_dir)?;
    PlatformFs::create_dir_private(&backup_dir)?;
    PlatformFs::write_atomic(&backup_dir.join(LAYOUT_META_FILE), &original)
}
