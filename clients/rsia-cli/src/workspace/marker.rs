//! The optional `.rsia/WORKSPACE.md` marker (spec 40 §3 step 5).
//!
//! The marker is a hint only. A corrupt file is an error, never a guess.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use rsia_protocol::WorkspaceId;
use serde::Deserialize;

use super::catalog::front_matter;

const MARKER_SCHEMA: &str = "rsia.workspace-marker/v1";

/// The marker's meaningful fields, plus where it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    pub workspace_id: WorkspaceId,
    pub path: PathBuf,
}

/// Why a marker could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkerError {
    Corrupt { path: PathBuf, detail: String },
    UnsupportedSchema { path: PathBuf, found: String },
}

impl fmt::Display for MarkerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupt { path, detail } => {
                write!(
                    formatter,
                    "workspace marker {} is corrupt: {detail}",
                    path.display()
                )
            }
            Self::UnsupportedSchema { path, found } => write!(
                formatter,
                "workspace marker {} has unsupported schema {found}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for MarkerError {}

/// Walk from `cwd` to the filesystem root.
///
/// `None` means no marker was found. `Some(Err(_))` means the nearest marker is
/// unusable and the caller must stop rather than fall through.
#[must_use]
pub fn find_marker(cwd: &Path) -> Option<Result<Marker, MarkerError>> {
    for directory in cwd.ancestors() {
        let path = directory.join(".rsia").join("WORKSPACE.md");
        if path.is_file() {
            return Some(read_marker(&path));
        }
    }
    None
}

#[derive(Deserialize)]
struct MarkerDocument {
    schema: String,
    #[serde(default)]
    workspace_id: Option<WorkspaceId>,
}

fn read_marker(path: &Path) -> Result<Marker, MarkerError> {
    let corrupt = |detail: String| MarkerError::Corrupt {
        path: path.to_path_buf(),
        detail,
    };
    let text = fs::read_to_string(path).map_err(|error| corrupt(error.to_string()))?;
    let front = front_matter(&text).ok_or_else(|| corrupt("missing YAML front matter".into()))?;
    let document: MarkerDocument =
        serde_yaml_ng::from_str(front).map_err(|error| corrupt(error.to_string()))?;
    if document.schema != MARKER_SCHEMA {
        return Err(MarkerError::UnsupportedSchema {
            path: path.to_path_buf(),
            found: document.schema,
        });
    }
    let workspace_id = document
        .workspace_id
        .ok_or_else(|| corrupt("missing workspace_id".into()))?;
    Ok(Marker {
        workspace_id,
        path: path.to_path_buf(),
    })
}
