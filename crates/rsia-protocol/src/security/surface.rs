//! Execution surface contract seam referenced by 315.1 (owned by 318).

use serde::{Deserialize, Serialize};

/// Execution surface identifier. 318 owns the registry, its v1 `fs`/`shell`
/// constants and unknown-value rejection; 315.1 only references the type.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExecutionSurfaceId(pub String);

impl ExecutionSurfaceId {
    pub const FS: &'static str = "fs";
    pub const SHELL: &'static str = "shell";
}

/// Opaque seam for 318's surface report: 315.1 only transports the list and
/// freezes an empty list in its golden. 318 replaces this alias with its owned
/// report type when the full report contract lands.
pub type ExecutionSurfaceReport = serde_json::Value;
