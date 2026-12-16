//! Workspace display rendering for `rsia workspace ...` (spec 280).

use std::path::{Path, PathBuf};

use rsia_protocol::{WorkspaceId, WorkspaceSummary};

use super::envelope::CliError;

/// The list status word (spec 40 §5, spec 280).
#[must_use]
pub fn status_of(summary: &WorkspaceSummary) -> &'static str {
    if summary.path.is_empty() || !Path::new(&summary.path).is_dir() {
        "missing"
    } else {
        "ok"
    }
}

/// One rendered list row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRow {
    pub id: WorkspaceId,
    pub name: String,
    pub primary: PathBuf,
    pub status: &'static str,
}

/// One row per Workspace; `*` marks the resolved one.
#[must_use]
pub fn render_list(rows: &[WorkspaceRow], current: Option<WorkspaceId>) -> String {
    rows.iter()
        .map(|row| {
            let marker = if current.as_ref() == Some(&row.id) {
                '*'
            } else {
                ' '
            };
            format!(
                "{marker} {} {} {} {}",
                row.id,
                row.status,
                row.name,
                row.primary.display(),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The row a `WorkspaceSummary` renders to.
///
/// # Errors
///
/// [`CliError::Io`] when the daemon sends a handle that is not an id.
pub fn row_of(summary: &WorkspaceSummary) -> Result<WorkspaceRow, CliError> {
    let id = WorkspaceId::parse(&summary.handle)
        .map_err(|_| CliError::Io(format!("invalid workspace handle: {}", summary.handle)))?;
    Ok(WorkspaceRow {
        id,
        name: summary.name.clone(),
        primary: PathBuf::from(&summary.path),
        status: status_of(summary),
    })
}

/// A human view of one pure-display Workspace bookmark.
#[must_use]
pub fn render_view(summary: &WorkspaceSummary) -> String {
    [
        format!("id {}", summary.handle),
        format!("name {}", summary.name),
        format!("path {}", summary.path),
    ]
    .join("\n")
}
