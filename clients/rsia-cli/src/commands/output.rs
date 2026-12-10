//! Workspace request builders and rendering for `rsia workspace ...`.

use std::path::{Path, PathBuf};

use rsia_protocol::{
    AgentId, RootMode, WorkspaceId, WorkspaceSummary, WorkspaceTrust, WorkspaceUpdateParams,
    WorkspaceView,
};

use super::envelope::CliError;

/// Build `workspace.update` for a root mode change or a default-agent change.
///
/// # Errors
///
/// [`CliError::Usage`] when neither change is requested, when `--mode` is
/// missing for a root change, or when the named root does not exist.
pub fn update_params(
    view: &WorkspaceView,
    root: Option<&Path>,
    mode: Option<RootMode>,
    default_agent: Option<AgentId>,
    trust: Option<WorkspaceTrust>,
) -> Result<WorkspaceUpdateParams, CliError> {
    if root.is_some() && mode.is_none() {
        return Err(CliError::Usage("--root needs --mode".into()));
    }
    if mode.is_none() && default_agent.is_none() && trust.is_none() {
        return Err(CliError::Usage(
            "nothing to update: pass --mode, --default-agent, or --trust".into(),
        ));
    }
    let roots = match mode {
        Some(mode) => {
            let index = match root {
                Some(root) => view
                    .roots
                    .iter()
                    .position(|candidate| Path::new(&candidate.path) == root)
                    .ok_or_else(|| {
                        CliError::Usage(format!(
                            "{} is not a root of {}",
                            root.display(),
                            view.name
                        ))
                    })?,
                None => primary_index(view),
            };
            let mut roots = view.roots.clone();
            roots[index].mode = mode;
            Some(roots)
        }
        None => None,
    };
    Ok(WorkspaceUpdateParams {
        handle: view.handle.clone(),
        name: None,
        roots,
        default_agent: default_agent.map(Some),
        expected_generation: Some(view.generation),
        trust: trust.map(|trust| trust.as_str().to_owned()),
    })
}

fn primary_index(view: &WorkspaceView) -> usize {
    view.roots
        .iter()
        .position(|root| root.primary)
        .unwrap_or_default()
}

/// The list status word (spec 40 §5).
#[must_use]
pub fn status_of(summary: &WorkspaceSummary) -> &'static str {
    if summary.roots.is_empty() {
        return "missing";
    }
    let missing = summary
        .roots
        .iter()
        .filter(|root| !Path::new(&root.path).is_dir())
        .count();
    if missing == 0 {
        "ok"
    } else if missing == summary.roots.len() {
        "missing"
    } else {
        "degraded"
    }
}

/// One rendered list row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRow {
    pub id: WorkspaceId,
    pub name: String,
    pub primary: PathBuf,
    pub roots: Vec<PathBuf>,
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
                "{marker} {} {} {} {} roots={}",
                row.id,
                row.status,
                row.name,
                row.primary.display(),
                row.roots.len()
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
    let roots: Vec<PathBuf> = summary
        .roots
        .iter()
        .map(|root| PathBuf::from(&root.path))
        .collect();
    let primary = summary
        .roots
        .iter()
        .find(|root| root.primary)
        .map_or_else(PathBuf::new, |root| PathBuf::from(&root.path));
    Ok(WorkspaceRow {
        id,
        name: summary.name.clone(),
        primary,
        roots,
        status: status_of(summary),
    })
}

/// A human view of one Workspace.
#[must_use]
pub fn render_view(view: &WorkspaceView) -> String {
    let mut lines = vec![
        format!("id {}", view.handle),
        format!("name {}", view.name),
        format!("generation {}", view.generation),
        format!("trust {}", view.trust.as_str()),
    ];
    for root in &view.roots {
        let mode = match root.mode {
            RootMode::Ro => "ro",
            RootMode::Rw => "rw",
        };
        lines.push(format!(
            "root {} {mode} {}",
            root.path,
            if root.primary { "primary" } else { "aux" }
        ));
    }
    lines.join("\n")
}
