//! Resolving a Workspace handle for the `rsia agent ...` commands.
//!
//! This intentionally differs from [`crate::workspace::handle::resolve_handle`],
//! which also serves the `rsia workspace ...` commands. Per spec 143.1 §3.3 the
//! agent commands resolve a handle in a fixed order: an exact id, then a
//! `name_key` name match, then an absolute path compared exactly with a root.
//! There is no `~` expansion and no canonicalization, and duplicate names are a
//! conflict (exit 6) rather than being resolved against the catalog. Keep this
//! behavior; the difference is spec-mandated.
//!
//! [`crate::commands::agent`] calls these functions from `agent create`.

use std::path::{Component, Path};

use rsia_client::Client;
use rsia_protocol::{WorkspaceId, WorkspaceListValue, WorkspaceSummary};

use crate::commands::envelope::CliError;
use crate::workspace::name_key;

/// Read every page of `workspace.list`, keeping the array order.
///
/// # Errors
///
/// [`CliError::Io`] when a page does not decode, or when the daemon reports
/// `has_more` without a `next_cursor` to continue from.
pub(crate) async fn fetch_workspaces(client: &Client) -> Result<Vec<WorkspaceSummary>, CliError> {
    let mut items: Vec<WorkspaceSummary> = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let params = match &cursor {
            Some(cursor) => serde_json::json!({ "cursor": cursor }),
            None => serde_json::json!({}),
        };
        let value = client
            .request("workspace.list", params)
            .await
            .map_err(CliError::from_client)?;
        let value: WorkspaceListValue = serde_json::from_value(value)
            .map_err(|error| CliError::Io(format!("invalid workspace list result: {error}")))?;
        let next = next_page_cursor(&value)?;
        items.extend(value.page.items);
        cursor = match next {
            Some(cursor) => Some(cursor),
            None => return Ok(items),
        };
    }
}

/// Decide whether another `workspace.list` page is needed.
///
/// # Errors
///
/// [`CliError::Io`] when the daemon reports `has_more` without a cursor.
fn next_page_cursor(value: &WorkspaceListValue) -> Result<Option<String>, CliError> {
    if !value.page.has_more {
        return Ok(None);
    }
    match &value.page.next_cursor {
        Some(cursor) => Ok(Some(cursor.as_str().to_string())),
        None => Err(CliError::Io(
            "workspace.list returned has_more without a cursor".into(),
        )),
    }
}

/// Resolve one user-supplied handle against the listed Workspaces.
///
/// The order is fixed: an exact id, then a `name_key` name match, then an
/// absolute path compared exactly with a primary or auxiliary root.
///
/// # Errors
///
/// [`CliError::Usage`] for a relative path, a path with `.`/`..`, or no match;
/// [`CliError::conflict`] when several Workspaces share the name.
pub(crate) fn resolve_workspace(
    items: &[WorkspaceSummary],
    raw: &str,
) -> Result<WorkspaceId, CliError> {
    if let Ok(id) = WorkspaceId::parse(raw)
        && items.iter().any(|item| item.handle == id.as_str())
    {
        return Ok(id);
    }

    let key = name_key(raw);
    let by_name: Vec<&WorkspaceSummary> = items
        .iter()
        .filter(|item| name_key(&item.name) == key)
        .collect();
    match by_name.as_slice() {
        [item] => return id_of(item),
        [] => {}
        _ => {
            return Err(CliError::conflict(
                "ambiguous_handle",
                format!("workspace handle is ambiguous: {raw}; use the workspace id"),
            ));
        }
    }

    let path = Path::new(raw);
    if path
        .components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(CliError::Usage(format!(
            "workspace path must be absolute and contain no `.` or `..` component: {raw}"
        )));
    }
    if !path.is_absolute() {
        return Err(unknown_handle(raw));
    }
    let by_path: Vec<&WorkspaceSummary> = items
        .iter()
        .filter(|item| Path::new(&item.path) == path)
        .collect();
    match by_path.as_slice() {
        [item] => id_of(item),
        _ => Err(unknown_handle(raw)),
    }
}

pub(crate) fn resolve_workspace_binding(
    items: &[WorkspaceSummary],
    raw: &str,
) -> Result<(WorkspaceId, String), CliError> {
    let path = Path::new(raw);
    if path.is_absolute() || raw.starts_with("./") || raw.starts_with("../") {
        let canonical = std::fs::canonicalize(path)
            .map_err(|e| CliError::Usage(format!("invalid workspace path {raw}: {e}")))?;
        if !canonical.is_dir() {
            return Err(CliError::Usage(format!(
                "workspace path is not a directory: {raw}"
            )));
        }
        let id = WorkspaceId::ephemeral(&canonical.to_string_lossy());
        return Ok((id, canonical.to_string_lossy().into_owned()));
    }
    let id = resolve_workspace(items, raw)?;
    let path = items
        .iter()
        .find(|item| item.handle == id.as_str())
        .map(|item| item.path.clone())
        .ok_or_else(|| CliError::Usage(format!("unknown workspace handle: {raw}")))?;
    Ok((id, path))
}
fn id_of(item: &WorkspaceSummary) -> Result<WorkspaceId, CliError> {
    WorkspaceId::parse(&item.handle).map_err(|error| CliError::Io(error.to_string()))
}

fn unknown_handle(raw: &str) -> CliError {
    CliError::Usage(format!(
        "unknown workspace handle: {raw}; run `rsia workspace add <path>` to register it"
    ))
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{Cursor, Page, WorkspaceListValue, WorkspaceSummary};

    use super::{next_page_cursor, resolve_workspace};
    use crate::commands::envelope::CliError;

    fn list(has_more: bool, next_cursor: Option<&str>) -> WorkspaceListValue {
        WorkspaceListValue {
            revision: 1,
            page: Page {
                items: Vec::new(),
                next_cursor: next_cursor.map(Cursor::new),
                has_more,
            },
        }
    }

    fn workspace(handle: &str, name: &str, roots: &[&str]) -> WorkspaceSummary {
        WorkspaceSummary {
            handle: handle.to_string(),
            name: name.to_string(),
            path: roots[0].to_string(),
        }
    }

    #[test]
    fn an_id_match_wins_over_a_name_match() {
        let items = [
            workspace("home", "Office", &["/a"]),
            workspace("work", "home", &["/b"]),
        ];
        assert_eq!(resolve_workspace(&items, "home").unwrap().as_str(), "home");
    }

    #[test]
    fn a_name_is_compared_with_name_key() {
        let items = [workspace("ws", "Caf\u{e9}", &["/a"])];
        assert_eq!(
            resolve_workspace(&items, "CAFE\u{301}").unwrap().as_str(),
            "ws"
        );
    }

    #[test]
    fn an_absolute_path_matches_the_primary_root() {
        let items = [workspace("ws", "Home", &["/a"])];
        assert_eq!(resolve_workspace(&items, "/a").unwrap().as_str(), "ws");
    }

    #[test]
    fn a_relative_path_is_a_usage_error() {
        let items = [workspace("ws", "Home", &["/a"])];
        assert_eq!(
            resolve_workspace(&items, "repo").unwrap_err().exit_code(),
            2
        );
        assert_eq!(resolve_workspace(&items, "./a").unwrap_err().exit_code(), 2);
    }

    #[test]
    fn a_dot_or_dotdot_component_is_a_usage_error() {
        let items = [workspace("ws", "Home", &["/a"])];
        assert_eq!(
            resolve_workspace(&items, "/a/./b").unwrap_err().exit_code(),
            2
        );
        assert_eq!(
            resolve_workspace(&items, "/a/../b")
                .unwrap_err()
                .exit_code(),
            2
        );
    }

    #[test]
    fn an_unknown_handle_mentions_workspace_add() {
        let items = [workspace("ws", "Home", &["/a"])];
        let error = resolve_workspace(&items, "nope").unwrap_err();
        assert!(
            error.to_string().contains("rsia workspace add <path>"),
            "{error}"
        );
    }

    #[test]
    fn two_name_matches_are_a_conflict() {
        let items = [
            workspace("a", "Home", &["/a"]),
            workspace("b", "HOME", &["/b"]),
        ];
        assert_eq!(
            resolve_workspace(&items, "home").unwrap_err().exit_code(),
            6
        );
    }

    #[test]
    fn a_finished_page_needs_no_cursor() {
        assert_eq!(next_page_cursor(&list(false, None)).unwrap(), None);
    }

    #[test]
    fn a_more_page_without_a_cursor_is_a_transport_error() {
        let error = next_page_cursor(&list(true, None)).unwrap_err();
        assert!(matches!(error, CliError::Io(_)), "{error}");
        assert_eq!(error.exit_code(), 1);
    }

    #[test]
    fn a_more_page_yields_its_cursor() {
        assert_eq!(
            next_page_cursor(&list(true, Some("c"))).unwrap(),
            Some("c".to_string())
        );
    }
}
