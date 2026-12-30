//! The subagent parent lookup used by `shell.session handoff` (spec 52.9 §3
//! rule 2).

use rsia_protocol::SessionId;
use rsia_storage::SqliteIndex;

fn seed_with_status(
    index: &SqliteIndex,
    id: SessionId,
    status: Option<&str>,
    origin: Option<&str>,
    parent: Option<SessionId>,
) {
    index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO sessions (id, status, origin, parent_session_id) \
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                id.to_string(),
                status,
                origin,
                parent.map(|parent| parent.to_string())
            ],
        )
        .expect("insert session row");
    });
}

fn seed(
    index: &SqliteIndex,
    id: SessionId,
    status: &str,
    origin: Option<&str>,
    parent: Option<SessionId>,
) {
    seed_with_status(index, id, Some(status), origin, parent);
}

#[test]
fn an_active_subagent_row_resolves_to_its_active_parent() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let parent = SessionId::new();
    let child = SessionId::new();
    seed(&index, parent, "active", Some("registry"), None);
    seed(&index, child, "active", Some("subagent"), Some(parent));

    assert_eq!(
        index.handoff_parent(child).expect("lookup"),
        Some(parent),
        "a subagent with an active parent resolves"
    );
}

#[test]
fn a_non_subagent_or_parentless_row_resolves_to_nothing() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let parent = SessionId::new();
    seed(&index, parent, "active", Some("registry"), None);

    // A registry-origin row that happens to carry a parent id is not a
    // registered subagent.
    let registry_child = SessionId::new();
    seed(
        &index,
        registry_child,
        "active",
        Some("registry"),
        Some(parent),
    );
    assert_eq!(index.handoff_parent(registry_child).expect("lookup"), None);

    // A CLI-origin row is not one either.
    let cli_child = SessionId::new();
    seed(&index, cli_child, "active", Some("cli"), Some(parent));
    assert_eq!(index.handoff_parent(cli_child).expect("lookup"), None);

    // A subagent-origin row without a parent id resolves to nothing.
    let parentless = SessionId::new();
    seed(&index, parentless, "active", Some("subagent"), None);
    assert_eq!(index.handoff_parent(parentless).expect("lookup"), None);

    // A row written before the origin column existed carries no origin.
    let legacy = SessionId::new();
    seed(&index, legacy, "active", None, Some(parent));
    assert_eq!(index.handoff_parent(legacy).expect("lookup"), None);

    // An unknown caller resolves to nothing.
    assert_eq!(
        index.handoff_parent(SessionId::new()).expect("lookup"),
        None
    );
}

#[test]
fn an_archived_or_missing_parent_resolves_to_nothing() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let archived_parent = SessionId::new();
    let child = SessionId::new();
    seed(&index, archived_parent, "archived", Some("registry"), None);
    seed(
        &index,
        child,
        "active",
        Some("subagent"),
        Some(archived_parent),
    );
    assert_eq!(index.handoff_parent(child).expect("lookup"), None);

    let missing_parent = SessionId::new();
    let orphan = SessionId::new();
    seed(
        &index,
        orphan,
        "active",
        Some("subagent"),
        Some(missing_parent),
    );
    assert_eq!(index.handoff_parent(orphan).expect("lookup"), None);
}

#[test]
fn a_parent_row_without_a_status_counts_as_active() {
    // Only the exact text `archived` counts as archived, matching the session
    // read; a legacy `NULL` status stays active.
    let index = SqliteIndex::open_in_memory().expect("index");
    let legacy_parent = SessionId::new();
    seed_with_status(&index, legacy_parent, None, Some("registry"), None);
    let child = SessionId::new();
    seed(
        &index,
        child,
        "active",
        Some("subagent"),
        Some(legacy_parent),
    );
    assert_eq!(
        index.handoff_parent(child).expect("lookup"),
        Some(legacy_parent)
    );
}
