#![allow(dead_code, unused_imports)]
//! Agent projection, read/list, name uniqueness, and legacy-row cleanup
//! (spec 26 §3.2 rules 1, 5; spec 28.2 §3.3; plan Task 5).

use crate::support;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use rsia_core::domain::WorkspaceMode;
use rsia_protocol::{AgentId, Timestamp};
use rsia_storage::SqliteIndex;
use rsia_storage::registry::{Clock, Registry, RegistryError, RegistryService};

fn service() -> (tempfile::TempDir, RegistryService) {
    let dir = support::temp_dir();
    let service = RegistryService::open(support::paths_in(dir.path())).expect("open registry");
    (dir, service)
}

struct SteppingClock(AtomicI64);

impl Clock for SteppingClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.0.fetch_add(1, Ordering::SeqCst))
    }
}

fn stepping_service() -> (tempfile::TempDir, RegistryService) {
    let dir = support::temp_dir();
    let clock = Arc::new(SteppingClock(AtomicI64::new(1)));
    let service = RegistryService::open_with_clock(support::paths_in(dir.path()), clock)
        .expect("open registry");
    (dir, service)
}

#[test]
fn projection_keeps_created_at_for_a_kept_id_and_stamps_a_new_one() {
    let (_dir, registry) = stepping_service();
    let scout = AgentId::parse("scout").unwrap();
    let other = AgentId::parse("other").unwrap();
    registry
        .project_agents(&BTreeMap::from([(
            scout.clone(),
            support::agent_config("Scout"),
        )]))
        .unwrap();

    registry
        .project_agents(&BTreeMap::from([
            (scout.clone(), support::agent_config("Renamed")),
            (other.clone(), support::agent_config("Other")),
        ]))
        .unwrap();

    let kept = registry.get_agent(scout).unwrap();
    assert_eq!(kept.name, "Renamed");
    assert_eq!(kept.created_at, Timestamp::from_millis(1));
    assert_eq!(
        registry.get_agent(other).unwrap().created_at,
        Timestamp::from_millis(2)
    );
}

#[test]
fn a_projection_can_swap_names_between_kept_agents() {
    let (_dir, registry) = service();
    let scout = AgentId::parse("scout").unwrap();
    let other = AgentId::parse("other").unwrap();
    registry
        .project_agents(&BTreeMap::from([
            (scout.clone(), support::agent_config("Alpha")),
            (other.clone(), support::agent_config("Beta")),
        ]))
        .unwrap();

    registry
        .project_agents(&BTreeMap::from([
            (scout.clone(), support::agent_config("Beta")),
            (other.clone(), support::agent_config("Alpha")),
        ]))
        .unwrap();

    assert_eq!(registry.get_agent(scout).unwrap().name, "Beta");
    assert_eq!(registry.get_agent(other).unwrap().name, "Alpha");
}

#[test]
fn projection_replaces_the_row_set() {
    let (_dir, registry) = service();
    let scout = AgentId::parse("scout").unwrap();
    let other = AgentId::parse("other").unwrap();
    registry
        .project_agents(&BTreeMap::from([
            (scout.clone(), support::agent_config("Scout")),
            (other.clone(), support::agent_config("Other")),
        ]))
        .unwrap();
    registry
        .project_agents(&BTreeMap::from([(
            scout.clone(),
            support::agent_config("Scout"),
        )]))
        .unwrap();
    assert!(registry.get_agent(other).is_err());
    assert_eq!(registry.list_agents(None, 50).unwrap().items.len(), 1);
}

#[test]
fn a_projection_can_rename_onto_a_dropped_agents_name() {
    let (_dir, registry) = service();
    let scout = AgentId::parse("scout").unwrap();
    let other = AgentId::parse("other").unwrap();
    registry
        .project_agents(&BTreeMap::from([
            (scout.clone(), support::agent_config("Scout")),
            (other.clone(), support::agent_config("Other")),
        ]))
        .unwrap();

    registry
        .project_agents(&BTreeMap::from([(
            scout.clone(),
            support::agent_config("Other"),
        )]))
        .unwrap();

    assert_eq!(registry.get_agent(scout).unwrap().name, "Other");
    assert!(registry.get_agent(other).is_err());
}

#[test]
fn projection_rejects_an_effective_name_collision_before_sqlite() {
    let (_dir, registry) = service();
    let agents = BTreeMap::from([
        (
            AgentId::parse("scout").unwrap(),
            support::agent_config("Scout"),
        ),
        (
            AgentId::parse("scout-2").unwrap(),
            support::agent_config("scout"),
        ),
    ]);
    let error = registry.project_agents(&agents).unwrap_err();
    assert!(
        matches!(error, RegistryError::Conflict { reason, .. } if reason == "name_taken"),
        "{error:?}"
    );
    assert!(registry.list_agents(None, 50).unwrap().items.is_empty());
}

#[test]
fn projection_writes_null_legacy_columns_and_active_status() {
    let (_dir, registry) = service();
    let scout = AgentId::parse("scout").unwrap();
    registry
        .project_agents(&BTreeMap::from([(
            scout.clone(),
            support::agent_config("Scout"),
        )]))
        .unwrap();
    let index = SqliteIndex::open(&registry.paths().db).unwrap();
    let (role, avatar, status, version): (Option<String>, Option<String>, String, Option<i64>) =
        index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT role, avatar, status, config_version FROM agents WHERE id = ?1",
                    [scout.to_string()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
            })
            .expect("row");
    assert_eq!(role, None);
    assert_eq!(avatar, None);
    assert_eq!(status, "active");
    assert_eq!(version, Some(0));
}

#[test]
fn projection_resets_legacy_columns_on_an_existing_row() {
    let (_dir, registry) = service();
    let scout = AgentId::parse("scout").unwrap();
    registry
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO agents \
                 (id, name, name_key, role, avatar, status, config_version, workspace_mode, \
                  allowed_preset_ids_json) \
                 VALUES (?1, 'Old', 'old', 'old-role', 'old-avatar', 'disabled', 9, 'fixed', '[]')",
                [scout.to_string()],
            )
        })
        .expect("legacy row");

    registry
        .project_agents(&BTreeMap::from([(
            scout.clone(),
            support::agent_config("Scout"),
        )]))
        .unwrap();

    let index = SqliteIndex::open(&registry.paths().db).unwrap();
    let (role, avatar, status, version): (Option<String>, Option<String>, String, Option<i64>) =
        index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT role, avatar, status, config_version FROM agents WHERE id = ?1",
                    [scout.to_string()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
            })
            .expect("row");
    assert_eq!(role, None);
    assert_eq!(avatar, None);
    assert_eq!(status, "active");
    assert_eq!(version, Some(0));
}

#[test]
fn a_row_with_a_null_workspace_mode_reads_as_follow() {
    let (_dir, registry) = service();
    let scout = AgentId::parse("scout").unwrap();
    registry
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO agents (id, name, name_key, status, allowed_preset_ids_json) \
                 VALUES (?1, 'Old', 'old', 'active', '[]')",
                [scout.to_string()],
            )
        })
        .expect("legacy row");
    assert_eq!(
        registry.get_agent(scout).expect("read").workspace_mode,
        WorkspaceMode::Follow
    );
}

#[test]
fn an_agent_read_does_not_reconcile_workspaces() {
    let (_dir, registry) = service();
    let scout = AgentId::parse("scout").unwrap();
    std::fs::create_dir_all(&registry.paths().workspaces).expect("workspaces dir");
    std::fs::write(registry.paths().workspace_list(), "{ not json").expect("corrupt list");

    registry
        .project_agents(&BTreeMap::from([(
            scout.clone(),
            support::agent_config("Scout"),
        )]))
        .unwrap();

    assert_eq!(registry.list_agents(None, 50).unwrap().items.len(), 1);
    assert!(registry.get_agent(scout).is_ok());
}

#[test]
fn an_empty_projection_clears_every_row() {
    let (_dir, registry) = service();
    registry
        .project_agents(&BTreeMap::from([(
            AgentId::parse("scout").unwrap(),
            support::agent_config("Scout"),
        )]))
        .unwrap();
    registry.project_agents(&BTreeMap::new()).unwrap();
    assert!(registry.list_agents(None, 50).unwrap().items.is_empty());
}

#[test]
fn listing_agents_pages_with_a_stable_cursor() {
    let (_dir, r) = service();
    for (id, name) in [("a", "A"), ("b", "B"), ("c", "C")] {
        support::seed_agent(&r, AgentId::parse(id).unwrap(), support::agent_config(name));
    }
    let first = r.list_agents(None, 2).expect("page 1");
    assert_eq!(first.items.len(), 2);
    assert!(first.has_more);
    let second = r.list_agents(first.next_cursor, 2).expect("page 2");
    assert_eq!(second.items.len(), 1);
    assert!(!second.has_more);
}

#[test]
fn getting_an_unknown_agent_is_not_found() {
    let (_dir, r) = service();
    let error = r
        .get_agent(AgentId::parse("unknown").unwrap())
        .expect_err("missing");
    assert!(matches!(
        error,
        RegistryError::NotFound { what: "agent", .. }
    ));
}

#[test]
fn opening_the_registry_drops_legacy_agent_rows() {
    let (dir, r) = service();
    r.with_connection(|conn| {
        conn.execute(
            "INSERT INTO agents (id, name, status, workspace_mode, allowed_preset_ids_json) \
             VALUES ('01JCE7Y8Z6QK4M2N8V3T5B9X20', 'Old', 'active', 'fixed', '[]')",
            [],
        )
        .expect("legacy row");
    });
    drop(r);

    let reopened = RegistryService::open(support::paths_in(dir.path())).expect("reopen");
    assert!(
        reopened
            .list_agents(None, 50)
            .expect("list")
            .items
            .is_empty()
    );
}
