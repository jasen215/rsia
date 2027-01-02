#![allow(dead_code, unused_imports)]
//! The three-layer preset resolution (spec 26 §3.2 rule 8, AC-15; plan Task 7).

use crate::support;

use rsia_core::config::AgentConfig;
use rsia_core::domain::Agent;
use rsia_protocol::{AgentId, PresetId, PresetRef, PresetSource};
use rsia_storage::registry::{
    BUILTIN_MINIMAL_ID, EMPTY_SHA256, Registry, RegistryError, RegistryService, builtin_preset_id,
};

fn service() -> (tempfile::TempDir, RegistryService) {
    let dir = support::temp_dir();
    let service = RegistryService::open(support::paths_in(dir.path())).expect("open registry");
    (dir, service)
}

fn create(service: &RegistryService, id: &str, config: AgentConfig) -> Agent {
    support::seed_agent(service, AgentId::parse(id).expect("test agent id"), config)
}

fn insert_preset(service: &RegistryService, id: PresetId, hash: &str) {
    service.with_connection(|conn| {
        conn.execute(
            "INSERT INTO agent_presets (id, name, trust, status, current_generation, created_at, updated_at) \
             VALUES (?1, 'extra', 'agent-authored', 'active', 1, 0, 0)",
            [id.to_string()],
        )
        .expect("preset row");
        conn.execute(
            "INSERT INTO preset_generations \
             (preset_id, generation, content_hash, manifest_hash, prompt_hash, status, created_at) \
             VALUES (?1, 1, ?2, ?2, ?2, 'active', 0)",
            rusqlite::params![id.to_string(), hash],
        )
        .expect("generation row");
    });
}

fn preset_ref(id: PresetId) -> PresetRef {
    PresetRef {
        preset_id: id,
        generation: 1,
    }
}

#[test]
fn the_explicit_layer_wins_over_the_agent_default() {
    let (_dir, r) = service();
    let second = PresetId::new();
    insert_preset(&r, second, EMPTY_SHA256);
    let mut config = support::agent_config("Scout");
    config.allowed_preset_ids = vec![second];
    let agent = create(&r, "scout", config);
    let resolved = r
        .resolve_preset(agent.id, Some(preset_ref(second)))
        .expect("resolve");
    assert_eq!(resolved.preset.preset_id, second);
    assert_eq!(resolved.source, PresetSource::Explicit);
}

#[test]
fn the_agent_default_wins_over_the_deployment_default() {
    let (_dir, r) = service();
    let second = PresetId::new();
    insert_preset(&r, second, EMPTY_SHA256);
    let mut config = support::agent_config("Scout");
    config.allowed_preset_ids = vec![second];
    config.default_preset_id = Some(second);
    let agent = create(&r, "scout", config);
    let resolved = r.resolve_preset(agent.id, None).expect("resolve");
    assert_eq!(resolved.preset.preset_id, second);
    assert_eq!(resolved.source, PresetSource::AgentDefault);
}

#[test]
fn the_deployment_default_is_the_builtin_preset() {
    let (_dir, r) = service();
    let agent = create(&r, "scout", support::agent_config("Scout"));
    let resolved = r.resolve_preset(agent.id, None).expect("resolve");
    assert_eq!(resolved.preset.preset_id, builtin_preset_id());
    assert_eq!(resolved.source, PresetSource::DeploymentDefault);
    assert_eq!(resolved.prompt_hash.as_str(), EMPTY_SHA256);
}

#[test]
fn the_minimal_builtin_resolves_by_explicit_choice() {
    let (_dir, r) = service();
    let agent = create(&r, "scout", support::agent_config("Scout"));
    let minimal = PresetId::parse(BUILTIN_MINIMAL_ID).expect("id");
    let resolved = r
        .resolve_preset(agent.id, Some(preset_ref(minimal)))
        .expect("resolve");
    assert_eq!(resolved.preset.preset_id, minimal);
    assert_eq!(resolved.source, PresetSource::Explicit);
    assert_eq!(
        resolved.prompt_hash.as_str(),
        "5fab6e32f283d71510531ce850df2690b8fb77437d36bfabbe8c4ac862f19df9"
    );
}

#[test]
fn a_preset_outside_the_allowed_set_is_forbidden_and_does_not_fall_back() {
    let (_dir, r) = service();
    let second = PresetId::new();
    insert_preset(&r, second, EMPTY_SHA256);
    let agent = create(&r, "scout", support::agent_config("Scout"));
    let error = r
        .resolve_preset(agent.id, Some(preset_ref(second)))
        .expect_err("forbidden");
    assert!(
        matches!(error, RegistryError::Forbidden { reason, .. } if reason == "preset_not_allowed")
    );
}

#[test]
fn a_missing_generation_is_not_found() {
    let (_dir, r) = service();
    let agent = create(&r, "scout", support::agent_config("Scout"));
    let mut want = preset_ref(builtin_preset_id());
    want.generation = 9;
    let error = r.resolve_preset(agent.id, Some(want)).expect_err("missing");
    assert!(matches!(
        error,
        RegistryError::NotFound { what: "preset", .. }
    ));
}

#[test]
fn listing_presets_is_scoped_to_the_agent() {
    let (_dir, r) = service();
    let second = PresetId::new();
    let third = PresetId::new();
    insert_preset(&r, second, EMPTY_SHA256);
    insert_preset(&r, third, EMPTY_SHA256);
    let mut config = support::agent_config("Scout");
    config.allowed_preset_ids = vec![second, third];
    let agent = create(&r, "scout", config);
    let other = create(&r, "other", support::agent_config("Other"));
    // An empty allowed set still includes both builtins, so the plain agent
    // sees the two builtins while the scoped agent sees three.
    assert_eq!(
        r.list_presets(agent.id, None, 50)
            .expect("list")
            .items
            .len(),
        3
    );
    assert_eq!(
        r.list_presets(other.id, None, 50)
            .expect("list")
            .items
            .len(),
        2
    );
}

#[test]
fn get_preset_returns_the_prompt_hash() {
    let (_dir, r) = service();
    let view = r
        .get_preset(preset_ref(builtin_preset_id()))
        .expect("preset");
    assert_eq!(view.prompt_hash.as_str(), EMPTY_SHA256);
    assert_eq!(view.generation, 1);
}

#[test]
fn named_active_preset_helper_rejects_inactive_rows() {
    let (_dir, r) = service();
    let id = PresetId::new();
    insert_preset(&r, id, EMPTY_SHA256);
    assert_eq!(
        rsia_storage::registry::active_preset_generation(r.index(), id).unwrap(),
        Some(1)
    );
    r.with_connection(|conn| {
        conn.execute("UPDATE preset_generations SET status = 'inactive'", [])
            .unwrap()
    });
    assert_eq!(
        rsia_storage::registry::active_preset_generation(r.index(), id).unwrap(),
        None
    );
    r.with_connection(|conn| {
        conn.execute("UPDATE preset_generations SET status = 'active'", [])
            .unwrap()
    });
    r.with_connection(|conn| {
        conn.execute(
            "UPDATE agent_presets SET status = 'inactive' WHERE id = ?1",
            [id.to_string()],
        )
        .unwrap()
    });
    assert_eq!(
        rsia_storage::registry::active_preset_generation(r.index(), id).unwrap(),
        None
    );
}
