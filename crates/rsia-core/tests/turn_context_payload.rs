#![allow(dead_code, unused_imports)]
//! p37 acceptance sweep for the frozen payload and blob verification
//! (spec 37 §3 rules 1 and 4).
//!
//! The tests pin four properties: a payload round trips every instruction and
//! skill body through content-addressed blobs, a missing or altered blob is
//! rejected instead of silently accepted, diagnostic fields survive the round
//! trip, and the provider digests cover the request parameter groups without
//! covering the endpoint.

use rsia_core::config::{
    CapabilitySource, CatalogCapabilities, EffectiveCapabilities, ModelSpec, ProviderConfig,
};
use rsia_core::context::model_limits::{ModelLimitSource, ModelLimits};
use rsia_core::context::turn_context::SUBAGENT_PROTOCOL_VERSION;
use rsia_core::context::{
    Blob, FrozenPayload, FrozenPayloadError, FrozenPrompt, PROMPT_CONTEXT_SCHEMA,
    ProviderConfigDigest, provider_config_digest,
};
use rsia_extension::{
    InstructionFile, InstructionScope, InstructionSnapshot, RuntimeSnapshot, SkillEntry,
    SkillScope, SkillSkip, SkillSkipReason, SkillSnapshot, SkillSource, ToolId, ToolSource,
    ToolSpec,
};
use rsia_protocol::{BlobRef, PromptRole, TurnContextId};

/// SHA-256 of the empty input, used as a fixed stand-in blob.
const EMPTY_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn blob(hex: &str) -> BlobRef {
    BlobRef::parse(hex).unwrap()
}

fn tool(id: &str) -> ToolSpec {
    ToolSpec::new(
        ToolId::new(id).unwrap(),
        format!("{id}.name"),
        format!("{id} description"),
        serde_json::json!({"type": "object"}),
        ToolSource::Builtin,
    )
}

fn provider_fixture() -> (ProviderConfig, ModelSpec) {
    let model = ModelSpec {
        model: "test-model".to_string(),
        label: Some("Test".to_string()),
        context_window: 128_000,
        max_output_tokens: 8_192,
        capabilities: None,
        reasoning: None,
    };
    let config = ProviderConfig {
        provider_id: "test".to_string(),
        kind: "openai_compatible".to_string(),
        base_url: "https://example.invalid/v1".to_string(),
        models: vec![model.clone()],
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Default::default(),
        timeouts: Default::default(),
        retry: Default::default(),
    };
    (config, model)
}

/// A resolved-limit fixture with every field spelled out.
fn sample_limits(context_window: u32, model_max_output_tokens: u32) -> ModelLimits {
    ModelLimits {
        context_window,
        model_max_output_tokens,
        max_input_tokens: None,
        output_counts_in_window: true,
        turn_output_reservation: model_max_output_tokens,
        input_limit: context_window.saturating_sub(model_max_output_tokens),
        window_source: ModelLimitSource::Config,
        input_source: ModelLimitSource::Config,
        fallback: false,
    }
}

fn frozen_prompt_with_limits(model_limits: Option<ModelLimits>) -> FrozenPrompt {
    let (config, model) = provider_fixture();
    FrozenPrompt {
        instructions: InstructionSnapshot {
            files: vec![
                InstructionFile {
                    path: "/abs/workspaces/x/SOUL.md".to_string(),
                    logical_path: "workspaces/x/SOUL.md".to_string(),
                    content: "soul body".to_string(),
                    scope: InstructionScope::Workspace,
                },
                InstructionFile {
                    path: "/abs/AGENTS.md".to_string(),
                    logical_path: "AGENTS.md".to_string(),
                    content: "workspace body".to_string(),
                    scope: InstructionScope::Workspace,
                },
            ],
            skipped: vec!["/abs/unreadable.md".to_string()],
        },
        skills: SkillSnapshot {
            entries: vec![
                SkillEntry {
                    name: "alpha".to_string(),
                    description: "first skill".to_string(),
                    scope: SkillScope::Workspace,
                    source: SkillSource::Central,
                    body: "alpha body".to_string(),
                    canonical_dir: None,
                },
                SkillEntry {
                    name: "beta".to_string(),
                    description: "second skill".to_string(),
                    scope: SkillScope::Global,
                    source: SkillSource::Global,
                    body: "beta body".to_string(),
                    canonical_dir: None,
                },
            ],
            skipped: vec![
                SkillSkip {
                    path: "/abs/skills/huge/SKILL.md".to_string(),
                    reason: SkillSkipReason::TooLarge,
                },
                SkillSkip {
                    path: "/abs/skills/dup/SKILL.md".to_string(),
                    reason: SkillSkipReason::Shadowed,
                },
            ],
            include_global: false,
        },
        runtime: RuntimeSnapshot {
            date: "2026-11-01".to_string(),
            timezone: "Asia/Shanghai".to_string(),
            platform: "macos/aarch64".to_string(),
            provider: "test".to_string(),
            model: "test-model".to_string(),
            rsia_version: "0.1.0".to_string(),
            roots: vec!["/abs rw".to_string()],
        },
        provider_config_digest: provider_config_digest(&config, &model).unwrap(),
        tools: vec![tool("read"), tool("write")],
        prompt_role: PromptRole::Parent,
        subagent_protocol_version: None,
        model_limits,
        effective_capabilities: None,
        group_paths: None,
    }
}

fn frozen_prompt() -> FrozenPrompt {
    frozen_prompt_with_limits(Some(sample_limits(131_072, 8_192)))
}

/// A payload that references no blobs, so an empty reader restores it.
fn minimal_payload() -> FrozenPayload {
    let (config, model) = provider_fixture();
    let prompt = FrozenPrompt {
        instructions: InstructionSnapshot::default(),
        skills: SkillSnapshot::default(),
        runtime: RuntimeSnapshot {
            date: "2026-11-01".to_string(),
            timezone: "Asia/Shanghai".to_string(),
            platform: "macos/aarch64".to_string(),
            provider: "test".to_string(),
            model: "test-model".to_string(),
            rsia_version: "0.1.0".to_string(),
            roots: Vec::new(),
        },
        provider_config_digest: provider_config_digest(&config, &model).unwrap(),
        tools: Vec::new(),
        prompt_role: PromptRole::Parent,
        subagent_protocol_version: None,
        model_limits: Some(sample_limits(128_000, 8_192)),
        effective_capabilities: None,
        group_paths: None,
    };
    FrozenPayload::from_prompt(TurnContextId::new(), &prompt).0
}

#[test]
fn effective_capabilities_round_trip_through_the_payload() {
    let mut prompt = frozen_prompt_with_limits(None);
    prompt.effective_capabilities = Some(EffectiveCapabilities {
        tools: true,
        vision: true,
        vision_source: CapabilitySource::Catalog,
    });
    let (payload, blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);
    let restored = FrozenPrompt::from_payload(&payload, &mut reader(&blobs)).expect("restore");
    assert_eq!(
        restored.effective_capabilities,
        prompt.effective_capabilities
    );
}

#[test]
fn an_old_payload_recomputes_effective_capabilities_offline() {
    let mut prompt = frozen_prompt_with_limits(None);
    prompt.effective_capabilities = None;
    let (payload, blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);
    let restored = FrozenPrompt::from_payload(&payload, &mut reader(&blobs)).expect("restore");
    assert_eq!(restored.effective_capabilities, None);

    let spec = ModelSpec {
        model: "m".into(),
        label: None,
        context_window: 1000,
        max_output_tokens: 100,
        capabilities: None,
        reasoning: None,
    };
    let catalog = CatalogCapabilities { vision: Some(true) };
    let effective = restored.resolve_effective_capabilities(&spec, Some(&catalog));
    assert!(effective.vision);
    assert_eq!(effective.vision_source, CapabilitySource::Catalog);
}

#[test]
fn model_limits_round_trip_through_the_payload() {
    let prompt = frozen_prompt_with_limits(Some(sample_limits(131_072, 8192)));
    let (payload, blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);
    let restored = FrozenPrompt::from_payload(&payload, &mut reader(&blobs)).expect("restore");
    assert_eq!(restored.model_limits, Some(sample_limits(131_072, 8192)));
}

#[test]
fn an_old_payload_without_model_limits_restores_none() {
    let payload = minimal_payload();
    assert_eq!(payload.model_limits, Some(sample_limits(128_000, 8_192)));

    let mut value = serde_json::to_value(&payload).unwrap();
    let object = value.as_object_mut().unwrap();
    assert!(
        object.remove("model_limits").is_some(),
        "a new payload serializes model_limits"
    );

    let restored_payload: FrozenPayload = serde_json::from_value(value).unwrap();
    assert_eq!(restored_payload.model_limits, None);
    let restored =
        FrozenPrompt::from_payload(&restored_payload, &mut reader(&[])).expect("restore");
    assert_eq!(restored.model_limits, None);
}

#[test]
fn payload_round_trips_role_and_protocol_version() {
    let mut prompt = frozen_prompt();
    prompt.prompt_role = PromptRole::Subagent;
    prompt.subagent_protocol_version = Some(SUBAGENT_PROTOCOL_VERSION.to_string());

    let (payload, blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);
    assert_eq!(payload.prompt_role, PromptRole::Subagent);
    assert_eq!(
        payload.subagent_protocol_version.as_deref(),
        Some(SUBAGENT_PROTOCOL_VERSION)
    );

    let json = serde_json::to_string(&payload).unwrap();
    let decoded: FrozenPayload = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.prompt_role, PromptRole::Subagent);
    assert_eq!(
        decoded.subagent_protocol_version.as_deref(),
        Some(SUBAGENT_PROTOCOL_VERSION)
    );

    let restored = FrozenPrompt::from_payload(&payload, &mut reader(&blobs)).unwrap();
    assert_eq!(restored.prompt_role, PromptRole::Subagent);
    assert_eq!(
        restored.subagent_protocol_version.as_deref(),
        Some(SUBAGENT_PROTOCOL_VERSION)
    );
}

#[test]
fn payload_without_new_fields_restores_as_parent() {
    let (payload, blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &frozen_prompt());
    let mut value = serde_json::to_value(&payload).unwrap();
    let object = value.as_object_mut().unwrap();
    object.remove("prompt_role");
    object.remove("subagent_protocol_version");

    let older: FrozenPayload = serde_json::from_value(value).unwrap();
    assert_eq!(older.prompt_role, PromptRole::Parent);
    assert_eq!(older.subagent_protocol_version, None);

    let restored = FrozenPrompt::from_payload(&older, &mut reader(&blobs)).unwrap();
    assert_eq!(restored.prompt_role, PromptRole::Parent);
}

#[test]
fn payload_skills_without_source_restore_as_central() {
    let (payload, blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &frozen_prompt());
    let mut value = serde_json::to_value(&payload).unwrap();
    for skill in value["skills"].as_array_mut().expect("skills") {
        assert!(
            skill
                .as_object_mut()
                .expect("skill")
                .remove("source")
                .is_some(),
            "a new payload serializes source"
        );
    }

    let older: FrozenPayload = serde_json::from_value(value).unwrap();
    assert!(
        older
            .skills
            .iter()
            .all(|skill| skill.source == SkillSource::Central)
    );

    let restored = FrozenPrompt::from_payload(&older, &mut reader(&blobs)).unwrap();
    assert_eq!(restored.skills.entries.len(), older.skills.len());
}

#[test]
fn a_payload_rejects_a_role_that_disagrees_with_its_protocol_version() {
    let mut subagent = frozen_prompt();
    subagent.prompt_role = PromptRole::Subagent;
    subagent.subagent_protocol_version = None;
    let (payload, _) = FrozenPayload::from_prompt(TurnContextId::new(), &subagent);
    let mut never = |blob: &BlobRef| Err(FrozenPayloadError::MissingBlob(blob.clone()));
    assert_eq!(
        FrozenPrompt::from_payload(&payload, &mut never),
        Err(FrozenPayloadError::InvalidPayload(
            "subagent role has no protocol version"
        ))
    );

    let mut parent = frozen_prompt();
    parent.subagent_protocol_version = Some(SUBAGENT_PROTOCOL_VERSION.to_string());
    let (payload, _) = FrozenPayload::from_prompt(TurnContextId::new(), &parent);
    let mut never = |blob: &BlobRef| Err(FrozenPayloadError::MissingBlob(blob.clone()));
    assert_eq!(
        FrozenPrompt::from_payload(&payload, &mut never),
        Err(FrozenPayloadError::InvalidPayload(
            "parent role carries a protocol version"
        ))
    );
}

/// A reader over the blobs a payload was produced with.
fn reader<'a>(
    blobs: &'a [Blob],
) -> impl FnMut(&BlobRef) -> Result<Vec<u8>, FrozenPayloadError> + 'a {
    move |blob: &BlobRef| {
        blobs
            .iter()
            .find(|candidate| &candidate.hash == blob)
            .map(|candidate| candidate.bytes.clone())
            .ok_or_else(|| FrozenPayloadError::MissingBlob(blob.clone()))
    }
}

#[test]
fn payload_round_trips_instruction_and_skill_bodies_through_blobs() {
    let prompt = frozen_prompt();
    let id = TurnContextId::new();
    let (payload, blobs) = FrozenPayload::from_prompt(id, &prompt);
    assert_eq!(payload.schema, PROMPT_CONTEXT_SCHEMA);
    assert_eq!(payload.turn_context_id, id);
    assert_eq!(payload.instructions[0].logical_path, "workspaces/x/SOUL.md");
    assert_eq!(payload.instructions[0].path, "/abs/workspaces/x/SOUL.md");
    assert!(payload.instructions[0].blob.as_str() != EMPTY_SHA);

    let restored = FrozenPrompt::from_payload(&payload, &mut reader(&blobs)).unwrap();
    assert_eq!(restored.instructions, prompt.instructions);
    assert_eq!(restored.skills, prompt.skills);
    assert_eq!(restored.tools, prompt.tools);
    assert_eq!(restored.runtime, prompt.runtime);
    assert_eq!(
        restored.provider_config_digest,
        prompt.provider_config_digest
    );
}

#[test]
fn a_missing_or_mismatched_blob_is_rejected() {
    let prompt = frozen_prompt();
    let (payload, mut blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);
    let missing = payload.instructions[0].blob.clone();
    blobs.retain(|candidate| candidate.hash != missing);
    assert!(matches!(
        FrozenPrompt::from_payload(&payload, &mut reader(&blobs)),
        Err(FrozenPayloadError::MissingBlob(_))
    ));

    let (payload, mut blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);
    blobs[0].bytes.push(b'x');
    assert!(matches!(
        FrozenPrompt::from_payload(&payload, &mut reader(&blobs)),
        Err(FrozenPayloadError::BlobMismatch(_))
    ));
}

#[test]
fn a_payload_has_no_shadowed_section_and_ignores_one_when_read() {
    let prompt = frozen_prompt();
    let (payload, blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);
    let mut value = serde_json::to_value(&payload).unwrap();
    assert!(
        value.get("skill_shadowed").is_none(),
        "the payload no longer carries a shadowed list"
    );
    value.as_object_mut().unwrap().insert(
        "skill_shadowed".to_string(),
        serde_json::json!([{"name": "beta", "scope": "global", "source": "global"}]),
    );

    let older: FrozenPayload = serde_json::from_value(value).unwrap();
    let restored = FrozenPrompt::from_payload(&older, &mut reader(&blobs)).unwrap();
    assert_eq!(restored.skills.skipped, prompt.skills.skipped);
}

#[test]
fn diagnostics_and_the_global_switch_survive_the_round_trip() {
    let prompt = frozen_prompt();
    let (payload, blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);

    assert!(!payload.include_global);
    assert_eq!(payload.instruction_skipped, prompt.instructions.skipped);
    assert_eq!(payload.skill_skipped, prompt.skills.skipped);

    let restored = FrozenPrompt::from_payload(&payload, &mut reader(&blobs)).unwrap();
    assert!(!restored.skills.include_global);
    assert_eq!(restored.instructions.skipped, prompt.instructions.skipped);
    assert_eq!(restored.skills.skipped, prompt.skills.skipped);
}

#[test]
fn identical_bodies_share_one_blob_entry() {
    let mut prompt = frozen_prompt();
    prompt.instructions.files[1].content = prompt.instructions.files[0].content.clone();
    let (payload, blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);

    assert_eq!(payload.instructions[0].blob, payload.instructions[1].blob);
    let distinct: std::collections::HashSet<&BlobRef> =
        blobs.iter().map(|candidate| &candidate.hash).collect();
    assert_eq!(distinct.len(), blobs.len());
}

#[test]
fn every_blob_entry_hashes_to_its_own_reference() {
    let prompt = frozen_prompt();
    let (_, blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);
    assert!(!blobs.is_empty());
    for entry in &blobs {
        let restored = sha256_hex(&entry.bytes);
        assert_eq!(entry.hash.as_str(), restored);
    }
}

#[test]
fn a_non_utf8_instruction_body_is_rejected() {
    let prompt = frozen_prompt();
    let (mut payload, mut blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);
    let target = payload.instructions[0].blob.clone();
    let entry = blobs
        .iter_mut()
        .find(|candidate| candidate.hash == target)
        .expect("the instruction body has a blob");
    entry.bytes = vec![0xff, 0xfe];
    let hash = blob(&sha256_hex(&entry.bytes));
    entry.hash = hash.clone();
    payload.instructions[0].blob = hash;

    assert!(matches!(
        FrozenPrompt::from_payload(&payload, &mut reader(&blobs)),
        Err(FrozenPayloadError::InvalidPayload(_))
    ));
}

#[test]
fn an_unknown_schema_is_rejected_before_any_blob_is_read() {
    let prompt = frozen_prompt();
    let (mut payload, blobs) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);
    payload.schema = "rsia.prompt-context/v2".to_string();

    let mut reads = 0_usize;
    let mut reader = |blob: &BlobRef| {
        reads += 1;
        blobs
            .iter()
            .find(|candidate| &candidate.hash == blob)
            .map(|candidate| candidate.bytes.clone())
            .ok_or_else(|| FrozenPayloadError::MissingBlob(blob.clone()))
    };
    assert_eq!(
        FrozenPrompt::from_payload(&payload, &mut reader),
        Err(FrozenPayloadError::InvalidPayload(
            "schema is not rsia.prompt-context/v1"
        ))
    );
    assert_eq!(reads, 0);
}

#[test]
fn payload_json_round_trips_without_losing_a_field() {
    let prompt = frozen_prompt();
    let (payload, _) = FrozenPayload::from_prompt(TurnContextId::new(), &prompt);
    let json = serde_json::to_string(&payload).unwrap();
    let parsed: FrozenPayload = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, payload);

    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["schema"], PROMPT_CONTEXT_SCHEMA);
    assert_eq!(value["include_global"], false);
    assert_eq!(
        value["instructions"][0]["logical_path"],
        "workspaces/x/SOUL.md"
    );
    assert_eq!(
        value["provider_config_digest"]["compat"],
        payload.provider_config_digest.compat.as_str()
    );
}

#[test]
fn provider_digests_cover_each_request_parameter_group() {
    let (config, model) = provider_fixture();
    let digest = provider_config_digest(&config, &model).unwrap();

    let mut changed = config.clone();
    changed.timeouts.idle_ms += 1;
    let after = provider_config_digest(&changed, &model).unwrap();
    assert_ne!(digest.timeouts, after.timeouts);
    assert_eq!(digest.compat, after.compat);
    assert_eq!(digest.retry, after.retry);
    assert_eq!(digest.reasoning, after.reasoning);

    let mut changed = config.clone();
    changed.compat.stream_usage = !changed.compat.stream_usage;
    assert_ne!(
        digest.compat,
        provider_config_digest(&changed, &model).unwrap().compat
    );

    let mut changed = config.clone();
    changed.retry.max_retries += 1;
    assert_ne!(
        digest.retry,
        provider_config_digest(&changed, &model).unwrap().retry
    );

    let mut changed = model.clone();
    changed.reasoning = Some(rsia_core::config::ReasoningConfig::default());
    assert_ne!(
        digest.reasoning,
        provider_config_digest(&config, &changed).unwrap().reasoning
    );
}

#[test]
fn provider_digests_ignore_the_endpoint_credentials_and_model_list() {
    let (config, model) = provider_fixture();
    let digest = provider_config_digest(&config, &model).unwrap();

    let mut changed = config.clone();
    changed.base_url = "https://elsewhere.invalid/v1".to_string();
    changed.secret_ref = Some("other-secret".to_string());
    changed.provider_id = "renamed".to_string();
    changed.models.clear();
    assert_eq!(
        digest,
        provider_config_digest(&changed, &model).unwrap(),
        "the deployment facts are attributed by provider/model, not by the digest"
    );
}

#[test]
fn provider_digest_is_stable_across_calls() {
    let (config, model) = provider_fixture();
    let first: ProviderConfigDigest = provider_config_digest(&config, &model).unwrap();
    let second = provider_config_digest(&config, &model).unwrap();
    assert_eq!(first, second);
    assert_ne!(first.compat, first.timeouts);
    assert_ne!(first.timeouts, first.retry);
}

#[test]
fn a_non_finite_retry_ratio_fails_the_digest_instead_of_panicking() {
    let (mut config, model) = provider_fixture();
    config.retry.jitter_ratio = f64::NAN;
    assert_eq!(
        provider_config_digest(&config, &model),
        Err(FrozenPayloadError::InvalidPayload(
            "provider config is not canonicalizable"
        ))
    );

    config.retry.jitter_ratio = f64::INFINITY;
    assert!(provider_config_digest(&config, &model).is_err());
}

/// The digest of `bytes`, spelled out here so the assertion does not reuse a
/// helper the implementation also uses.
fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    use sha2::{Digest as _, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let mut hex = String::new();
    for byte in hasher.finalize() {
        write!(hex, "{byte:02x}").expect("writing to a string cannot fail");
    }
    hex
}
