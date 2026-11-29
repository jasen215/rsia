//! The frozen prompt inputs a turn context records at turn start (spec 37
//! rules 6, 13-16).
//!
//! Everything here is pure: the caller discovers the instruction files, the
//! skill catalog, and the visible tool set once, then hashes the frozen
//! snapshots. A hash therefore never reads disk and never changes mid-turn.
//! `builtin` holds the code-owned safety, base, and policy segments those
//! hashes describe, `context` holds the immutable value, `build` renders it,
//! and `stale` names what changed on resume.

pub mod builtin;
pub mod context;
pub mod hashes;
pub mod model_call;
pub mod payload;
pub mod stale;
pub mod store;
pub mod tool_table;

mod build;

pub use build::build_turn_context;
pub use builtin::{
    BASE_PROMPT, BasePromptContributor, PolicyContextContributor, SAFETY_PREAMBLE,
    SAFETY_PREAMBLE_VERSION, SUBAGENT_PROTOCOL, SUBAGENT_PROTOCOL_VERSION,
    SafetyPreambleContributor, SubagentProtocolContributor, builtin_prompt_contributors,
    subagent_protocol_version,
};
pub use context::{
    GroupScopeRecord, PLUGIN_EMPTY_HASH, RuntimeFacts, TurnBuild, TurnContext, TurnContextError,
    TurnContextInput, host_iana_time_zone, plugin_empty_hash,
};
pub use hashes::{PromptInputs, SystemCaps, prompt_inputs_hash, skill_snapshot_hash};
pub use model_call::{RenderedCandidates, history_entries};
pub use payload::{
    Blob, FrozenPayload, FrozenPayloadError, FrozenPrompt, PROMPT_CONTEXT_SCHEMA,
    PayloadInstruction, PayloadSkill, ProviderConfigDigest, provider_config_digest,
};
pub use stale::{StaleField, TurnContextFacts, stale_event, stale_fields};
pub use store::{
    StoredTurnContext, TURN_CONTEXT_ROW_SCHEMA, TurnContextStore, TurnContextStoreError,
};
pub use tool_table::{
    skill_tool_visible, todo_write_visible, tool_policy_hash, tool_policy_hash_with_group,
};
