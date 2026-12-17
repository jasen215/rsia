//! The frozen turn payload and its mandatory blob verification (spec 37 §3).
//!
//! One payload file per turn is the only fact source for the instruction and
//! skill bodies the turn ran with. Bodies are content addressed: the payload
//! keeps a [`BlobRef`] per body, and the bytes live beside it under
//! `blobs/<hash[0:2]>/<hash>`. Loading therefore has to re-hash every body it
//! reads: a payload whose bytes disagree with their own digest is corrupt, not
//! stale, and is rejected rather than repaired.
//!
//! Nothing here touches the filesystem. [`FrozenPrompt::from_payload`] takes
//! the blob bytes from a caller supplied reader, so the same verification runs
//! in tests without a store.

use std::collections::HashSet;

use rsia_extension::{
    GroupPathDisplay, InstructionFile, InstructionScope, InstructionSnapshot, RuntimeSnapshot,
    SkillEntry, SkillScope, SkillSkip, SkillSnapshot, SkillSource, ToolSpec,
};
use rsia_protocol::{BlobRef, PromptRole, TurnContextId};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{
    CatalogCapabilities, EffectiveCapabilities, ModelSpec, ProviderConfig,
    resolve_effective_capabilities,
};
use crate::context::canonical::{blob_of, canonical_json};
use crate::context::model_limits::ModelLimits;

/// The `schema` value of the frozen payload file.
///
/// The value never changes within a major revision: new fields may be added,
/// the version string may not move.
///
/// Compatibility is forward-only: this build reads every `v1` payload ever
/// written, including one that still carries a retired field such as
/// `skill_shadowed`, because serde ignores unknown keys. A payload written by
/// this build does not carry that field, so a binary older than its removal
/// cannot read it; downgrading the daemon is not supported.
pub const PROMPT_CONTEXT_SCHEMA: &str = "rsia.prompt-context/v1";

/// The digests of the request parameters frozen with the turn
/// (spec 37 rule 12).
///
/// Four groups are hashed separately so a change names the group it touched.
/// `base_url`, `secret_ref`, `models`, and `provider_id` are deliberately
/// absent: the frozen instance is attributed by `provider`/`model`, and the
/// endpoint plus credential location are deployment facts, not request
/// parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderConfigDigest {
    /// Dialect switches for the OpenAI-compatible endpoint.
    pub compat: BlobRef,
    /// The selected model's reasoning configuration, `null` when absent.
    pub reasoning: BlobRef,
    /// The four call budgets.
    pub timeouts: BlobRef,
    /// Retry bounds and backoff shape.
    pub retry: BlobRef,
}

/// Everything a turn freezes, in the order the payload declares it.
///
/// This is the in-memory assembled form. Only [`FrozenPayload`] is persisted;
/// this type exists so a caller can hand the pipeline one value.
#[derive(Debug, Clone, PartialEq)]
pub struct FrozenPrompt {
    /// The selected instruction files plus the paths that were skipped.
    pub instructions: InstructionSnapshot,
    /// The frozen skill catalog.
    pub skills: SkillSnapshot,
    /// Runtime facts frozen at turn start.
    pub runtime: RuntimeSnapshot,
    /// The request-parameter digests of the frozen provider instance.
    pub provider_config_digest: ProviderConfigDigest,
    /// The visible tool set.
    pub tools: Vec<ToolSpec>,
    /// The prompt role the turn was frozen as (spec 87.1 §3.3).
    pub prompt_role: PromptRole,
    /// The subagent protocol version, `None` for a parent turn.
    pub subagent_protocol_version: Option<String>,
    /// The resolved limits the turn froze; `None` for a payload that predates
    /// them, in which case the caller re-resolves for the current route.
    pub model_limits: Option<ModelLimits>,
    /// The effective capabilities the turn froze; `None` for an older payload.
    pub effective_capabilities: Option<EffectiveCapabilities>,
    /// The display paths a group prompt shows; absent for every non-group turn.
    ///
    /// The runtime context segment is part of the `System` bytes, so a reloaded
    /// turn must re-render the same display paths rather than a host path.
    /// A group payload always carries this field: the group prompt is
    /// unreleased, so a group payload without it cannot exist in a deployed
    /// data directory. There is deliberately no host-path fallback, because a
    /// second display source could leak an absolute path.
    pub group_paths: Option<GroupPathDisplay>,
}

/// The persisted payload: every fact needed to restore a [`FrozenPrompt`]
/// except the blob bytes themselves.
///
/// Field order is the file order. `include_global` is stored explicitly
/// because the skill records alone cannot distinguish "the global directory
/// was read and held nothing" from "the global directory was not read".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrozenPayload {
    /// The fixed schema string, [`PROMPT_CONTEXT_SCHEMA`].
    pub schema: String,
    /// The turn context this payload belongs to.
    pub turn_context_id: TurnContextId,
    /// One record per selected instruction file.
    pub instructions: Vec<PayloadInstruction>,
    /// Instruction paths that could not be read, kept for diagnostics only.
    pub instruction_skipped: Vec<String>,
    /// One record per visible skill.
    pub skills: Vec<PayloadSkill>,
    /// Skill sources that were skipped or truncated.
    pub skill_skipped: Vec<SkillSkip>,
    /// Whether the global skill directory was read.
    pub include_global: bool,
    /// Runtime facts frozen at turn start.
    pub runtime: RuntimeSnapshot,
    /// The request-parameter digests of the frozen provider instance.
    pub provider_config_digest: ProviderConfigDigest,
    /// The visible tool set.
    pub tools: Vec<ToolSpec>,
    /// The frozen prompt role; older payloads fall back to `Parent`.
    #[serde(default)]
    pub prompt_role: PromptRole,
    /// The frozen subagent protocol version; absent for a parent payload.
    #[serde(default)]
    pub subagent_protocol_version: Option<String>,
    /// The resolved model limits; absent for payloads that predate them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_limits: Option<ModelLimits>,
    /// The effective capabilities; absent for payloads that predate them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_capabilities: Option<EffectiveCapabilities>,
    /// The frozen group path display; absent for non-group and older payloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_paths: Option<GroupPathDisplay>,
}

/// One instruction file in the payload.
///
/// `path` is the absolute canonical path and is diagnostic only; it never
/// enters a hash. `logical_path` is the installation-independent hash input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadInstruction {
    /// The canonical absolute path, for diagnostics.
    pub path: String,
    /// The installation-independent logical path used by the hashes.
    pub logical_path: String,
    /// The layer the file belongs to.
    pub scope: InstructionScope,
    /// The SHA-256 of the file body.
    pub blob: BlobRef,
}

/// One skill in the payload.
///
/// `description` is the folded single-line form the catalog rendered, and
/// `blob` is the SHA-256 of the `SKILL.md` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadSkill {
    /// The skill name.
    pub name: String,
    /// The folded description.
    pub description: String,
    /// Where the skill came from.
    pub scope: SkillScope,
    /// Which skill root the entry was discovered in.
    ///
    /// Absent in payloads written before the field existed; such an entry
    /// reads as `central`. A legacy *global* entry therefore restores as
    /// `scope = global, source = central`, a pair the scanner never produces;
    /// nothing reads `source` on a restored prompt, so the loss is inert.
    #[serde(default)]
    pub source: SkillSource,
    /// The SHA-256 of the skill body.
    pub blob: BlobRef,
}

/// One content-addressed body, as the caller reads it from the blob store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blob {
    /// The SHA-256 of `bytes`.
    pub hash: BlobRef,
    /// The body bytes.
    pub bytes: Vec<u8>,
}

/// Why a payload could not be restored into a [`FrozenPrompt`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FrozenPayloadError {
    /// The payload references a blob the reader does not have.
    #[error("frozen payload blob {} is missing", .0.as_str())]
    MissingBlob(BlobRef),
    /// The blob bytes do not hash to the reference that named them.
    #[error("frozen payload blob {} does not match its content", .0.as_str())]
    BlobMismatch(BlobRef),
    /// The payload itself is malformed.
    #[error("invalid frozen payload: {0}")]
    InvalidPayload(&'static str),
}

impl FrozenPayload {
    /// Flattens a frozen prompt into the persisted payload plus its blobs.
    ///
    /// Each instruction body and each skill body becomes one [`Blob`]. Bodies
    /// that hash identically share one entry, so a duplicated instruction file
    /// or two skills with the same text store their bytes once.
    #[must_use]
    pub fn from_prompt(id: TurnContextId, prompt: &FrozenPrompt) -> (Self, Vec<Blob>) {
        let mut blobs = BlobSet::default();

        let instructions: Vec<PayloadInstruction> = prompt
            .instructions
            .files
            .iter()
            .map(|file| PayloadInstruction {
                path: file.path.clone(),
                logical_path: file.logical_path.clone(),
                scope: file.scope,
                blob: blobs.insert(file.content.as_bytes()),
            })
            .collect();

        let skills: Vec<PayloadSkill> = prompt
            .skills
            .entries
            .iter()
            .map(|entry| PayloadSkill {
                name: entry.name.clone(),
                description: entry.description.clone(),
                scope: entry.scope,
                source: entry.source,
                blob: blobs.insert(entry.body.as_bytes()),
            })
            .collect();

        let payload = Self {
            schema: PROMPT_CONTEXT_SCHEMA.to_string(),
            turn_context_id: id,
            instructions,
            instruction_skipped: prompt.instructions.skipped.clone(),
            skills,
            skill_skipped: prompt.skills.skipped.clone(),
            include_global: prompt.skills.include_global,
            runtime: prompt.runtime.clone(),
            provider_config_digest: prompt.provider_config_digest.clone(),
            tools: prompt.tools.clone(),
            prompt_role: prompt.prompt_role,
            subagent_protocol_version: prompt.subagent_protocol_version.clone(),
            model_limits: prompt.model_limits.clone(),
            effective_capabilities: prompt.effective_capabilities,
            group_paths: prompt.group_paths.clone(),
        };
        (payload, blobs.blobs)
    }
}

impl FrozenPrompt {
    /// The effective capabilities the payload froze, recomputing an older
    /// payload's value offline.
    ///
    /// A payload written before capabilities were frozen carries `None`; for
    /// it the same pure resolver runs against the configuration declaration
    /// and the cached catalog capability, with no network. A payload that
    /// carries the field is used as written, even when configuration changed.
    #[must_use]
    pub fn resolve_effective_capabilities(
        &self,
        spec: &ModelSpec,
        catalog: Option<&CatalogCapabilities>,
    ) -> EffectiveCapabilities {
        self.effective_capabilities
            .unwrap_or_else(|| resolve_effective_capabilities(spec, catalog))
    }

    /// Restores a frozen prompt from its payload and blob bytes.
    ///
    /// Every referenced body is re-hashed and compared to the [`BlobRef`] that
    /// named it. A reader that cannot supply a blob yields
    /// [`FrozenPayloadError::MissingBlob`]; bytes that hash elsewhere yield
    /// [`FrozenPayloadError::BlobMismatch`]; a body that is not UTF-8 yields
    /// [`FrozenPayloadError::InvalidPayload`]. No branch falls back to the
    /// workspace: this payload is the only fact source for a restored turn.
    pub fn from_payload(
        payload: &FrozenPayload,
        read_blob: &mut dyn FnMut(&BlobRef) -> Result<Vec<u8>, FrozenPayloadError>,
    ) -> Result<Self, FrozenPayloadError> {
        if payload.schema != PROMPT_CONTEXT_SCHEMA {
            return Err(FrozenPayloadError::InvalidPayload(
                "schema is not rsia.prompt-context/v1",
            ));
        }
        match (
            payload.prompt_role,
            payload.subagent_protocol_version.is_some(),
        ) {
            (PromptRole::Subagent, false) => {
                return Err(FrozenPayloadError::InvalidPayload(
                    "subagent role has no protocol version",
                ));
            }
            (PromptRole::Parent, true) => {
                return Err(FrozenPayloadError::InvalidPayload(
                    "parent role carries a protocol version",
                ));
            }
            _ => {}
        }

        let mut files = Vec::with_capacity(payload.instructions.len());
        for instruction in &payload.instructions {
            let bytes = read_verified(read_blob, &instruction.blob)?;
            files.push(InstructionFile {
                path: instruction.path.clone(),
                logical_path: instruction.logical_path.clone(),
                content: utf8(bytes, "instruction blob is not UTF-8")?,
                scope: instruction.scope,
            });
        }

        let mut entries = Vec::with_capacity(payload.skills.len());
        for skill in &payload.skills {
            let bytes = read_verified(read_blob, &skill.blob)?;
            entries.push(SkillEntry {
                name: skill.name.clone(),
                description: skill.description.clone(),
                scope: skill.scope,
                source: skill.source,
                body: utf8(bytes, "skill blob is not UTF-8")?,
                canonical_dir: None,
            });
        }

        Ok(Self {
            instructions: InstructionSnapshot {
                files,
                skipped: payload.instruction_skipped.clone(),
            },
            skills: SkillSnapshot {
                entries,
                skipped: payload.skill_skipped.clone(),
                include_global: payload.include_global,
            },
            runtime: payload.runtime.clone(),
            provider_config_digest: payload.provider_config_digest.clone(),
            tools: payload.tools.clone(),
            prompt_role: payload.prompt_role,
            subagent_protocol_version: payload.subagent_protocol_version.clone(),
            model_limits: payload.model_limits.clone(),
            effective_capabilities: payload.effective_capabilities,
            group_paths: payload.group_paths.clone(),
        })
    }
}

/// The digests of the four request parameter groups of one provider instance.
///
/// Fails instead of panicking when a group cannot be canonicalized: the digest
/// runs on the turn-start path, so an unhashable provider configuration must
/// fail the turn cleanly rather than abort the process.
///
/// The float check is explicit because `serde_json` writes `NaN` and the
/// infinities as `null` instead of reporting an error, which would let an
/// unrepresentable configuration hash as if the field were absent.
/// `RetryPolicy::jitter_ratio` is the only float in these four groups; a new
/// float field needs its own check here.
pub fn provider_config_digest(
    config: &ProviderConfig,
    model: &ModelSpec,
) -> Result<ProviderConfigDigest, FrozenPayloadError> {
    if !config.retry.jitter_ratio.is_finite() {
        return Err(not_canonicalizable());
    }
    Ok(ProviderConfigDigest {
        compat: json_digest(&config.compat)?,
        reasoning: json_digest(&model.reasoning)?,
        timeouts: json_digest(&config.timeouts)?,
        retry: json_digest(&config.retry)?,
    })
}

/// Canonical JSON of a parameter group, hashed.
///
/// An absent `reasoning` serializes as `null`, so "no reasoning block" has one
/// digest rather than hashing an empty object that a present-but-default
/// configuration might also produce.
fn json_digest<T: Serialize>(group: &T) -> Result<BlobRef, FrozenPayloadError> {
    let value = serde_json::to_value(group).map_err(|_| not_canonicalizable())?;
    Ok(blob_of(canonical_json(&value).as_bytes()))
}

/// The error every canonicalization failure maps to.
fn not_canonicalizable() -> FrozenPayloadError {
    FrozenPayloadError::InvalidPayload("provider config is not canonicalizable")
}

/// Reads one blob and proves it hashes to the reference that named it.
fn read_verified(
    read_blob: &mut dyn FnMut(&BlobRef) -> Result<Vec<u8>, FrozenPayloadError>,
    expected: &BlobRef,
) -> Result<Vec<u8>, FrozenPayloadError> {
    let bytes = read_blob(expected)?;
    if blob_of(&bytes) == *expected {
        Ok(bytes)
    } else {
        Err(FrozenPayloadError::BlobMismatch(expected.clone()))
    }
}

/// Decodes a body, naming the field on failure.
fn utf8(bytes: Vec<u8>, reason: &'static str) -> Result<String, FrozenPayloadError> {
    String::from_utf8(bytes).map_err(|_| FrozenPayloadError::InvalidPayload(reason))
}

/// Accumulates blobs, keeping one entry per distinct hash.
#[derive(Default)]
struct BlobSet {
    seen: HashSet<BlobRef>,
    blobs: Vec<Blob>,
}

impl BlobSet {
    /// Records `bytes`, returning its hash. Identical bytes are stored once.
    fn insert(&mut self, bytes: &[u8]) -> BlobRef {
        let hash = blob_of(bytes);
        if self.seen.insert(hash.clone()) {
            self.blobs.push(Blob {
                hash: hash.clone(),
                bytes: bytes.to_vec(),
            });
        }
        hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_bodies_are_stored_once() {
        let mut set = BlobSet::default();
        let first = set.insert(b"same");
        let second = set.insert(b"same");
        assert_eq!(first, second);
        assert_eq!(set.blobs.len(), 1);
        assert_eq!(set.blobs[0].bytes.as_slice(), b"same".as_slice());
    }

    #[test]
    fn a_mismatched_blob_is_named_in_the_error() {
        let expected = blob_of(b"body");
        let mut reader = |_: &BlobRef| Ok(b"other".to_vec());
        assert_eq!(
            read_verified(&mut reader, &expected),
            Err(FrozenPayloadError::BlobMismatch(expected))
        );
    }
}
