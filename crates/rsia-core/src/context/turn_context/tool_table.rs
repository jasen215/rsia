//! The frozen tool table's policy hash (spec 37 rule 16).

use rsia_extension::ToolSpec;
use rsia_protocol::BlobRef;

use crate::context::canonical::{CanonicalEncoder, canonical_json};
use crate::context::skill_tool::SKILL_MANAGE_ID;
use crate::context::turn_context::GroupScopeRecord;

/// Domain separator for the tool policy hash.
const TOOL_POLICY_PREFIX: &str = "rsia.tools/v1";
/// The tool id that makes the skill catalog visible in the `System` channel.
const SKILL_TOOL_ID: &str = SKILL_MANAGE_ID;
/// Tag for the group scope record appended after the tool table.
const GROUP_SCOPE_TAG: &str = "g";

/// The hash of the visible tool set frozen for this turn.
///
/// The caller passes the exact provider order. Entries are encoded in that
/// slice order, so reordering the tools the provider receives changes the hash. Each entry
/// contributes its id, model-facing name, description, canonical schema JSON,
/// and its index in the slice; the index makes a duplicated id visible rather
/// than collapsing two entries into one.
#[must_use]
pub fn tool_policy_hash(tools: &[ToolSpec]) -> BlobRef {
    tool_policy_hash_with_group(tools, None)
}

/// The tool policy hash with the group scope appended.
///
/// A client-origin turn passes `None`, so its bytes are exactly
/// [`tool_policy_hash`]'s. A group turn appends one tagged record: the profile,
/// the narrowed capabilities, the allowed set (sorted), and the excluded set
/// (sorted) (spec 110.2 §3.3).
#[must_use]
pub fn tool_policy_hash_with_group(
    tools: &[ToolSpec],
    group: Option<&GroupScopeRecord>,
) -> BlobRef {
    let mut encoder = CanonicalEncoder::new();
    for (index, spec) in tools.iter().enumerate() {
        encoder.string(spec.id.as_str());
        encoder.string(&spec.name);
        encoder.string(&spec.description);
        encoder.string(&canonical_json(&spec.schema));
        encoder.u64(index as u64);
        encoder.bool(spec.read_only);
    }
    if let Some(group) = group {
        encoder.string(GROUP_SCOPE_TAG);
        encoder.string(group.profile.as_str());
        // Capabilities are a set, so their order must not change the hash.
        let mut capabilities: Vec<&str> = group
            .capabilities
            .iter()
            .map(|capability| capability.as_str())
            .collect();
        capabilities.sort_unstable();
        encoder.u64(capabilities.len() as u64);
        for capability in capabilities {
            encoder.string(capability);
        }
        match &group.allowed_tools {
            None => encoder.bool(false),
            Some(ids) => {
                encoder.bool(true);
                let mut sorted: Vec<&str> = ids.iter().map(|id| id.as_str()).collect();
                sorted.sort_unstable();
                encoder.u64(sorted.len() as u64);
                for id in sorted {
                    encoder.string(id);
                }
            }
        }
        let mut excluded: Vec<&str> = group.excluded_tools.iter().map(|id| id.as_str()).collect();
        excluded.sort_unstable();
        encoder.u64(excluded.len() as u64);
        for id in excluded {
            encoder.string(id);
        }
    }
    encoder.finish(TOOL_POLICY_PREFIX)
}

/// Whether the frozen tool set exposes `skill.manage`.
///
/// `skill_tool_visible` enters `prompt_inputs_hash` because the tool gates the
/// `SkillCatalog` segment (spec 37 rule 14).
#[must_use]
pub fn skill_tool_visible(tools: &[ToolSpec]) -> bool {
    tools.iter().any(|spec| spec.id.as_str() == SKILL_TOOL_ID)
}

/// Whether the frozen tool set exposes `todo.write`.
///
/// Compaction uses this to decide whether the active todo list may be injected
/// (spec 57 rule 5).
#[must_use]
pub fn todo_write_visible(tools: &[ToolSpec]) -> bool {
    tools
        .iter()
        .any(|spec| spec.id.as_str() == crate::tools::todo::TODO_WRITE_ID)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_extension::{ToolId, ToolSource};

    fn tool(id: &str, schema: serde_json::Value) -> ToolSpec {
        ToolSpec::new(
            ToolId::new(id).unwrap(),
            format!("{id}.name"),
            format!("{id} description"),
            schema,
            ToolSource::Builtin,
        )
    }

    fn lp(buffer: &mut Vec<u8>, text: &str) {
        buffer.extend_from_slice(&(text.len() as u64).to_le_bytes());
        buffer.extend_from_slice(text.as_bytes());
    }

    #[test]
    fn tool_hash_bytes_are_id_name_description_schema_and_index() {
        let b = tool("b", serde_json::json!({"type": "object"}));
        let a = tool("a", serde_json::json!({"b": 1, "a": 2}));

        let mut buffer = Vec::new();
        for (index, (id, schema)) in [("b", r#"{"type":"object"}"#), ("a", r#"{"a":2,"b":1}"#)]
            .into_iter()
            .enumerate()
        {
            lp(&mut buffer, id);
            lp(&mut buffer, &format!("{id}.name"));
            lp(&mut buffer, &format!("{id} description"));
            lp(&mut buffer, schema);
            buffer.extend_from_slice(&(index as u64).to_le_bytes());
            buffer.push(b'f');
        }
        let expected =
            crate::context::canonical::blob_of(&[TOOL_POLICY_PREFIX.as_bytes(), &buffer].concat());
        assert_eq!(tool_policy_hash(&[b, a]), expected);
    }

    #[test]
    fn the_group_record_encoding_is_frozen() {
        let one = tool("a", serde_json::json!({"type": "object"}));
        let group = GroupScopeRecord {
            profile: rsia_protocol::GroupToolProfile::ReadOnly,
            capabilities: vec![
                rsia_extension::Capability::FsWrite,
                rsia_extension::Capability::FsRead,
            ],
            allowed_tools: Some(vec![
                ToolId::new("fs.list").unwrap(),
                ToolId::new("fs.read").unwrap(),
            ]),
            excluded_tools: vec![
                ToolId::new("memory.write").unwrap(),
                ToolId::new("session.search").unwrap(),
            ],
            roots: vec!["ro:(shared)".to_string()],
            cwd: Some("(shared)".to_string()),
        };

        let mut buffer = Vec::new();
        lp(&mut buffer, "a");
        lp(&mut buffer, "a.name");
        lp(&mut buffer, "a description");
        lp(&mut buffer, r#"{"type":"object"}"#);
        buffer.extend_from_slice(&0_u64.to_le_bytes());
        buffer.push(b'f');
        lp(&mut buffer, "g");
        lp(&mut buffer, "read_only");
        buffer.extend_from_slice(&2_u64.to_le_bytes());
        for capability in ["fs_read", "fs_write"] {
            lp(&mut buffer, capability);
        }
        buffer.push(b't');
        buffer.extend_from_slice(&2_u64.to_le_bytes());
        for id in ["fs.list", "fs.read"] {
            lp(&mut buffer, id);
        }
        buffer.extend_from_slice(&2_u64.to_le_bytes());
        for id in ["memory.write", "session.search"] {
            lp(&mut buffer, id);
        }
        let expected =
            crate::context::canonical::blob_of(&[TOOL_POLICY_PREFIX.as_bytes(), &buffer].concat());
        assert_eq!(tool_policy_hash_with_group(&[one], Some(&group)), expected);
    }

    #[test]
    fn changing_the_sent_order_changes_the_hash() {
        let a = tool("a", serde_json::json!({"type": "object"}));
        let b = tool("b", serde_json::json!({"type": "object"}));
        assert_ne!(
            tool_policy_hash(&[a.clone(), b.clone()]),
            tool_policy_hash(&[b, a])
        );
    }

    #[test]
    fn object_key_order_does_not_change_the_hash_but_array_order_does() {
        let left = tool(
            "a",
            serde_json::json!({"properties": {"x": {"type": "string"}, "y": {"type": "integer"}}, "type": "object"}),
        );
        let right = tool(
            "a",
            serde_json::json!({"type": "object", "properties": {"y": {"type": "integer"}, "x": {"type": "string"}}}),
        );
        assert_eq!(tool_policy_hash(&[left]), tool_policy_hash(&[right]));

        let one = tool("a", serde_json::json!({"type": "object", "enum": [1, 2]}));
        let two = tool("a", serde_json::json!({"type": "object", "enum": [2, 1]}));
        assert_ne!(tool_policy_hash(&[one]), tool_policy_hash(&[two]));
    }

    #[test]
    fn an_empty_tool_set_still_hashes_the_prefix() {
        let expected = crate::context::canonical::blob_of(TOOL_POLICY_PREFIX.as_bytes());
        assert_eq!(tool_policy_hash(&[]), expected);
    }
}
