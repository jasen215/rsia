//! The pure reducer from a `UiPage` and a `UiDelta` to the next `UiPage`.
//!
//! The reducer reads no file, clock, request, or channel. Node identity is
//! [`UiNodeId`]; an update carrying a lower or equal revision is dropped, and
//! the node list stays ordered by `(seq, id)`.

use crate::{UiDelta, UiNode, UiPage, apply_facts};

/// Applies one delta to a page.
pub fn apply(mut page: UiPage, delta: UiDelta) -> UiPage {
    match delta {
        UiDelta::NodeUpsert { node } => apply_node(page, node),
        UiDelta::FactsPatch { patch } => {
            apply_facts(&mut page.facts, patch);
            page
        }
        UiDelta::Reset { page } => page,
    }
}

/// Applies one node, keeping at most one node per id and the highest revision.
///
/// A node whose revision is not newer than the retained one is dropped without
/// advancing `last_seq`, so `last_seq` only covers applied nodes.
pub fn apply_node(mut page: UiPage, node: UiNode) -> UiPage {
    let seq = node.seq;
    if upsert_node(&mut page.nodes, node) {
        page.last_seq = page.last_seq.max(seq);
        sort_nodes(&mut page.nodes);
    }
    page
}

/// Keeps at most one node per id and the highest revision.
///
/// Returns true when the node was written, false when a retained revision was
/// already at least as new. The caller sorts once after a batch of upserts.
pub(crate) fn upsert_node(nodes: &mut Vec<UiNode>, node: UiNode) -> bool {
    match nodes.iter_mut().find(|existing| existing.id == node.id) {
        Some(existing) if existing.revision >= node.revision => false,
        Some(existing) => {
            *existing = node;
            true
        }
        None => {
            nodes.push(node);
            true
        }
    }
}

/// Sorts nodes by `(seq, rank, id)` in place.
pub fn sort_nodes(nodes: &mut [UiNode]) {
    nodes.sort_by(|a, b| {
        a.seq
            .cmp(&b.seq)
            .then_with(|| node_rank(&a.kind).cmp(&node_rank(&b.kind)))
            .then_with(|| a.id.0.cmp(&b.id.0))
    });
}

/// The within-`seq` rank: an assistant message's text precedes the tool calls
/// projected from the same message. Tool cards sort after textual nodes; the
/// id breaks ties inside one rank.
#[must_use]
pub fn node_rank(kind: &crate::UiNodeKind) -> u8 {
    match kind {
        crate::UiNodeKind::ToolCall { .. } | crate::UiNodeKind::BashExecution { .. } => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use rsia_protocol::Timestamp;

    use super::*;
    use crate::{UiNodeId, UiNodeKind};

    fn node(id: &str, seq: u64, revision: u32) -> UiNode {
        UiNode {
            id: UiNodeId(id.into()),
            seq,
            turn_id: None,
            created_at: Timestamp::from_millis(0),
            revision,
            kind: UiNodeKind::Unsupported {
                kind: "test".into(),
            },
        }
    }

    #[test]
    fn sort_nodes_orders_by_seq_then_id() {
        let mut nodes = vec![node("c", 2, 1), node("b", 1, 1), node("a", 1, 1)];
        sort_nodes(&mut nodes);
        assert_eq!(
            nodes.iter().map(|n| n.id.0.as_str()).collect::<Vec<_>>(),
            ["a", "b", "c"]
        );
    }

    #[test]
    fn a_message_precedes_its_tool_calls_at_the_same_seq() {
        let mut call = node("call:02", 1, 1);
        call.kind = crate::UiNodeKind::ToolCall {
            call_id: rsia_protocol::ToolCallId::new(),
            parent_call_id: None,
            tool: "fs_read".into(),
            args_summary: String::new(),
            status: crate::ToolStatus::Running,
            elapsed_ms: None,
            result_summary: String::new(),
            truncated: false,
            receipt: None,
        };
        let mut message = node("message:01", 1, 1);
        message.kind = crate::UiNodeKind::AssistantMessage {
            blocks: Vec::new(),
            streaming: false,
            error: None,
        };
        let mut nodes = vec![call, message];
        sort_nodes(&mut nodes);
        assert_eq!(nodes[0].id.0, "message:01");
    }
}
