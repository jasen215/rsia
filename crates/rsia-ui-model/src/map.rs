//! Mapping client notifications onto shared model deltas (spec 60.0 §6).
//!
//! The mapper is pure: it reads no file, clock, or request. It turns one
//! [`NotificationEnvelope`] into either a node upsert, a facts patch, or a
//! request for a fresh page. Facts-only events never create transcript nodes.

use rsia_protocol::{
    ApprovalSuggestionView, ContentBlock, ContextForm, MessageId, MessageRole,
    NotificationEnvelope, ToolCallId, TurnId,
};
use serde_json::Value;

use crate::project::{self, MessageView, NodeStamp, ToolResultView};
use crate::{
    CacheCountsView, CacheUsageView, InteractionOption, InteractionTone, InteractionView,
    NoticeLevel, TodoItemView, TodoView, ToolStatus, UiBlock, UiFactsPatch, UiNode, UiNodeId,
    UiNodeKind, UiPage, UiPatch, UsageView, apply_facts, sort_nodes,
};

/// What one notification produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyReport {
    /// A node or facts delta was applied locally.
    Applied,
    /// The notification could not be completed locally; fetch a page first.
    NeedsPage,
    /// A known event carried nothing this client can use.
    Ignored,
    /// The method is unknown to this build.
    Unknown,
}

/// The cumulative usage of the turn the step counters were last cut from.
#[derive(Debug, Clone, Copy, Default)]
struct UsageCursor {
    turn: Option<TurnId>,
    tokens_out: u64,
    wall_time_ms: u64,
}

/// The consecutive-unknown counter that drives the one-off diagnostic notice.
#[derive(Debug, Default)]
pub struct Mapper {
    unknown_streak: u32,
    /// The turn the replayed and live messages belong to, mirroring the page
    /// projection's `current_turn` (spec 60.8 §3.2).
    current_turn: Option<TurnId>,
    /// The last `message.completed` totals, used to cut one step's usage.
    usage_cursor: UsageCursor,
    /// User message ids observed since the last drain, so the TUI can clear a
    /// pending submission when the server echo arrives.
    user_messages: Vec<MessageId>,
}

/// The notice text emitted after five consecutive unknown methods.
pub const UNSUPPORTED_EVENT_NOTICE: &str = "[unsupported event]";

impl Mapper {
    /// A mapper with no history.
    pub fn new() -> Self {
        Self::default()
    }

    /// Drain the user message ids applied since the last call.
    pub fn take_user_messages(&mut self) -> Vec<MessageId> {
        std::mem::take(&mut self.user_messages)
    }

    /// Cut the step usage out of the turn-cumulative `message.completed.usage`.
    ///
    /// A `turn.started` cursor starts at zero, so the first completion of a
    /// started turn settles that step. Without `turn.started` (a rebuilt page
    /// or non-monotonic value) the first completion is only a baseline. The
    /// step is live-only: a rebuilt page may carry a `UsageView`, and the turn
    /// cursor survives a page replacement, so a missed step folds into the next
    /// difference instead of being counted twice.
    fn apply_completed_usage(&mut self, page: &mut UiPage, envelope: &NotificationEnvelope) {
        let payload = &envelope.payload;
        let turn = payload_turn_id(envelope, payload);
        let budget = payload.get("usage").and_then(|usage| usage.get("budget"));
        let tokens_out = budget
            .and_then(|budget| budget.get("tokens_out"))
            .and_then(Value::as_u64);
        let wall_time_ms = budget
            .and_then(|budget| budget.get("wall_time_ms"))
            .and_then(Value::as_u64);

        let usage = page.facts.usage.get_or_insert_with(UsageView::default);
        let (Some(turn), Some(tokens_out), Some(wall_time_ms)) = (turn, tokens_out, wall_time_ms)
        else {
            usage.step_output_tokens = None;
            usage.step_wall_time_ms = None;
            self.usage_cursor = UsageCursor::default();
            return;
        };

        let same_turn = self.usage_cursor.turn == Some(turn);
        let monotonic = tokens_out >= self.usage_cursor.tokens_out
            && wall_time_ms >= self.usage_cursor.wall_time_ms;
        if same_turn && monotonic {
            usage.step_output_tokens = Some(tokens_out - self.usage_cursor.tokens_out);
            usage.step_wall_time_ms = Some(wall_time_ms - self.usage_cursor.wall_time_ms);
        } else {
            usage.step_output_tokens = None;
            usage.step_wall_time_ms = None;
        }
        self.usage_cursor = UsageCursor {
            turn: Some(turn),
            tokens_out,
            wall_time_ms,
        };
    }

    /// Apply one `message.created` payload onto `page`.
    ///
    /// Returns false only when a required key is malformed; the caller then
    /// reports `Ignored`, which still advances the watermark.
    fn apply_message_created(
        &mut self,
        page: &mut UiPage,
        envelope: &NotificationEnvelope,
    ) -> bool {
        let payload = &envelope.payload;
        let Some(id) = payload
            .get("message_id")
            .and_then(Value::as_str)
            .and_then(|text| MessageId::parse(text).ok())
        else {
            return false;
        };
        let Ok(role) = serde_json::from_value::<MessageRole>(
            payload.get("role").cloned().unwrap_or(Value::Null),
        ) else {
            return false;
        };
        let content: Vec<ContentBlock> = payload
            .get("content")
            .and_then(|value| serde_json::from_value(value.clone()).ok())
            .unwrap_or_default();
        let producer = payload
            .get("producer")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let form: Option<ContextForm> = payload
            .get("form")
            .and_then(|value| serde_json::from_value(value.clone()).ok());
        let tool_call_id = payload
            .get("tool_call_id")
            .and_then(Value::as_str)
            .and_then(|text| ToolCallId::parse(text).ok());
        let is_error = payload
            .get("is_error")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let stamp = payload_stamp(envelope, self.current_turn, page);
        let view = MessageView {
            id,
            role,
            content: &content,
            producer,
            form,
            tool_call_id,
            is_error,
        };
        match role {
            MessageRole::User => {
                if project::project_user(&mut page.nodes, &view, stamp).is_some() {
                    self.user_messages.push(id);
                }
            }
            MessageRole::Assistant => {
                project::project_assistant(&mut page.nodes, &view, stamp);
            }
            MessageRole::Tool => {
                let Some(call_id) = tool_call_id else {
                    return false;
                };
                let result: ToolResultView = payload
                    .get("result")
                    .and_then(|value| serde_json::from_value(value.clone()).ok())
                    .unwrap_or(ToolResultView {
                        summary: String::new(),
                        truncated: false,
                        bash: None,
                    });
                // The durable message is also a terminal frame: it must not
                // rewrite a terminal card's status or body. In production it
                // arrives before the live-only `tool.result`.
                let incoming = project::result_status(is_error);
                if let Some(existing) = tool_node(page, &call_id)
                    && tool_frame_dropped_logged(
                        existing,
                        stamp.seq,
                        incoming,
                        Some(&result.summary),
                        Some(result.truncated),
                        &call_id,
                    )
                {
                    return false;
                }
                project::project_tool_result(&mut page.nodes, call_id, is_error, &result, stamp);
            }
            MessageRole::System | MessageRole::Developer => {}
        }
        sort_nodes(&mut page.nodes);
        true
    }

    /// Maps one session notification onto `page`.
    pub fn apply(&mut self, page: &mut UiPage, envelope: &NotificationEnvelope) -> ApplyReport {
        self.apply_with_replay(page, envelope, false)
    }

    /// Maps one notification, telling the mapper whether it is a replayed one.
    ///
    /// A replayed `turn.started` must not zero the usage cursor: the page is
    /// rebuilding mid-turn, and the next live completion has to stay a
    /// baseline instead of presenting the whole turn as one step.
    pub fn apply_with_replay(
        &mut self,
        page: &mut UiPage,
        envelope: &NotificationEnvelope,
        replaying: bool,
    ) -> ApplyReport {
        let payload = &envelope.payload;
        if rsia_protocol::methods::NotificationSpec::find(&envelope.method).is_some() {
            self.unknown_streak = 0;
        }

        let report = match envelope.method.as_str() {
            "message.created" => {
                if self.apply_message_created(page, envelope) {
                    ApplyReport::Applied
                } else {
                    ApplyReport::Ignored
                }
            }
            "compaction.created" => {
                let summary = payload.get("summary").and_then(Value::as_str).unwrap_or("");
                let tokens_before = payload
                    .get("tokens_before")
                    .and_then(Value::as_u64)
                    .unwrap_or_default();
                upsert_node(
                    page,
                    project::compaction_node(
                        payload_stamp(envelope, self.current_turn, page),
                        summary,
                        tokens_before,
                    ),
                );
                ApplyReport::Applied
            }
            "notice.appended" => {
                let text = payload
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let kind = payload
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                upsert_node(
                    page,
                    project::notice_node_with(
                        payload_stamp(envelope, self.current_turn, page),
                        project::notice_level(kind),
                        text,
                    ),
                );
                ApplyReport::Applied
            }
            "event.appended" => {
                let kind = payload
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if matches!(kind, "rewind" | "reset") {
                    ApplyReport::NeedsPage
                } else {
                    ApplyReport::Ignored
                }
            }
            "message.delta" => match message_delta(page, envelope) {
                DeltaOutcome::Node { node } => {
                    upsert_node(page, *node);
                    ApplyReport::Applied
                }
                DeltaOutcome::NeedsPage => ApplyReport::NeedsPage,
                DeltaOutcome::Ignored => ApplyReport::Ignored,
            },
            "message.completed" => {
                self.apply_completed_usage(page, envelope);
                if let Some(tokens) = payload.get("context_tokens").and_then(Value::as_u64)
                    && let Some(usage) = page.facts.usage.as_mut()
                {
                    usage.context_tokens = Some(tokens);
                }
                let node = payload_message_id(envelope, payload)
                    .and_then(|message_id| message_completed(page, &message_id));
                if let Some(node) = node {
                    // The persisted content arrives through `message.created`;
                    // this live-only frame only ends the stream and records
                    // usage, so it never rewrites the node's `seq`.
                    upsert_node(page, node);
                    ApplyReport::Applied
                } else {
                    // A missing assistant node is expected, not a stale page:
                    // the projection deliberately omits an empty assistant
                    // bubble that carries only tool calls (spec 60.0 §4/§6 and
                    // the recorded tool-call-only ruling). A stale page cannot
                    // be fixed by refetching, so this must stay Ignored.
                    ApplyReport::Ignored
                }
            }
            "tool.call" => {
                if let Some(node) = tool_call(page, envelope) {
                    upsert_node(page, node);
                    ApplyReport::Applied
                } else {
                    ApplyReport::Ignored
                }
            }
            "tool.result" => {
                if let Some(node) = tool_result(page, envelope) {
                    upsert_node(page, node);
                    ApplyReport::Applied
                } else {
                    ApplyReport::Ignored
                }
            }
            "turn.started" => {
                let mut patch = UiFactsPatch::default();
                if let Some(turn) = payload_turn_id(envelope, payload) {
                    patch.active_turn = UiPatch::Set(turn);
                    self.current_turn = Some(turn);
                    // The turn-cumulative counters start at zero, so the first
                    // completion can settle that step instead of only serving
                    // as a baseline. A replayed start did not happen just now,
                    // so it leaves the cursor where the live stream put it.
                    if !replaying {
                        self.usage_cursor = UsageCursor {
                            turn: Some(turn),
                            ..UsageCursor::default()
                        };
                    }
                }
                apply_facts(&mut page.facts, patch);
                ApplyReport::Applied
            }
            "turn.finished" => {
                if payload.get("reason").and_then(Value::as_str) == Some("failed") {
                    let text = payload
                        .get("error_code")
                        .and_then(Value::as_str)
                        .map_or_else(
                            || "turn failed: unknown".to_string(),
                            |code| format!("turn failed: {code}"),
                        );
                    let turn = payload_turn_id(envelope, payload).or(self.current_turn);
                    upsert_node(
                        page,
                        project::notice_node_with(
                            payload_stamp(envelope, turn, page),
                            NoticeLevel::Error,
                            text,
                        ),
                    );
                }
                self.current_turn = None;
                let mut patch = UiFactsPatch {
                    active_turn: UiPatch::Clear,
                    ..UiFactsPatch::default()
                };
                if let Some(usage) = usage_from(payload.get("usage"), page.facts.usage.as_ref()) {
                    patch.usage = UiPatch::Set(usage);
                }
                apply_facts(&mut page.facts, patch);
                ApplyReport::Applied
            }
            "session.warning" => {
                let text = payload
                    .get("message")
                    .and_then(Value::as_str)
                    .or_else(|| payload.get("code").and_then(Value::as_str))
                    .unwrap_or("session warning")
                    .to_string();
                let seq = envelope.seq.unwrap_or(page.last_seq);
                upsert_node(
                    page,
                    UiNode {
                        id: UiNodeId(format!("event:{}", envelope.event_id)),
                        seq,
                        turn_id: envelope.turn_id,
                        created_at: envelope.created_at,
                        revision: 1,
                        kind: UiNodeKind::Notice {
                            level: NoticeLevel::Warning,
                            text,
                        },
                    },
                );
                ApplyReport::Applied
            }
            "approval.requested" => {
                let id = payload
                    .get("approval_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                // The page facts name the tool; the producer's `kind` is only a
                // fallback for older payloads that carry no tool id.
                let title = payload
                    .get("tool_id")
                    .or_else(|| payload.get("kind"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let detail = payload
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                // A live request carries the same optional fields a replayed
                // `PendingApprovalView` does (spec 45.2 §3.8), so the modal can
                // offer `a` with the server's exact matcher summary.
                let can_remember = payload.get("can_remember").and_then(Value::as_bool);
                let can_remember_session =
                    payload.get("can_remember_session").and_then(Value::as_bool);
                let suggestions: Vec<ApprovalSuggestionView> = payload
                    .get("suggestions")
                    .and_then(|value| serde_json::from_value(value.clone()).ok())
                    .unwrap_or_default();
                // A malformed or absent display decodes to `None` so an older
                // producer still yields a usable approval surface.
                let display = payload
                    .get("display")
                    .and_then(|value| serde_json::from_value(value.clone()).ok());
                apply_facts(
                    &mut page.facts,
                    UiFactsPatch {
                        pending_interaction: UiPatch::Set(InteractionView {
                            id: id.to_string(),
                            title: title.to_string(),
                            detail: detail.to_string(),
                            options: approval_options(
                                can_remember == Some(true),
                                can_remember_session == Some(true),
                                suggestions
                                    .first()
                                    .map(|suggestion| suggestion.summary.clone()),
                            ),
                            can_remember,
                            can_remember_session,
                            suggestions,
                            display,
                        }),
                        ..UiFactsPatch::default()
                    },
                );
                ApplyReport::Applied
            }
            "approval.decided" => {
                let decided = payload.get("approval_id").and_then(Value::as_str);
                let matches = match (&page.facts.pending_interaction, decided) {
                    (Some(pending), Some(id)) => pending.id == id,
                    (Some(_), None) => true,
                    (None, _) => false,
                };
                if matches {
                    apply_facts(
                        &mut page.facts,
                        UiFactsPatch {
                            pending_interaction: UiPatch::Clear,
                            ..UiFactsPatch::default()
                        },
                    );
                }
                ApplyReport::Applied
            }
            "attachment.opened" | "attachment.closed" => ApplyReport::Ignored,
            "todo.updated" => match todo_view(payload) {
                Some(todo) => {
                    apply_facts(
                        &mut page.facts,
                        UiFactsPatch {
                            todo: UiPatch::Set(todo),
                            ..UiFactsPatch::default()
                        },
                    );
                    ApplyReport::Applied
                }
                None => return ApplyReport::NeedsPage,
            },
            _ => {
                self.unknown_streak = self.unknown_streak.saturating_add(1);
                if self.unknown_streak == 5 {
                    let seq = envelope.seq.unwrap_or(page.last_seq);
                    upsert_node(
                        page,
                        UiNode {
                            id: UiNodeId(format!("event:{}", envelope.event_id)),
                            seq,
                            turn_id: envelope.turn_id,
                            created_at: envelope.created_at,
                            revision: 1,
                            kind: UiNodeKind::Notice {
                                level: NoticeLevel::Info,
                                text: UNSUPPORTED_EVENT_NOTICE.into(),
                            },
                        },
                    );
                }
                ApplyReport::Unknown
            }
        };

        // Applied and ignored session envelopes advance the watermark so attach
        // resumption does not replay them. `NeedsPage` waits for the page and an
        // unknown method is not evidence that this client can move past it.
        if matches!(report, ApplyReport::Applied | ApplyReport::Ignored)
            && let Some(seq) = envelope.seq
        {
            page.last_seq = page.last_seq.max(seq);
        }
        report
    }
}

/// Applies one node in place, keeping at most one node per id and the highest
/// revision. This mirrors [`crate::apply_node`] without cloning the page.
fn upsert_node(page: &mut UiPage, node: UiNode) {
    crate::reducer::upsert_node(&mut page.nodes, node);
    sort_nodes(&mut page.nodes);
}

fn payload_stamp(
    envelope: &NotificationEnvelope,
    turn_id: Option<TurnId>,
    page: &UiPage,
) -> NodeStamp {
    NodeStamp {
        seq: envelope.seq.unwrap_or(page.last_seq),
        event_id: envelope.event_id,
        turn_id,
        created_at: envelope.created_at,
    }
}

fn payload_turn_id(envelope: &NotificationEnvelope, payload: &Value) -> Option<TurnId> {
    payload
        .get("turn_id")
        .and_then(Value::as_str)
        .and_then(|text| TurnId::parse(text).ok())
        .or(envelope.turn_id)
}

fn payload_message_id(envelope: &NotificationEnvelope, payload: &Value) -> Option<String> {
    payload
        .get("message_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| envelope.message_id.map(|id| id.to_string()))
}

fn assistant_node<'a>(page: &'a UiPage, message_id: &str) -> Option<&'a UiNode> {
    page.nodes.iter().rev().find(|node| {
        node.id.0.strip_prefix("message:") == Some(message_id)
            && matches!(node.kind, UiNodeKind::AssistantMessage { .. })
    })
}

/// What one delta produced locally.
enum DeltaOutcome {
    Node { node: Box<UiNode> },
    NeedsPage,
    Ignored,
}

/// Builds the next assistant node for one delta.
///
/// A suffix with no retained prefix cannot be rendered in order. When no node
/// exists yet, the caller must refetch the page; when a node exists, the gap is
/// dropped.
fn message_delta(page: &UiPage, envelope: &NotificationEnvelope) -> DeltaOutcome {
    let Some(message_id) = payload_message_id(envelope, &envelope.payload) else {
        return DeltaOutcome::Ignored;
    };
    let payload = &envelope.payload;
    let offset = payload
        .get("offset")
        .and_then(Value::as_u64)
        .and_then(|offset| usize::try_from(offset).ok())
        .unwrap_or_default();
    let text = payload
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let existing = assistant_node(page, &message_id);
    if existing.is_none() && offset != 0 {
        // Stream frames are not replayed, so a mid-stream attach first sees a
        // suffix. Never synthesize a node from it; refetch `session.ui_page`.
        return DeltaOutcome::NeedsPage;
    }

    let (seq, created_at, turn_id, revision, mut blocks) = match existing {
        Some(existing) => {
            let blocks = match &existing.kind {
                UiNodeKind::AssistantMessage { blocks, .. } => blocks.clone(),
                _ => Vec::new(),
            };
            (
                existing.seq,
                existing.created_at,
                existing.turn_id,
                existing.revision.saturating_add(1),
                blocks,
            )
        }
        None => (
            envelope.seq.unwrap_or(page.last_seq),
            envelope.created_at,
            payload_turn_id(envelope, payload),
            1,
            Vec::new(),
        ),
    };

    // With an existing node, a gap means an earlier prefix was dropped. Drop
    // this delta instead of rendering text out of order.
    if !append_text(&mut blocks, offset, text) {
        return DeltaOutcome::Ignored;
    }

    DeltaOutcome::Node {
        node: Box::new(UiNode {
            id: UiNodeId(format!("message:{message_id}")),
            seq,
            turn_id,
            created_at,
            revision,
            kind: UiNodeKind::AssistantMessage {
                blocks,
                streaming: true,
                error: None,
            },
        }),
    }
}

/// Places `text` at the UTF-8 byte `offset`.
///
/// Returns false when the offset skips ahead of the retained text or lands
/// inside a multi-byte character.
fn append_text(blocks: &mut Vec<UiBlock>, offset: usize, text: &str) -> bool {
    match blocks.iter_mut().find_map(|block| match block {
        UiBlock::Text(current) => Some(current),
        UiBlock::Reasoning(_) => None,
    }) {
        Some(current) => {
            if offset > current.len() || !current.is_char_boundary(offset) {
                return false;
            }
            current.truncate(offset);
            current.push_str(text);
        }
        None => {
            if offset != 0 {
                return false;
            }
            blocks.push(UiBlock::Text(text.to_string()));
        }
    }
    true
}

fn message_completed(page: &UiPage, message_id: &str) -> Option<UiNode> {
    let existing = assistant_node(page, message_id)?;
    let blocks = match &existing.kind {
        UiNodeKind::AssistantMessage { blocks, .. } => blocks.clone(),
        _ => return None,
    };
    Some(UiNode {
        id: existing.id.clone(),
        seq: existing.seq,
        turn_id: existing.turn_id,
        created_at: existing.created_at,
        revision: existing.revision.saturating_add(1),
        kind: UiNodeKind::AssistantMessage {
            blocks,
            streaming: false,
            error: None,
        },
    })
}

fn tool_call(page: &UiPage, envelope: &NotificationEnvelope) -> Option<UiNode> {
    let payload = &envelope.payload;
    let call_id = payload.get("tool_call_id").and_then(Value::as_str)?;
    let call_id = ToolCallId::parse(call_id).ok()?;
    let existing = tool_node(page, &call_id);
    if let Some(existing) = existing
        && tool_frame_dropped_logged(
            existing,
            envelope.seq.unwrap_or(page.last_seq),
            ToolStatus::Running,
            None,
            None,
            &call_id,
        )
    {
        return None;
    }
    let parent_call_id = payload
        .get("parent_call_id")
        .and_then(Value::as_str)
        .and_then(|text| ToolCallId::parse(text).ok());
    let tool = payload
        .get("tool_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let args_preview = payload
        .get("args_preview")
        .and_then(Value::as_str)
        .unwrap_or_default();
    // A repeated `tool.call` updates the same card. It must not erase the
    // body, elapsed time, or receipt a later frame already delivered.
    let (elapsed_ms, result_summary, truncated, receipt) = match existing.map(|node| &node.kind) {
        Some(UiNodeKind::ToolCall {
            elapsed_ms,
            result_summary,
            truncated,
            receipt,
            ..
        }) => (*elapsed_ms, result_summary.clone(), *truncated, *receipt),
        _ => (None, String::new(), false, None),
    };
    Some(UiNode {
        id: UiNodeId(format!("call:{call_id}")),
        seq: existing
            .map(|node| node.seq)
            .unwrap_or_else(|| envelope.seq.unwrap_or(page.last_seq)),
        turn_id: existing
            .and_then(|node| node.turn_id)
            .or_else(|| payload_turn_id(envelope, payload)),
        created_at: existing
            .map(|node| node.created_at)
            .unwrap_or(envelope.created_at),
        revision: existing
            .map(|node| node.revision.saturating_add(1))
            .unwrap_or(1),
        kind: UiNodeKind::ToolCall {
            call_id,
            parent_call_id,
            tool: tool.to_string(),
            args_summary: crate::tool::args_summary_preview(tool, args_preview),
            status: ToolStatus::Running,
            elapsed_ms,
            result_summary,
            truncated,
            receipt,
        },
    })
}

fn tool_result(page: &UiPage, envelope: &NotificationEnvelope) -> Option<UiNode> {
    let payload = &envelope.payload;
    let call_id = payload.get("tool_call_id").and_then(Value::as_str)?;
    let call_id = ToolCallId::parse(call_id).ok()?;
    let existing = tool_node(page, &call_id);

    let incoming = tool_status(
        payload
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    );
    // The daemon's live-only `tool.result` carries no summary. An absent key
    // must preserve the summary `message.created` already delivered.
    let incoming_summary = payload
        .get("result_summary")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let incoming_truncated = payload.get("truncated").and_then(Value::as_bool);

    if let Some(existing) = existing
        && tool_frame_dropped_logged(
            existing,
            envelope.seq.unwrap_or(page.last_seq),
            incoming,
            incoming_summary.as_deref(),
            incoming_truncated,
            &call_id,
        )
    {
        return None;
    }

    let (
        tool,
        args_summary,
        parent_call_id,
        elapsed_ms,
        receipt,
        previous_summary,
        previous_truncated,
        revision,
        seq,
        created_at,
        turn_id,
    ) = match existing {
        Some(node) => match &node.kind {
            UiNodeKind::ToolCall {
                tool,
                args_summary,
                parent_call_id,
                elapsed_ms,
                receipt,
                result_summary,
                truncated,
                ..
            } => (
                tool.clone(),
                args_summary.clone(),
                *parent_call_id,
                *elapsed_ms,
                *receipt,
                result_summary.clone(),
                *truncated,
                node.revision.saturating_add(1),
                node.seq,
                node.created_at,
                node.turn_id,
            ),
            _ => return None,
        },
        None => (
            String::new(),
            String::new(),
            None,
            None,
            None,
            String::new(),
            false,
            1,
            envelope.seq.unwrap_or(page.last_seq),
            envelope.created_at,
            payload_turn_id(envelope, payload),
        ),
    };

    // The gate above rejects every terminal regression, so the incoming
    // status is authoritative. A status-only frame must not erase text it did
    // not carry.
    let (result_summary, truncated) = match (incoming_summary, incoming_truncated) {
        (Some(summary), truncated) => (summary, truncated.unwrap_or(false)),
        _ => (previous_summary, previous_truncated),
    };

    Some(UiNode {
        id: UiNodeId(format!("call:{call_id}")),
        seq,
        turn_id,
        created_at,
        revision,
        kind: UiNodeKind::ToolCall {
            call_id,
            parent_call_id,
            tool,
            args_summary,
            status: incoming,
            elapsed_ms,
            result_summary,
            truncated,
            receipt,
        },
    })
}

fn tool_node<'a>(page: &'a UiPage, call_id: &ToolCallId) -> Option<&'a UiNode> {
    let expected = format!("call:{call_id}");
    page.nodes.iter().rev().find(|node| {
        node.id.0 == expected
            && matches!(
                &node.kind,
                UiNodeKind::ToolCall { call_id: id, .. } if id == call_id
            )
    })
}

/// Whether a tool frame must be discarded for `existing`.
///
/// Rule 3: a `seq` below the retained node's `seq` is late.
/// Rule 5 / S3: a terminal card rejects every non-terminal frame, and accepts
/// another terminal frame only when the status and body are identical.
fn tool_frame_dropped(
    existing: &UiNode,
    seq: u64,
    incoming: ToolStatus,
    summary: Option<&str>,
    truncated: Option<bool>,
) -> bool {
    if seq < existing.seq {
        return true;
    }
    let UiNodeKind::ToolCall {
        status: previous,
        result_summary,
        truncated: previous_truncated,
        ..
    } = &existing.kind
    else {
        return false;
    };
    if !previous.is_terminal() {
        return false;
    }
    if !incoming.is_terminal() || incoming != *previous {
        return true;
    }
    let same_summary = summary.is_none_or(|summary| summary == result_summary);
    let same_truncation = truncated.is_none_or(|truncated| truncated == *previous_truncated);
    !(same_summary && same_truncation)
}

/// [`tool_frame_dropped`] plus the rule-3/rule-5 debug line.
fn tool_frame_dropped_logged(
    existing: &UiNode,
    seq: u64,
    incoming: ToolStatus,
    summary: Option<&str>,
    truncated: Option<bool>,
    call_id: &ToolCallId,
) -> bool {
    if !tool_frame_dropped(existing, seq, incoming, summary, truncated) {
        return false;
    }
    debug_tool_drop(existing, call_id, incoming);
    true
}

fn debug_tool_drop(existing: &UiNode, call_id: &ToolCallId, incoming: ToolStatus) {
    if let UiNodeKind::ToolCall { tool, status, .. } = &existing.kind {
        tracing::debug!(
            tool = %tool,
            call = %call_id,
            from = %status.as_str(),
            to = %incoming.as_str(),
            "dropped tool frame"
        );
    }
}

fn tool_status(text: &str) -> ToolStatus {
    match text {
        "queued" => ToolStatus::Queued,
        "preparing" => ToolStatus::Preparing,
        "running" => ToolStatus::Running,
        "ok" => ToolStatus::Ok,
        // The daemon's `tool.result` vocabulary is `ok` / `error`; keep the
        // richer spellings for forward compatibility.
        "error" | "failed" => ToolStatus::Failed,
        "denied" => ToolStatus::Denied,
        "timeout" => ToolStatus::Timeout,
        "cancelled" => ToolStatus::Cancelled,
        _ => ToolStatus::Unknown,
    }
}

/// Maps the `turn.finished` payload's `TurnUsage` onto the status bar view.
///
/// The producer sends `{budget:{tokens_in,tokens_out,cost_micros,...},
/// cache_read_tokens, cache_write_tokens, estimated}` or `null`. The context
/// window is not part of that payload, so an existing value is preserved.
fn usage_from(value: Option<&Value>, previous: Option<&UsageView>) -> Option<UsageView> {
    // A null or absent usage means the turn reported no counters at all. Keep
    // the last known counters and the session cache scope, but drop the turn
    // scope so a cancelled or failed turn cannot keep the previous turn's
    // percentage on screen (spec 4.2.3).
    let Some(value) = value.filter(|value| !value.is_null()) else {
        let mut usage = previous.cloned()?;
        let session = usage.cache.as_ref().and_then(|cache| cache.session);
        usage.cache = session.map(|session| CacheUsageView {
            session: Some(session),
            turn: None,
        });
        return Some(usage);
    };
    let budget = value.get("budget");
    let mut usage = previous.cloned().unwrap_or_default();
    if let Some(tokens_out) = budget
        .and_then(|budget| budget.get("tokens_out"))
        .and_then(Value::as_u64)
    {
        usage.output_tokens = Some(tokens_out);
    }
    let cache_read_tokens = value.get("cache_read_tokens").and_then(Value::as_u64);
    // An omitted cache field means the provider did not report it for this
    // turn, so the previous turn's value must not survive.
    usage.cached_tokens = cache_read_tokens;
    // The turn scope comes from this payload only; an estimated turn has no
    // trustworthy counters, so it reports no turn cache instead of zeros.
    let estimated = value
        .get("estimated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let prompt_tokens = budget
        .and_then(|budget| budget.get("tokens_in"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let turn = if estimated {
        None
    } else {
        CacheCountsView::new(
            cache_read_tokens,
            value.get("cache_write_tokens").and_then(Value::as_u64),
            prompt_tokens,
        )
    };
    // The session scope is a `session.ui_page` snapshot; a live turn must
    // carry it through unchanged rather than accumulate it.
    let session = usage.cache.as_ref().and_then(|cache| cache.session);
    usage.cache = (session.is_some() || turn.is_some()).then_some(CacheUsageView { session, turn });
    // A zero cost means "not priced", not "free"; surface it as unknown.
    usage.cost_micros = budget
        .and_then(|budget| budget.get("cost_micros"))
        .and_then(Value::as_u64)
        .filter(|micros| *micros != 0);
    Some(usage)
}

fn approval_options(
    allow_project: bool,
    allow_session: bool,
    project_label: Option<String>,
) -> Vec<InteractionOption> {
    let mut options = vec![
        InteractionOption {
            id: "allow_once".into(),
            label: "Allow once".into(),
            tone: None,
        },
        InteractionOption {
            id: "deny".into(),
            label: "Deny".into(),
            tone: Some(InteractionTone::Danger),
        },
    ];
    let label = project_label.as_deref().unwrap_or("Always allow");
    // A session choice with no suggestion remembers the exact call, so its
    // label must not read as a persistent rule (spec 302 §2.1 item 8).
    let session_label = project_label.as_deref().unwrap_or("Allow for this session");
    // The label is the server's rule summary, so the row names the exact
    // matcher the option will store (spec 45.2 §3.9).
    let mut insert_at = 1;
    if allow_project {
        options.insert(
            insert_at,
            InteractionOption {
                id: "always_allow".into(),
                label: label.to_owned(),
                tone: None,
            },
        );
        insert_at += 1;
    }
    if allow_session {
        options.insert(
            insert_at,
            InteractionOption {
                id: "allow_session".into(),
                label: session_label.to_owned(),
                tone: None,
            },
        );
    }
    options
}

fn todo_view(payload: &Value) -> Option<TodoView> {
    let todos = payload.get("todos").filter(|value| !value.is_null())?;
    let version = payload.get("version")?.as_u64()?;
    let fingerprint = payload.get("fingerprint")?.as_str()?.to_string();
    let item_count = payload.get("item_count")?.as_u64()?;
    let items: Vec<TodoItemView> = serde_json::from_value(todos.clone()).ok()?;
    if items.len() as u64 != item_count {
        return None;
    }
    Some(TodoView {
        version,
        items,
        fingerprint,
    })
}
