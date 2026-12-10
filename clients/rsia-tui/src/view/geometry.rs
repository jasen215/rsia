//! The geometry of the last full transcript frame (spec 60.13 §3.1).
//!
//! Selection hit-tests against the rows exactly as they were drawn, so the
//! renderer records the whole loaded document here as a by-product. Nothing in
//! this module mutates [`crate::TuiView`]: the input layer reads
//! [`last_frame_geometry`] instead.

use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::rc::Rc;

use ratatui::layout::Rect;

use crate::DetailLevel;
use crate::TuiView;
use crate::view::{FrameRow, MAX_TOOL_CARDS, TranscriptFrame, is_tool_card, transcript_frame};

thread_local! {
    /// The geometry of the most recent full frame on this thread.
    ///
    /// The renderer is the only writer; the input layer only reads it. A
    /// status-only frame clears it so a hit-test never uses a stale snapshot.
    /// `Rc` is enough: a TUI lives on one thread, and the input hot path must
    /// borrow the snapshot rather than clone the whole document.
    static LAST_FRAME: RefCell<Option<Rc<FrameGeometry>>> = const { RefCell::new(None) };
    /// The last full frame's scroll ceiling, kept when the row snapshot is
    /// invalidated by a status-only frame.
    static LAST_MAX_SCROLL: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    /// The editor rect of the most recent full layout on this thread.
    ///
    /// A status-only frame does not redraw the editor, so this survives it.
    /// A too-small frame clears it because no editor is drawn.
    static LAST_EDITOR: std::cell::Cell<Option<Rect>> = const { std::cell::Cell::new(None) };
}

/// The rows of the last full transcript frame and the window they occupied.
///
/// `rows` is the whole loaded document, not the visible slice: rows scrolled
/// out of the viewport stay addressable. `first_visible_row` is the index of
/// the top row of [`Self::area`].
#[derive(Debug, Clone)]
pub struct FrameGeometry {
    /// The transcript content rect in terminal coordinates.
    pub area: Rect,
    /// The index of the first row drawn in `area`.
    pub first_visible_row: usize,
    /// The layout version; scrolling does not change it.
    pub revision: u64,
    /// Every row of the loaded document, top to bottom.
    pub rows: Vec<FrameRow>,
}

/// The geometry recorded by the most recent full frame on this thread.
///
/// `None` before the first full frame and after a status-only frame. This
/// clones the snapshot; input handling should prefer
/// [`with_last_frame_geometry`] and borrow it instead.
#[must_use]
pub fn last_frame_geometry() -> Option<FrameGeometry> {
    with_last_frame_geometry(|geometry| geometry.cloned())
}

/// Runs `f` with the last frame's geometry borrowed for the duration.
///
/// The input hot path uses this so a mouse event does not copy the whole
/// document. The borrow must not cross a call that records or invalidates.
pub(crate) fn with_last_frame_geometry<R>(f: impl FnOnce(Option<&FrameGeometry>) -> R) -> R {
    LAST_FRAME.with(|slot| f(slot.borrow().as_deref()))
}

/// Builds the transcript frame and its geometry for `area`.
pub(crate) fn build(view: &TuiView, area: Rect) -> (TranscriptFrame, FrameGeometry) {
    let mut frame = transcript_frame(view, area.width);
    // Move the rows into the snapshot. Only `frame.lines` is read by the draw
    // path after this point, so cloning the whole document here would be a
    // second full copy of every line and text string per frame.
    let rows = std::mem::take(&mut frame.rows);
    let first_visible_row =
        first_visible_row(frame.lines.len(), area.height, view.transcript_scroll);
    let geometry = FrameGeometry {
        area,
        first_visible_row,
        revision: revision(view, area.width),
        rows,
    };
    (frame, geometry)
}

/// The index of the first row drawn in a window of `height` rows.
///
/// The view follows new output, so a scroll of zero starts at the newest full
/// window and each scrolled row moves the window up by one.
pub(crate) fn first_visible_row(lines: usize, height: u16, scroll: usize) -> usize {
    let height = usize::from(height);
    lines.saturating_sub(height).saturating_sub(scroll)
}

/// The largest useful scroll offset: the rows that can leave the window.
pub(crate) fn max_scroll(lines: usize, height: u16) -> usize {
    lines.saturating_sub(usize::from(height))
}

/// The layout version: everything that can change a row, never the viewport.
///
/// Scrolling and the spinner are deliberately absent, so a wheel scroll keeps
/// the revision and a selection survives it. Local cards are not hashed: they
/// render from `notes` on every frame and may sit mid-flow, so a new or moved
/// card changes rows without changing the revision.
pub(crate) fn revision(view: &TuiView, width: u16) -> u64 {
    let mut hasher = DefaultHasher::new();
    width.hash(&mut hasher);
    detail_code(view.detail).hash(&mut hasher);
    view.expanded_tool.hash(&mut hasher);

    let cards = view
        .page
        .nodes
        .iter()
        .filter(|node| is_tool_card(node))
        .count();
    cards.saturating_sub(MAX_TOOL_CARDS).hash(&mut hasher);

    for node in &view.page.nodes {
        node.id.hash(&mut hasher);
        node.revision.hash(&mut hasher);
    }
    hasher.finish()
}

/// A stable discriminant for [`DetailLevel`].
const fn detail_code(detail: DetailLevel) -> u8 {
    match detail {
        DetailLevel::Overview => 0,
        DetailLevel::Details => 1,
        DetailLevel::All => 2,
    }
}

/// Stores `geometry` as the last full frame's snapshot.
pub(crate) fn record(geometry: FrameGeometry) {
    LAST_MAX_SCROLL
        .with(|slot| slot.set(Some(max_scroll(geometry.rows.len(), geometry.area.height))));
    LAST_FRAME.with(|slot| *slot.borrow_mut() = Some(Rc::new(geometry)));
}

/// The last full frame's scroll ceiling, even after [`invalidate`].
pub(crate) fn last_max_transcript_scroll() -> Option<usize> {
    LAST_MAX_SCROLL.with(|slot| slot.get())
}

/// Drops the snapshot, so no hit-test can use a frame that is no longer drawn.
pub(crate) fn invalidate() {
    LAST_FRAME.with(|slot| *slot.borrow_mut() = None);
}

/// Stores the editor rect of the most recent full layout.
pub(crate) fn record_editor(rect: Rect) {
    LAST_EDITOR.with(|slot| slot.set(Some(rect)));
}

/// Drops the editor rect when no editor is drawn.
pub(crate) fn clear_editor() {
    LAST_EDITOR.with(|slot| slot.set(None));
}

/// The editor rect of the most recent full layout, if one is on screen.
#[must_use]
pub fn last_editor_rect() -> Option<Rect> {
    LAST_EDITOR.with(|slot| slot.get())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render_buffer;
    use rsia_protocol::{AgentId, SessionId, Timestamp, WorkspaceId};
    use rsia_ui_model::{UiBlock, UiFacts, UiNode, UiNodeId, UiNodeKind, UiPage};

    /// One assistant paragraph per input line, so a multi-line source is a
    /// transcript of several rows rather than one soft-wrapped paragraph.
    fn view_with_assistant(text: &str) -> crate::TuiView {
        let blocks = text
            .split('\n')
            .map(|line| UiBlock::Text(line.to_string()))
            .collect();
        let page = UiPage {
            session_id: SessionId::new(),
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            title: "geometry".to_string(),
            security_profile: None,
            last_seq: 0,
            nodes: vec![UiNode {
                id: UiNodeId("assistant".to_string()),
                seq: 0,
                turn_id: None,
                created_at: Timestamp::from_millis(0),
                revision: 1,
                kind: UiNodeKind::AssistantMessage {
                    blocks,
                    streaming: false,
                    error: None,
                },
            }],
            facts: UiFacts::default(),
            has_more: false,
            next_before_seq: None,
        };
        crate::TuiView {
            session: crate::SessionRef::from_page(&page),
            notes: Vec::new(),
            picker: crate::SessionPickerState::default(),
            model_picker: crate::ModelPickerState::default(),
            effort_picker: crate::EffortPickerState::default(),
            session_model: Default::default(),
            session_effort: Default::default(),
            page,
            connection: crate::ResumeStatus::Attached,
            draft: String::new(),
            draft_cursor: 0,
            draft_selection: None,
            shell_run: None,
            transcript_scroll: 0,
            detail: crate::DetailLevel::default(),
            spinner_frame: 0,
            panel: crate::PanelState::default(),
            expanded_tool: None,
            pending_load_older: false,
            approval: Default::default(),
            note: None,
            pending_submit: false,
            queued_inputs: Vec::new(),
            step_output_tokens: None,
            step_elapsed: None,
            copy: crate::copy::CopyState::default(),
            completion: crate::state::CompletionState::default(),
            skills: Vec::new(),
            skills_available: false,
            mcp_configured: None,
            replay_active: false,
            replay: None,
            catching_up: false,
            keybindings: rsia_keymap::DEFAULT_BINDINGS.to_vec(),
            agent: "agent".to_string(),
            workspace: "workspace".to_string(),
            directory: "workspace".to_string(),
            branch: None,
        }
    }

    #[test]
    fn geometry_covers_padding_free_text_and_full_width_lines() {
        let view = view_with_assistant("hello world");
        let buffer = render_buffer(&view, 40, 20);
        let _ = buffer;
        let geometry = last_frame_geometry().expect("a full frame records geometry");
        assert_eq!(geometry.area.width, 40);
        assert!(geometry.rows.iter().any(|row| row.text == "hello world"));
        assert!(geometry.rows.iter().all(|row| row.line.width() == 40));
    }

    #[test]
    fn scrolling_keeps_the_revision_but_moves_the_first_visible_row() {
        let source = (1..=14)
            .map(|n| format!("line {n}"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut view = view_with_assistant(&source);
        let _ = render_buffer(&view, 40, 12);
        let before = last_frame_geometry().expect("geometry");
        view.transcript_scroll = 2;
        let _ = render_buffer(&view, 40, 12);
        let after = last_frame_geometry().expect("geometry");
        assert_eq!(before.revision, after.revision);
        assert_eq!(after.first_visible_row + 2, before.first_visible_row);
        assert!(
            before.rows.len() > usize::from(before.area.height),
            "the snapshot covers the whole document, not just the window"
        );
    }

    #[test]
    fn changing_detail_changes_the_revision_without_scrolling() {
        let mut view = view_with_assistant("hello");
        let _ = render_buffer(&view, 40, 20);
        let before = last_frame_geometry().expect("geometry");
        view.detail = crate::DetailLevel::Details;
        let _ = render_buffer(&view, 40, 20);
        let after = last_frame_geometry().expect("geometry");
        assert_eq!(before.first_visible_row, after.first_visible_row);
        assert_ne!(before.revision, after.revision);
    }

    #[test]
    fn a_too_small_frame_does_not_record_geometry() {
        let view = view_with_assistant("hello");
        let _ = render_buffer(&view, 0, 0);
        assert!(last_frame_geometry().is_none());
    }

    #[test]
    fn a_status_only_frame_drops_the_snapshot() {
        let view = view_with_assistant("hello");
        let _ = render_buffer(&view, 40, 20);
        assert!(last_frame_geometry().is_some());
        let mut buffer = ratatui::buffer::Buffer::empty(ratatui::layout::Rect::new(0, 0, 40, 20));
        crate::render_status_only(&view, &mut buffer, 40, 20);
        assert!(last_frame_geometry().is_none());
    }

    #[test]
    fn a_full_frame_records_the_editor_rect() {
        let view = view_with_assistant("hello");
        let _ = render_buffer(&view, 40, 20);
        let plan = crate::layout::plan(Rect::new(0, 0, 40, 20), &view);
        assert_eq!(last_editor_rect(), Some(plan.editor));
    }

    #[test]
    fn a_too_small_frame_clears_the_editor_rect() {
        let view = view_with_assistant("hello");
        let _ = render_buffer(&view, 40, 20);
        assert!(last_editor_rect().is_some());
        let _ = render_buffer(&view, 0, 0);
        assert!(last_editor_rect().is_none());
    }

    #[test]
    fn a_status_only_frame_keeps_the_editor_rect() {
        let view = view_with_assistant("hello");
        let _ = render_buffer(&view, 40, 20);
        let rect = last_editor_rect();
        let mut buffer = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 40, 20));
        crate::render_status_only(&view, &mut buffer, 40, 20);
        assert_eq!(last_editor_rect(), rect);
    }

    #[test]
    fn max_scroll_is_the_document_minus_the_window() {
        assert_eq!(super::max_scroll(40, 12), 28);
        assert_eq!(super::max_scroll(3, 12), 0);
        assert_eq!(super::max_scroll(0, 0), 0);
    }

    #[test]
    fn the_scroll_ceiling_survives_a_status_only_frame() {
        super::LAST_MAX_SCROLL.with(|slot| slot.set(Some(28)));
        super::invalidate();
        assert_eq!(super::last_max_transcript_scroll(), Some(28));
    }
}
