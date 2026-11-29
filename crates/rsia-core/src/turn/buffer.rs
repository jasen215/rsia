//! The delta buffer and its backpressure rules (spec 38 rule 4).
//!
//! The buffer is the sink's only state. It keeps the pending frame text, an
//! absolute byte offset for the first pending byte, a monotonic revision, the
//! full visible text used for termination checks, and the reasoning text used
//! only for partial messages. It never blocks and never errors.

use super::outcome::{DELTA_PENDING_MAX_BYTES, MAX_STREAM_OUTPUT_BYTES};

/// One coalesced delta ready for the notifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaFrame {
    /// Increments once per emitted frame, starting at zero.
    pub revision: u32,
    /// The absolute byte offset of `text` in the message's visible text.
    pub offset: u64,
    /// The coalesced text, always a valid UTF-8 string.
    pub text: String,
}

/// What one push did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PushOutcome {
    /// The visible accumulator hit [`MAX_STREAM_OUTPUT_BYTES`].
    pub truncated: bool,
    /// Bytes dropped from the front of the pending text by this push.
    pub dropped_bytes: usize,
}

/// The sink-side buffer for one turn's streamed output.
#[derive(Debug, Default)]
pub struct DeltaBuffer {
    pending: String,
    offset: u64,
    revision: u32,
    visible: String,
    reasoning: String,
    truncated: bool,
}

impl DeltaBuffer {
    /// An empty buffer with revision zero and offset zero.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends visible text, then coalesces it into the pending frame.
    pub fn push_text(&mut self, text: &str) -> PushOutcome {
        self.append_visible(text);
        self.pending.push_str(text);
        let dropped_bytes = self.drop_oldest_pending();
        PushOutcome {
            truncated: self.truncated,
            dropped_bytes,
        }
    }

    /// Appends reasoning text. It is never framed and never emitted.
    pub fn push_reasoning(&mut self, text: &str) -> PushOutcome {
        self.reasoning.push_str(text);
        PushOutcome {
            truncated: self.truncated,
            dropped_bytes: 0,
        }
    }

    /// Emits all pending text as one frame, or `None` when nothing is pending.
    pub fn take_frame(&mut self) -> Option<DeltaFrame> {
        if self.pending.is_empty() {
            return None;
        }
        let text = std::mem::take(&mut self.pending);
        let frame = DeltaFrame {
            revision: self.revision,
            offset: self.offset,
            text,
        };
        self.offset += frame.text.len() as u64;
        self.revision = self.revision.wrapping_add(1);
        Some(frame)
    }

    /// The full accumulated visible text, capped at the output ceiling.
    #[must_use]
    pub fn visible_text(&self) -> &str {
        &self.visible
    }

    /// The full accumulated reasoning text.
    #[must_use]
    pub fn reasoning_text(&self) -> &str {
        &self.reasoning
    }

    /// Whether the visible accumulator stopped at the output ceiling.
    #[must_use]
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// The byte length of the not-yet-framed text.
    #[must_use]
    pub fn pending_bytes(&self) -> usize {
        self.pending.len()
    }

    /// Appends as much of `text` as fits under the visible ceiling.
    fn append_visible(&mut self, text: &str) {
        if self.visible.len() >= MAX_STREAM_OUTPUT_BYTES {
            self.truncated = true;
            return;
        }
        let room = MAX_STREAM_OUTPUT_BYTES - self.visible.len();
        if text.len() <= room {
            self.visible.push_str(text);
            return;
        }
        let mut cut = room;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        self.visible.push_str(&text[..cut]);
        self.truncated = true;
    }

    /// Drops whole `char`s from the front of the pending text until it fits.
    ///
    /// Returns the number of dropped bytes and advances the absolute offset so
    /// the next frame's offset jumps, which tells the client to discard its
    /// partial rendering.
    fn drop_oldest_pending(&mut self) -> usize {
        if self.pending.len() <= DELTA_PENDING_MAX_BYTES {
            return 0;
        }
        let mut cut = self.pending.len() - DELTA_PENDING_MAX_BYTES;
        while !self.pending.is_char_boundary(cut) {
            cut += 1;
        }
        self.pending.drain(..cut);
        self.offset += cut as u64;
        cut
    }
}
