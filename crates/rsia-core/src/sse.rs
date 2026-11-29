//! Incremental `text/event-stream` decoding shared by the provider adapter and
//! the MCP HTTP transport (spec 158; the frame grammar is in spec 32 §4.2).
//!
//! The decoder takes bytes, never lines: a chunk boundary may split a UTF-8
//! sequence, a CRLF pair, or a line. `\n`, `\r\n`, and a bare `\r` each end a
//! line. Invalid UTF-8 is replaced with U+FFFD and decoding continues. This
//! module is syntax only: it knows nothing about JSON, event counts,
//! reconnection, or `Last-Event-ID`.

/// The per-event ceiling the provider adapter applies.
pub const MAX_EVENT_BYTES: usize = 1024 * 1024;

/// One decoded event.
///
/// A block becomes an event when it holds a comment line or a `data` field; a
/// block with only `event`/`id`/`retry` lines is dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseEvent {
    /// The `event:` field of the block, when it had one.
    pub event: Option<String>,
    /// The `id:` field of the block, when it had one.
    pub id: Option<String>,
    /// The `retry:` field, recorded only when it parses as a `u64`.
    pub retry: Option<u64>,
    /// The block held at least one comment line.
    pub comment: bool,
    /// The `data` values joined with `\n`; empty when the block had no `data`.
    pub data: String,
    /// The block had a `data` field, even when its value was empty.
    pub has_data: bool,
}

/// Why decoding stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseError {
    /// One event exceeded the configured ceiling.
    EventTooLarge,
}

/// A byte-level SSE decoder.
#[derive(Debug)]
pub struct SseDecoder {
    max_event_bytes: usize,
    /// Bytes from the first unterminated line onward. Complete lines are
    /// consumed and drained inside `push`.
    pending: Vec<u8>,
    /// Bytes of `pending` already examined for a line terminator.
    scanned: usize,
    event: SseEvent,
}

impl SseDecoder {
    /// A decoder with the given per-event ceiling.
    #[must_use]
    pub fn new(max_event_bytes: usize) -> Self {
        Self {
            max_event_bytes,
            pending: Vec::new(),
            scanned: 0,
            event: SseEvent::default(),
        }
    }

    /// Feeds one chunk and returns the events it completed.
    ///
    /// # Errors
    ///
    /// Returns [`SseError::EventTooLarge`] when one event exceeds the ceiling.
    /// The decoder discards its buffered bytes and partial event before
    /// returning, so a later call behaves like a fresh decoder.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, SseError> {
        self.pending.extend_from_slice(chunk);
        let mut events = Vec::new();
        let mut start = 0;
        let mut scan = self.scanned;
        while scan < self.pending.len() {
            match self.pending[scan] {
                b'\n' => {
                    self.decode_pending(start, scan, &mut events)?;
                    start = scan + 1;
                    scan = start;
                }
                b'\r' => {
                    if scan + 1 == self.pending.len() {
                        // The next byte decides whether this is CRLF or a bare
                        // CR; `finish` treats a trailing CR as a line break.
                        break;
                    }
                    let width = if self.pending[scan + 1] == b'\n' {
                        2
                    } else {
                        1
                    };
                    self.decode_pending(start, scan, &mut events)?;
                    start = scan + width;
                    scan = start;
                }
                _ => scan += 1,
            }
        }
        if start > 0 {
            // Keep the unterminated tail and move the cursor with it.
            self.pending.drain(..start);
            scan -= start;
        }
        self.scanned = scan;
        Ok(events)
    }

    /// Flushes the tail and clears the decoder, returning the event EOF ended.
    ///
    /// # Errors
    ///
    /// Returns [`SseError::EventTooLarge`] when the tail exceeds the ceiling;
    /// the decoder is cleared either way.
    pub fn finish(&mut self) -> Result<Vec<SseEvent>, SseError> {
        let mut events = Vec::new();
        if !self.pending.is_empty() {
            let end = if self.pending.last() == Some(&b'\r') {
                self.pending.len() - 1
            } else {
                self.pending.len()
            };
            let outcome = self.decode_pending(0, end, &mut events);
            self.pending.clear();
            self.scanned = 0;
            outcome?;
        }
        emit(&mut self.event, &mut events);
        self.reset();
        Ok(events)
    }

    /// Decodes `pending[start..end]` and folds it into the current event.
    fn decode_pending(
        &mut self,
        start: usize,
        end: usize,
        events: &mut Vec<SseEvent>,
    ) -> Result<(), SseError> {
        let outcome = {
            // Borrow `pending` and `event` as disjoint fields, so a valid line
            // is decoded in place instead of copied to satisfy the borrow
            // checker.
            let line = String::from_utf8_lossy(&self.pending[start..end]);
            decode_line(&mut self.event, self.max_event_bytes, line.as_ref(), events)
        };
        if outcome.is_err() {
            self.reset();
        }
        outcome
    }

    fn reset(&mut self) {
        self.pending.clear();
        self.scanned = 0;
        self.event = SseEvent::default();
    }
}

/// Folds one decoded line into `event`, emitting it on a blank line.
fn decode_line(
    event: &mut SseEvent,
    max_event_bytes: usize,
    line: &str,
    events: &mut Vec<SseEvent>,
) -> Result<(), SseError> {
    if event.data.len() + line.len() > max_event_bytes {
        return Err(SseError::EventTooLarge);
    }
    if line.is_empty() {
        emit(event, events);
        return Ok(());
    }
    if line.starts_with(':') {
        event.comment = true;
        return Ok(());
    }
    let (field, value) = match line.split_once(':') {
        Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
        None => (line, ""),
    };
    match field {
        "data" => {
            if event.has_data {
                event.data.push('\n');
            }
            event.data.push_str(value);
            event.has_data = true;
        }
        "event" => event.event = Some(value.to_owned()),
        "id" => event.id = Some(value.to_owned()),
        "retry" => event.retry = value.parse().ok(),
        _ => {}
    }
    Ok(())
}

/// Emits `event` when the block earned one, then starts a fresh block.
fn emit(event: &mut SseEvent, events: &mut Vec<SseEvent>) {
    let event = std::mem::take(event);
    if event.comment || event.has_data {
        events.push(event);
    }
}
