//! Bounded head-and-tail output buffer with an absolute byte watermark
//! (spec 52.1 §3 rule 3, D5).
//!
//! The buffer keeps the first `capacity / 2` bytes and the newest
//! `capacity - capacity / 2` bytes once the stream exceeds `capacity`. Dropped
//! middle bytes are counted, never turned into a failure; `read_from` reports
//! how many bytes of the requested window were dropped.

use std::collections::VecDeque;

/// One window of retained bytes and the count of dropped bytes in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferedWindow {
    /// The retained bytes in the requested window, in stream order.
    pub bytes: Vec<u8>,
    /// How many bytes inside the requested window were dropped.
    pub omitted: u64,
    /// Byte index in `bytes` where the dropped middle starts (spec 52.1 §3
    /// rule 3, D36); `Some` exactly when `omitted > 0`. `0` means the gap sits
    /// at the start of the window, a length means it sits at the end.
    pub gap_at: Option<usize>,
}

/// A bounded buffer that keeps the head and the tail of a byte stream.
#[derive(Debug, Clone)]
pub struct HeadTailBuffer {
    capacity: usize,
    total: u64,
    /// Retained bytes at absolute offsets `[0, head.len())`.
    head: Vec<u8>,
    /// Retained bytes at absolute offsets `[total - tail.len(), total)`.
    ///
    /// A deque, so dropping the oldest tail bytes on overflow is O(1) instead
    /// of moving the whole retained tail on every appended block.
    tail: VecDeque<u8>,
}

impl HeadTailBuffer {
    /// Builds an empty buffer with `capacity` retained bytes at most.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            total: 0,
            head: Vec::new(),
            tail: VecDeque::new(),
        }
    }

    /// Appends bytes to the stream, advancing the watermark.
    pub fn append(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let count = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.total = self.total.saturating_add(count);
        if self.capacity == 0 {
            return;
        }
        self.tail.extend(bytes.iter().copied());
        self.rebalance();
    }

    /// Moves bytes from the tail to the head and drops the overflow.
    fn rebalance(&mut self) {
        let head_cap = self.capacity / 2;
        if self.head.len() < head_cap {
            let take = (head_cap - self.head.len()).min(self.tail.len());
            if take > 0 {
                let moved: Vec<u8> = self.tail.drain(..take).collect();
                self.head.extend_from_slice(&moved);
            }
        }
        let retained = self.head.len().saturating_add(self.tail.len());
        let overflow = retained.saturating_sub(self.capacity);
        if overflow > 0 {
            self.tail.drain(..overflow.min(self.tail.len()));
        }
    }

    /// The number of bytes appended so far; the session watermark.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.total
    }

    /// The configured capacity in bytes.
    #[must_use]
    /// Reads the retained bytes at or after `offset`, counting dropped ones.
    ///
    /// An offset past the end yields an empty window; an offset inside a
    /// dropped region or before it yields the retained bytes that remain after
    /// `offset` and counts the gap in `omitted`.
    pub fn read_from(&self, offset: u64) -> BufferedWindow {
        if offset >= self.total {
            return BufferedWindow {
                bytes: Vec::new(),
                omitted: 0,
                gap_at: None,
            };
        }
        let head_len = u64::try_from(self.head.len()).unwrap_or(u64::MAX);
        let tail_len = u64::try_from(self.tail.len()).unwrap_or(u64::MAX);
        let tail_start = self.total - tail_len;
        if offset < head_len {
            let start = usize::try_from(offset).unwrap_or(0);
            let kept_head = self.head.get(start..).unwrap_or(&[]);
            let mut bytes = kept_head.to_vec();
            bytes.extend(self.tail.iter().copied());
            BufferedWindow {
                gap_at: (tail_start > head_len).then_some(kept_head.len()),
                bytes,
                omitted: tail_start.saturating_sub(head_len),
            }
        } else if offset < tail_start {
            BufferedWindow {
                bytes: self.tail.iter().copied().collect(),
                omitted: tail_start - offset,
                gap_at: Some(0),
            }
        } else {
            let start = usize::try_from(offset - tail_start).unwrap_or(usize::MAX);
            BufferedWindow {
                bytes: self.tail.range(start..).copied().collect(),
                omitted: 0,
                gap_at: None,
            }
        }
    }
}
