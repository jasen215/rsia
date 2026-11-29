//! Bounded per-stream capture shared by the shell executor (spec 52) and the
//! sandbox backend (spec 53).
//!
//! A capture retains only the tail, but counts and hashes every byte, so a
//! consumer can reason about the full stream from a bounded window.

use std::collections::VecDeque;

use sha2::{Digest, Sha256};

/// One stream's bounded tail and full-stream arithmetic.
#[derive(Debug, Clone)]
pub struct StreamCapture {
    tail: VecDeque<u8>,
    max: usize,
    total: u64,
    hasher: Sha256,
    truncated: bool,
}

impl StreamCapture {
    /// A capture that retains at most `max` tail bytes.
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            tail: VecDeque::new(),
            max,
            total: 0,
            hasher: Sha256::new(),
            truncated: false,
        }
    }

    /// Captures already-collected bytes in one shot, keeping at most `ceiling`
    /// tail bytes.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>, ceiling: usize) -> CapturedStream {
        let mut capture = Self::new(ceiling);
        capture.push(&bytes);
        capture.finish()
    }

    /// Feeds one chunk: the full stream is counted and hashed, the tail bounded.
    pub fn push(&mut self, bytes: &[u8]) {
        self.total = self.total.saturating_add(bytes.len() as u64);
        self.hasher.update(bytes);
        if bytes.len() >= self.max {
            let keep = &bytes[bytes.len() - self.max..];
            // Truncation is set only when bytes are really dropped: either a
            // previous tail is cleared, or this chunk itself exceeds the cap.
            // A chunk exactly at the cap with an empty tail drops nothing.
            let dropped = !self.tail.is_empty() || bytes.len() > self.max;
            if dropped {
                self.truncated = true;
            }
            self.tail.clear();
            self.tail.extend(keep);
            return;
        }
        let overflow = self
            .tail
            .len()
            .saturating_add(bytes.len())
            .saturating_sub(self.max);
        if overflow > 0 {
            self.tail.drain(..overflow);
            self.truncated = true;
        }
        self.tail.extend(bytes);
    }

    /// Finishes the capture.
    #[must_use]
    pub fn finish(self) -> CapturedStream {
        CapturedStream {
            tail: self.tail.into(),
            total: self.total,
            sha256: crate::surface::hex_lower(&self.hasher.finalize()),
            truncated: self.truncated,
            bytes_seen_exact: true,
            digest_partial: false,
        }
    }
}

/// The immutable result of one stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedStream {
    /// The retained tail bytes.
    pub tail: Vec<u8>,
    /// Every byte the stream produced.
    pub total: u64,
    /// Lowercase hex SHA-256 of the full stream.
    pub sha256: String,
    /// Whether any byte fell outside the tail window.
    pub truncated: bool,
    /// Whether `total` counts every byte the stream produced.
    pub bytes_seen_exact: bool,
    /// Whether `sha256` covers only the retained window rather than the whole
    /// stream.
    pub digest_partial: bool,
}

impl CapturedStream {
    /// A stream that was never observed.
    ///
    /// Used for the abandoned-drain and failed-read fallbacks: the count is
    /// inexact and the digest covers only the (empty) window. Consumers must
    /// take the inexact path rather than read this as "exactly 0 bytes seen".
    #[must_use]
    pub fn unobserved() -> Self {
        Self {
            tail: Vec::new(),
            total: 0,
            sha256: crate::surface::sha256_hex_parts(&[]),
            truncated: false,
            bytes_seen_exact: false,
            digest_partial: true,
        }
    }
}
