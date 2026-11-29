//! The merged p46 input (spec 52 rules 16-17) over the shared bounded capture.

pub use crate::process::capture::{CapturedStream, StreamCapture};
use rsia_extension::tool::output::{CaptureEdge, CaptureFacts, DigestScope};

impl CapturedStream {
    /// Builds a stream whose digest covers only the retained `tail` window.
    fn windowed(tail: Vec<u8>, total: u64, truncated: bool, bytes_seen_exact: bool) -> Self {
        Self {
            sha256: sha256_hex(&tail),
            truncated,
            bytes_seen_exact,
            digest_partial: true,
            tail,
            total,
        }
    }

    /// Builds a stream from bytes another executor already bounded.
    ///
    /// The sandbox seam returns one captured buffer per stream, not a live
    /// stream, so the byte count is exact only for what was returned. The
    /// ceiling is inclusive: a buffer at exactly the ceiling may have lost
    /// bytes past it, so it is marked truncated and inexact.
    #[must_use]
    pub fn from_bounded(bytes: Vec<u8>, ceiling: usize) -> Self {
        let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let truncated = bytes.len() >= ceiling;
        Self::windowed(bytes, total, truncated, false)
    }

    /// Builds a stream from a whole-stream count and its retained window.
    ///
    /// `total` is the executor's count for the entire stream and `tail` is the
    /// retained tail window. The digest covers the window, so `digest_partial`
    /// is always `true`. Returns `None` when `total` is smaller than the
    /// window: an honest producer cannot report that combination.
    #[must_use]
    pub fn from_total(tail: Vec<u8>, total: u64) -> Option<Self> {
        let window = u64::try_from(tail.len()).unwrap_or(u64::MAX);
        if total < window {
            return None;
        }
        Some(Self::windowed(tail, total, total > window, true))
    }
}

/// The separator inserted before the stdout window.
pub const STDOUT_HEADER: &str = "\n=== stdout ===\n";
/// The separator inserted before the stderr window.
pub const STDERR_HEADER: &str = "\n=== stderr ===\n";

/// The merged window and its p46 facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedCapture {
    /// `STDOUT_HEADER + stdout_tail + STDERR_HEADER + stderr_tail`.
    pub raw: Vec<u8>,
    /// What the producer observed.
    pub facts: CaptureFacts,
}

/// Merges two finished streams in the fixed stdout-then-stderr order.
#[must_use]
pub fn merge_captures(stdout: CapturedStream, stderr: CapturedStream) -> MergedCapture {
    let mut raw = Vec::with_capacity(
        STDOUT_HEADER.len() + stdout.tail.len() + STDERR_HEADER.len() + stderr.tail.len(),
    );
    raw.extend_from_slice(STDOUT_HEADER.as_bytes());
    raw.extend_from_slice(&stdout.tail);
    raw.extend_from_slice(STDERR_HEADER.as_bytes());
    raw.extend_from_slice(&stderr.tail);

    let bytes_seen = stdout
        .total
        .saturating_add(stderr.total)
        .saturating_add((STDOUT_HEADER.len() + STDERR_HEADER.len()) as u64);
    // p46 §4.6 rules 2 and 5: a stream that did not reach EOF has an inexact
    // byte count and a window-only digest.
    let bytes_seen_exact = stdout.bytes_seen_exact && stderr.bytes_seen_exact;
    let digest = sha256_hex(
        format!(
            "{STDOUT_HEADER}{}{STDERR_HEADER}{}",
            stdout.sha256, stderr.sha256
        )
        .as_bytes(),
    );
    MergedCapture {
        raw,
        facts: CaptureFacts {
            bytes_seen: usize::try_from(bytes_seen).unwrap_or(usize::MAX),
            bytes_seen_exact,
            capture_truncated: stdout.truncated || stderr.truncated,
            edge: CaptureEdge::Tail,
            digest,
            // p46 rule 2: an inexact count always implies a window-only digest,
            // so the implication is structural rather than a constructor
            // convention.
            digest_partial: !bytes_seen_exact || stdout.digest_partial || stderr.digest_partial,
            digest_scope: DigestScope::CapturedStream,
            selection: None,
        },
    }
}

/// Lowercase hex SHA-256 for the tests and the merged digest.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    crate::surface::sha256_hex_parts(&[bytes])
}
