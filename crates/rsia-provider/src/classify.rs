//! Shared text classification for provider error bodies and stream frames.
//!
//! Both the request-period body check and the stream-frame check read this
//! module, so each marker set has one source of fact: `OVERFLOW_MARKERS` for
//! "the context is too large" and `QUOTA_MARKERS` for "the account's quota is
//! spent". The two match differently on purpose — see each function.

/// Text markers that mean "the context is too large".
///
/// v1 only promises OpenRouter and DeepSeek; another endpoint's own code is
/// out of acceptance (p38.0 §8), so unrecognised text is treated as a
/// rejection rather than a context overflow.
const OVERFLOW_MARKERS: &[&str] = &[
    "context_length_exceeded",
    "maximum context length",
    "context length exceeded",
    "reduce the length of the messages",
    "prompt is too long",
];

/// Whether the text marks a context overflow.
///
/// The check is case-insensitive and status-free; a caller that needs a status
/// gate applies it itself.
#[must_use]
pub fn classify_overflow(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    OVERFLOW_MARKERS.iter().any(|marker| text.contains(marker))
}

/// Text markers that mean "the account's quota is spent", not "slow down".
///
/// Each marker is a provider's own wording. A generic "rate limit" phrase is
/// deliberately absent: a missed quota keeps today's backoff retry, while a
/// false positive gives up a retry that would have worked.
const QUOTA_MARKERS: &[&str] = &[
    "insufficient_quota",
    "quota",
    "billing",
    "spend cap",
    "credit balance",
    "RESOURCE_EXHAUSTED",
];

/// Whether the text marks an exhausted quota.
///
/// The check is case-sensitive and status-free; a caller that needs a status
/// gate applies it itself. Case sensitivity is deliberate: `quota` and
/// `billing` are too generic to fold, and `RESOURCE_EXHAUSTED` is a provider's
/// own upper-case spelling.
#[must_use]
pub fn classify_quota(text: &str) -> bool {
    QUOTA_MARKERS.iter().any(|marker| text.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::{classify_overflow, classify_quota};

    #[test]
    fn overflow_markers_match_case_insensitively() {
        assert!(classify_overflow("Prompt Is Too Long"));
        assert!(classify_overflow("maximum context length is 4096 tokens"));
        assert!(classify_overflow("context length exceeded"));
        assert!(classify_overflow(r#""code":"context_length_exceeded""#));
        assert!(classify_overflow(
            "Please reduce the length of the messages"
        ));
    }

    #[test]
    fn unrelated_text_is_not_an_overflow() {
        assert!(!classify_overflow("tools are malformed"));
        assert!(!classify_overflow("rate limit reached"));
        assert!(!classify_overflow(""));
    }

    #[test]
    fn quota_markers_match_the_declared_set() {
        assert!(classify_quota("insufficient_quota"));
        assert!(classify_quota(r#""code":"insufficient_quota""#));
        assert!(classify_quota("billing_hard_limit_reached"));
        assert!(classify_quota("your spend cap has been reached"));
        assert!(classify_quota("Your credit balance is too low"));
        assert!(classify_quota(r#""status":"RESOURCE_EXHAUSTED""#));
    }

    #[test]
    fn quota_markers_are_case_sensitive_and_do_not_cross_the_sets() {
        // A folded comparison is deliberately absent: `Quota` and
        // `resource_exhausted` are not contracts we accept.
        assert!(!classify_quota("Quota exceeded"));
        assert!(!classify_quota("resource_exhausted"));
        assert!(!classify_quota("rate limit reached"));
        assert!(!classify_quota("too many requests"));
        assert!(!classify_quota(""));
        // The two marker sets must stay disjoint, whichever entry point runs.
        assert!(!classify_quota("context_length_exceeded"));
        assert!(!classify_overflow("insufficient_quota"));
    }
}
