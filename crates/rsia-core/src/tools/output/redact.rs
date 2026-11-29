//! Redaction seam.
//!
//! [`redact`] validates the policy, then applies the `rsia.redact.v2` ruleset
//! over the whole decoded text. Matching happens on a control-stripped view
//! ([`view`]); accepted spans are merged and replaced in the decoded text, so
//! a secret split by terminal escapes or zero-width characters is still caught
//! before truncation can cut it in half.

mod apply;
mod rules;
mod view;

use std::ops::Range;

use rsia_extension::tool::output::{
    ProcessError, RedactionHit, RedactionMode, RedactionPolicy, SourceKind,
};

/// One run of the redacted text and the decoded bytes it came from.
///
/// `out` is a byte range in [`RedactedText::text`]; `dec` is the corresponding
/// range in the decoded input. Replacement segments have different lengths and
/// carry `replacement = true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Segment {
    pub(crate) out: Range<usize>,
    pub(crate) dec: Range<usize>,
    pub(crate) replacement: bool,
}

/// Text after redaction plus its accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedText {
    /// The text to show the model.
    pub text: String,
    /// Rules that fired, ordered by first kept match.
    pub hits: Vec<RedactionHit>,
    /// Mapping between redacted and decoded offsets.
    pub(crate) segments: Vec<Segment>,
}

impl RedactedText {
    /// Map a redacted-text range back to the decoded bytes it covers.
    ///
    /// Unchanged segments map byte for byte. A replacement segment always
    /// contributes its full decoded span, because the span it replaced may
    /// include control or zero-width bytes that were dropped from the
    /// matching view. An empty range maps to an empty decoded range.
    pub(crate) fn decoded_span(&self, out: Range<usize>) -> Range<usize> {
        if out.start >= out.end {
            return 0..0;
        }
        let mut start = None;
        let mut end = 0;
        for segment in &self.segments {
            let from = out.start.max(segment.out.start);
            let to = out.end.min(segment.out.end);
            if from >= to {
                continue;
            }
            let (dec_start, dec_end) = if segment.replacement {
                (segment.dec.start, segment.dec.end)
            } else {
                (
                    segment.dec.start + (from - segment.out.start),
                    segment.dec.start + (to - segment.out.start),
                )
            };
            start.get_or_insert(dec_start);
            end = dec_end.max(dec_start);
        }
        match start {
            Some(start) => start..end.max(start),
            None => 0..0,
        }
    }
}

/// Resolve the mode actually applied for this policy.
///
/// `Off` turns every rule off. File reads always use sentinels, because a file
/// may carry a label whose mask would still be ambiguous; terminal and
/// structured output keep the caller's `Mask` or `Sentinel`.
pub(crate) fn effective_mode(policy: &RedactionPolicy) -> RedactionMode {
    match policy.mode {
        RedactionMode::Off => RedactionMode::Off,
        RedactionMode::Mask | RedactionMode::Sentinel => match policy.source {
            SourceKind::FileRead | SourceKind::SecretFile => RedactionMode::Sentinel,
            SourceKind::Terminal | SourceKind::Structured => policy.mode,
        },
    }
}

/// Validate the policy's ruleset and allowlist.
///
/// Called by [`redact`] and by `process` before decoding, so the error
/// precedence matches the documented order.
pub(crate) fn validate_policy(policy: &RedactionPolicy) -> Result<(), ProcessError> {
    if policy.ruleset != rules::RULESET_V2 {
        return Err(ProcessError::PolicyInvalid);
    }
    if policy
        .allowlist
        .iter()
        .any(|id| !rules::KNOWN_RULE_IDS.contains(&id.as_str()))
    {
        return Err(ProcessError::PolicyInvalid);
    }
    Ok(())
}

/// The default policy for one output feed under the current ruleset.
///
/// Every producer of a [`RedactionPolicy`] uses this instead of writing the
/// ruleset identifier by hand: a literal left at an older identifier makes that
/// path fail every call with [`ProcessError::PolicyInvalid`], and `version` is
/// not validated at all — it only stays in step with the ruleset through this
/// constructor, and `ToolOutputMeta::policy_version` copies it verbatim.
#[must_use]
pub fn default_policy(source: SourceKind, mode: RedactionMode) -> RedactionPolicy {
    RedactionPolicy {
        ruleset: rules::RULESET_V2.to_owned(),
        version: rules::VERSION_V2.to_owned(),
        mode,
        source,
        allowlist: Vec::new(),
    }
}

/// Redact `text` under `policy`.
///
/// The returned text is the decoded input with each accepted span replaced by
/// `***` or `[[redacted:{rule_id}]]`. Hits report one entry per rule with the
/// number of kept matches.
pub fn redact(text: &str, policy: &RedactionPolicy) -> Result<RedactedText, ProcessError> {
    validate_policy(policy)?;
    let (text, hits, segments) = apply::apply(text, policy)?;
    Ok(RedactedText {
        text,
        hits,
        segments,
    })
}
