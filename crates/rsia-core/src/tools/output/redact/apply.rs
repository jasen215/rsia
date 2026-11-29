//! Rule scanning, overlap resolution, and replacement.
//!
//! Scanning runs on the control-stripped view, then each accepted span is
//! mapped back to decoded offsets and replaced there. Replacement is applied
//! left to right on the decoded text; overlapping spans are resolved before
//! anything is written.

use std::ops::Range;

use rsia_extension::tool::output::{
    ProcessError, RedactionHit, RedactionKind, RedactionMode, RedactionPolicy, SourceKind,
};

use super::rules::{self, Rule};
use super::view::matching_view;
use super::{Segment, effective_mode};

/// One accepted match, in decoded-text offsets.
struct Span {
    start: usize,
    end: usize,
    priority: u8,
    rule_id: &'static str,
    kind: RedactionKind,
}

/// The redacted text, its hits, and its segment accounting.
pub(crate) type Applied = (String, Vec<RedactionHit>, Vec<Segment>);

/// Redact `text` under `policy`.
pub(crate) fn apply(text: &str, policy: &RedactionPolicy) -> Result<Applied, ProcessError> {
    let mode = effective_mode(policy);
    if mode == RedactionMode::Off || text.is_empty() {
        return Ok(identity(text));
    }

    let rules = rules::rules()?;
    let (view, map) = matching_view(text);
    let mut spans = Vec::new();
    for rule in rules {
        if !is_enabled(rule, policy) {
            continue;
        }
        scan(rule, &view, &map, &mut spans);
    }

    let kept = merge(spans);
    let hits = aggregate(&kept, mode);
    let (out, segments) = replace(text, &kept, mode);
    Ok((out, hits, segments))
}

/// Whether this call applies `rule`.
///
/// The allowlist is checked after validation, so every entry names a real rule.
/// `fs.read` skips assignment-shaped rules to avoid mangling budgets and test
/// fixtures; `SecretFile` is the deliberate exception.
fn is_enabled(rule: &Rule, policy: &RedactionPolicy) -> bool {
    if policy.allowlist.iter().any(|id| id == rule.id) {
        return false;
    }
    !(rule.id == "assign.credential" && policy.source == SourceKind::FileRead)
}

/// Find every non-overlapping match of `rule` in the view.
///
/// The scan advances to the end of the captured group, not the end of the
/// whole match. The prefix rules consume a trailing boundary character, so
/// advancing past it would hide a second secret separated by one character.
fn scan(rule: &Rule, view: &str, map: &[usize], out: &mut Vec<Span>) {
    let mut pos = 0;
    while pos <= view.len() {
        let Some(caps) = rule.regex.captures_at(view, pos) else {
            break;
        };
        // Group 0 always participates once a match exists, so the fallback is
        // the match itself: a rule either names a group or replaces its whole
        // match.
        let Some(m) = rule
            .groups
            .iter()
            .find_map(|&index| caps.get(index))
            .or_else(|| caps.get(0))
        else {
            break;
        };
        out.push(Span {
            start: map[m.start()],
            end: map[m.end()],
            priority: rule.priority,
            rule_id: rule.id,
            kind: rule.kind,
        });
        let end = m.end();
        pos = if end > pos {
            end
        } else {
            view[pos..]
                .chars()
                .next()
                .map_or(pos + 1, |ch| pos + ch.len_utf8())
        };
    }
}

/// Keep the highest-priority span for each region.
///
/// Sorting by `(start, priority, rule_id)` makes the tie-break deterministic:
/// at the same start the lowest priority number wins, and the identifier breaks
/// a priority tie. A span is kept only when it starts at or after the end of
/// the last kept span.
fn merge(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then(a.priority.cmp(&b.priority))
            .then(a.rule_id.cmp(b.rule_id))
    });
    let mut kept: Vec<Span> = Vec::new();
    let mut last_end = 0;
    for span in spans {
        if span.start >= last_end {
            last_end = span.end;
            kept.push(span);
        }
    }
    kept
}

/// One hit per rule, counted over kept spans, ordered by first kept start.
fn aggregate(spans: &[Span], mode: RedactionMode) -> Vec<RedactionHit> {
    let mut hits: Vec<RedactionHit> = Vec::new();
    for span in spans {
        if let Some(hit) = hits.iter_mut().find(|hit| hit.rule_id == span.rule_id) {
            hit.count += 1;
        } else {
            hits.push(RedactionHit {
                rule_id: span.rule_id.to_owned(),
                kind: span.kind,
                mode,
                count: 1,
            });
        }
    }
    hits
}

/// Replace accepted spans and record one segment per run and replacement.
fn replace(text: &str, spans: &[Span], mode: RedactionMode) -> (String, Vec<Segment>) {
    let mut out = String::with_capacity(text.len());
    let mut segments = Vec::new();
    let mut cursor = 0;
    for span in spans {
        if span.start > cursor {
            let dec: Range<usize> = cursor..span.start;
            push_unchanged(&mut out, &mut segments, text, dec);
        }
        let start = out.len();
        push_replacement(&mut out, span.rule_id, mode);
        segments.push(Segment {
            out: start..out.len(),
            dec: span.start..span.end,
            replacement: true,
        });
        cursor = span.end;
    }
    if cursor < text.len() {
        push_unchanged(&mut out, &mut segments, text, cursor..text.len());
    }
    (out, segments)
}

fn push_unchanged(out: &mut String, segments: &mut Vec<Segment>, text: &str, dec: Range<usize>) {
    let start = out.len();
    out.push_str(&text[dec.clone()]);
    segments.push(Segment {
        out: start..out.len(),
        dec,
        replacement: false,
    });
}

fn push_replacement(out: &mut String, rule_id: &str, mode: RedactionMode) {
    match mode {
        RedactionMode::Sentinel => {
            out.push_str("[[redacted:");
            out.push_str(rule_id);
            out.push_str("]]");
        }
        RedactionMode::Mask | RedactionMode::Off => out.push_str("***"),
    }
}

fn identity(text: &str) -> Applied {
    let dec = 0..text.len();
    (
        text.to_owned(),
        Vec::new(),
        vec![Segment {
            out: dec.clone(),
            dec,
            replacement: false,
        }],
    )
}
