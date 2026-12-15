#![allow(dead_code, unused_imports)]
//! Property-style invariants over the output pipeline (spec 46).
//!
//! These are not golden cases. They walk a deterministic matrix of budgets,
//! retentions, line caps, and capture edges and assert the accounting and
//! safety invariants that must hold for every input.

use rsia_core::tools::output::{default_policy, process};
use rsia_extension::tool::output::{
    CaptureEdge, CaptureFacts, DigestScope, OutputLimits, RedactionMode, Retention, SourceKind,
    TruncatedBy,
};

const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn facts(edge: CaptureEdge, capture_truncated: bool, seen: usize) -> CaptureFacts {
    CaptureFacts {
        bytes_seen: seen,
        bytes_seen_exact: !capture_truncated,
        capture_truncated,
        edge,
        digest: ZERO_DIGEST.into(),
        digest_partial: capture_truncated,
        digest_scope: DigestScope::CapturedStream,
        selection: None,
    }
}

fn pseudo_random(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect()
}

#[test]
fn accounting_and_safety_invariants_hold_across_the_budget_matrix() {
    let retentions = [
        Retention::Head,
        Retention::Tail,
        Retention::HeadTail {
            head_ratio_bp: 1_000,
        },
        Retention::HeadTail {
            head_ratio_bp: 5_000,
        },
        Retention::HeadTail {
            head_ratio_bp: 9_000,
        },
    ];
    let line_caps = [None, Some(1), Some(2), Some(5), Some(2_000)];
    let budgets = [0, 1, 3, 7, 64, 1_024];

    for (index, len) in [0usize, 1, 2, 15, 257, 1_024, 4_096]
        .into_iter()
        .enumerate()
    {
        let raw = pseudo_random(len, 0x1234_5678 + index as u32);
        for retention in retentions {
            for max_lines in line_caps {
                for max_bytes in budgets {
                    let limits = OutputLimits {
                        max_bytes,
                        max_capture_bytes: 4_096,
                        max_lines,
                        retention,
                        lines: None,
                    };
                    let capture = facts(CaptureEdge::Whole, false, raw.len());
                    let p = default_policy(SourceKind::Terminal, RedactionMode::Mask);
                    let out = process(&raw, &capture, &limits, &p).unwrap();

                    assert!(
                        out.meta.bytes_kept <= max_bytes,
                        "{retention:?} {max_lines:?} {max_bytes}"
                    );
                    assert_eq!(out.meta.bytes_returned, out.text.len());
                    assert_eq!(
                        out.meta.bytes_returned,
                        out.meta.bytes_kept + out.meta.bytes_marker
                    );
                    assert_eq!(
                        out.meta.bytes_kept_raw + out.meta.bytes_omitted,
                        out.meta.bytes_seen
                    );
                    assert_eq!(out.meta.truncated, out.meta.bytes_omitted > 0);
                    if out.meta.truncated_by.is_some() {
                        assert!(out.meta.truncated);
                    }

                    let again = process(&raw, &capture, &limits, &p).unwrap();
                    assert_eq!(out, again);
                }
            }
        }
    }
}

#[test]
fn capture_lower_bounds_never_claim_more_than_was_observed() {
    let raw = pseudo_random(300, 7);
    for edge in [CaptureEdge::Head, CaptureEdge::Tail] {
        let capture = facts(edge, true, 900);
        let limits = OutputLimits {
            max_bytes: 64,
            max_capture_bytes: 4_096,
            max_lines: None,
            retention: Retention::HeadTail {
                head_ratio_bp: 7_000,
            },
            lines: None,
        };
        let out = process(
            &raw,
            &capture,
            &limits,
            &default_policy(SourceKind::Terminal, RedactionMode::Mask),
        )
        .unwrap();
        assert!(out.meta.truncated);
        assert_eq!(out.meta.truncated_by, Some(TruncatedBy::Multiple));
        assert!(out.meta.bytes_kept <= limits.max_bytes);
        assert!(out.text.contains("continues beyond 900 captured bytes"));
        assert_eq!(
            out.meta.bytes_kept_raw + out.meta.bytes_omitted,
            out.meta.bytes_seen
        );
    }
}

#[test]
fn seeded_secrets_never_survive_any_retention() {
    let secret = "sk-abcdefghijklmnop";
    let raw = format!("head {secret} tail {}", "z".repeat(500));
    for retention in [
        Retention::Head,
        Retention::Tail,
        Retention::HeadTail {
            head_ratio_bp: 1_000,
        },
        Retention::HeadTail {
            head_ratio_bp: 5_000,
        },
        Retention::HeadTail {
            head_ratio_bp: 9_000,
        },
    ] {
        for max_bytes in [0, 4, 20, 40, 1_024] {
            let limits = OutputLimits {
                max_bytes,
                max_capture_bytes: 4_096,
                max_lines: None,
                retention,
                lines: None,
            };
            for source_mode in [
                (SourceKind::Terminal, RedactionMode::Mask),
                (SourceKind::Terminal, RedactionMode::Sentinel),
                (SourceKind::FileRead, RedactionMode::Mask),
                (SourceKind::SecretFile, RedactionMode::Mask),
            ] {
                let out = process(
                    raw.as_bytes(),
                    &facts(CaptureEdge::Whole, false, raw.len()),
                    &limits,
                    &default_policy(source_mode.0, source_mode.1),
                )
                .unwrap();
                assert!(
                    !out.text.contains(secret),
                    "{retention:?} {max_bytes} {source_mode:?}"
                );
                assert_eq!(out.meta.redactions.len(), 1);
            }
        }
    }
}
