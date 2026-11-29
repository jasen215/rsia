//! The `rsia.redact.v2` ruleset.
//!
//! The table is fixed and compiled exactly once. A compile failure is a build
//! defect, but it still surfaces as `PolicyInvalid` rather than a panic so the
//! pipeline keeps its documented error surface.

use std::sync::OnceLock;

use RedactionKind::{Assignment, Header, Jwt, Prefix, PrivateKey, Url};
use regex::Regex;
use rsia_extension::tool::output::{ProcessError, RedactionKind};

/// The only ruleset this build understands.
pub(crate) const RULESET_V2: &str = "rsia.redact.v2";

/// The version recorded alongside [`RULESET_V2`].
pub(crate) const VERSION_V2: &str = "2";

/// Every rule identifier in `rsia.redact.v2`, in priority order.
pub(crate) const KNOWN_RULE_IDS: &[&str] = &[
    "pem.private_key",
    "header.authorization",
    "prefix.openai",
    "prefix.github",
    "prefix.slack",
    "prefix.aws",
    "prefix.google",
    "prefix.gitlab",
    "prefix.huggingface",
    "prefix.npm",
    "prefix.pypi",
    "jwt.token",
    "url.userinfo",
    "assign.credential",
];

/// One compiled rule.
pub(crate) struct Rule {
    pub(crate) id: &'static str,
    pub(crate) kind: RedactionKind,
    /// Lower numbers win when two rules match the same span.
    pub(crate) priority: u8,
    pub(crate) regex: Regex,
    /// Candidate capture groups in preference order; the first that
    /// participated in the match is replaced. An empty slice replaces the
    /// whole match.
    pub(crate) groups: &'static [usize],
}

struct Spec {
    id: &'static str,
    kind: RedactionKind,
    priority: u8,
    pattern: &'static str,
    groups: &'static [usize],
}

/// The table from spec 46 §4.2, except `assign.credential`, which is replaced
/// from spec 46.1 §4.3; the other 13 rules stay verbatim.
///
/// Prefix and JWT rules carry explicit non-word boundaries because `\b` treats
/// CJK characters as word characters and would miss a token glued to Chinese
/// text. The boundary character is part of the match, so `apply` deliberately
/// advances past the captured group only.
///
/// `assign.credential` is one rule with two branches (spec 46.1 §4.3). Branch A
/// matches a strong word as the last key segment; branch B matches a qualifier
/// immediately before `key`/`keys`. A comes first so the leftmost-first
/// semantics make it win whenever both branches cover the same span, and the
/// value therefore lives in group 2 or group 3, never both.
const SPECS: &[Spec] = &[
    Spec {
        id: "pem.private_key",
        kind: PrivateKey,
        priority: 1,
        pattern: r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        groups: &[],
    },
    Spec {
        id: "header.authorization",
        kind: Header,
        priority: 2,
        pattern: r"(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)(\S+)",
        groups: &[2],
    },
    Spec {
        id: "prefix.openai",
        kind: Prefix,
        priority: 3,
        pattern: r"(?:^|[^A-Za-z0-9])(sk-[A-Za-z0-9_-]{16,})(?:$|[^A-Za-z0-9_-])",
        groups: &[1],
    },
    Spec {
        id: "prefix.github",
        kind: Prefix,
        priority: 4,
        pattern: r"(?:^|[^A-Za-z0-9])((?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}))(?:$|[^A-Za-z0-9_-])",
        groups: &[1],
    },
    Spec {
        id: "prefix.slack",
        kind: Prefix,
        priority: 5,
        pattern: r"(?:^|[^A-Za-z0-9])(xox[baprs]-[A-Za-z0-9-]{10,})(?:$|[^A-Za-z0-9_-])",
        groups: &[1],
    },
    Spec {
        id: "prefix.aws",
        kind: Prefix,
        priority: 6,
        pattern: r"(?:^|[^A-Za-z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?:$|[^A-Za-z0-9_-])",
        groups: &[1],
    },
    Spec {
        id: "prefix.google",
        kind: Prefix,
        priority: 7,
        pattern: r"(?:^|[^A-Za-z0-9])(AIza[0-9A-Za-z_-]{35})(?:$|[^A-Za-z0-9_-])",
        groups: &[1],
    },
    Spec {
        id: "prefix.gitlab",
        kind: Prefix,
        priority: 8,
        pattern: r"(?:^|[^A-Za-z0-9])(glpat-[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])",
        groups: &[1],
    },
    Spec {
        id: "prefix.huggingface",
        kind: Prefix,
        priority: 9,
        pattern: r"(?:^|[^A-Za-z0-9])(hf_[A-Za-z0-9]{20,})(?:$|[^A-Za-z0-9_-])",
        groups: &[1],
    },
    Spec {
        id: "prefix.npm",
        kind: Prefix,
        priority: 10,
        pattern: r"(?:^|[^A-Za-z0-9])(npm_[A-Za-z0-9]{20,})(?:$|[^A-Za-z0-9_-])",
        groups: &[1],
    },
    Spec {
        id: "prefix.pypi",
        kind: Prefix,
        priority: 11,
        pattern: r"(?:^|[^A-Za-z0-9])(pypi-[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])",
        groups: &[1],
    },
    Spec {
        id: "jwt.token",
        kind: Jwt,
        priority: 12,
        pattern: r"(?:^|[^A-Za-z0-9])(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)(?:$|[^A-Za-z0-9_-])",
        groups: &[1],
    },
    Spec {
        id: "url.userinfo",
        kind: Url,
        priority: 13,
        pattern: r"([a-z][a-z0-9+.-]*://)([^\s/@]+)(@)",
        groups: &[2],
    },
    Spec {
        id: "assign.credential",
        kind: Assignment,
        priority: 14,
        pattern: r#"(?ix)(?:^|[^A-Za-z0-9_])(?:[A-Za-z0-9-]+[_.-])*(?:(password|passwd|pwd|secret|token|apikey|api_key|access_token|refresh_token|client_secret|credential|private_key)["']?\s*[:=]\s*["']?([^\s"',}]{4,})|(?:api|secret|access|private|signing|encryption|master|session|hmac|ssh|jwt|refresh)[_.-](?:key|keys)["']?\s*[:=]\s*["']?([^\s"',}]{8,}))"#,
        groups: &[2, 3],
    },
];

static RULES: OnceLock<Result<Vec<Rule>, regex::Error>> = OnceLock::new();

/// The compiled ruleset, or `PolicyInvalid` if compilation failed.
pub(crate) fn rules() -> Result<&'static [Rule], ProcessError> {
    match RULES.get_or_init(compile) {
        Ok(rules) => Ok(rules),
        Err(_) => Err(ProcessError::PolicyInvalid),
    }
}

fn compile() -> Result<Vec<Rule>, regex::Error> {
    SPECS
        .iter()
        .map(|spec| {
            Ok(Rule {
                id: spec.id,
                kind: spec.kind,
                priority: spec.priority,
                regex: Regex::new(spec.pattern)?,
                groups: spec.groups,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{KNOWN_RULE_IDS, RULESET_V2, VERSION_V2, rules};

    /// The 13 rules that must stay verbatim from `rsia.redact.v1`.
    const V1_PATTERNS: &[(&str, &str)] = &[
        (
            "pem.private_key",
            r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        ),
        (
            "header.authorization",
            r"(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)(\S+)",
        ),
        (
            "prefix.openai",
            r"(?:^|[^A-Za-z0-9])(sk-[A-Za-z0-9_-]{16,})(?:$|[^A-Za-z0-9_-])",
        ),
        (
            "prefix.github",
            r"(?:^|[^A-Za-z0-9])((?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}))(?:$|[^A-Za-z0-9_-])",
        ),
        (
            "prefix.slack",
            r"(?:^|[^A-Za-z0-9])(xox[baprs]-[A-Za-z0-9-]{10,})(?:$|[^A-Za-z0-9_-])",
        ),
        (
            "prefix.aws",
            r"(?:^|[^A-Za-z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?:$|[^A-Za-z0-9_-])",
        ),
        (
            "prefix.google",
            r"(?:^|[^A-Za-z0-9])(AIza[0-9A-Za-z_-]{35})(?:$|[^A-Za-z0-9_-])",
        ),
        (
            "prefix.gitlab",
            r"(?:^|[^A-Za-z0-9])(glpat-[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])",
        ),
        (
            "prefix.huggingface",
            r"(?:^|[^A-Za-z0-9])(hf_[A-Za-z0-9]{20,})(?:$|[^A-Za-z0-9_-])",
        ),
        (
            "prefix.npm",
            r"(?:^|[^A-Za-z0-9])(npm_[A-Za-z0-9]{20,})(?:$|[^A-Za-z0-9_-])",
        ),
        (
            "prefix.pypi",
            r"(?:^|[^A-Za-z0-9])(pypi-[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])",
        ),
        (
            "jwt.token",
            r"(?:^|[^A-Za-z0-9])(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)(?:$|[^A-Za-z0-9_-])",
        ),
        ("url.userinfo", r"([a-z][a-z0-9+.-]*://)([^\s/@]+)(@)"),
    ];

    #[test]
    fn the_table_is_v2_with_fourteen_ids() {
        assert_eq!(RULESET_V2, "rsia.redact.v2");
        assert_eq!(VERSION_V2, "2");
        assert_eq!(KNOWN_RULE_IDS.len(), 14);
        assert_eq!(KNOWN_RULE_IDS[13], "assign.credential");
        assert_eq!(rules().expect("the table compiles").len(), 14);
    }

    #[test]
    fn the_thirteen_unchanged_rules_are_verbatim_from_v1() {
        let compiled = rules().expect("the table compiles");
        for (id, pattern) in V1_PATTERNS {
            let rule = compiled
                .iter()
                .find(|rule| rule.id == *id)
                .unwrap_or_else(|| panic!("{id} is missing"));
            assert_eq!(rule.regex.as_str(), *pattern, "{id} changed");
        }
        assert_eq!(V1_PATTERNS.len(), 13);
    }
}
