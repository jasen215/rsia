//! Parse-independent scan for inline assignments to shell injection keys
//! (spec 52.2 §3.2 R7).
//!
//! The scan reads the raw command text: it ignores quote state, heredoc
//! bodies, and lexical segmentation, so a payload reached through `sh -c`,
//! command substitution, or `env -S` cannot hide an assignment. The accepted
//! cost is a false positive on data text such as `echo BASH_ENV=x`.

use crate::permissions::RiskKind;
use crate::process::env;

use super::types::RiskFinding;

/// Rule id for an inline assignment to the scan key set (spec 52.2 §3.2 R7).
pub const ENV_ASSIGNMENT_RULE_ID: &str = "shell.hardline.env_assignment";

/// One matching `KEY=` assignment: the upper-cased key and its byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvAssignmentHit {
    /// The matched key, upper-cased.
    pub key: String,
    /// The byte offset of the key in the scanned text.
    pub offset: usize,
}

/// Finds the first scan-key `KEY=` in `text`, ignoring quote state
/// (spec 52.2 §3.2 R7).
///
/// `None` when no identifier followed by `=` belongs to the scan key set.
#[must_use]
pub fn first_assignment(text: &str) -> Option<EnvAssignmentHit> {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if !is_key_start(bytes[index]) || !is_key_boundary(index.checked_sub(1).map(|i| bytes[i])) {
            index += 1;
            continue;
        }
        let start = index;
        index += 1;
        while index < bytes.len() && is_key_byte(bytes[index]) {
            index += 1;
        }
        if bytes.get(index) == Some(&b'=') {
            let key = &text[start..index];
            if env::is_injection_key(key) {
                return Some(EnvAssignmentHit {
                    key: key.to_ascii_uppercase(),
                    offset: start,
                });
            }
        }
    }
    None
}

/// One `shell.hardline.env_assignment` Deny finding per scanned input, naming
/// the key and its byte position.
#[must_use]
pub fn scan_assignments<S: AsRef<str>>(inputs: &[S]) -> Vec<RiskFinding> {
    inputs
        .iter()
        .filter_map(|text| first_assignment(text.as_ref()))
        .map(|hit| assignment_finding(&hit))
        .collect()
}

/// The Deny finding for one matched assignment.
#[must_use]
pub(crate) fn assignment_finding(hit: &EnvAssignmentHit) -> RiskFinding {
    super::rules::finding_kind(
        RiskKind::Other,
        ENV_ASSIGNMENT_RULE_ID,
        &format!(
            "inline environment assignment: {} at byte {}",
            hit.key, hit.offset
        ),
    )
}

/// `%` is part of an exported bash function name (`BASH_FUNC_name%%`).
fn is_key_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

/// An assignment starts at a word boundary, not inside a flag or a path
/// (`--config-env=...` must not read as `ENV=`).
fn is_key_boundary(previous: Option<u8>) -> bool {
    match previous {
        None => true,
        Some(byte) => {
            byte.is_ascii_whitespace()
                || matches!(
                    byte,
                    b';' | b'&'
                        | b'|'
                        | b'('
                        | b')'
                        | b'{'
                        | b'}'
                        | b'\''
                        | b'"'
                        | b'`'
                        | b'<'
                        | b'>'
                        | b'!'
                )
        }
    }
}

fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'%'
}

#[cfg(test)]
mod tests {
    use super::{ENV_ASSIGNMENT_RULE_ID, first_assignment, scan_assignments};

    #[test]
    fn a_startup_key_is_found_regardless_of_case() {
        let hit = first_assignment("bash_env=/tmp/x ls").expect("a startup key");
        assert_eq!(hit.key, "BASH_ENV");
        assert_eq!(hit.offset, 0);
        assert!(first_assignment("IFS=: ls").is_some());
        assert!(first_assignment("BASH_FUNC_foo%%=() { :; }").is_some());
    }

    #[test]
    fn injection_keys_are_found_and_secrets_and_path_are_not() {
        for text in [
            "LD_PRELOAD=/x ls",
            "LD_AUDIT=/x ls",
            "DYLD_INSERT_LIBRARIES=/x ls",
            "GIT_CONFIG_COUNT=1 git status",
            "GIT_SSH_COMMAND=ssh git fetch",
        ] {
            assert!(first_assignment(text).is_some(), "{text}");
        }
        for text in [
            "OPENAI_API_KEY=x ls",
            "GITHUB_TOKEN=x ls",
            "PATH=/x ls",
            "MY_IFS=1 ls",
            "XGIT_CONFIG_FOO=1 ls",
            "echo BASH_ENVx",
            "git --config-env=core.sshCommand=ssh fetch",
            "git --config-env=core.pager=ENV log",
            "$ENV=x ls",
        ] {
            assert!(first_assignment(text).is_none(), "{text}");
        }
    }

    #[test]
    fn scan_assignments_names_the_rule_and_the_position() {
        let findings = scan_assignments(&["echo BASH_ENV=/tmp/x"]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, ENV_ASSIGNMENT_RULE_ID);
        assert!(findings[0].reason.contains("BASH_ENV"));
        assert!(findings[0].reason.contains("byte 5"));
    }
}
