//! Parse-independent hardline scan (spec 52.2 §3.3 R16).
//!
//! Three channels run over words the lexer did not have to understand: anchor
//! words (hardline program names at any position, with a fixed argument
//! window), assignment words (the R7 scan key set), and redirect targets
//! (`shell.hardline.system_write`). Payloads of `sh -c` and command
//! substitutions are scanned recursively up to [`MAX_PAYLOAD_DEPTH`], and a
//! parse failure falls back to whitespace and quote tokenization.
//!
//! The scan is deliberately an over-approximation: unquoted data such as
//! `echo rm -rf /` hits the anchor channel. Hardline is an absolute refusal,
//! so it must not rest on the lexer being right.

use crate::command_profile::basename;

use super::env_scan;
use super::parse::{ParseError, ParsedScript, RedirectKind, parse_command};
pub use super::rules::{CHMOD_WINDOW, CHOWN_WINDOW, DD_WINDOW, RM_WINDOW};
use super::rules::{
    HardlineAnchor, POSIX_SHELLS, class_of, elevation_finding, hardline_anchor,
    hardline_program_named, redirect_target_finding, scan_find_exec, shell_c_payload,
};
use super::ssh_deny;
use super::types::{CommandPolicy, MAX_PAYLOAD_DEPTH, RiskFinding, RiskLevel};
use super::unwrap::UnwrapEnv;

/// Parse-independent hardline scan over a command text (spec 52.2 §3.3 R16).
#[must_use]
pub fn scan_text(
    text: &str,
    policy: &CommandPolicy,
    env: &UnwrapEnv<'_>,
    depth: usize,
) -> Vec<(RiskLevel, RiskFinding)> {
    let mut findings = Vec::new();
    if depth >= MAX_PAYLOAD_DEPTH {
        return findings;
    }
    for finding in env_scan::scan_assignments(&[text]) {
        findings.push((RiskLevel::Deny, finding));
    }
    match parse_command(text, policy.max_command_bytes) {
        Ok(script) => scan_script(&script, policy, env, depth, &mut findings),
        Err(ParseError::Nul) => {}
        Err(_) => scan_fallback_text(text, policy, env, depth, &mut findings),
    }
    dedup(&mut findings);
    findings
}

/// Anchored predicate scan over one word list (spec 52.2 §3.3 R16).
#[must_use]
pub fn scan_words(
    words: &[String],
    policy: &CommandPolicy,
    env: &UnwrapEnv<'_>,
    depth: usize,
) -> Vec<(RiskLevel, RiskFinding)> {
    let mut findings = Vec::new();
    if depth >= MAX_PAYLOAD_DEPTH {
        return findings;
    }
    scan_words_inner(words, policy, env, depth, &mut findings);
    dedup(&mut findings);
    findings
}

fn scan_script(
    script: &ParsedScript,
    policy: &CommandPolicy,
    env: &UnwrapEnv<'_>,
    depth: usize,
    findings: &mut Vec<(RiskLevel, RiskFinding)>,
) {
    for segment in &script.segments {
        scan_words_inner(&segment.words, policy, env, depth, findings);
        for redirect in &segment.redirects {
            if matches!(redirect.kind, RedirectKind::Write | RedirectKind::Append)
                && let Some(finding) = redirect_target_finding(&redirect.target)
            {
                findings.push((RiskLevel::Deny, finding));
            }
        }
    }
    for substitution in &script.substitutions {
        findings.extend(scan_text(substitution, policy, env, depth + 1));
    }
}

fn scan_words_inner(
    words: &[String],
    policy: &CommandPolicy,
    env: &UnwrapEnv<'_>,
    depth: usize,
    findings: &mut Vec<(RiskLevel, RiskFinding)>,
) {
    // Assignment word channel (spec 52.2 §3.2 R7, §3.3 R16). The raw-text
    // channel in `scan_text` covers heredoc bodies and quoted runs the words
    // do not carry; this per-word pass covers argv requests and payloads.
    for word in words {
        if let Some(hit) = env_scan::first_assignment(word) {
            findings.push((RiskLevel::Deny, env_scan::assignment_finding(&hit)));
        }
    }
    // Anchor word channel: every word position is a candidate anchor.
    for (index, word) in words.iter().enumerate() {
        let program = basename(word);
        let class = class_of(program);
        match hardline_anchor(program, class) {
            Some(HardlineAnchor::Window(window)) => {
                let end = (index + 1 + window).min(words.len());
                let args = &words[index + 1..end];
                hardline_program_named(program, args, findings);
            }
            Some(HardlineAnchor::Elevation) => {
                findings.push((RiskLevel::Deny, elevation_finding()));
            }
            None => {}
        }
        if let Some(finding) = ssh_deny::program_finding(word) {
            findings.push((RiskLevel::Deny, finding));
        }
    }
    scan_find_exec(words, policy, env, findings);
    // `-c` payload recursion: every shell word at any position.
    for (index, word) in words.iter().enumerate() {
        if !is_shell_program(word) {
            continue;
        }
        if let Some(payload) = shell_c_payload(&words[index + 1..]) {
            findings.extend(scan_text(payload, policy, env, depth + 1));
        }
    }
}

fn is_shell_program(word: &str) -> bool {
    POSIX_SHELLS.contains(&basename(word))
}

/// One fallback token: a word or a write redirect operator.
enum Token {
    Word(String),
    WriteRedirect,
}

/// Parses an unparseable text into words: whitespace and shell separators
/// split words, quote characters are dropped, and `>` records a write redirect
/// so its target is still checked (spec 52.2 §3.3 R16).
fn fallback_tokens(text: &str) -> Vec<Token> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut index = 0;
    let flush = |tokens: &mut Vec<Token>, current: &mut String| {
        if !current.is_empty() {
            tokens.push(Token::Word(std::mem::take(current)));
        }
    };
    while index < chars.len() {
        let ch = chars[index];
        match ch {
            '\'' | '"' => index += 1,
            '>' => {
                flush(&mut tokens, &mut current);
                tokens.push(Token::WriteRedirect);
                if chars.get(index + 1) == Some(&'>') {
                    index += 2;
                } else {
                    index += 1;
                }
            }
            '<' => {
                flush(&mut tokens, &mut current);
                if chars.get(index + 1) == Some(&'<') {
                    index += 2;
                } else {
                    index += 1;
                }
            }
            c if c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '{' | '}') => {
                flush(&mut tokens, &mut current);
                index += 1;
            }
            _ => {
                current.push(ch);
                index += 1;
            }
        }
    }
    flush(&mut tokens, &mut current);
    tokens
}

fn scan_fallback_text(
    text: &str,
    policy: &CommandPolicy,
    env: &UnwrapEnv<'_>,
    depth: usize,
    findings: &mut Vec<(RiskLevel, RiskFinding)>,
) {
    let tokens = fallback_tokens(text);
    let mut words: Vec<String> = Vec::new();
    let mut target_next = false;
    for token in tokens {
        match token {
            Token::WriteRedirect => target_next = true,
            Token::Word(word) => {
                if target_next {
                    if let Some(finding) = redirect_target_finding(&word) {
                        findings.push((RiskLevel::Deny, finding));
                    }
                    target_next = false;
                }
                words.push(word);
            }
        }
    }
    scan_words_inner(&words, policy, env, depth, findings);
    for substitution in naive_substitutions(text) {
        findings.extend(scan_text(&substitution, policy, env, depth + 1));
    }
}

/// Extracts `$(...)` and backtick payloads without assuming parseability.
///
/// Shared with the classification of an unquoted heredoc body (spec 52.13
/// §3.2 R2); it does not mask quotes, so it can only over-approximate.
pub(crate) fn naive_substitutions(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '$' && chars.get(index + 1) == Some(&'(') {
            let start = index + 2;
            let mut depth = 1usize;
            let mut end = start;
            while end < chars.len() && depth > 0 {
                match chars[end] {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                if depth > 0 {
                    end += 1;
                }
            }
            if depth == 0 {
                out.push(chars[start..end].iter().collect());
                index = end + 1;
                continue;
            }
        } else if chars[index] == '`'
            && let Some(offset) = chars[index + 1..].iter().position(|c| *c == '`')
        {
            let end = index + 1 + offset;
            out.push(chars[index + 1..end].iter().collect());
            index = end + 1;
            continue;
        }
        index += 1;
    }
    out
}

fn dedup(findings: &mut Vec<(RiskLevel, RiskFinding)>) {
    findings.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.rule_id.cmp(&right.1.rule_id))
            .then_with(|| left.1.reason.cmp(&right.1.reason))
    });
    findings.dedup();
}

#[cfg(test)]
mod tests {
    use super::super::rules::shell_c_payload;
    use super::{CHMOD_WINDOW, CHOWN_WINDOW, DD_WINDOW, RM_WINDOW};

    #[test]
    fn the_anchor_windows_are_fixed_constants() {
        assert_eq!(
            (RM_WINDOW, DD_WINDOW, CHMOD_WINDOW, CHOWN_WINDOW),
            (8, 4, 8, 8)
        );
    }

    #[test]
    fn a_combined_flag_list_contains_the_dash_c_payload() {
        let args = vec!["-lc".to_owned(), "echo hi".to_owned()];
        assert_eq!(shell_c_payload(&args), Some("echo hi"));
        let args = vec!["--noprofile".to_owned(), "-c".to_owned(), "ls".to_owned()];
        assert_eq!(shell_c_payload(&args), Some("ls"));
    }
}
