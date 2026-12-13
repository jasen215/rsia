//! Recognising a top-level skill invocation: `/<skill-name> [instruction...]`.
//!
//! This is a pure resolution step, separate from [`crate::parse`]. The static
//! command table always wins: a token that [`crate::table::resolve`] already
//! owns is not a skill, even if a skill shares the name. The remainder is
//! returned exactly as submitted so the caller can forward it as one prompt.

/// Resolves `input` to a skill from `names`, returning the canonical name and
/// the raw text after the first token.
///
/// The input must start with exactly one `/` (`//name` is a literal escape) and
/// the first token ends at the first space or tab. A token matches a name
/// case-insensitively and only as a whole token, and a name the static command
/// table resolves is rejected. The remainder is never trimmed or re-split.
pub fn skill_invocation<'a>(input: &'a str, names: &[String]) -> Option<(String, &'a str)> {
    let rest = input.strip_prefix('/')?;
    if rest.starts_with('/') {
        return None;
    }

    let token_end = rest.find([' ', '\t']).unwrap_or(rest.len());
    let token = &rest[..token_end];
    if token.is_empty() {
        return None;
    }

    names
        .iter()
        .find(|name| is_skill_candidate(name) && name.eq_ignore_ascii_case(token))
        .map(|name| (name.clone(), &rest[token_end..]))
}

/// Whether a cached skill name may be invoked as `/<name>`.
///
/// The static command table and its aliases are the reserved-name set: a skill
/// that shares one of those names always yields to the static command.
#[must_use]
pub fn is_skill_candidate(name: &str) -> bool {
    crate::table::resolve(name).is_none()
}
