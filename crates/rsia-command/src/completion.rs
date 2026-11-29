//! Completion for the prompt editor (spec 60.1 §3.8, spec 60.21).
//!
//! Two entry points share the command table: [`completions`] completes the
//! command token at position 0 and never inspects aliases, and
//! [`argument_completions`] completes the first argument of a command from its
//! `argument_choices` or, for `/help`, from the visible canonical names. The
//! caller renders the matches and applies the edit on Tab.

use crate::help::visible_rows;
use crate::table::CommandDescriptor;

/// One completion request's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completion {
    /// Canonical names matching the token, in table order.
    pub matches: Vec<&'static CommandDescriptor>,
    /// The replacement Tab should apply, or `None` when nothing matches.
    ///
    /// `edit.text` can equal the current token, which means Tab changes
    /// nothing; there is no separate "no-op" state.
    pub edit: Option<CompletionEdit>,
}

/// A whole-token replacement. `range` covers the command token from position 0
/// through its end, so applying it leaves any trailing text untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionEdit {
    pub range: std::ops::Range<usize>,
    pub text: String,
}

/// The first argument token of a `/command` line.
///
/// `token` borrows from the input and `range` covers it as a byte range into
/// that same input, so a caller can replace just the argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillParameter<'a> {
    pub token: &'a str,
    pub range: std::ops::Range<usize>,
}

/// Finds the first argument of `/command`, if the input has one.
///
/// Returns `None` unless the input starts with `/command` immediately followed
/// by a space or tab. Leading whitespace is skipped, so `/copy  foo bar` reports
/// `foo`; when no argument has been typed yet the token is empty and its range
/// sits at `input.len()`.
///
/// Only ASCII whitespace separates the argument, matching the parser: a
/// non-ASCII space such as an NBSP stays part of the token and later fails
/// validation instead of producing a false completion.
#[must_use]
pub fn argument_token<'a>(input: &'a str, command: &str) -> Option<SkillParameter<'a>> {
    let after_name = input.strip_prefix('/')?.strip_prefix(command)?;
    if !after_name.starts_with([' ', '\t']) {
        return None;
    }

    // The stripped `/`+`command` prefix ends on a character boundary, so
    // `name_len` is a valid byte index.
    let name_len = input.len() - after_name.len();
    let start = input[name_len..]
        .char_indices()
        .find(|(_, ch)| !ch.is_ascii_whitespace())
        .map_or(input.len(), |(offset, _)| name_len + offset);
    let end = input[start..]
        .char_indices()
        .find(|(_, ch)| ch.is_ascii_whitespace())
        .map_or(input.len(), |(offset, _)| start + offset);

    Some(SkillParameter {
        token: &input[start..end],
        range: start..end,
    })
}

/// Finds the first argument of `/skill`; a named wrapper around
/// [`argument_token`].
#[must_use]
pub fn skill_parameter(input: &str) -> Option<SkillParameter<'_>> {
    argument_token(input, "skill")
}

/// Skill names to offer for the first argument of `/skill`.
///
/// Returns nothing unless the input has a `/skill` argument and `cursor` sits
/// inside it. Matching is case-insensitive on the typed argument; the returned
/// names keep their canonical spelling, sorted and deduplicated.
///
/// A typed argument that already spells a skill name closes the overlay. When
/// only the casing is off, the canonical spelling is offered alone rather than
/// every longer name that shares the prefix.
#[must_use]
pub fn skill_completions(input: &str, cursor: usize, names: &[String]) -> Vec<String> {
    let Some(parameter) = argument_token(input, "skill") else {
        return Vec::new();
    };
    if !cursor_in_token(input, cursor, &parameter) {
        return Vec::new();
    }
    let mut names: Vec<&str> = names.iter().map(String::as_str).collect();
    names.sort_unstable();
    names.dedup();
    matching_names(names, parameter.token)
}

/// The canonical name of the effort command.
const EFFORT: &str = "effort";

/// Levels to offer for the first argument of `/effort` (spec 60.20.1 §3.2).
///
/// `levels` is the caller's candidate list — the effective model's declared
/// `supported` levels, or the four-level vocabulary when it declares none — so
/// the overlay and the effort picker stay same-sourced. Returns nothing unless
/// the input has an `/effort` argument and `cursor` sits inside it.
///
/// The matching rule is [`matching_names`], the same one every other argument
/// source uses: a case-insensitive prefix, no reordering, nothing for an exact
/// spelling (the overlay closes), and the caller's spelling alone when only the
/// casing differs.
#[must_use]
pub fn effort_completions(input: &str, cursor: usize, levels: &[String]) -> Vec<String> {
    let Some(parameter) = argument_token(input, EFFORT) else {
        return Vec::new();
    };
    if !cursor_in_token(input, cursor, &parameter) {
        return Vec::new();
    }
    matching_names(levels.iter().map(String::as_str), parameter.token)
}

/// The one matching rule shared by every argument source.
///
/// A token that exactly equals a name closes the overlay. Matching is a
/// case-insensitive prefix; when only the casing is off, the source spelling is
/// returned alone. Order is the source order.
fn matching_names<'a>(names: impl IntoIterator<Item = &'a str>, token: &str) -> Vec<String> {
    let names: Vec<&str> = names.into_iter().collect();
    if names.contains(&token) {
        return Vec::new();
    }
    let prefix = token.to_ascii_lowercase();
    let matches: Vec<&str> = names
        .into_iter()
        .filter(|name| name.to_ascii_lowercase().starts_with(&prefix))
        .collect();
    if let Some(canonical) = matches
        .iter()
        .find(|name| name.to_ascii_lowercase() == prefix)
    {
        return vec![(*canonical).to_string()];
    }
    matches.into_iter().map(str::to_string).collect()
}

/// Whether `cursor` sits inside the argument token.
fn cursor_in_token(input: &str, cursor: usize, parameter: &SkillParameter<'_>) -> bool {
    cursor >= parameter.range.start
        && cursor <= parameter.range.end
        && input.is_char_boundary(cursor)
}

/// The descriptor and first-argument token of the draft's command, when the
/// cursor sits inside that token.
#[must_use]
pub fn command_argument(
    input: &str,
    cursor: usize,
) -> Option<(&'static CommandDescriptor, SkillParameter<'_>)> {
    let name = input
        .split([' ', '\t'])
        .next()
        .and_then(|token| token.strip_prefix('/'))?;
    let row = crate::table::find(name)?;
    let parameter = argument_token(input, row.name)?;
    cursor_in_token(input, cursor, &parameter).then_some((row, parameter))
}

/// Static and `help` candidates for the first argument of the draft's command.
///
/// A command with no
/// [`argument_choices`](crate::table::CommandDescriptor::argument_choices)
/// yields nothing unless it is `help`, whose arguments are the visible
/// canonical command names in table order.
#[must_use]
pub fn argument_completions(input: &str, cursor: usize) -> Vec<String> {
    let Some((row, parameter)) = command_argument(input, cursor) else {
        return Vec::new();
    };
    if !row.argument_choices.is_empty() {
        return matching_names(row.argument_choices.iter().copied(), parameter.token);
    }
    if row.name == "help" {
        return matching_names(visible_rows().map(|row| row.name), parameter.token);
    }
    Vec::new()
}

/// Computes the completion for `input` with the caret at byte offset `cursor`.
///
/// Returns an empty [`Completion`] unless the input starts with `/`, the cursor
/// sits strictly inside the command token, and the token begins at position 0.
pub fn completions(input: &str, cursor: usize) -> Completion {
    let none = Completion {
        matches: Vec::new(),
        edit: None,
    };

    if !input.starts_with('/')
        || cursor == 0
        || cursor > input.len()
        || !input.is_char_boundary(cursor)
    {
        return none;
    }
    // A leading space, or any space before the caret, means this is ordinary
    // text or already has argument text; neither is a command candidate.
    if input[..cursor].contains([' ', '\t']) {
        return none;
    }

    let token_end = input[cursor..]
        .find([' ', '\t'])
        .map_or(input.len(), |offset| cursor + offset);
    // `token_end >= cursor >= 1` and byte 0 is `/`, so this slice is valid.
    let token = &input[1..token_end];

    let matches: Vec<&'static CommandDescriptor> = visible_rows()
        .filter(|row| row.name.starts_with(token))
        .collect();

    let edit = if matches.is_empty() {
        None
    } else {
        // The space after a single argument-taking name is only needed when the
        // token is not already followed by a separator; otherwise replacing the
        // token in a mid-token edit such as `/help| extra` would double it.
        let followed_by_separator = input[token_end..].starts_with([' ', '\t']);
        Some(CompletionEdit {
            range: 0..token_end,
            text: completion_text(&matches, followed_by_separator),
        })
    };

    Completion { matches, edit }
}

/// The replacement for one highlighted match.
///
/// It is `/name`, plus one space when the command takes an argument and no
/// separator already follows the token. The TUI's overlay accepts a single
/// highlighted match, so both paths share this one rule.
#[must_use]
pub fn completion_replacement(
    descriptor: &CommandDescriptor,
    followed_by_separator: bool,
) -> String {
    let mut text = format!("/{}", descriptor.name);
    if descriptor.takes_argument && !followed_by_separator {
        text.push(' ');
    }
    text
}

/// Builds the Tab replacement: the full name for a single match, otherwise `/`
/// plus the longest common prefix.
fn completion_text(matches: &[&CommandDescriptor], followed_by_separator: bool) -> String {
    if let [only] = matches {
        return completion_replacement(only, followed_by_separator);
    }

    let mut prefix = matches[0].name;
    for row in &matches[1..] {
        prefix = common_prefix(prefix, row.name);
    }
    format!("/{prefix}")
}

/// The longest common byte prefix of two names. Names are restricted to ASCII
/// lowercase letters, digits, and `-`, so byte and character prefixes agree.
fn common_prefix<'a>(left: &'a str, right: &str) -> &'a str {
    let shared = left
        .bytes()
        .zip(right.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    &left[..shared]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_slash_lists_the_whole_table() {
        let visible = visible_rows().count();
        let completion = completions("/", 1);
        assert_eq!(completion.matches.len(), visible);
        assert_eq!(completion.edit.map(|edit| edit.text), Some("/".to_string()));
    }

    #[test]
    fn a_mid_token_edit_does_not_double_the_separator() {
        // Replacing `help` in `/help extra` must not yield `/help  extra`.
        let completion = completions("/help extra", 5);
        assert_eq!(
            completion.edit,
            Some(CompletionEdit {
                range: 0..5,
                text: "/help".to_string()
            })
        );
    }

    #[test]
    fn a_caret_at_end_of_line_still_completes() {
        let completion = completions("/he", 3);
        assert_eq!(
            completion
                .matches
                .iter()
                .map(|row| row.name)
                .collect::<Vec<_>>(),
            ["help"]
        );
        assert_eq!(
            completion.edit.map(|edit| edit.text),
            Some("/help ".to_string())
        );
    }

    #[test]
    fn a_caret_outside_the_token_is_ignored() {
        assert!(completions("/he x", 5).matches.is_empty());
        assert!(completions("/he", 0).matches.is_empty());
        assert!(completions("/he", 99).matches.is_empty());
    }

    #[test]
    fn a_shared_prefix_shrinks_to_the_common_letters() {
        assert_eq!(common_prefix("status", "stop"), "st");
        assert_eq!(common_prefix("help", "new"), "");
    }

    #[test]
    fn skill_parameter_requires_the_name_and_a_separator() {
        assert!(skill_parameter("/skillfoo").is_none());
        assert!(skill_parameter("/skill\tfoo").is_some());
        // A bare `/skill ` has an empty argument at the end of the line.
        let parameter = skill_parameter("/skill ").unwrap();
        assert_eq!(parameter.token, "");
        assert_eq!(parameter.range, 7..7);
    }

    #[test]
    fn an_nbsp_right_after_skill_stays_in_the_name_token() {
        let input = "/skill \u{a0}foo";
        let parameter = skill_parameter(input).unwrap();
        assert_eq!(parameter.token, "\u{a0}foo");
        assert_eq!(parameter.range, 7..input.len());

        // The NBSP keeps the token from matching, so no false completion appears.
        let names = ["foo".to_string()];
        assert!(skill_completions(input, input.len(), &names).is_empty());
    }

    #[test]
    fn skill_completions_ignore_a_cursor_outside_the_argument() {
        let names = ["foo".to_string()];
        assert!(skill_completions("/skill foo bar", 13, &names).is_empty());
        assert!(skill_completions("/help foo", 9, &names).is_empty());
        assert_eq!(skill_completions("/skill f", 8, &names), ["foo"]);
    }

    fn levels() -> Vec<String> {
        ["low", "high"].iter().map(ToString::to_string).collect()
    }

    #[test]
    fn effort_completions_prefix_filter_in_the_callers_order() {
        // The caller's order decides the row order, not the alphabet.
        assert_eq!(
            effort_completions("/effort ", 8, &levels()),
            ["low", "high"]
        );
        assert_eq!(effort_completions("/effort h", 9, &levels()), ["high"]);
        assert!(effort_completions("/effort z", 9, &levels()).is_empty());
    }

    #[test]
    fn effort_completions_match_case_insensitively_and_keep_the_canonical_spelling() {
        // Only the casing is off: one canonical row, not a longer prefix set.
        assert_eq!(effort_completions("/effort H", 9, &levels()), ["high"]);
        assert_eq!(effort_completions("/effort LOW", 11, &levels()), ["low"]);
    }

    #[test]
    fn an_exact_effort_level_closes_the_overlay() {
        assert!(effort_completions("/effort low", 11, &levels()).is_empty());
        assert!(effort_completions("/effort high", 12, &levels()).is_empty());
    }

    #[test]
    fn effort_completions_need_the_command_and_a_cursor_inside_the_argument() {
        assert!(effort_completions("/effortfoo", 10, &levels()).is_empty());
        assert!(effort_completions("/effort", 7, &levels()).is_empty());
        // The cursor in the command token or past the argument token.
        assert!(effort_completions("/effort l", 5, &levels()).is_empty());
        assert!(effort_completions("/effort l", 99, &levels()).is_empty());
        assert!(effort_completions("/effort l x", 11, &levels()).is_empty());
        // A non-effort command never completes from this source.
        assert!(effort_completions("/copy h", 7, &levels()).is_empty());
        // No candidates means no rows, whatever the token.
        assert!(effort_completions("/effort ", 8, &[]).is_empty());
    }

    #[test]
    fn an_nbsp_effort_argument_stays_in_the_token_and_matches_nothing() {
        let input = "/effort \u{a0}low";
        let parameter = argument_token(input, EFFORT).unwrap();
        assert_eq!(parameter.token, "\u{a0}low");
        assert!(effort_completions(input, input.len(), &levels()).is_empty());
    }
}
