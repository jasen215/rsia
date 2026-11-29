//! Help text generated from the single command table (spec 60.1 §3.7, §3.8).
//!
//! Two shapes are produced: the `commands` section of the help overlay, one
//! line per command, and the per-command detail card shown by
//! `/help <command>`. Both keep the table's order and English wording.

use crate::table::{COMMANDS, Category, CommandDescriptor, Execution, resolve, usage};
use std::sync::OnceLock;

/// Indentation for every line under a header.
const INDENT: &str = "  ";

/// The `commands` section of the `F1` help overlay: a header, then one line per
/// visible command with usage, description, and aliases in parentheses.
///
/// [`Category::Skill`] rows get their own `skill` section after the generic
/// commands, separated by one blank line, so skills read as a distinct family.
pub fn command_help_lines() -> &'static [String] {
    static LINES: OnceLock<Vec<String>> = OnceLock::new();
    LINES.get_or_init(build_command_help_lines)
}

fn build_command_help_lines() -> Vec<String> {
    let mut lines = Vec::with_capacity(COMMANDS.len() + 3);
    lines.push("commands".to_string());
    for row in visible_rows().filter(|row| row.category != Category::Skill) {
        lines.push(row_line(row));
    }

    let skill_rows: Vec<&CommandDescriptor> = visible_rows()
        .filter(|row| row.category == Category::Skill)
        .collect();
    if !skill_rows.is_empty() {
        lines.push(String::new());
        lines.push(Category::Skill.as_str().to_string());
        lines.extend(skill_rows.into_iter().map(row_line));
    }
    lines
}

/// Visible table rows in table order; the help overlay, the command-name
/// completion, and the `/help` argument candidates share this definition of
/// "visible".
pub(crate) fn visible_rows() -> impl Iterator<Item = &'static CommandDescriptor> {
    COMMANDS.iter().filter(|row| !row.hidden)
}

/// One help line: indented usage, description, then the alias suffix.
fn row_line(row: &CommandDescriptor) -> String {
    let mut line = format!("{INDENT}{}{INDENT}{}", usage(row), row.description);
    if let Some(suffix) = alias_suffix(row) {
        line.push_str(&format!("{INDENT}{suffix}"));
    }
    line
}

/// The detail card for `/help <name>`, or `None` for an unknown name.
///
/// `name` may be a canonical name or an alias; aliases resolve to the canonical
/// descriptor. Every line is already indented except the title.
pub fn command_detail_lines(name: &str) -> Option<Vec<String>> {
    let row = resolve(name)?;
    if row.hidden {
        return None;
    }
    Some(detail_lines(row))
}

/// The detail card for one already-resolved descriptor.
///
/// Values that resolve through [`command_detail_lines`] never need the hidden
/// check twice; the table currently hides nothing, so a resolved descriptor
/// always has a card.
pub fn command_detail_lines_for(row: &CommandDescriptor) -> Vec<String> {
    detail_lines(row)
}

fn detail_lines(row: &CommandDescriptor) -> Vec<String> {
    let usage = usage(row);
    let mut title = format!("/{}", row.name);
    if let Some(suffix) = alias_suffix(row) {
        title.push(' ');
        title.push_str(&suffix);
    }

    let surfaces = row
        .surfaces
        .iter()
        .map(|surface| surface.as_str())
        .collect::<Vec<_>>()
        .join(", ");

    vec![
        title,
        format!("{INDENT}{}", row.description),
        format!("{INDENT}usage: {usage}"),
        format!("{INDENT}execution: {}", execution_detail(row.execution)),
        format!("{INDENT}surfaces: {surfaces}"),
        format!("{INDENT}example: {}", example(row)),
    ]
}

/// The detail-card spelling of [`Execution`], hyphenated for prose. The table
/// golden keeps the underscore form from [`Execution::as_str`].
fn execution_detail(execution: Execution) -> &'static str {
    match execution {
        Execution::ClientLocal => "client-local",
        Execution::Protocol => "protocol",
    }
}

/// A concrete invocation for the `example` line.
///
/// A command that takes an argument gets a real sample argument: the next
/// visible canonical name in the table, wrapping to the first. That keeps the
/// example executable without adding a second place to maintain sample text.
fn example(row: &CommandDescriptor) -> String {
    if !row.takes_argument {
        return format!("/{}", row.name);
    }

    let visible: Vec<&CommandDescriptor> = visible_rows().collect();
    let sample = visible
        .iter()
        .position(|candidate| candidate.name == row.name)
        .map(|index| visible[(index + 1) % visible.len()])
        .map_or(row.name, |candidate| candidate.name);
    format!("/{} {sample}", row.name)
}

/// Formats `(aliases: /a, /b)`, or `None` when the command has no alias. The
/// caller owns the separator, because the overlay and the detail card space it
/// differently.
///
/// The table allows at most one alias today; joining keeps the formatter honest
/// if that ever changes.
fn alias_suffix(row: &CommandDescriptor) -> Option<String> {
    if row.aliases.is_empty() {
        return None;
    }
    let aliases = row
        .aliases
        .iter()
        .map(|alias| format!("/{alias}"))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!("(aliases: {aliases})"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::Surface;

    #[test]
    fn every_visible_command_gets_one_line() {
        let lines = command_help_lines();
        // One line per visible command, plus the `commands` header, the blank
        // separator, and the `skill` header.
        assert_eq!(lines.len(), COMMANDS.len() + 3);
        assert_eq!(lines[0], "commands");
    }

    #[test]
    fn skill_rows_form_their_own_section() {
        let lines = command_help_lines();
        let index = lines
            .iter()
            .position(|line| line == "skill")
            .expect("skill header");
        assert_eq!(lines[index - 1], "");
        assert!(lines[index + 1].contains("/skill <name> [instruction...]"));
        assert_eq!(lines.len(), index + 2);
        assert!(
            !lines[..index - 1]
                .iter()
                .any(|line| line.contains("/skill "))
        );
    }

    #[test]
    fn an_alias_free_command_has_no_suffix() {
        let lines = command_help_lines();
        let todos = lines
            .iter()
            .find(|line| line.contains("/todos"))
            .expect("todos row");
        assert!(!todos.contains("aliases"));
    }

    #[test]
    fn an_argument_taking_command_examples_a_real_argument() {
        let lines = command_detail_lines("help").expect("help detail");
        assert_eq!(lines[5], "  example: /help new");
    }

    #[test]
    fn the_detail_card_hyphenates_client_local() {
        let todos = command_detail_lines("todos").expect("todos detail");
        assert_eq!(todos[3], "  execution: client-local");
        let new = command_detail_lines("new").expect("new detail");
        assert_eq!(new[3], "  execution: protocol");
    }

    #[test]
    fn surfaces_are_lowercase() {
        let lines = command_detail_lines("todos").expect("todos detail");
        assert_eq!(lines[4], "  surfaces: tui");
        assert_eq!(Surface::Tui.as_str(), "tui");
    }
}
