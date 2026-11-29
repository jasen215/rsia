//! The `!` shell-escape prefix (spec 147).
//!
//! `parse_bang` classifies a single submitted input line. Only a leading `!`
//! followed by a command escapes to the shell; everything else stays ordinary
//! model text. `!!` is the explicit context-excluded refusal and a bare `!` is
//! a usage error. Markdown images (`![alt](url)`) and multi-line pastes are
//! never executed.

/// The classification of one submitted input line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BangInput<'a> {
    /// Ordinary model text; the input does not start a shell escape.
    Text,
    /// Run the borrowed command as a user shell escape.
    Execute(&'a str),
    /// The input was only a `!` prefix with no command.
    Usage,
    /// The `!!` prefix asks for a shell escape whose output is excluded from
    /// model context.
    ContextExcluded,
}

/// Classifies `input` as model text, a shell escape, or an explicit refusal.
pub fn parse_bang(input: &str) -> BangInput<'_> {
    if input.contains('\n') || input.contains('\r') {
        return BangInput::Text;
    }
    let trimmed = input.trim_start();
    let Some(rest) = trimmed.strip_prefix('!') else {
        return BangInput::Text;
    };
    if rest.starts_with('!') {
        return BangInput::ContextExcluded;
    }
    if rest.starts_with('[') {
        return BangInput::Text;
    }
    let command = rest
        .strip_prefix(' ')
        .or_else(|| rest.strip_prefix('\t'))
        .unwrap_or(rest);
    if command.trim().is_empty() {
        BangInput::Usage
    } else {
        BangInput::Execute(command)
    }
}
