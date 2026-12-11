//! Turning a submitted input line into a command, literal text, or plain text.
//!
//! Parsing is pure: it reads the input string, consults the fixed table with
//! [`resolve`], and validates the argument count from [`Arity`]. It never
//! reaches a session, the protocol, or a model. Only position zero can start a
//! command; a line that does not start with `/`, and a first token that does
//! not resolve, are [`CommandInput::Text`] and get sent verbatim.

use crate::table::{Arity, CommandDescriptor, resolve, usage};

/// What one submitted line means to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandInput<'a> {
    /// Not a command; send the original bytes unchanged.
    Text(&'a str),
    /// A known command with its already-validated arguments.
    Command(ParsedCommand<'a>),
    /// A leading `//` escape: exactly one slash is removed and the rest is text.
    Literal(&'a str),
}

/// A resolved command invocation. `name` is always the canonical name, never an
/// alias or the `?` spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCommand<'a> {
    pub name: &'a str,
    /// Positional arguments in order, with every bare `--` removed.
    pub args: Vec<&'a str>,
    /// The input exactly as submitted, for echo and diagnostics.
    pub raw: &'a str,
    /// The exact text after the command token, starting at the first separator
    /// byte. Never trimmed and never re-split; commands that pass an instruction
    /// through verbatim read this.
    pub rest: &'a str,
}

/// Why a known command could not run: its argument count does not fit its arity.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("usage: {usage}")]
    BadArguments { usage: String },
}

/// Parses one submitted line.
///
/// Commands are recognised only at position zero and are case-sensitive. A
/// leading `//` is a literal escape, `--` separates without being an argument,
/// and arity is enforced from the table. A first token that does not resolve
/// to a command is plain text; removed or renamed names get no exception.
pub fn parse(input: &str) -> Result<CommandInput<'_>, ParseError> {
    if !input.starts_with('/') {
        return Ok(CommandInput::Text(input));
    }
    if input.starts_with("//") {
        return Ok(CommandInput::Literal(&input[1..]));
    }

    let rest = &input[1..];
    let token_end = rest.find([' ', '\t']).unwrap_or(rest.len());
    let token = &rest[..token_end];

    let Some(descriptor) = resolve(token) else {
        return Ok(CommandInput::Text(input));
    };

    let remainder = &rest[token_end..];
    let args: Vec<&str> = remainder
        .split_ascii_whitespace()
        .filter(|arg| *arg != "--")
        .collect();

    if !arity_accepts(descriptor, args.len()) {
        return Err(ParseError::BadArguments {
            usage: usage(descriptor),
        });
    }

    Ok(CommandInput::Command(ParsedCommand {
        name: descriptor.name,
        args,
        raw: input,
        rest: remainder,
    }))
}

/// The sole argument-count check; [`Arity`] decides, nothing else.
fn arity_accepts(descriptor: &CommandDescriptor, count: usize) -> bool {
    match descriptor.arity {
        Arity::None => count == 0,
        Arity::OptionalOne => count <= 1,
        Arity::ExactlyOne => count == 1,
        Arity::OneOrMore => count >= 1,
    }
}
