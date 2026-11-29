//! A small quote-aware command lexer (spec 52 rule 6).
//!
//! This is deliberately not a full shell parser. It splits on top-level
//! operators, keeps quoted text as one word, extracts `$(...)` and backtick
//! payloads without interpreting them, and fails closed on syntax it does not
//! understand.

use super::types::MAX_PARSE_SEGMENTS;

/// One command line after lexical analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedScript {
    /// Top-level segments.
    pub segments: Vec<Segment>,
    /// Operators between adjacent segments; `operators.len() == segments.len() - 1`.
    pub operators: Vec<Operator>,
    /// Command-substitution payloads, unparsed.
    pub substitutions: Vec<String>,
    /// Whether any operator, redirect, or substitution appeared.
    pub had_operator: bool,
}

/// One command segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// Words after quote and escape removal.
    pub words: Vec<String>,
    /// Redirections attached to this segment.
    pub redirects: Vec<Redirect>,
}

/// A redirection kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectKind {
    /// `< file`
    Read,
    /// `> file`
    Write,
    /// `>> file`
    Append,
    /// `N>&M`, `>&N`, `>&-`
    Duplicate,
}

/// One redirection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// What the redirection does.
    pub kind: RedirectKind,
    /// The target word or descriptor.
    pub target: String,
}

/// A top-level operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operator {
    /// `|`
    Pipe,
    /// `&&`
    And,
    /// `||`
    Or,
    /// `;` or a newline
    Seq,
    /// `&`
    Background,
}

impl Operator {
    /// Whether this operator joins a pipeline.
    #[must_use]
    pub fn is_pipe(self) -> bool {
        self == Self::Pipe
    }
}

/// Why lexical analysis refused the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Input exceeds the configured byte ceiling.
    TooLong,
    /// More than [`MAX_PARSE_SEGMENTS`] segments.
    TooManySegments,
    /// An unterminated quote.
    UnclosedQuote,
    /// Syntax this lexer does not understand.
    Unsupported,
    /// A NUL byte.
    Nul,
}

/// Parses one command line.
///
/// # Errors
///
/// Returns a [`ParseError`] for over-long input, too many segments, an
/// unterminated quote, NUL, or unsupported syntax such as process substitution.
pub fn parse_command(input: &str, max_bytes: usize) -> Result<ParsedScript, ParseError> {
    if input.len() > max_bytes {
        return Err(ParseError::TooLong);
    }
    if input.contains('\0') {
        return Err(ParseError::Nul);
    }

    let mut script = ParsedScript {
        segments: Vec::new(),
        operators: Vec::new(),
        substitutions: Vec::new(),
        had_operator: false,
    };
    let mut segment = Segment {
        words: Vec::new(),
        redirects: Vec::new(),
    };
    let mut current = String::new();
    let mut started = false;
    let mut pending_redirect: Option<RedirectKind> = None;
    let bytes = input.as_bytes();
    let mut index = 0;

    while index < bytes.len() {
        let byte = bytes[index];
        match byte {
            b'\'' => {
                started = true;
                index += 1;
                let mut closed = false;
                while index < bytes.len() {
                    if bytes[index] == b'\'' {
                        closed = true;
                        index += 1;
                        break;
                    }
                    push_char(&mut current, input, &mut index)?;
                }
                if !closed {
                    return Err(ParseError::UnclosedQuote);
                }
            }
            b'"' => {
                started = true;
                index += 1;
                let mut closed = false;
                while index < bytes.len() {
                    match bytes[index] {
                        b'"' => {
                            closed = true;
                            index += 1;
                            break;
                        }
                        b'\\' => {
                            index += 1;
                            if index >= bytes.len() {
                                return Err(ParseError::UnclosedQuote);
                            }
                            push_char(&mut current, input, &mut index)?;
                        }
                        b'$' if next_is(bytes, index + 1, b'(') => {
                            started = true;
                            script.had_operator = true;
                            script
                                .substitutions
                                .push(extract_substitution(bytes, &mut index)?);
                        }
                        b'`' => {
                            started = true;
                            script.had_operator = true;
                            script
                                .substitutions
                                .push(extract_backtick(bytes, &mut index)?);
                        }
                        _ => push_char(&mut current, input, &mut index)?,
                    }
                }
                if !closed {
                    return Err(ParseError::UnclosedQuote);
                }
            }
            b'\\' => {
                started = true;
                index += 1;
                if index >= bytes.len() {
                    return Err(ParseError::Unsupported);
                }
                push_char(&mut current, input, &mut index)?;
            }
            b'$' if next_is(bytes, index + 1, b'(') => {
                script.had_operator = true;
                script
                    .substitutions
                    .push(extract_substitution(bytes, &mut index)?);
            }
            b'`' => {
                script.had_operator = true;
                script
                    .substitutions
                    .push(extract_backtick(bytes, &mut index)?);
            }
            b'|' => {
                flush_word(
                    &mut segment,
                    &mut current,
                    &mut started,
                    &mut pending_redirect,
                )?;
                if next_is(bytes, index + 1, b'|') {
                    push_operator(&mut script, &mut segment, Operator::Or)?;
                    index += 2;
                } else {
                    push_operator(&mut script, &mut segment, Operator::Pipe)?;
                    index += 1;
                }
            }
            b'&' => {
                flush_word(
                    &mut segment,
                    &mut current,
                    &mut started,
                    &mut pending_redirect,
                )?;
                if next_is(bytes, index + 1, b'&') {
                    push_operator(&mut script, &mut segment, Operator::And)?;
                    index += 2;
                } else if next_is(bytes, index + 1, b'>') {
                    segment.redirects.push(Redirect {
                        kind: RedirectKind::Write,
                        target: String::new(),
                    });
                    pending_redirect = Some(RedirectKind::Write);
                    script.had_operator = true;
                    index += 2;
                } else {
                    push_operator(&mut script, &mut segment, Operator::Background)?;
                    index += 1;
                }
            }
            b';' => {
                flush_word(
                    &mut segment,
                    &mut current,
                    &mut started,
                    &mut pending_redirect,
                )?;
                push_operator(&mut script, &mut segment, Operator::Seq)?;
                index += 1;
            }
            b'\n' => {
                flush_word(
                    &mut segment,
                    &mut current,
                    &mut started,
                    &mut pending_redirect,
                )?;
                push_operator(&mut script, &mut segment, Operator::Seq)?;
                index += 1;
            }
            b'>' | b'<' => {
                let kind = if byte == b'<' {
                    RedirectKind::Read
                } else if next_is(bytes, index + 1, b'>') {
                    RedirectKind::Append
                } else {
                    RedirectKind::Write
                };
                if byte == b'>' && next_is(bytes, index + 1, b'>') {
                    index += 2;
                } else {
                    index += 1;
                }
                script.had_operator = true;

                // `N>&M`, `>&N`, `>&-` and `M<&N` duplicate descriptors.
                if next_is(bytes, index, b'&') {
                    index += 1;
                    let start = index;
                    if index < bytes.len() && bytes[index] == b'-' {
                        index += 1;
                    } else {
                        while index < bytes.len() && bytes[index].is_ascii_digit() {
                            index += 1;
                        }
                    }
                    let target = String::from_utf8_lossy(&bytes[start..index]).into_owned();
                    let descriptor = take_descriptor(&mut current, &mut started)?;
                    segment.redirects.push(Redirect {
                        kind: RedirectKind::Duplicate,
                        target: format!("{descriptor}>{target}"),
                    });
                    pending_redirect = None;
                    continue;
                }

                if next_is(bytes, index, b'(') {
                    return Err(ParseError::Unsupported);
                }
                // A leading digit word is the descriptor of this redirection,
                // not an argument: `echo hi 2>/dev/null`.
                if started && !current.is_empty() && current.bytes().all(|b| b.is_ascii_digit()) {
                    current.clear();
                    started = false;
                } else {
                    flush_word(
                        &mut segment,
                        &mut current,
                        &mut started,
                        &mut pending_redirect,
                    )?;
                }
                // Push a placeholder now so the target word replaces it.
                segment.redirects.push(Redirect {
                    kind,
                    target: String::new(),
                });
                pending_redirect = Some(kind);
            }
            b' ' | b'\t' | b'\r' => {
                flush_word(
                    &mut segment,
                    &mut current,
                    &mut started,
                    &mut pending_redirect,
                )?;
                index += 1;
            }
            _ => {
                started = true;
                push_char(&mut current, input, &mut index)?;
            }
        }
    }

    flush_word(
        &mut segment,
        &mut current,
        &mut started,
        &mut pending_redirect,
    )?;
    if pending_redirect.is_some() {
        return Err(ParseError::Unsupported);
    }
    // A trailing `;` or `&` is a separator, not an empty final command.
    if segment.words.is_empty()
        && segment.redirects.is_empty()
        && matches!(
            script.operators.last(),
            Some(Operator::Seq | Operator::Background)
        )
    {
        script.operators.pop();
    }
    if !segment.words.is_empty() || !segment.redirects.is_empty() {
        script.segments.push(segment);
    }
    if script.segments.is_empty() {
        return Err(ParseError::Unsupported);
    }
    if script.segments.len() > MAX_PARSE_SEGMENTS {
        return Err(ParseError::TooManySegments);
    }
    if script.operators.len() + 1 != script.segments.len() {
        return Err(ParseError::Unsupported);
    }
    Ok(script)
}

/// Wraps literal argv as one segment.
///
/// # Errors
///
/// Returns [`ParseError::Nul`] or [`ParseError::TooLong`].
pub fn literal_argv(argv: &[String], max_bytes: usize) -> Result<ParsedScript, ParseError> {
    let mut total = argv.len().saturating_sub(1);
    for arg in argv {
        if arg.contains('\0') {
            return Err(ParseError::Nul);
        }
        total = total.saturating_add(arg.len());
    }
    if total > max_bytes {
        return Err(ParseError::TooLong);
    }
    Ok(ParsedScript {
        segments: vec![Segment {
            words: argv.to_vec(),
            redirects: Vec::new(),
        }],
        operators: Vec::new(),
        substitutions: Vec::new(),
        had_operator: false,
    })
}

/// Groups adjacent segments joined by pipes.
#[must_use]
pub fn split_pipeline(script: &ParsedScript) -> Vec<&[Segment]> {
    split_pipeline_ranges(script)
        .into_iter()
        .map(|(start, end)| &script.segments[start..=end])
        .collect()
}

/// Groups adjacent segments joined by pipes as inclusive index ranges.
#[must_use]
pub fn split_pipeline_ranges(script: &ParsedScript) -> Vec<(usize, usize)> {
    let mut groups = Vec::new();
    let mut start = 0;
    for (index, operator) in script.operators.iter().enumerate() {
        if !operator.is_pipe() {
            groups.push((start, index));
            start = index + 1;
        }
    }
    if start < script.segments.len() {
        groups.push((start, script.segments.len() - 1));
    }
    groups
}

/// Appends one UTF-8 character and advances `index`.
fn push_char(current: &mut String, input: &str, index: &mut usize) -> Result<(), ParseError> {
    let ch = input
        .get(*index..)
        .and_then(|rest| rest.chars().next())
        .ok_or(ParseError::Unsupported)?;
    current.push(ch);
    *index += ch.len_utf8();
    Ok(())
}

fn next_is(bytes: &[u8], index: usize, wanted: u8) -> bool {
    bytes.get(index).copied() == Some(wanted)
}

/// Finalizes the current word into a redirect target or a word.
fn flush_word(
    segment: &mut Segment,
    current: &mut String,
    started: &mut bool,
    pending: &mut Option<RedirectKind>,
) -> Result<(), ParseError> {
    if !*started {
        return Ok(());
    }
    let word = std::mem::take(current);
    *started = false;
    if let Some(kind) = pending.take() {
        if let Some(redirect) = segment.redirects.last_mut()
            && redirect.kind == kind
            && redirect.target.is_empty()
        {
            redirect.target = word;
            return Ok(());
        }
        return Err(ParseError::Unsupported);
    }
    segment.words.push(word);
    Ok(())
}

/// Removes a leading digit word as the descriptor of a `N>&M` redirect.
fn take_descriptor(current: &mut String, started: &mut bool) -> Result<String, ParseError> {
    if *started && !current.is_empty() && current.bytes().all(|byte| byte.is_ascii_digit()) {
        let descriptor = std::mem::take(current);
        *started = false;
        Ok(descriptor)
    } else if *started {
        Err(ParseError::Unsupported)
    } else {
        Ok("1".to_owned())
    }
}

fn push_operator(
    script: &mut ParsedScript,
    segment: &mut Segment,
    operator: Operator,
) -> Result<(), ParseError> {
    if segment.words.is_empty() && segment.redirects.is_empty() {
        return Err(ParseError::Unsupported);
    }
    script.had_operator = true;
    script.segments.push(std::mem::replace(
        segment,
        Segment {
            words: Vec::new(),
            redirects: Vec::new(),
        },
    ));
    if script.segments.len() > MAX_PARSE_SEGMENTS {
        return Err(ParseError::TooManySegments);
    }
    script.operators.push(operator);
    Ok(())
}

/// Extracts `$(...)` and advances `index` past the closing parenthesis.
fn extract_substitution(bytes: &[u8], index: &mut usize) -> Result<String, ParseError> {
    *index += 2;
    let start = *index;
    let mut depth = 1usize;
    let mut quote: Option<u8> = None;
    while *index < bytes.len() {
        let byte = bytes[*index];
        if let Some(open) = quote {
            if byte == open {
                quote = None;
            }
            *index += 1;
            continue;
        }
        match byte {
            b'\'' | b'"' => {
                quote = Some(byte);
                *index += 1;
            }
            b'(' => {
                depth += 1;
                *index += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    let inner = std::str::from_utf8(&bytes[start..*index])
                        .map_err(|_| ParseError::Unsupported)?
                        .to_owned();
                    *index += 1;
                    return Ok(inner);
                }
                *index += 1;
            }
            _ => *index += 1,
        }
    }
    Err(ParseError::UnclosedQuote)
}

/// Extracts a backtick payload.
fn extract_backtick(bytes: &[u8], index: &mut usize) -> Result<String, ParseError> {
    *index += 1;
    let start = *index;
    while *index < bytes.len() {
        if bytes[*index] == b'`' {
            let inner = std::str::from_utf8(&bytes[start..*index])
                .map_err(|_| ParseError::Unsupported)?
                .to_owned();
            *index += 1;
            return Ok(inner);
        }
        *index += 1;
    }
    Err(ParseError::UnclosedQuote)
}
