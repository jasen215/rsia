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
    /// Whether the line ends with a background `&` that closes no segment
    /// (spec 338 C1). A trailing `;` is only a separator and is dropped; a
    /// trailing `&` backgrounds the last segment, so the classifier still
    /// grades it as a background operator.
    pub trailing_background: bool,
}

impl ParsedScript {
    /// Whether the script backgrounds a command: a `&` between two segments,
    /// or a trailing `&` (spec 338 C1).
    #[must_use]
    pub fn has_background(&self) -> bool {
        self.trailing_background || self.operators.contains(&Operator::Background)
    }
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
        trailing_background: false,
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
        script.trailing_background = script.operators.last() == Some(&Operator::Background);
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
        trailing_background: false,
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

/// A `command` text whose heredoc body was lifted out for classification
/// (spec 52.13 §3.2 R2).
///
/// `parse_command` itself is unchanged: the parse-independent hardline scan
/// still reads the raw text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeredocSplit {
    /// The text with the heredoc operator and delimiter replaced by a space,
    /// the command line's newline kept, and the body and delimiter lines
    /// removed.
    pub stripped: String,
    /// The text before the heredoc operator, used to locate the owning
    /// segment.
    pub owner_prefix: String,
    /// The body when its delimiter was unquoted: the shell expands `$(...)` and
    /// backticks in it.
    pub unquoted_body: Option<String>,
}

/// Why a heredoc could not be lifted out for classification (spec 52.13 §3.2
/// R2). Every failure falls back to the opaque script finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeredocFailure {
    /// A form this classifier does not recognize: herestring `<<<`, an escaped
    /// or mixed-quoted delimiter, `$` or a backtick in a delimiter, more than
    /// one heredoc, or an unparsable owner prefix.
    Unsupported,
    /// The delimiter line was not found.
    Unclosed,
    /// The text exceeds the command byte ceiling.
    TooLong,
}

/// Whether the raw text contains `<<` outside single and double quotes
/// (spec 52.2 §3.3 R15, shared by spec 52.13 §3.2 R2).
pub(crate) fn has_unquoted_heredoc(text: &str) -> bool {
    find_unquoted_heredoc(text).is_some()
}

/// Lifts the one heredoc body out of a `command` text for classification
/// (spec 52.13 §3.2 R2).
///
/// Returns `Ok(None)` when the text has no heredoc. Only `<<` and `<<-` with a
/// bare, single-quoted, or double-quoted delimiter are recognized; every other
/// form fails with [`HeredocFailure`].
///
/// # Errors
///
/// - [`HeredocFailure::Unsupported`] for a herestring, an escaped or
///   mixed-quoted delimiter, `$` or a backtick in a delimiter, or a second
///   heredoc in the same text;
/// - [`HeredocFailure::Unclosed`] when the delimiter line is missing;
/// - [`HeredocFailure::TooLong`] when the text exceeds `max_bytes`.
pub(crate) fn split_heredocs(
    text: &str,
    max_bytes: usize,
) -> Result<Option<HeredocSplit>, HeredocFailure> {
    if text.len() > max_bytes {
        return Err(HeredocFailure::TooLong);
    }
    let Some(start) = find_unquoted_heredoc(text) else {
        return Ok(None);
    };
    let bytes = text.as_bytes();
    let mut pos = start + 2;
    if bytes.get(pos) == Some(&b'<') {
        return Err(HeredocFailure::Unsupported);
    }
    let strip_tabs = bytes.get(pos) == Some(&b'-');
    if strip_tabs {
        pos += 1;
    }
    while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
        pos += 1;
    }
    let delimiter_start = pos;
    while let Some(byte) = bytes.get(pos) {
        if byte.is_ascii_whitespace()
            || matches!(byte, b';' | b'|' | b'&' | b'<' | b'>' | b'(' | b')')
        {
            break;
        }
        pos += 1;
    }
    let (delimiter, quoted) = parse_heredoc_delimiter(&text[delimiter_start..pos])?;
    // The body starts on the line after the command line.
    let Some(offset) = text[pos..].find('\n') else {
        return Err(HeredocFailure::Unclosed);
    };
    let command_line_end = pos + offset;
    let body_start = command_line_end + 1;
    let mut cursor = body_start;
    let mut body_end = None;
    let mut after_delimiter = None;
    while cursor <= text.len() {
        let line_end = text[cursor..]
            .find('\n')
            .map_or(text.len(), |offset| cursor + offset);
        let line = &text[cursor..line_end];
        let candidate = if strip_tabs {
            line.trim_start_matches('\t')
        } else {
            line
        };
        if candidate == delimiter {
            body_end = Some(cursor);
            after_delimiter = Some(if line_end < text.len() {
                line_end + 1
            } else {
                line_end
            });
            break;
        }
        if line_end >= text.len() {
            break;
        }
        cursor = line_end + 1;
    }
    let (Some(body_end), Some(after_delimiter)) = (body_end, after_delimiter) else {
        return Err(HeredocFailure::Unclosed);
    };
    let mut stripped = String::with_capacity(text.len());
    stripped.push_str(&text[..start]);
    stripped.push(' ');
    stripped.push_str(&text[pos..command_line_end]);
    stripped.push('\n');
    stripped.push_str(&text[after_delimiter..]);
    if find_unquoted_heredoc(&stripped).is_some() {
        return Err(HeredocFailure::Unsupported);
    }
    Ok(Some(HeredocSplit {
        stripped,
        owner_prefix: text[..start].to_owned(),
        unquoted_body: (!quoted).then(|| text[body_start..body_end].to_owned()),
    }))
}

/// Parses one heredoc delimiter token: a bare word, `'word'`, or `"word"`
/// (spec 52.13 §2.2 clause 6). Returns the delimiter and whether it was
/// quoted.
fn parse_heredoc_delimiter(token: &str) -> Result<(&str, bool), HeredocFailure> {
    if token.is_empty() {
        return Err(HeredocFailure::Unsupported);
    }
    let bytes = token.as_bytes();
    let first = bytes[0];
    if first == b'\'' || first == b'"' {
        if token.len() < 2 || bytes[token.len() - 1] != first {
            return Err(HeredocFailure::Unsupported);
        }
        let inner = &token[1..token.len() - 1];
        if inner.is_empty() || inner.bytes().any(is_forbidden_delimiter_byte) {
            return Err(HeredocFailure::Unsupported);
        }
        return Ok((inner, true));
    }
    if token.bytes().any(is_forbidden_delimiter_byte) {
        return Err(HeredocFailure::Unsupported);
    }
    Ok((token, false))
}

/// The bytes a delimiter cannot contain in the recognized forms: quote,
/// escape, expansion, or backtick (spec 52.13 §2.2 clause 6).
fn is_forbidden_delimiter_byte(byte: u8) -> bool {
    matches!(byte, b'\'' | b'"' | b'\\' | b'$' | b'`')
}

/// Destructuring helper for the first `<<` outside quotes.
fn find_unquoted_heredoc(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut in_single = false;
    let mut in_double = false;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if !in_single => index += 2,
            b'\'' if !in_double => {
                in_single = !in_single;
                index += 1;
            }
            b'"' if !in_single => {
                in_double = !in_double;
                index += 1;
            }
            b'<' if !in_single && !in_double && bytes.get(index + 1) == Some(&b'<') => {
                return Some(index);
            }
            _ => index += 1,
        }
    }
    None
}
