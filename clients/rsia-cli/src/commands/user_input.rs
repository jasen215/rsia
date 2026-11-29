//! The grey block that separates the user's own message from model output
//! (spec 41 §3.4 rule 20).
//!
//! The block is decoration, so it goes to stderr and never to stdout: stdout
//! keeps only the model text (spec 41 §3.2 rule 1). It is printed only in
//! `text` mode on a terminal, with colour still enabled and decoration not
//! suppressed by `--quiet`.

use std::io::{IsTerminal, Write};

use crate::cli::{OutputFlags, OutputMode};

/// SGR 100: `bright black`, the terminal's grey background.
const GREY_BACKGROUND: &str = "\x1b[100m";
/// Resets every SGR attribute, so the background stops at the line end.
const RESET: &str = "\x1b[0m";

/// Whether a block may be printed.
///
/// `--plain`, `--json`, `--ndjson`, `--quiet`, `--no-color`, `NO_COLOR`, and a
/// redirected stderr all suppress it.
#[must_use]
fn should_show(output: OutputFlags, stderr_is_tty: bool) -> bool {
    output.mode == OutputMode::Text && !output.quiet && !output.no_color && stderr_is_tty
}

/// Prints `text` between one blank line above and one blank line below.
///
/// Nothing is printed when [`should_show`] is false.
pub(crate) fn show(output: OutputFlags, text: &str) {
    if !should_show(output, std::io::stderr().is_terminal()) {
        return;
    }
    let mut stderr = std::io::stderr().lock();
    // A closed or broken stderr must not fail the command; the block is only
    // decoration.
    let _ = stderr.write_all(render(text).as_bytes());
    let _ = stderr.flush();
}

/// The exact bytes of one block: a blank line, one grey line per input line,
/// and a trailing blank line.
#[must_use]
fn render(text: &str) -> String {
    // A shell argument may keep a trailing newline; it must not become an
    // extra empty band.
    let text = text.strip_suffix('\n').unwrap_or(text);
    let mut block = String::from("\n");
    for line in text.split('\n') {
        // Pasted Windows line endings keep the carriage return; it would move
        // the cursor back to column zero and break the band.
        let line = line.strip_suffix('\r').unwrap_or(line);
        block.push_str(GREY_BACKGROUND);
        block.push(' ');
        block.push_str(line);
        block.push(' ');
        block.push_str(RESET);
        block.push('\n');
    }
    block.push('\n');
    block
}

#[cfg(test)]
mod tests {
    use super::{GREY_BACKGROUND, RESET, render, should_show};
    use crate::cli::{OutputFlags, OutputMode};

    fn output(mode: OutputMode) -> OutputFlags {
        OutputFlags {
            mode,
            ..OutputFlags::default()
        }
    }

    #[test]
    fn a_single_line_sits_between_two_blank_lines() {
        assert_eq!(
            render("hello"),
            format!("\n{GREY_BACKGROUND} hello {RESET}\n\n")
        );
    }

    #[test]
    fn every_line_of_a_multiline_prompt_gets_its_own_band() {
        assert_eq!(
            render("first\nsecond"),
            format!("\n{GREY_BACKGROUND} first {RESET}\n{GREY_BACKGROUND} second {RESET}\n\n")
        );
    }

    #[test]
    fn a_trailing_newline_does_not_add_an_empty_band() {
        assert_eq!(
            render("first\n"),
            format!("\n{GREY_BACKGROUND} first {RESET}\n\n")
        );
    }

    #[test]
    fn an_interior_blank_line_keeps_its_band() {
        assert_eq!(
            render("first\n\nsecond"),
            format!(
                "\n{GREY_BACKGROUND} first {RESET}\n{GREY_BACKGROUND}  {RESET}\n{GREY_BACKGROUND} second {RESET}\n\n"
            )
        );
    }

    #[test]
    fn windows_line_endings_do_not_break_the_band() {
        assert_eq!(
            render("first\r\nsecond\r\n"),
            format!("\n{GREY_BACKGROUND} first {RESET}\n{GREY_BACKGROUND} second {RESET}\n\n")
        );
    }

    #[test]
    fn text_on_a_terminal_shows_the_block() {
        assert!(should_show(output(OutputMode::Text), true));
    }

    #[test]
    fn plain_machine_and_quiet_modes_hide_the_block() {
        assert!(!should_show(output(OutputMode::Plain), true));
        assert!(!should_show(output(OutputMode::Json), true));
        assert!(!should_show(output(OutputMode::Ndjson), true));
        assert!(!should_show(
            OutputFlags {
                quiet: true,
                ..output(OutputMode::Text)
            },
            true
        ));
    }

    #[test]
    fn no_color_and_a_redirected_stderr_hide_the_block() {
        assert!(!should_show(
            OutputFlags {
                no_color: true,
                ..output(OutputMode::Text)
            },
            true
        ));
        assert!(!should_show(output(OutputMode::Text), false));
    }
}
