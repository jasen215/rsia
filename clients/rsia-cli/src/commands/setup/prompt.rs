//! The prompting seam for `rsia init` (spec 134 §4).
//!
//! A [`Prompter`] asks for one value at a time. [`TerminalPrompter`] is the
//! production implementation: labels go to stderr so `--json` stdout stays a
//! single envelope, and a secret is read through
//! [`crate::secret_input::read_secret_input`] so it is never echoed.
//! [`ScriptedPrompter`] replays a fixed script in tests and records every
//! label, which is how the interactive path is asserted without a terminal.

use std::collections::VecDeque;
use std::io::{self, Write as _};

use crate::commands::CliError;

/// Asks the user for one value.
pub trait Prompter {
    /// Reads one visible line. An empty line is returned as an empty string.
    fn ask_line(&mut self, label: &str) -> Result<String, CliError>;

    /// Reads one yes/no answer. Only `y`, `Y`, and `yes` are true.
    fn ask_yes_no(&mut self, label: &str) -> Result<bool, CliError>;

    /// Reads one secret without echoing it.
    fn ask_secret(&mut self, label: &str) -> Result<String, CliError>;
}

/// Prompts on stderr and reads one line from stdin.
pub struct TerminalPrompter;

impl Prompter for TerminalPrompter {
    fn ask_line(&mut self, label: &str) -> Result<String, CliError> {
        write_label(label)?;
        let mut line = String::new();
        let read = io::stdin()
            .read_line(&mut line)
            .map_err(|error| CliError::Io(error.to_string()))?;
        if read == 0 {
            return Err(CliError::Interrupted);
        }
        Ok(line.trim_end_matches(['\n', '\r']).to_string())
    }

    fn ask_yes_no(&mut self, label: &str) -> Result<bool, CliError> {
        let answer = self.ask_line(label)?;
        Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
    }

    fn ask_secret(&mut self, label: &str) -> Result<String, CliError> {
        write_label(label)?;
        crate::secret_input::read_secret_input().map_err(|error| CliError::Usage(error.to_string()))
    }
}

/// Writes one prompt label to stderr and flushes it before the read.
fn write_label(label: &str) -> Result<(), CliError> {
    // Prompts go to stderr so `--json` stdout stays a single envelope.
    eprint!("{label}");
    io::stderr()
        .flush()
        .map_err(|error| CliError::Io(error.to_string()))
}

/// A [`Prompter`] that replays queued answers and records the labels asked.
pub struct ScriptedPrompter {
    lines: VecDeque<String>,
    yes: VecDeque<bool>,
    secrets: VecDeque<String>,
    transcript: Vec<String>,
}

impl ScriptedPrompter {
    /// Queues one script per prompt kind.
    #[must_use]
    pub fn new(lines: &[&str], yes: &[bool], secrets: &[&str]) -> Self {
        Self {
            lines: lines.iter().map(|line| (*line).to_owned()).collect(),
            yes: yes.iter().copied().collect(),
            secrets: secrets.iter().map(|secret| (*secret).to_owned()).collect(),
            transcript: Vec::new(),
        }
    }

    /// Every label asked, in order. Secrets contribute their label only.
    #[must_use]
    pub fn transcript(&self) -> &[String] {
        &self.transcript
    }
}

impl Prompter for ScriptedPrompter {
    fn ask_line(&mut self, label: &str) -> Result<String, CliError> {
        self.transcript.push(label.to_owned());
        self.lines.pop_front().ok_or(CliError::Interrupted)
    }

    fn ask_yes_no(&mut self, label: &str) -> Result<bool, CliError> {
        self.transcript.push(label.to_owned());
        self.yes.pop_front().ok_or(CliError::Interrupted)
    }

    fn ask_secret(&mut self, label: &str) -> Result<String, CliError> {
        self.transcript.push(label.to_owned());
        self.secrets.pop_front().ok_or(CliError::Interrupted)
    }
}

#[cfg(test)]
mod tests {
    use super::{Prompter as _, ScriptedPrompter};

    #[test]
    fn a_scripted_prompter_returns_queued_answers_and_records_the_transcript() {
        let mut prompter = ScriptedPrompter::new(&["moonshot"], &[true], &["sk-test"]);
        assert_eq!(prompter.ask_line("provider id: ").unwrap(), "moonshot");
        assert!(
            prompter
                .ask_yes_no("run provider test now? [y/N] ")
                .unwrap()
        );
        assert_eq!(prompter.ask_secret("api key: ").unwrap(), "sk-test");
        assert!(prompter.transcript()[0].starts_with("provider id: "));
        assert_eq!(prompter.transcript().len(), 3);
        assert!(prompter.transcript()[2].starts_with("api key: "));
    }

    #[test]
    fn an_exhausted_scripted_prompter_is_interrupted() {
        let mut prompter = ScriptedPrompter::new(&[], &[], &[]);
        assert_eq!(prompter.ask_line("x: ").unwrap_err().exit_code(), 130);
    }
}
