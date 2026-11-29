//! The Help panel's lines (spec 60.18).
//!
//! `/help` and F1 open one read-only panel: the generated key table followed
//! by one blank row and the generated command table. The panel owns scrolling
//! and clipping, so this module only concatenates the two sources of truth.

use rsia_keymap::Binding;

/// Builds the Help panel body: every key line, a blank, then every command line.
#[must_use]
pub fn help_panel_lines(bindings: &[Binding]) -> Vec<String> {
    let mut lines = rsia_keymap::help_lines(bindings);
    lines.push(String::new());
    lines.extend(rsia_command::command_help_lines().iter().cloned());
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_section_is_followed_by_one_blank_and_the_commands() {
        let lines = help_panel_lines(rsia_keymap::DEFAULT_BINDINGS);
        let keys = rsia_keymap::help_lines(rsia_keymap::DEFAULT_BINDINGS);
        let commands = rsia_command::command_help_lines();
        assert_eq!(lines.len(), keys.len() + 1 + commands.len());
        assert_eq!(lines[..keys.len()], keys[..]);
        assert_eq!(lines[keys.len()], "");
        assert_eq!(lines[keys.len() + 1..], commands[..]);
    }
}
