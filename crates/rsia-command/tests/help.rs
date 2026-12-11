use rsia_command::{command_detail_lines, command_help_lines};

#[test]
fn ac4_help_lists_every_command_with_usage_and_aliases() {
    let lines = command_help_lines();
    assert_eq!(lines[0], "commands");
    assert!(lines.iter().any(|line| line.contains("/help [command]")));
    assert!(
        lines
            .iter()
            .any(|line| line.contains("/new") && line.contains("/clear"))
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("/resume") && line.contains("/sessions"))
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("/quit") && line.contains("/exit"))
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("/copy [message|code]"))
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("/permissions list|add|revoke ..."))
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("/skill <name> [instruction...]"))
    );
    assert!(lines.iter().any(|line| line.contains("/effort")));
    assert!(lines.iter().any(|line| line.contains("/attach <path>")));
    assert!(
        lines
            .iter()
            .any(|line| line.contains("/trust  show or change workspace trust"))
    );
    assert_eq!(lines.len(), 19);
}

#[test]
fn ac4_skill_commands_are_grouped_under_their_own_header() {
    let lines = command_help_lines();
    let index = lines
        .iter()
        .position(|line| line == "skill")
        .expect("skill header");
    assert_eq!(lines[index - 1], "");
    assert_eq!(
        lines[index + 1],
        "  /skill <name> [instruction...]  use a skill with an instruction"
    );
    assert_eq!(index + 1, lines.len() - 1);
}

#[test]
fn ac4_detail_lines_carry_name_alias_description_usage_execution_surface_and_example() {
    let lines = command_detail_lines("clear").unwrap();
    assert_eq!(lines[0], "/new (aliases: /clear)");
    assert_eq!(lines[1], "  start a new session");
    assert_eq!(lines[2], "  usage: /new");
    assert_eq!(lines[3], "  execution: protocol");
    assert_eq!(lines[4], "  surfaces: tui");
    assert_eq!(lines[5], "  example: /new");

    let help = command_detail_lines("?").unwrap();
    assert_eq!(help[0], "/help (aliases: /?)");
    assert_eq!(help[5], "  example: /help new");

    assert!(command_detail_lines("nope").is_none());
}
