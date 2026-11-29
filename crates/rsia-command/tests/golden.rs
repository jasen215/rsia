use rsia_command::{COMMANDS, command_detail_lines, command_help_lines};

#[test]
fn the_command_table_has_a_stable_golden() {
    let generated = COMMANDS
        .iter()
        .map(|row| {
            format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                row.name,
                row.aliases.first().copied().unwrap_or("-"),
                row.argument_hint.unwrap_or("-"),
                row.takes_argument,
                row.arity.as_str(),
                row.execution.as_str(),
                row.category.as_str(),
                row.description
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(generated, include_str!("golden/table.txt").trim_end());
}

#[test]
fn the_help_text_has_a_stable_golden() {
    assert_eq!(
        command_help_lines().join("\n"),
        include_str!("golden/help.txt").trim_end()
    );
}

#[test]
fn the_todos_detail_card_has_a_stable_golden() {
    let lines = command_detail_lines("todos").expect("todos detail");
    assert_eq!(
        lines.join("\n"),
        include_str!("golden/detail-todos.txt").trim_end()
    );
}
