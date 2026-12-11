use rsia_command::{Arity, COMMANDS, Category, Execution, Surface, find, resolve, usage};

#[test]
fn write_auth_is_the_last_row_and_theme_keeps_its_choices() {
    let row = COMMANDS.last().expect("a row");
    assert_eq!(row.name, "write-auth");
    assert_eq!(row.arity, Arity::None);
    assert_eq!(row.execution, Execution::Protocol);
    assert_eq!(row.category, Category::Config);
    assert!(row.surfaces.contains(&Surface::Tui));

    let theme_row = find("theme").expect("theme is a command");
    assert_eq!(theme_row.argument_choices, ["auto", "dark", "light"]);
}

#[test]
fn ac1_the_table_is_in_the_fixed_60_1_order() {
    let names: Vec<&str> = COMMANDS.iter().map(|row| row.name).collect();
    assert_eq!(
        names,
        [
            "help",
            "new",
            "resume",
            "todos",
            "status",
            "model",
            "config",
            "permissions",
            "quit",
            "copy",
            "attach",
            // C10 `/skills` retired (spec 60.18 v1.8); C11 keeps its number.
            "skill",
            "effort",
            // C13 `/theme` (spec 60.22); C11 and C12 keep their numbers.
            "theme",
            // C14 `/trust` (spec 249).
            "trust",
            // `/write-auth` (spec 250).
            "write-auth"
        ]
    );
    assert_eq!(
        COMMANDS.iter().map(|row| row.category).collect::<Vec<_>>(),
        [
            Category::Help,
            Category::Session,
            Category::Session,
            Category::View,
            Category::View,
            Category::Config,
            Category::Config,
            Category::Config,
            Category::App,
            Category::View,
            Category::Session,
            Category::Skill,
            Category::Config,
            Category::View,
            Category::Config,
            Category::Config,
        ]
    );
}

#[test]
fn ac1_names_and_aliases_are_unique_and_well_formed() {
    let mut seen = std::collections::BTreeSet::new();
    for row in COMMANDS {
        assert!(row.name.starts_with(|c: char| c.is_ascii_lowercase()));
        assert!(
            row.name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        );
        assert!(seen.insert(row.name), "duplicate {}", row.name);
        assert!(row.aliases.len() <= 1);
        let alias = row.aliases.first().copied().unwrap_or("");
        assert!(!alias.is_empty() || row.aliases.is_empty());
        if let Some(alias) = row.aliases.first() {
            // `?` is the one documented symbolic alias (spec 60.1 §2.3);
            // every other alias must be a well-formed lowercase word.
            let word_shaped = alias.starts_with(|c: char| c.is_ascii_lowercase())
                && alias
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
            assert!(word_shaped || *alias == "?", "malformed alias {alias}");
            assert_ne!(*alias, row.name);
            assert!(seen.insert(alias), "duplicate alias {alias}");
        }
    }
}

#[test]
fn ac1_every_row_is_tui_visible_and_english() {
    for row in COMMANDS {
        assert!(
            row.surfaces.contains(&Surface::Tui),
            "{} is TUI-visible",
            row.name
        );
        if row.name != "permissions" {
            assert_eq!(row.surfaces, &[Surface::Tui]);
        }
        assert!(!row.hidden);
        assert!(!row.description.ends_with('.'));
        assert!(!row.description.contains('\n'));
        assert_eq!(row.takes_argument, row.arity != Arity::None, "{}", row.name);
    }
}

#[test]
fn ac1_help_copy_effort_theme_and_model_take_an_optional_argument() {
    for row in COMMANDS {
        let expected = match row.name {
            "help" | "copy" | "effort" | "theme" | "model" => Arity::OptionalOne,
            "attach" | "skill" | "permissions" => Arity::OneOrMore,
            _ => Arity::None,
        };
        assert_eq!(row.arity, expected, "{}", row.name);
    }
    assert_eq!(
        COMMANDS
            .iter()
            .filter(|row| row.arity == Arity::OneOrMore)
            .map(|row| row.name)
            .collect::<Vec<_>>(),
        ["permissions", "attach", "skill"]
    );
}

#[test]
fn ac1_aliases_resolve_to_the_canonical_row() {
    for row in COMMANDS {
        assert_eq!(find(row.name).map(|found| found.name), Some(row.name));
        for alias in row.aliases {
            assert!(find(alias).is_none());
            assert_eq!(resolve(alias).map(|found| found.name), Some(row.name));
        }
    }
    assert_eq!(resolve("?").map(|row| row.name), Some("help"));
    assert_eq!(resolve("clear").map(|row| row.name), Some("new"));
    assert_eq!(resolve("sessions").map(|row| row.name), Some("resume"));
    assert_eq!(resolve("exit").map(|row| row.name), Some("quit"));
    assert!(resolve("Help").is_none());
}

#[test]
fn ac1_usage_is_exact() {
    let usages: Vec<String> = COMMANDS.iter().map(usage).collect();
    assert_eq!(
        usages,
        [
            "/help [command]",
            "/new",
            "/resume",
            "/todos",
            "/status",
            "/model [alias]",
            "/config",
            "/permissions list|add|revoke ...",
            "/quit",
            "/copy [message|code]",
            "/attach <path>",
            "/skill <name> [instruction...]",
            "/effort [off|low|medium|high]",
            "/theme [auto|dark|light]",
            "/trust",
            "/write-auth",
        ]
    );
}

#[test]
fn attach_is_within_the_command_table() {
    let descriptor = rsia_command::resolve("attach").expect("attach is a command");
    assert_eq!(descriptor.name, "attach");
    assert_eq!(descriptor.arity, rsia_command::Arity::OneOrMore);
    assert_eq!(descriptor.surfaces, &[rsia_command::Surface::Tui]);
    assert_eq!(descriptor.execution, rsia_command::Execution::Protocol);
}

#[test]
fn argument_choices_match_the_hint_and_the_two_enumerations() {
    for row in COMMANDS {
        if row.argument_choices.is_empty() {
            continue;
        }
        let hint = row.argument_hint.expect("a row with choices has a hint");
        for choice in row.argument_choices {
            assert!(
                hint.contains(choice),
                "{}: {choice} is not in {hint}",
                row.name
            );
        }
    }
    assert_eq!(
        find("permissions").unwrap().argument_choices,
        ["list", "add", "revoke"]
    );
    assert_eq!(find("copy").unwrap().argument_choices, ["message", "code"]);
    assert_eq!(
        find("theme").unwrap().argument_choices,
        ["auto", "dark", "light"]
    );
    let enumerated: Vec<&str> = COMMANDS
        .iter()
        .filter(|row| !row.argument_choices.is_empty())
        .map(|row| row.name)
        .collect();
    assert_eq!(enumerated, ["permissions", "copy", "theme"]);
}
