//! The fixed v0.1.2 command table, C01 to C14 with C10 retired (spec
//! 60.1 §3.1, spec 60.18 v1.8, spec 60.22); C11 and C12 keep their numbers.
//!
//! [`COMMANDS`] is the single source of truth for names, aliases, arity,
//! surfaces, and help text. `takes_argument` is a completion hint derived from
//! [`Arity`]; [`Arity`] alone decides how many arguments are accepted.

/// An interface the command can be invoked from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    Tui,
    Cli,
    Web,
    Channel,
}

impl Surface {
    /// The lowercase spelling used in help text and golden fixtures.
    pub fn as_str(self) -> &'static str {
        match self {
            Surface::Tui => "tui",
            Surface::Cli => "cli",
            Surface::Web => "web",
            Surface::Channel => "channel",
        }
    }
}

/// Where the work happens. `Protocol` means the command layer only issues a
/// protocol request; it never writes session state itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Execution {
    /// Changes only the client view or local state.
    ClientLocal,
    /// Completed through one or more protocol methods.
    Protocol,
}

impl Execution {
    /// The lowercase spelling used in help text and golden fixtures.
    pub fn as_str(self) -> &'static str {
        match self {
            Execution::ClientLocal => "client_local",
            Execution::Protocol => "protocol",
        }
    }
}

/// The help grouping a command belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Help,
    Session,
    View,
    Config,
    App,
    Skill,
}

impl Category {
    /// The lowercase spelling used in help text and golden fixtures.
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Help => "help",
            Category::Session => "session",
            Category::View => "view",
            Category::Config => "config",
            Category::App => "app",
            Category::Skill => "skill",
        }
    }
}

/// How many arguments a command accepts. The sole source of arity truth; the
/// `takes_argument` flag only drives completion and help hints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arity {
    None,
    OptionalOne,
    ExactlyOne,
    /// One or more arguments; the tail is passed through verbatim.
    OneOrMore,
}

impl Arity {
    /// The lowercase spelling used in help text and golden fixtures.
    pub fn as_str(self) -> &'static str {
        match self {
            Arity::None => "none",
            Arity::OptionalOne => "optional_one",
            Arity::ExactlyOne => "exactly_one",
            Arity::OneOrMore => "one_or_more",
        }
    }
}

/// One slash command. All string data is `'static` because the table is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandDescriptor {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub description: &'static str,
    pub argument_hint: Option<&'static str>,
    /// The static value domain of the first argument; empty means the command
    /// has no static choices (spec 60.21 §3.1).
    pub argument_choices: &'static [&'static str],
    /// Completion/hint only; [`Arity`] is the authoritative count.
    pub takes_argument: bool,
    pub arity: Arity,
    pub surfaces: &'static [Surface],
    pub execution: Execution,
    pub hidden: bool,
    pub category: Category,
}

/// The fixed table, C01 to C14 with C10 retired; C11 and C12 keep their numbers.
/// Order is part of the contract.
pub const COMMANDS: &[CommandDescriptor] = &[
    CommandDescriptor {
        name: "help",
        aliases: &["?"],
        description: "show help for keys and commands",
        argument_hint: Some("[command]"),
        argument_choices: &[],
        takes_argument: true,
        arity: Arity::OptionalOne,
        surfaces: &[Surface::Tui],
        execution: Execution::ClientLocal,
        hidden: false,
        category: Category::Help,
    },
    CommandDescriptor {
        name: "new",
        aliases: &["clear"],
        description: "start a new session",
        argument_hint: None,
        argument_choices: &[],
        takes_argument: false,
        arity: Arity::None,
        surfaces: &[Surface::Tui],
        execution: Execution::Protocol,
        hidden: false,
        category: Category::Session,
    },
    CommandDescriptor {
        name: "resume",
        aliases: &["sessions"],
        description: "choose a session to resume",
        argument_hint: None,
        argument_choices: &[],
        takes_argument: false,
        arity: Arity::None,
        surfaces: &[Surface::Tui],
        execution: Execution::Protocol,
        hidden: false,
        category: Category::Session,
    },
    CommandDescriptor {
        name: "todos",
        aliases: &[],
        description: "open the todo panel",
        argument_hint: None,
        argument_choices: &[],
        takes_argument: false,
        arity: Arity::None,
        surfaces: &[Surface::Tui],
        execution: Execution::ClientLocal,
        hidden: false,
        category: Category::View,
    },
    CommandDescriptor {
        name: "status",
        aliases: &[],
        description: "show session status",
        argument_hint: None,
        argument_choices: &[],
        takes_argument: false,
        arity: Arity::None,
        surfaces: &[Surface::Tui],
        execution: Execution::ClientLocal,
        hidden: false,
        category: Category::View,
    },
    CommandDescriptor {
        name: "model",
        aliases: &[],
        description: "switch model by alias, or open the picker",
        argument_hint: Some("[alias]"),
        argument_choices: &[],
        takes_argument: true,
        arity: Arity::OptionalOne,
        surfaces: &[Surface::Tui],
        execution: Execution::Protocol,
        hidden: false,
        category: Category::Config,
    },
    CommandDescriptor {
        name: "config",
        aliases: &[],
        description: "show configuration status",
        argument_hint: None,
        argument_choices: &[],
        takes_argument: false,
        arity: Arity::None,
        surfaces: &[Surface::Tui],
        execution: Execution::Protocol,
        hidden: false,
        category: Category::Config,
    },
    CommandDescriptor {
        name: "permissions",
        aliases: &[],
        description: "list, add, or revoke permission rules",
        argument_hint: Some("list|add|revoke ..."),
        argument_choices: &["list", "add", "revoke"],
        takes_argument: true,
        arity: Arity::OneOrMore,
        surfaces: &[Surface::Tui, Surface::Cli],
        execution: Execution::Protocol,
        hidden: false,
        category: Category::Config,
    },
    CommandDescriptor {
        name: "quit",
        aliases: &["exit"],
        description: "exit the client",
        argument_hint: None,
        argument_choices: &[],
        takes_argument: false,
        arity: Arity::None,
        surfaces: &[Surface::Tui],
        execution: Execution::ClientLocal,
        hidden: false,
        category: Category::App,
    },
    CommandDescriptor {
        name: "copy",
        aliases: &[],
        description: "copy a message or its last code block",
        argument_hint: Some("[message|code]"),
        argument_choices: &["message", "code"],
        takes_argument: true,
        arity: Arity::OptionalOne,
        surfaces: &[Surface::Tui],
        execution: Execution::ClientLocal,
        hidden: false,
        category: Category::View,
    },
    CommandDescriptor {
        name: "attach",
        aliases: &[],
        description: "attach a local file to the next message",
        argument_hint: Some("<path>"),
        argument_choices: &[],
        takes_argument: true,
        arity: Arity::OneOrMore,
        surfaces: &[Surface::Tui],
        execution: Execution::Protocol,
        hidden: false,
        category: Category::Session,
    },
    CommandDescriptor {
        name: "skill",
        aliases: &[],
        description: "use a skill with an instruction",
        argument_hint: Some("<name> [instruction...]"),
        argument_choices: &[],
        takes_argument: true,
        arity: Arity::OneOrMore,
        surfaces: &[Surface::Tui],
        execution: Execution::Protocol,
        hidden: false,
        category: Category::Skill,
    },
    CommandDescriptor {
        name: "effort",
        aliases: &[],
        description: "choose the reasoning effort",
        argument_hint: Some("[off|low|medium|high]"),
        argument_choices: &[],
        takes_argument: true,
        arity: Arity::OptionalOne,
        surfaces: &[Surface::Tui],
        execution: Execution::Protocol,
        hidden: false,
        category: Category::Config,
    },
    CommandDescriptor {
        name: "theme",
        aliases: &[],
        description: "show or set the color theme",
        argument_hint: Some("[auto|dark|light]"),
        argument_choices: &["auto", "dark", "light"],
        takes_argument: true,
        arity: Arity::OptionalOne,
        surfaces: &[Surface::Tui],
        execution: Execution::ClientLocal,
        hidden: false,
        category: Category::View,
    },
    CommandDescriptor {
        name: "trust",
        aliases: &[],
        description: "show or change workspace trust",
        argument_hint: None,
        argument_choices: &[],
        takes_argument: false,
        arity: Arity::None,
        surfaces: &[Surface::Tui],
        execution: Execution::Protocol,
        hidden: false,
        category: Category::Config,
    },
    CommandDescriptor {
        name: "write-auth",
        aliases: &[],
        description: "allow or revoke workspace writes",
        argument_hint: None,
        argument_choices: &[],
        takes_argument: false,
        arity: Arity::None,
        surfaces: &[Surface::Tui],
        execution: Execution::Protocol,
        hidden: false,
        category: Category::Config,
    },
];

/// Finds a command by its canonical name only. Aliases are not matched.
pub fn find(name: &str) -> Option<&'static CommandDescriptor> {
    COMMANDS.iter().find(|row| row.name == name)
}

/// Resolves a canonical name or an alias to its descriptor.
pub fn resolve(name: &str) -> Option<&'static CommandDescriptor> {
    COMMANDS
        .iter()
        .find(|row| row.name == name || row.aliases.contains(&name))
}

/// Formats the usage string, for example `/help [command]`.
pub fn usage(descriptor: &CommandDescriptor) -> String {
    match descriptor.argument_hint {
        Some(hint) => format!("/{} {}", descriptor.name, hint),
        None => format!("/{}", descriptor.name),
    }
}
