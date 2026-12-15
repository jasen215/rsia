//! Global connection, output, and approval flags shared by every command (spec 41 §3).

use std::path::PathBuf;

use rsia_client::{Client, ClientError};

use super::UsageError;
use super::tree;

/// How the command's result is rendered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OutputMode {
    /// Human-readable, colour allowed.
    #[default]
    Text,
    /// Human-readable with colour disabled.
    Plain,
    /// A single JSON value.
    Json,
    /// Newline-delimited JSON values.
    Ndjson,
}

/// Output-related flags shared by every command.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutputFlags {
    pub mode: OutputMode,
    pub quiet: bool,
    pub verbose: bool,
    pub no_color: bool,
    /// Whether the user passed `--no-color` explicitly, as opposed to `no_color`
    /// being implied by a machine mode or the `NO_COLOR` environment.
    pub no_color_given: bool,
}

impl OutputFlags {
    /// Apply the `NO_COLOR` convention: any non-empty value disables colour.
    pub fn resolve_no_color(&mut self, env: Option<&str>) {
        if env.is_some_and(|value| !value.is_empty()) {
            self.no_color = true;
        }
    }
}

/// How tool use is authorised (spec 41 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalPolicy {
    /// Ask the user for each tool call.
    Ask,
    /// Refuse every tool call.
    Deny,
    /// Allow every tool call.
    Allow,
}

impl ApprovalPolicy {
    /// The default policy for a terminal: prompt on a TTY, refuse otherwise.
    #[must_use]
    pub fn default_for(is_tty: bool) -> ApprovalPolicy {
        if is_tty {
            ApprovalPolicy::Ask
        } else {
            ApprovalPolicy::Deny
        }
    }
}

impl std::str::FromStr for ApprovalPolicy {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "ask" => Ok(Self::Ask),
            "deny" => Ok(Self::Deny),
            "allow" => Ok(Self::Allow),
            other => Err(format!(
                "unknown approval policy: {other}; use ask, deny, or allow"
            )),
        }
    }
}

/// The connection, output, and approval flags every subcommand accepts, plus
/// the interactive start opt-out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalArgs {
    pub socket: Option<PathBuf>,
    pub root: Option<PathBuf>,
    pub workspace: Option<String>,
    pub output: OutputFlags,
    pub approval: Option<ApprovalPolicy>,
    pub allow_tool: Vec<String>,
    /// Skip starting an installed daemon service from an interactive command.
    pub no_start: bool,
}

impl GlobalArgs {
    /// The socket path: `--socket`, then `--root/run/rsia.sock`, then the
    /// platform default.
    ///
    /// # Errors
    ///
    /// [`UsageError`] when both `--socket` and a data root were given.
    pub fn socket(&self) -> Result<PathBuf, UsageError> {
        self.validate()?;
        match &self.socket {
            Some(socket) => Ok(socket.clone()),
            None => match &self.root {
                Some(root) => Ok(root.join("run").join("rsia.sock")),
                None => Client::default_socket_path().map_err(|error| UsageError {
                    message: error.to_string(),
                }),
            },
        }
    }

    /// The data root used by `--root` and by the local catalog.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when no default root can be resolved.
    pub fn data_root(&self) -> Result<PathBuf, ClientError> {
        match &self.root {
            Some(root) => Ok(root.clone()),
            None => rsia_client::default_data_root(),
        }
    }

    /// Reject `--socket` together with a data root (spec 41 §3).
    ///
    /// # Errors
    ///
    /// [`UsageError`] for that pair.
    pub fn validate(&self) -> Result<(), UsageError> {
        if self.socket.is_some() && self.root.is_some() {
            return Err(UsageError {
                message: "--socket and --root cannot be used together".into(),
            });
        }
        Ok(())
    }

    /// Consume one global flag.
    ///
    /// Returns `Ok(true)` when `flag` was consumed, `Ok(false)` when it is not
    /// a global flag, and `Err` for a bad combination or a missing value.
    pub fn apply(&mut self, flag: &str, value: Option<String>) -> Result<bool, UsageError> {
        match flag {
            "--socket" => set_path(&mut self.socket, value, flag)?,
            "--root" => set_path(&mut self.root, value, flag)?,
            "--workspace" => set_string(&mut self.workspace, value, flag)?,
            "--json" => set_mode(&mut self.output, OutputMode::Json, flag)?,
            "--ndjson" => set_mode(&mut self.output, OutputMode::Ndjson, flag)?,
            "--plain" => set_mode(&mut self.output, OutputMode::Plain, flag)?,
            "--quiet" => set_bool(&mut self.output.quiet, flag)?,
            "--verbose" => set_bool(&mut self.output.verbose, flag)?,
            "--no-start" => set_bool(&mut self.no_start, flag)?,
            "--no-color" => {
                set_bool(&mut self.output.no_color_given, flag)?;
                self.output.no_color = true;
            }
            "--approval" => {
                let text = value.ok_or_else(|| missing(flag))?;
                let policy = parse_approval(&text)?;
                self.set_approval(policy, flag)?;
            }
            "--allow-tool" => {
                let text = value.ok_or_else(|| missing(flag))?;
                if let Some(policy) = self.approval
                    && policy != ApprovalPolicy::Deny
                {
                    return Err(UsageError::new("--allow-tool requires --approval deny"));
                }
                self.allow_tool.push(text);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Apply one already-parsed `--approval` value, checking `--allow-tool`.
    ///
    /// # Errors
    ///
    /// [`UsageError`] for a repeat, or when `--allow-tool` is set and the
    /// policy is not `Deny`.
    pub fn set_approval(&mut self, policy: ApprovalPolicy, flag: &str) -> Result<(), UsageError> {
        if !self.allow_tool.is_empty() && policy != ApprovalPolicy::Deny {
            return Err(UsageError::new("--allow-tool requires --approval deny"));
        }
        set_once(&mut self.approval, policy, flag)
    }

    /// The policy to use: the explicit one, else `Ask` on a TTY and `Deny`
    /// without one. Returns exit 2 when `--allow-tool` is set and the resolved
    /// policy is not `Deny`.
    ///
    /// # Errors
    ///
    /// [`UsageError`] for that combination.
    pub fn approval_policy(&self, is_tty: bool) -> Result<ApprovalPolicy, UsageError> {
        let policy = self
            .approval
            .unwrap_or_else(|| ApprovalPolicy::default_for(is_tty));
        if policy != ApprovalPolicy::Deny && !self.allow_tool.is_empty() {
            return Err(UsageError::new("--allow-tool requires --approval deny"));
        }
        Ok(policy)
    }

    /// Replay the parsed `clap` flags onto a fresh [`GlobalArgs`].
    ///
    /// The fixed order matches [`GlobalArgs::apply`]'s own sequencing, so a
    /// repeated or conflicting flag fails at the same flag as the eager
    /// hand-written sequence did. `validate()` is deliberately not called
    /// here: it stays eager only for commands that validate while parsing.
    ///
    /// # Errors
    ///
    /// [`UsageError`] for a repeated or conflicting flag, or a missing value.
    pub(crate) fn from_flags(flags: &tree::GlobalFlags) -> Result<GlobalArgs, UsageError> {
        let mut args = GlobalArgs::default();
        for value in &flags.socket {
            set_once(&mut args.socket, value.clone(), "--socket")?;
        }
        for value in &flags.root {
            set_once(&mut args.root, value.clone(), "--root")?;
        }
        for value in &flags.workspace {
            args.apply("--workspace", Some(value.clone()))?;
        }
        for _ in 0..flags.json {
            args.apply("--json", None)?;
        }
        for _ in 0..flags.ndjson {
            args.apply("--ndjson", None)?;
        }
        for _ in 0..flags.plain {
            args.apply("--plain", None)?;
        }
        for _ in 0..flags.quiet {
            args.apply("--quiet", None)?;
        }
        for _ in 0..flags.verbose {
            args.apply("--verbose", None)?;
        }
        for _ in 0..flags.no_color {
            args.apply("--no-color", None)?;
        }
        for _ in 0..flags.no_start {
            args.apply("--no-start", None)?;
        }
        for policy in &flags.approval {
            args.set_approval(*policy, "--approval")?;
        }
        for value in &flags.allow_tool {
            args.apply("--allow-tool", Some(value.clone()))?;
        }
        Ok(args)
    }
}

/// The error for a flag given more than once.
pub(crate) fn duplicate(flag: &str) -> UsageError {
    UsageError {
        message: format!("{flag} given more than once"),
    }
}

/// Reject a repeat by checking the slot that owns the flag.
pub(crate) fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), UsageError> {
    if slot.is_some() {
        return Err(duplicate(flag));
    }
    *slot = Some(value);
    Ok(())
}

/// Turn a flag's occurrence count into a boolean, rejecting a repeat.
pub(crate) fn flag_once(count: u8, flag: &str) -> Result<bool, UsageError> {
    match count {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(duplicate(flag)),
    }
}

/// Turn a repeatable flag's values into one optional value, rejecting a repeat.
pub(crate) fn one<T: Clone>(values: impl AsRef<[T]>, flag: &str) -> Result<Option<T>, UsageError> {
    let values = values.as_ref();
    if values.len() > 1 {
        return Err(duplicate(flag));
    }
    Ok(values.first().cloned())
}

fn set_path(
    slot: &mut Option<PathBuf>,
    value: Option<String>,
    flag: &str,
) -> Result<(), UsageError> {
    let value = value.ok_or_else(|| missing(flag))?;
    set_once(slot, PathBuf::from(value), flag)
}

fn set_string(
    slot: &mut Option<String>,
    value: Option<String>,
    flag: &str,
) -> Result<(), UsageError> {
    let value = value.ok_or_else(|| missing(flag))?;
    set_once(slot, value, flag)
}

fn set_bool(slot: &mut bool, flag: &str) -> Result<(), UsageError> {
    if *slot {
        return Err(duplicate(flag));
    }
    *slot = true;
    Ok(())
}

fn set_mode(output: &mut OutputFlags, mode: OutputMode, flag: &str) -> Result<(), UsageError> {
    if output.mode != OutputMode::Text {
        return Err(UsageError::new(format!(
            "{flag} cannot be combined with another output mode"
        )));
    }
    output.mode = mode;
    // Machine-readable modes never use colour.
    output.no_color = true;
    Ok(())
}

/// A `GlobalArgs` whose approval policy defaults to the terminal: `Ask` on a
/// TTY, `Deny` otherwise.
#[must_use]
pub fn default_for_tty(is_tty: bool) -> GlobalArgs {
    GlobalArgs {
        approval: Some(ApprovalPolicy::default_for(is_tty)),
        ..GlobalArgs::default()
    }
}

pub(crate) fn missing(flag: &str) -> UsageError {
    UsageError::new(format!("missing value for {flag}"))
}

fn parse_approval(text: &str) -> Result<ApprovalPolicy, UsageError> {
    text.parse().map_err(UsageError::new)
}

pub(crate) fn optional_handle(words: Vec<String>) -> Result<Option<String>, UsageError> {
    let mut words = words.into_iter();
    let first = words.next();
    if let Some(extra) = words.next() {
        return Err(UsageError::new(format!("unexpected argument: {extra}")));
    }
    Ok(first)
}
