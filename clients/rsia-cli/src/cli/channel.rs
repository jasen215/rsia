//! Parsing for `rsia channel ...` (spec 110 §4.3, 110.2 §4.4).
//!
//! The command surface is declared in [`super::tree`]; [`from_tree`] turns a
//! parsed `channel` subcommand back into [`ChannelCommand`].
//!
//! Group-facing words (`--group-tools`, `--shared-dir`, `--memory`, and the
//! member subcommands) are validated here as well, so a refusal never reaches
//! the daemon and never echoes an arbitrary token.

use std::fmt;
use std::path::{Component, Path};

use rsia_protocol::{
    BindingId, BotId, ChannelId, GroupToolProfile, MemberRole, MemoryInjection, PairingId, PeerId,
};

use super::UsageError;
use super::global::{GlobalArgs, one};
use super::tree;

/// How an approval names one pairing join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingReference {
    /// A group (or any) pending join from `channel.pair.pending`.
    Pending(PairingId),
    /// The display code a Direct peer read off the channel.
    Code(String),
}

/// One `channel member` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelMemberCommand {
    /// `channel member list <binding_id>`.
    List {
        /// The binding whose members are listed.
        binding_id: BindingId,
    },
    /// `channel member add <binding_id> <open_id> [--display <name>]`.
    Add {
        /// The binding that gains a member.
        binding_id: BindingId,
        /// The peer admitted to the group.
        peer_id: PeerId,
        /// A local display label, never sent to the channel.
        display: Option<String>,
    },
    /// `channel member remove <binding_id> <open_id>`.
    Remove {
        /// The binding that loses a member.
        binding_id: BindingId,
        /// The peer removed from the group.
        peer_id: PeerId,
    },
    /// `channel member set-role <binding_id> <open_id> <owner|member>`.
    SetRole {
        /// The binding whose member changes role.
        binding_id: BindingId,
        /// The peer whose role changes.
        peer_id: PeerId,
        /// The parsed role.
        role: MemberRole,
    },
}

/// One `channel` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelCommand {
    /// `channel pending [--channel <id>] [--bot <bot_id>]`.
    Pending {
        /// Restrict the list to one channel.
        channel_id: Option<ChannelId>,
        /// Restrict the list to one bot.
        bot_id: Option<BotId>,
    },
    /// `channel approve <pending_id|code> [group flags]`.
    Approve {
        /// The pending join or Direct code to approve.
        reference: PairingReference,
        /// The bot the reference belongs to, when it is not unique.
        bot_id: Option<BotId>,
        /// The operator's Owner choice for a group join.
        owner_peer_id: Option<PeerId>,
        /// Whether the group's turns may recall memory (default `on`).
        memory_injection: MemoryInjection,
        /// The group's tool posture (default `inherit`).
        tool_profile: GroupToolProfile,
        /// A workspace-relative directory for `read_only` (rejected otherwise).
        shared_dir: Option<String>,
    },
    /// `channel deny <pending_id|code> [--bot <bot_id>]`.
    Deny {
        /// The pending join or Direct code to deny.
        reference: PairingReference,
        /// The bot the reference belongs to, when it is not unique.
        bot_id: Option<BotId>,
    },
    /// `channel bindings [--channel <channel_id>] [--bot <bot_id>] [--cursor <binding_id>]`.
    Bindings {
        /// Restrict the page to one channel.
        channel_id: Option<ChannelId>,
        /// Restrict the page to one bot.
        bot_id: Option<BotId>,
        /// Resume after one binding.
        cursor: Option<BindingId>,
    },
    /// `channel set-tools <binding_id> --group-tools <profile> [--shared-dir <rel>]`.
    SetTools {
        /// The binding whose tool posture changes.
        binding_id: BindingId,
        /// The new profile.
        tool_profile: GroupToolProfile,
        /// A workspace-relative directory, only with `read_only`.
        shared_dir: Option<String>,
    },
    /// `channel set-memory <binding_id> --memory <on|off>`.
    SetMemory {
        /// The binding whose memory setting changes.
        binding_id: BindingId,
        /// The new setting.
        memory_injection: MemoryInjection,
    },
    /// `channel member <list|add|remove|set-role> ...`.
    Member {
        /// The parsed member subcommand.
        command: ChannelMemberCommand,
    },
    /// `channel set-key <channel> <bot_id> [--value <secret> | --from-env <NAME>]`
    /// (one `credential.put` through the daemon).
    SetKey {
        /// The channel whose bot stores the value.
        channel: ChannelId,
        /// The bot that owns the entry.
        bot_id: BotId,
        /// Where the value is read from.
        capture: SecretCapture,
    },
    /// `channel clear-key <channel> <bot_id>` (one `credential.delete` through
    /// the daemon).
    ClearKey {
        /// The channel whose bot loses the value.
        channel: ChannelId,
        /// The bot whose entry is deleted.
        bot_id: BotId,
    },
    /// `channel status`.
    Status,
}

/// Where `channel set-key` reads the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretCapture {
    /// Read one masked line from standard input.
    Prompt,
    /// A literal value from `--value`.
    Inline(InlineSecret),
    /// The named environment variable, read when the command runs.
    FromEnv(String),
}

/// A literal secret from the command line. `Debug` never prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct InlineSecret(String);

impl InlineSecret {
    fn parse(raw: &str) -> Result<Self, UsageError> {
        let value = crate::secret_input::validate_secret_input(raw)
            .map_err(|error| UsageError::new(format!("invalid --value: {error}")))?;
        if let Err(message) = crate::secret_input::reject_control_characters(value) {
            return Err(UsageError::new(format!("invalid --value: {message}")));
        }
        Ok(Self(value.to_owned()))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for InlineSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

/// The shared usage line for the whole `channel` topic.
pub(crate) fn usage() -> UsageError {
    UsageError::new(
        "usage: rsia channel \
         <pending|approve|deny|bindings|set-tools|set-memory|member|set-key|clear-key|status> ...",
    )
}

/// The usage line for `channel set-key`.
fn set_key_usage() -> UsageError {
    UsageError::new(
        "usage: rsia channel set-key <channel> <bot_id> [--value <secret> | --from-env <NAME>]",
    )
}

/// The usage line for `channel clear-key`.
fn clear_key_usage() -> UsageError {
    UsageError::new("usage: rsia channel clear-key <channel> <bot_id>")
}

/// The usage line for the `channel member` topic.
fn member_usage() -> UsageError {
    UsageError::new(
        "usage: rsia channel member <list|add|remove|set-role> <binding_id> <open_id> ...",
    )
}

/// Resolve a declared `channel` subtree into its semantic command.
pub(crate) fn resolve(
    args: tree::ChannelArgs,
    connection: &GlobalArgs,
) -> Result<ChannelCommand, UsageError> {
    super::entry::reject_ndjson(connection)?;
    let Some(command) = args.command else {
        return Err(usage());
    };
    from_tree(command)
}

/// Turn a parsed `channel` subcommand into the CLI's [`ChannelCommand`].
///
/// The shared flags ride on [`super::Command::Channel`], so this converter
/// never reads them.
pub(crate) fn from_tree(command: tree::ChannelTree) -> Result<ChannelCommand, UsageError> {
    match command {
        tree::ChannelTree::Pending(args) => {
            let usage =
                || UsageError::new("usage: rsia channel pending [--channel <id>] [--bot <id>]");
            let channel_id = match one(args.channel, "--channel")? {
                None => None,
                Some(text) => Some(parse_channel_id(&text)?),
            };
            let bot_id = match one(args.bot, "--bot")? {
                None => None,
                Some(text) => Some(parse_bot(&text)?),
            };
            if !args.words.is_empty() {
                return Err(usage());
            }
            Ok(ChannelCommand::Pending { channel_id, bot_id })
        }
        tree::ChannelTree::Approve(args) => {
            let usage = || {
                UsageError::new(
                    "usage: rsia channel approve <pending_id|code> [--bot <id>] [--owner <open_id>] \
                     [--group-tools inherit|read_only|none] [--shared-dir <rel>] [--memory on|off]",
                )
            };
            let bot_id = match one(args.bot, "--bot")? {
                None => None,
                Some(text) => Some(parse_bot(&text)?),
            };
            let owner_peer_id = match one(args.owner, "--owner")? {
                None => None,
                Some(text) => Some(parse_peer(&text)?),
            };
            let tool_profile = match one(args.group_tools, "--group-tools")? {
                None => None,
                Some(text) => Some(parse_profile(&text)?),
            };
            let shared_dir = one(args.shared_dir, "--shared-dir")?;
            let memory_injection = match one(args.memory, "--memory")? {
                None => None,
                Some(text) => Some(parse_memory(&text)?),
            };
            let words = take_words(args.words, 1, usage)?;
            let reference = parse_reference(&words[0])?;
            let tool_profile = tool_profile.unwrap_or(GroupToolProfile::Inherit);
            let memory_injection = memory_injection.unwrap_or(MemoryInjection::On);
            Ok(ChannelCommand::Approve {
                reference,
                bot_id,
                owner_peer_id,
                memory_injection,
                tool_profile,
                shared_dir: validate_shared_dir(tool_profile, shared_dir)?,
            })
        }
        tree::ChannelTree::Deny(args) => {
            let usage =
                || UsageError::new("usage: rsia channel deny <pending_id|code> [--bot <id>]");
            let bot_id = match one(args.bot, "--bot")? {
                None => None,
                Some(text) => Some(parse_bot(&text)?),
            };
            let words = take_words(args.words, 1, usage)?;
            let reference = parse_reference(&words[0])?;
            Ok(ChannelCommand::Deny { reference, bot_id })
        }
        tree::ChannelTree::Bindings(args) => {
            let usage = || {
                UsageError::new(
                    "usage: rsia channel bindings [--channel <id>] [--bot <id>] [--cursor <id>]",
                )
            };
            let channel_id = match one(args.channel, "--channel")? {
                None => None,
                Some(text) => Some(parse_channel_id(&text)?),
            };
            let bot_id = match one(args.bot, "--bot")? {
                None => None,
                Some(text) => Some(parse_bot(&text)?),
            };
            let cursor = match one(args.cursor, "--cursor")? {
                None => None,
                Some(text) => Some(parse_binding(&text)?),
            };
            if !args.words.is_empty() {
                return Err(usage());
            }
            Ok(ChannelCommand::Bindings {
                channel_id,
                bot_id,
                cursor,
            })
        }
        tree::ChannelTree::SetTools(args) => {
            let usage = || {
                UsageError::new(
                    "usage: rsia channel set-tools <binding_id> --group-tools \
                     <inherit|read_only|none> [--shared-dir <rel>]",
                )
            };
            let Some(text) = one(args.group_tools, "--group-tools")? else {
                return Err(usage());
            };
            let tool_profile = parse_profile(&text)?;
            let shared_dir = one(args.shared_dir, "--shared-dir")?;
            let words = take_words(args.words, 1, usage)?;
            let binding_id = parse_binding(&words[0])?;
            Ok(ChannelCommand::SetTools {
                binding_id,
                tool_profile,
                shared_dir: validate_shared_dir(tool_profile, shared_dir)?,
            })
        }
        tree::ChannelTree::SetMemory(args) => {
            let usage =
                || UsageError::new("usage: rsia channel set-memory <binding_id> --memory <on|off>");
            let Some(text) = one(args.memory, "--memory")? else {
                return Err(usage());
            };
            let memory_injection = parse_memory(&text)?;
            let words = take_words(args.words, 1, usage)?;
            let binding_id = parse_binding(&words[0])?;
            Ok(ChannelCommand::SetMemory {
                binding_id,
                memory_injection,
            })
        }
        tree::ChannelTree::Member(args) => {
            let Some(command) = args.command else {
                return Err(member_usage());
            };
            let command = match command {
                tree::ChannelMemberTree::List(args) => {
                    let words = take_words(args.words, 1, member_usage)?;
                    ChannelMemberCommand::List {
                        binding_id: parse_binding(&words[0])?,
                    }
                }
                tree::ChannelMemberTree::Add(args) => {
                    let display = one(args.display, "--display")?.filter(|value| !value.is_empty());
                    let words = take_words(args.words, 2, member_usage)?;
                    ChannelMemberCommand::Add {
                        binding_id: parse_binding(&words[0])?,
                        peer_id: parse_peer(&words[1])?,
                        display,
                    }
                }
                tree::ChannelMemberTree::Remove(args) => {
                    let words = take_words(args.words, 2, member_usage)?;
                    ChannelMemberCommand::Remove {
                        binding_id: parse_binding(&words[0])?,
                        peer_id: parse_peer(&words[1])?,
                    }
                }
                tree::ChannelMemberTree::SetRole(args) => {
                    let words = take_words(args.words, 3, member_usage)?;
                    let binding_id = parse_binding(&words[0])?;
                    let peer_id = parse_peer(&words[1])?;
                    let role = MemberRole::parse(&words[2]).ok_or_else(role_usage)?;
                    ChannelMemberCommand::SetRole {
                        binding_id,
                        peer_id,
                        role,
                    }
                }
            };
            Ok(ChannelCommand::Member { command })
        }
        tree::ChannelTree::SetKey(args) => {
            let words = take_words(args.words, 2, set_key_usage)?;
            let channel = parse_channel_word(&words[0])?;
            let bot_id = parse_bot_word(&words[1])?;
            let value = one(args.value, "--value")?;
            let from_env = one(args.from_env, "--from-env")?;
            let capture = match (value, from_env) {
                (Some(_), Some(_)) => {
                    return Err(UsageError::new(
                        "usage: --value and --from-env are mutually exclusive",
                    ));
                }
                (Some(value), None) => SecretCapture::Inline(InlineSecret::parse(&value)?),
                (None, Some(name)) => SecretCapture::FromEnv(name),
                (None, None) => SecretCapture::Prompt,
            };
            Ok(ChannelCommand::SetKey {
                channel,
                bot_id,
                capture,
            })
        }
        tree::ChannelTree::ClearKey(args) => {
            let words = take_words(args.words, 2, clear_key_usage)?;
            Ok(ChannelCommand::ClearKey {
                channel: parse_channel_word(&words[0])?,
                bot_id: parse_bot_word(&words[1])?,
            })
        }
        tree::ChannelTree::Status(args) => {
            if !args.words.is_empty() {
                return Err(usage());
            }
            Ok(ChannelCommand::Status)
        }
    }
}

/// The exactly `n` positional words, or the verb's usage line.
fn take_words(
    words: Vec<String>,
    n: usize,
    usage: impl Fn() -> UsageError,
) -> Result<Vec<String>, UsageError> {
    if words.len() == n {
        Ok(words)
    } else {
        Err(usage())
    }
}

/// A 26-character ULID is a pending id; a short token is a Direct code.
///
/// A 26-character token that is not a ULID is refused: it is almost always a
/// mistyped pending id, and treating it as a code would make `deny` silently
/// succeed while the group stays pending. The token is never echoed.
fn parse_reference(text: &str) -> Result<PairingReference, UsageError> {
    match PairingId::parse(text) {
        Ok(id) => Ok(PairingReference::Pending(id)),
        Err(_) if text.len() == 26 => Err(UsageError::new(
            "invalid pending id: expected a 26-character ULID or a pairing code",
        )),
        Err(_) => Ok(PairingReference::Code(text.to_string())),
    }
}

/// Validate the group profile wire name without echoing the token.
fn parse_profile(text: &str) -> Result<GroupToolProfile, UsageError> {
    GroupToolProfile::parse(text)
        .ok_or_else(|| UsageError::new("invalid --group-tools: expected inherit, read_only, none"))
}

/// Validate the memory wire name without echoing the token.
fn parse_memory(text: &str) -> Result<MemoryInjection, UsageError> {
    MemoryInjection::parse(text)
        .ok_or_else(|| UsageError::new("invalid --memory: expected on or off"))
}

/// A refused role names the two valid words and never the supplied token.
fn role_usage() -> UsageError {
    UsageError::new("invalid role: expected owner or member")
}

/// A shared directory exists only on a `read_only` profile, and only relative.
fn validate_shared_dir(
    profile: GroupToolProfile,
    shared_dir: Option<String>,
) -> Result<Option<String>, UsageError> {
    let Some(dir) = shared_dir else {
        return Ok(None);
    };
    if profile != GroupToolProfile::ReadOnly {
        return Err(UsageError::new(
            "usage: --shared-dir requires --group-tools read_only",
        ));
    }
    let path = Path::new(&dir);
    if dir.is_empty()
        || path.is_absolute()
        || path.components().any(|part| part == Component::ParentDir)
    {
        return Err(UsageError::new(
            "invalid --shared-dir: expected a path relative to the workspace root",
        ));
    }
    Ok(Some(dir))
}

/// Parse one `--channel` value.
fn parse_channel_id(text: &str) -> Result<ChannelId, UsageError> {
    ChannelId::parse(text).map_err(|_| UsageError::new("invalid --channel"))
}

/// Parse one positional channel word without echoing the token.
fn parse_channel_word(text: &str) -> Result<ChannelId, UsageError> {
    ChannelId::parse(text).map_err(|_| UsageError::new("invalid channel"))
}

/// Parse one positional bot word; the message names the word, not a flag.
fn parse_bot_word(text: &str) -> Result<BotId, UsageError> {
    BotId::parse(text).map_err(|_| UsageError::new("invalid bot id"))
}

/// Parse one `--bot` value.
fn parse_bot(text: &str) -> Result<BotId, UsageError> {
    BotId::parse(text).map_err(|_| UsageError::new("invalid --bot"))
}

/// Parse one binding id without echoing the token.
fn parse_binding(text: &str) -> Result<BindingId, UsageError> {
    BindingId::parse(text).map_err(|_| UsageError::new("invalid binding id"))
}

/// Parse one peer id without echoing the token.
fn parse_peer(text: &str) -> Result<PeerId, UsageError> {
    PeerId::parse(text).map_err(|_| UsageError::new("invalid peer id"))
}
