//! Frozen snapshots carried by a context request (spec 34 §3, feature 37).
//!
//! Each snapshot is read once at turn start and frozen for the turn's
//! lifetime: contributors see the same files, skills, and runtime facts for
//! every request in a turn. These are payload types, not contributors: the
//! pipeline reads them directly rather than dispatching to a contributor.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The frozen instruction files and the paths that could not be read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionSnapshot {
    /// The selected instruction files, in discovery order: the workspace
    /// `SOUL.md`, the data-root `AGENTS.md`, then the chain root down to `cwd`.
    pub files: Vec<InstructionFile>,
    /// Unreadable, non-UTF-8, or empty paths; recorded for `context.built`.
    pub skipped: Vec<String>,
}

/// One instruction file, stripped of BOM and front matter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionFile {
    /// The canonical absolute path, used only for diagnostics and dedup.
    pub path: String,
    /// The installation-independent logical path used for hashing.
    ///
    /// It is derived lexically, is relative to `RSIA_HOME` for user and
    /// workspace files and to the primary workspace root for chain files, and
    /// never contains an absolute path, a drive letter, or a home directory.
    /// Two install roots holding the same files yield the same logical paths.
    pub logical_path: String,
    /// The body, with BOM and front matter removed.
    pub content: String,
    /// Where the instruction came from.
    pub scope: InstructionScope,
}

/// The layer an instruction file belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstructionScope {
    User,
    Workspace,
    Chain,
}

impl InstructionScope {
    /// The stable `snake_case` wire name used by every canonical encoding.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Workspace => "workspace",
            Self::Chain => "chain",
        }
    }
}

/// The frozen skill catalog, deduplicated and sorted (spec 34 rule 22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSnapshot {
    /// Skill entries, sorted by name with central entries preferred.
    pub entries: Vec<SkillEntry>,
    /// Skipped and truncated sources, sorted by path.
    pub skipped: Vec<SkillSkip>,
    /// Whether the global skill directory was read.
    pub include_global: bool,
}

impl Default for SkillSnapshot {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            skipped: Vec::new(),
            include_global: true,
        }
    }
}

/// One skill entry: name, description, scope, source, and the `SKILL.md` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillEntry {
    pub name: String,
    pub description: String,
    pub scope: SkillScope,
    /// The skill root the entry was discovered in.
    pub source: SkillSource,
    /// The `SKILL.md` body, with front matter removed.
    pub body: String,
    /// Canonical skill directory for trusted sources, runtime only.
    /// Omitted from serialization and defaults to absent after deserialization.
    #[serde(skip)]
    pub canonical_dir: Option<PathBuf>,
}

/// Which directory a skill came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillScope {
    Global,
    Workspace,
}

impl SkillScope {
    /// The stable `snake_case` wire name used by every canonical encoding.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Workspace => "workspace",
        }
    }
}

/// Which skill root an entry was read from (spec 34.3).
///
/// Discovery order is central, global, then project root: a name found earlier
/// shadows the same name in every later source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillSource {
    /// The central skill directory.
    #[default]
    Central,
    /// The user's global skill directory.
    Global,
    /// A project's `.agents/skills` directory.
    ProjectRoot,
}

impl SkillSource {
    /// The stable `snake_case` wire name used by every canonical encoding.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Central => "central",
            Self::Global => "global",
            Self::ProjectRoot => "project_root",
        }
    }
}

/// A skill that was skipped or truncated, with the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSkip {
    pub path: String,
    pub reason: SkillSkipReason,
}

/// Why a skill was skipped or truncated (spec 34 rule 22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillSkipReason {
    Unreadable,
    InvalidUtf8,
    InvalidYaml,
    MissingField,
    InvalidName,
    NameMismatch,
    TooLarge,
    TooMany,
    DescriptionTooLong,
    BodyBudget,
    /// A same-named entry from an earlier source already claimed the name.
    Shadowed,
    /// A directory's canonical target lies outside the scanned root.
    OutsideRoot,
}

impl SkillSkipReason {
    /// The stable `snake_case` wire name of this variant.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::InvalidYaml => "invalid_yaml",
            Self::MissingField => "missing_field",
            Self::InvalidName => "invalid_name",
            Self::NameMismatch => "name_mismatch",
            Self::TooLarge => "too_large",
            Self::TooMany => "too_many",
            Self::DescriptionTooLong => "description_too_long",
            Self::BodyBudget => "body_budget",
            Self::Shadowed => "shadowed",
            Self::OutsideRoot => "outside_root",
        }
    }
}

/// Runtime facts frozen at turn start (spec 34 rule 23).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSnapshot {
    /// `YYYY-MM-DD`, frozen at turn start.
    pub date: String,
    /// The IANA timezone name.
    pub timezone: String,
    /// `<os>/<arch>`.
    pub platform: String,
    pub provider: String,
    pub model: String,
    pub rsia_version: String,
    /// Workspace roots, sorted with primary first, annotated `rw`/`ro`.
    pub roots: Vec<String>,
}

/// One workspace's memory entries, read once at turn start (spec 128, spec 34.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySnapshot {
    /// One fact line per entry, already trimmed and NFC-normalized.
    pub entries: Vec<String>,
}

impl MemorySnapshot {
    /// Whether this snapshot has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The injected body: entries joined by one line feed.
    #[must_use]
    pub fn body(&self) -> String {
        self.entries.join("\n")
    }
}
