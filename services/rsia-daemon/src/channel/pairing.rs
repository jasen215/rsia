//! Pairing: issue, approve, deny, unbind, and the pending list (spec 110 §4.3,
//! 110.2 §4.4).
//!
//! A peer that messages a bot without a binding receives an eight-character
//! code. A group that is addressed without a binding produces a code-less
//! pending join that lives seven days, so the operator approves it from the
//! CLI. The database stores only the SHA-256 of a code, so the plaintext exists
//! only in the bot's reply. Approval happens on the trusted surface (the CLI),
//! never over the channel itself.
//!
//! Invariants this module keeps:
//!
//! - a code is valid only for the bot that issued it;
//! - a code is single-use and expires ten minutes after issue;
//! - one bot keeps at most three pending codes;
//! - one bot keeps at most fifty group pendings, each valid seven days; a
//!   repeated mention refreshes the same row;
//! - a group binding has exactly one Owner, resolved from the operator's
//!   choice or the bot's single Direct binding, never from the first mention;
//! - five consecutive failed approvals lock approval for one hour, in memory
//!   only, so a restart clears it.

use std::sync::{Arc, Mutex};

use rsia_channel::{ChannelError, ConversationKey};
use rsia_core::StorageError;
use rsia_core::turn::Clock;
use rsia_protocol::{
    BindingId, BindingStatus, BotId, ChannelId, DomainError, ErrorCode, GroupToolProfile,
    MemberRole, MemberState, MemoryInjection, PairingId, PeerId, TargetKind, Timestamp,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{ChannelBindingRow, ChannelMemberRow, ChannelPairingRow};
use serde_json::json;
use sha2::{Digest, Sha256};
use ulid::Ulid;

use crate::channel::labels::sanitize_label;
use crate::channel::outbox::OutboxService;
use crate::channel::settings::{AdapterLookup, BotKey, peer_hash, storage_error};
use crate::channel::shared_dir::{
    WorkspaceRootsProvider, relative_to_primary, validate_shared_dir,
};
use crate::log::DaemonLog;
use crate::sync::lock;

/// The 32-character alphabet: no `0`, `O`, `1`, or `I`, so the code survives
/// being read from a phone screen and retyped.
const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/// The number of characters in one code, before display grouping.
const CODE_LEN: usize = 8;

/// How long an issued code stays valid.
const CODE_TTL_MS: i64 = 10 * 60 * 1000;

/// How many pending codes one bot keeps.
const PAIRING_KEEP: u32 = 3;

/// How long a group pending stays valid.
const GROUP_PENDING_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// How many group pendings one bot keeps.
const GROUP_PENDING_KEEP: usize = 50;

/// How many consecutive failed approvals trigger the lock.
const FAILURE_LIMIT: u32 = 5;

/// How long the approval lock lasts.
const LOCKOUT_MS: i64 = 60 * 60 * 1000;

/// How many fresh codes to try before giving up on a hash collision.
const CODE_ATTEMPTS: usize = 16;

/// One freshly issued code as returned to the ingress that will reply with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCode {
    /// The human-facing `ABCD-EFGH` form.
    pub display: String,
    /// When the code stops being accepted.
    pub expires_at: Timestamp,
}

/// One approval from the trusted surface.
///
/// Exactly one of `pending_id` and `code` names the join. A group join ignores
/// `code`; a Direct join accepts either identifier. `owner`,
/// `memory_injection`, `tool_profile`, and `shared_dir` are group fields: a
/// Direct approval refuses any of them that is not at its default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveRequest {
    /// The pending join to approve, from `channel.pair.pending`.
    pub pending_id: Option<PairingId>,
    /// The display code of a Direct join.
    pub code: Option<String>,
    /// Disambiguates a code issued by more than one bot.
    pub bot_id: Option<BotId>,
    /// The operator's Owner choice for a group join.
    pub owner: Option<PeerId>,
    /// Whether the group's turns may recall memory.
    pub memory_injection: MemoryInjection,
    /// The tool posture of the group's turns.
    pub tool_profile: GroupToolProfile,
    /// The shared directory, relative to the workspace primary root.
    pub shared_dir: Option<String>,
}

impl Default for ApproveRequest {
    fn default() -> Self {
        Self {
            pending_id: None,
            code: None,
            bot_id: None,
            owner: None,
            memory_injection: MemoryInjection::On,
            tool_profile: GroupToolProfile::Inherit,
            shared_dir: None,
        }
    }
}

/// The in-memory approval brake. A restart clears it, as the spec requires.
#[derive(Debug, Default)]
struct PairingLockout {
    failures: u32,
    locked_until: Option<Timestamp>,
}

/// Pairing code issuance, approval, and the binding lifecycle.
pub struct PairingService {
    index: Arc<SqliteIndex>,
    clock: Arc<dyn Clock>,
    log: Arc<DaemonLog>,
    adapters: Arc<dyn AdapterLookup>,
    outbox: Arc<OutboxService>,
    roots: Arc<dyn WorkspaceRootsProvider>,
    lockout: Mutex<PairingLockout>,
}

impl PairingService {
    /// Build the service over the process index, clock, log, bot lookup, and
    /// outbox.
    pub fn new(
        index: Arc<SqliteIndex>,
        clock: Arc<dyn Clock>,
        log: Arc<DaemonLog>,
        adapters: Arc<dyn AdapterLookup>,
        outbox: Arc<OutboxService>,
        roots: Arc<dyn WorkspaceRootsProvider>,
    ) -> Self {
        Self {
            index,
            clock,
            log,
            adapters,
            outbox,
            roots,
            lockout: Mutex::new(PairingLockout::default()),
        }
    }

    /// Issue one code for `key` and keep only the newest three for its bot.
    ///
    /// The caller (the ingress) sends the reply: this method only persists the
    /// hash and returns the display form.
    pub fn issue_code(&self, key: &ConversationKey) -> Result<IssuedCode, ChannelError> {
        let bot_key = BotKey::from(key);
        if self.adapters.settings(&bot_key).is_none() {
            return Err(ChannelError::Config(format!(
                "pairing code for an unconfigured bot {}",
                key.bot_id
            )));
        }
        let now = self.clock.now();
        let Some(expires_at) = now.checked_add_millis(CODE_TTL_MS) else {
            return Err(ChannelError::Transport(
                "pairing expiry overflowed the clock".to_string(),
            ));
        };

        let mut issued = None;
        for _ in 0..CODE_ATTEMPTS {
            let code = random_code();
            let hash = code_hash(&code);
            let existing = self
                .index
                .channel_pairing_by_hash(&key.channel_id, &key.bot_id, &hash)
                .map_err(storage_error)?;
            if existing.is_some() {
                continue;
            }
            let row = ChannelPairingRow {
                pending_id: PairingId::new(),
                channel_id: key.channel_id.clone(),
                bot_id: key.bot_id.clone(),
                target_kind: key.target_kind,
                target_id: key.target_id.clone(),
                code_hash: Some(hash),
                requester_id: key.target_id.clone(),
                requester_label: None,
                label: None,
                created_at: now,
                expires_at,
            };
            self.index
                .channel_insert_pairing(&row)
                .map_err(storage_error)?;
            issued = Some(IssuedCode {
                display: format_display(&code),
                expires_at,
            });
            break;
        }
        let Some(issued) = issued else {
            return Err(ChannelError::Transport(
                "pairing code collided with every attempt".to_string(),
            ));
        };

        self.index
            .channel_prune_pairings(&key.channel_id, &key.bot_id, PAIRING_KEEP)
            .map_err(storage_error)?;
        Ok(issued)
    }

    /// Issue a code-less group pending, or refresh the row for the same group.
    ///
    /// The mention is the request: the operator approves it from the CLI
    /// within seven days. A repeated mention re-arms, and re-labels, the same
    /// row instead of creating a second one.
    ///
    /// `requester_id` is the human who mentioned the bot, not the group. The
    /// group id lives only in the row's `target_id`, so Owner suggestions and
    /// the "the requester may own the group" rule both name a person.
    ///
    /// # Errors
    ///
    /// [`ChannelError::Config`] when the bot is unconfigured, and
    /// [`ChannelError::Transport`] when storage fails.
    pub fn issue_group_pending(
        &self,
        key: &ConversationKey,
        requester_id: &PeerId,
        requester_label: Option<&str>,
        label: Option<&str>,
    ) -> Result<PairingId, ChannelError> {
        let bot_key = BotKey::from(key);
        if self.adapters.settings(&bot_key).is_none() {
            return Err(ChannelError::Config(format!(
                "group pending for an unconfigured bot {}",
                key.bot_id
            )));
        }
        let now = self.clock.now();
        let Some(expires_at) = now.checked_add_millis(GROUP_PENDING_TTL_MS) else {
            return Err(ChannelError::Transport(
                "group pending expiry overflowed the clock".to_string(),
            ));
        };

        let row = ChannelPairingRow {
            pending_id: PairingId::new(),
            channel_id: key.channel_id.clone(),
            bot_id: key.bot_id.clone(),
            target_kind: TargetKind::Group,
            target_id: key.target_id.clone(),
            code_hash: None,
            requester_id: requester_id.clone(),
            requester_label: Some(sanitize_label(requester_label, requester_id)),
            label: label.map(|raw| sanitize_label(Some(raw), &key.target_id)),
            created_at: now,
            expires_at,
        };
        let pending_id = self
            .index
            .channel_upsert_group_pairing(&row)
            .map_err(storage_error)?;
        self.prune_group_pendings(&key.channel_id, &key.bot_id)?;
        Ok(pending_id)
    }

    /// Approve one pending join on the trusted surface and create the binding.
    ///
    /// Exactly one of `pending_id` and `code` names the join. A group approval
    /// resolves the Owner and applies the binding intent; a Direct approval
    /// refuses every non-default group field.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::Validation_`] for a bad request, an expired join, a
    /// rejected group field, or an Owner outside the allowed set;
    /// [`ErrorCode::NotFound_`] for an unknown `pending_id`;
    /// [`ErrorCode::Conflict_`] for a code shared by two bots; and
    /// [`ErrorCode::TooManyRequests`] while the lockout is armed.
    pub fn approve(&self, request: &ApproveRequest) -> Result<ChannelBindingRow, DomainError> {
        match (&request.pending_id, &request.code) {
            (Some(pending_id), None) => {
                let row = self
                    .index
                    .channel_pairing_by_id(*pending_id)
                    .map_err(internal)?
                    .ok_or_else(|| {
                        DomainError::new(ErrorCode::NotFound_, "pending pairing does not exist")
                    })?;
                self.approve_row(row, request)
            }
            (None, Some(code)) => self.approve_code(code, request),
            _ => Err(validation(
                "exactly one of pending_id and code is required",
                "pending_id",
            )),
        }
    }

    /// Delete one pending join by id.
    ///
    /// A syntactically valid id that names no row is `NotFound_`, so a mistyped
    /// id is not mistaken for an idempotent success. A code that is already
    /// gone stays a success in [`Self::deny`], because a repeated deny of the
    /// same code is a no-op.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotFound_`] when no pending join has the id, and an
    /// internal error when the delete fails.
    pub fn deny_pending(&self, pending_id: PairingId) -> Result<(), DomainError> {
        let deleted = self
            .index
            .channel_delete_pairing_by_id(pending_id)
            .map_err(internal)?;
        if !deleted {
            return Err(DomainError::new(
                ErrorCode::NotFound_,
                "pending pairing does not exist",
            ));
        }
        Ok(())
    }

    /// Delete one pending code. Absent codes are not an error: deny is
    /// idempotent so a repeated CLI command succeeds.
    pub fn deny(&self, code: &str, bot_id: Option<&BotId>) -> Result<(), DomainError> {
        let Some(normalized) = normalize_code(code) else {
            return Ok(());
        };
        let hash = code_hash(&normalized);
        for row in self
            .index
            .channel_pairings(None, bot_id)
            .map_err(internal)?
        {
            if row.code_hash.as_deref() == Some(hash.as_str()) {
                self.index
                    .channel_delete_pairing_by_id(row.pending_id)
                    .map_err(internal)?;
            }
        }
        Ok(())
    }

    /// Change one binding's memory-injection switch.
    ///
    /// The session scopes are already frozen, so this only changes the intent
    /// a later `/new` reads. A Direct binding has no memory switch: only `On`
    /// is accepted, and anything else is `Validation_`.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound_`] for an unknown binding, and
    /// [`ErrorCode::Validation_`] when a Direct binding disables injection.
    pub fn set_memory(
        &self,
        binding_id: BindingId,
        injection: MemoryInjection,
    ) -> Result<ChannelBindingRow, DomainError> {
        let binding = self.binding_or_not_found(binding_id)?;
        if binding.target_kind == TargetKind::Direct && injection != MemoryInjection::On {
            return Err(validation(
                "a direct binding cannot disable memory injection",
                "memory_injection",
            ));
        }
        self.index
            .channel_set_binding_memory(binding_id, injection, self.clock.now())
            .map_err(internal)?;
        self.binding_or_not_found(binding_id)
    }

    /// Change one binding's tool posture and shared directory.
    ///
    /// The session scopes are already frozen, so this only changes the intent
    /// a later `/new` reads. A Direct binding accepts only `Inherit` and no
    /// shared directory, because its turns have no group posture to change.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound_`] for an unknown binding, and
    /// [`ErrorCode::Validation_`] when `shared_dir` is invalid, is paired with
    /// a profile other than `read_only`, or is non-default on a Direct binding.
    pub fn set_tools(
        &self,
        binding_id: BindingId,
        profile: GroupToolProfile,
        shared_dir: Option<&str>,
    ) -> Result<ChannelBindingRow, DomainError> {
        let binding = self.binding_or_not_found(binding_id)?;
        if binding.target_kind == TargetKind::Direct {
            if profile != GroupToolProfile::Inherit {
                return Err(validation(
                    "a direct binding has no tool profile",
                    "tool_profile",
                ));
            }
            if shared_dir.is_some() {
                return Err(validation(
                    "a direct binding has no shared directory",
                    "shared_dir",
                ));
            }
        }
        let shared_root = self.group_shared_root(&binding.bot_id, profile, shared_dir)?;
        self.index
            .channel_set_binding_tools(
                binding_id,
                profile,
                shared_root.as_deref(),
                self.clock.now(),
            )
            .map_err(internal)?;
        self.binding_or_not_found(binding_id)
    }

    /// Approve one Direct row named by a display code.
    fn approve_code(
        &self,
        code: &str,
        request: &ApproveRequest,
    ) -> Result<ChannelBindingRow, DomainError> {
        let now = self.clock.now();
        if self.locked(now) {
            return Err(too_many_requests());
        }
        let Some(normalized) = normalize_code(code) else {
            return Err(self.record_failure(now));
        };
        let hash = code_hash(&normalized);

        let mut rows: Vec<ChannelPairingRow> = self
            .index
            .channel_pairings(None, request.bot_id.as_ref())
            .map_err(internal)?
            .into_iter()
            .filter(|row| row.code_hash.as_deref() == Some(hash.as_str()))
            .collect();

        match rows.len() {
            0 => Err(self.record_failure(now)),
            1 => {
                let row = rows.remove(0);
                if row.expires_at <= now {
                    return Err(self.record_failure(now));
                }
                let binding = self.approve_row(row, request)?;
                {
                    let mut state = lock(&self.lockout);
                    state.failures = 0;
                }
                Ok(binding)
            }
            _ => Err(DomainError::new(
                ErrorCode::Conflict_,
                "pairing code matches more than one bot",
            )
            .with_details(json!({ "field": "bot_id" }))),
        }
    }

    /// Turn one pending row into a binding, its Owner member row, and a reply.
    fn approve_row(
        &self,
        row: ChannelPairingRow,
        request: &ApproveRequest,
    ) -> Result<ChannelBindingRow, DomainError> {
        let now = self.clock.now();
        if row.expires_at <= now {
            return Err(validation("pending pairing has expired", "pending_id"));
        }
        let (owner, memory_injection, tool_profile, shared_root) = match row.target_kind {
            TargetKind::Direct => {
                self.reject_group_fields(request)?;
                (
                    row.target_id.clone(),
                    MemoryInjection::On,
                    GroupToolProfile::Inherit,
                    None,
                )
            }
            TargetKind::Group => {
                let owner = self.resolve_owner(&row, request.owner.as_ref())?;
                let shared_root = self.group_shared_root(
                    &row.bot_id,
                    request.tool_profile,
                    request.shared_dir.as_deref(),
                )?;
                (
                    owner,
                    request.memory_injection,
                    request.tool_profile,
                    shared_root,
                )
            }
        };

        let binding = ChannelBindingRow {
            binding_id: BindingId::new(),
            channel_id: row.channel_id.clone(),
            bot_id: row.bot_id.clone(),
            target_kind: row.target_kind,
            target_id: row.target_id.clone(),
            label: row.label.clone(),
            status: BindingStatus::Normal,
            memory_injection,
            tool_profile,
            shared_root,
            paired_at: now,
            updated_at: now,
        };
        let owner_member = ChannelMemberRow {
            binding_id: binding.binding_id,
            peer_id: owner.clone(),
            role: MemberRole::Owner,
            state: MemberState::Active,
            display: if owner == row.requester_id {
                row.requester_label.clone()
            } else {
                None
            },
            added_at: now,
        };
        self.index
            .channel_create_binding_with_owner(&binding, &owner_member, row.pending_id)
            .map_err(internal)?;
        self.reply(&row);
        self.log.info(&format!(
            "channel.pairing.approved channel={} bot={} target_hash={} binding={}",
            row.channel_id,
            row.bot_id,
            peer_hash(&row.target_id),
            binding.binding_id
        ));
        Ok(binding)
    }

    /// A Direct binding accepts no group intent.
    fn reject_group_fields(&self, request: &ApproveRequest) -> Result<(), DomainError> {
        if request.owner.is_some() {
            return Err(validation(
                "a direct binding has no owner choice",
                "owner_peer_id",
            ));
        }
        if request.memory_injection != MemoryInjection::On {
            return Err(validation(
                "a direct binding cannot disable memory injection",
                "memory_injection",
            ));
        }
        if request.tool_profile != GroupToolProfile::Inherit {
            return Err(validation(
                "a direct binding has no tool profile",
                "tool_profile",
            ));
        }
        if request.shared_dir.is_some() {
            return Err(validation(
                "a direct binding has no shared directory",
                "shared_dir",
            ));
        }
        Ok(())
    }

    /// Resolve the Owner of a group join.
    ///
    /// One Direct binding supplies the default. An explicit owner must be one
    /// of the Direct binding peers, the requester, or a member/candidate of the
    /// group's existing binding. The first mention is never inferred.
    fn resolve_owner(
        &self,
        row: &ChannelPairingRow,
        requested: Option<&PeerId>,
    ) -> Result<PeerId, DomainError> {
        let direct: Vec<ChannelBindingRow> = self
            .index
            .channel_direct_bindings(&row.channel_id, &row.bot_id)
            .map_err(internal)?
            .into_iter()
            .filter(|binding| binding.status != BindingStatus::Deleted)
            .collect();
        match requested {
            Some(owner) => {
                if direct.iter().any(|binding| &binding.target_id == owner)
                    || owner == &row.requester_id
                    || self.is_group_member(row, owner)?
                {
                    Ok(owner.clone())
                } else {
                    Err(DomainError::new(
                        ErrorCode::Validation_,
                        "the owner must be a direct peer, the requester, or a candidate",
                    )
                    .with_details(json!({ "field": "owner_peer_id" })))
                }
            }
            None => match direct.as_slice() {
                [only] => Ok(only.target_id.clone()),
                [] => Err(DomainError::new(
                    ErrorCode::Validation_,
                    "no direct binding supplies an owner; specify owner_peer_id",
                )
                .with_details(json!({ "field": "owner_peer_id" }))),
                _ => Err(DomainError::new(
                    ErrorCode::Validation_,
                    "several direct bindings exist; specify owner_peer_id",
                )
                .with_details(json!({ "field": "owner_peer_id" }))),
            },
        }
    }

    /// Whether `peer` is a member or candidate of the group's existing
    /// binding, when one exists and is not `Deleted`.
    fn is_group_member(&self, row: &ChannelPairingRow, peer: &PeerId) -> Result<bool, DomainError> {
        let Some(binding) = self
            .index
            .channel_binding(
                &row.channel_id,
                &row.bot_id,
                TargetKind::Group,
                &row.target_id,
            )
            .map_err(internal)?
        else {
            return Ok(false);
        };
        if binding.status == BindingStatus::Deleted {
            return Ok(false);
        }
        Ok(self
            .index
            .channel_member(binding.binding_id, peer)
            .map_err(internal)?
            .is_some())
    }

    /// Validate the profile pair and store `shared_dir` relative to the
    /// workspace primary root.
    fn group_shared_root(
        &self,
        bot: &BotId,
        profile: GroupToolProfile,
        shared_dir: Option<&str>,
    ) -> Result<Option<String>, DomainError> {
        match (profile, shared_dir) {
            (_, None) => Ok(None),
            (GroupToolProfile::ReadOnly, Some(raw)) => {
                let roots = self.roots.workspace_roots(bot)?;
                let canonical = validate_shared_dir(&roots.primary_root, &roots.roots, raw)?;
                relative_to_primary(&roots.primary_root, &canonical).map(Some)
            }
            (_, Some(_)) => Err(validation(
                "a shared directory requires the read_only profile",
                "shared_dir",
            )),
        }
    }

    /// Drop the oldest group pendings beyond the per-bot cap.
    fn prune_group_pendings(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
    ) -> Result<(), ChannelError> {
        let groups: Vec<ChannelPairingRow> = self
            .index
            .channel_pairings(Some(channel_id), Some(bot_id))
            .map_err(storage_error)?
            .into_iter()
            .filter(|row| row.target_kind == TargetKind::Group)
            .collect();
        let excess = groups.len().saturating_sub(GROUP_PENDING_KEEP);
        for row in groups.into_iter().take(excess) {
            self.index
                .channel_delete_pairing_by_id(row.pending_id)
                .map_err(storage_error)?;
        }
        Ok(())
    }

    /// One stored binding, or the stable `NotFound_` error.
    fn binding_or_not_found(
        &self,
        binding_id: BindingId,
    ) -> Result<ChannelBindingRow, DomainError> {
        self.index
            .channel_binding_by_id(binding_id)
            .map_err(internal)?
            .ok_or_else(|| DomainError::new(ErrorCode::NotFound_, "binding does not exist"))
    }

    /// Mark one binding `Deleted`, keeping the row for the audit trail.
    pub fn unbind(&self, binding_id: BindingId) -> Result<(), DomainError> {
        let existing = self
            .index
            .channel_binding_by_id(binding_id)
            .map_err(internal)?;
        if existing.is_none() {
            return Err(DomainError::new(
                ErrorCode::NotFound_,
                "binding does not exist",
            ));
        }
        self.index
            .channel_set_binding_status(binding_id, BindingStatus::Deleted, self.clock.now())
            .map_err(internal)?;
        Ok(())
    }

    /// The pending pairs for the handler.
    ///
    /// The rows carry only the hash, and the handler's `PendingPairing` view
    /// omits it, so a code never leaves the reply that first carried it.
    pub fn pending(
        &self,
        channel: Option<&ChannelId>,
        bot: Option<&BotId>,
    ) -> Result<Vec<ChannelPairingRow>, StorageError> {
        self.index.channel_pairings(channel, bot)
    }

    /// Whether approval is currently locked, clearing an expired lock.
    fn locked(&self, now: Timestamp) -> bool {
        let mut state = lock(&self.lockout);
        match state.locked_until {
            Some(until) if now < until => true,
            Some(_) => {
                state.locked_until = None;
                state.failures = 0;
                false
            }
            None => false,
        }
    }

    /// Count one failed approval, locking after the fifth consecutive failure.
    ///
    /// The failure that arms the lock still reports the wrong code as
    /// `Validation_`; the next attempt is the first to see `TooManyRequests`.
    fn record_failure(&self, now: Timestamp) -> DomainError {
        let locked_until = {
            let mut state = lock(&self.lockout);
            state.failures = state.failures.saturating_add(1);
            if state.failures < FAILURE_LIMIT {
                None
            } else {
                let until = now.checked_add_millis(LOCKOUT_MS).unwrap_or(now);
                state.locked_until = Some(until);
                state.failures = 0;
                Some(until)
            }
        };
        if let Some(until) = locked_until {
            self.log.warn(&format!(
                "channel.pairing.locked locked_until={}",
                until.as_millis()
            ));
        }
        DomainError::new(ErrorCode::Validation_, "pairing code is invalid or expired")
            .with_details(json!({ "field": "code" }))
    }

    /// Enqueue the success reply through the bot's outbox.
    ///
    /// A reply failure is logged and does not undo the binding: the peer is
    /// admitted whether or not the courtesy message can be delivered.
    fn reply(&self, row: &ChannelPairingRow) {
        let key = ConversationKey {
            channel_id: row.channel_id.clone(),
            bot_id: row.bot_id.clone(),
            target_kind: row.target_kind,
            target_id: row.target_id.clone(),
            thread_id: None,
        };
        let text = match row.target_kind {
            TargetKind::Group => "Connected. Mention me or reply to my message to chat".to_string(),
            TargetKind::Direct => format!("Pairing complete, connected as {}", row.bot_id),
        };
        if let Err(error) = self.outbox.enqueue_text(&key, text, None) {
            self.log.error(&format!(
                "channel.pairing.reply_failed channel={} bot={} error={error}",
                row.channel_id, row.bot_id
            ));
        }
    }
}

/// Draw eight characters from the alphabet.
///
/// The eight bytes at offset 8 hold 64 of a ULID's 80 random bits, so the code
/// does not depend on the issue millisecond. An all-one-character draw is
/// perturbed rather than retried, so generation always terminates.
fn random_code() -> String {
    let bytes = Ulid::new().to_bytes();
    let mut chars: [u8; CODE_LEN] = [0; CODE_LEN];
    for (slot, byte) in chars.iter_mut().zip(bytes[8..].iter()) {
        *slot = ALPHABET[usize::from(byte % 32)];
    }
    if chars.iter().all(|byte| *byte == chars[0])
        && let Some(first) = ALPHABET.iter().position(|byte| *byte == chars[0])
    {
        chars[CODE_LEN - 1] = ALPHABET[(first + 1) % ALPHABET.len()];
    }
    chars.iter().map(|byte| char::from(*byte)).collect()
}

/// Reduce a typed or displayed code to its eight uppercase characters.
fn normalize_code(input: &str) -> Option<String> {
    let mut normalized = String::with_capacity(CODE_LEN);
    for character in input.chars() {
        if character == '-' || character.is_whitespace() {
            continue;
        }
        if !character.is_ascii() {
            return None;
        }
        let upper = character.to_ascii_uppercase();
        if !ALPHABET.contains(&(upper as u8)) {
            return None;
        }
        normalized.push(upper);
    }
    (normalized.len() == CODE_LEN).then_some(normalized)
}

/// The stored hash: SHA-256 hex over the normalized eight characters.
fn code_hash(normalized: &str) -> String {
    let digest = Sha256::digest(normalized.as_bytes());
    let mut hash = String::with_capacity(64);
    for byte in digest {
        hash.push_str(&format!("{byte:02x}"));
    }
    hash
}

/// `ABCDEFGH` becomes `ABCD-EFGH`.
fn format_display(code: &str) -> String {
    format!("{}-{}", &code[..4], &code[4..])
}

fn too_many_requests() -> DomainError {
    DomainError::new(
        ErrorCode::TooManyRequests,
        "too many pairing attempts; try again later",
    )
}

/// A validation error naming one request field.
fn validation(message: &str, field: &str) -> DomainError {
    DomainError::new(ErrorCode::Validation_, message).with_details(json!({ "field": field }))
}

fn internal(error: StorageError) -> DomainError {
    DomainError::new(ErrorCode::InternalError, error.to_string())
}
