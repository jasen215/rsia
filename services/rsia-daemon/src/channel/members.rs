//! The member admission table (spec 110.2 §3.5 rules 5, 6, 19).
//!
//! The CLI is the only writer: adapters never add, remove, or promote a
//! member. The Owner is unique, so a transfer demotes the old Owner and
//! promotes the new one in one storage transaction, and removal refuses the
//! Owner outright rather than leaving a group without one.

use std::sync::Arc;

use rsia_core::StorageError;
use rsia_core::turn::Clock;
use rsia_protocol::{
    BindingId, DomainError, ErrorCode, MemberRole, MemberState, PeerId, Timestamp,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::ChannelMemberRow;

use crate::channel::labels::sanitize_label;
use crate::log::DaemonLog;

/// The most candidate rows one group keeps.
pub const CANDIDATE_CAP: u64 = 50;

/// How long a candidate stays readable and counts against the cap.
///
/// Spec 110.2 §3.5 rule 6: an addressed stranger is remembered for seven days.
/// Expiry is the only deletion path a candidate has.
pub const CANDIDATE_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// The member table of every binding.
pub struct MemberService {
    index: Arc<SqliteIndex>,
    clock: Arc<dyn Clock>,
    log: Arc<DaemonLog>,
}

impl MemberService {
    /// Build the service over the process index and clock.
    #[must_use]
    pub fn new(index: Arc<SqliteIndex>, clock: Arc<dyn Clock>, log: Arc<DaemonLog>) -> Self {
        Self { index, clock, log }
    }

    /// Every member of one binding, owner first then by peer id.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound_`] when the binding does not exist, and an
    /// internal error when the rows cannot be read.
    pub fn list(&self, binding_id: BindingId) -> Result<Vec<ChannelMemberRow>, DomainError> {
        self.ensure_binding(binding_id)?;
        self.index
            .channel_members(binding_id, candidate_cutoff(self.clock.now()))
            .map_err(|error| self.internal("list", error))
    }

    /// Admit one peer.
    ///
    /// A candidate row becomes `active`; its display is kept unless the caller
    /// supplies a new one. A supplied display is sanitized and replaces the
    /// stored label, because an explicit CLI value wins over the recorded one.
    /// A peer with no row is inserted as an active member. The row is returned
    /// as stored.
    ///
    /// # Errors
    ///
    /// Returns an internal domain error when the row cannot be written or read
    /// back.
    pub fn add(
        &self,
        binding_id: BindingId,
        peer: &PeerId,
        display: Option<&str>,
    ) -> Result<ChannelMemberRow, DomainError> {
        self.ensure_binding(binding_id)?;
        let now = self.clock.now();
        let display = sanitized_display(display, peer);
        self.index
            .channel_activate_member(binding_id, peer, display.as_deref(), now)
            .map_err(|error| self.internal("activate", error))?;
        self.index
            .channel_member(binding_id, peer)
            .map_err(|error| self.internal("read_after_add", error))?
            .ok_or_else(|| {
                self.log
                    .error("channel.member.add_missing_after_write binding");
                DomainError::new(ErrorCode::InternalError, "member storage failed")
            })
    }

    /// Remove one member.
    ///
    /// The Owner cannot be removed: ownership is transferred first, so a group
    /// never loses its last Owner.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound_`] when the peer is not a member, and
    /// [`ErrorCode::Validation_`] when the peer is the Owner.
    pub fn remove(&self, binding_id: BindingId, peer: &PeerId) -> Result<(), DomainError> {
        self.ensure_binding(binding_id)?;
        let deleted = self
            .index
            .channel_delete_member_unless_owner(binding_id, peer)
            .map_err(|error| self.internal("delete", error))?;
        if deleted {
            return Ok(());
        }
        // Zero rows: the peer is absent, or it is the Owner the statement
        // refused. Re-reading only classifies the error; the delete itself is
        // the single decision point.
        match self
            .index
            .channel_member(binding_id, peer)
            .map_err(|error| self.internal("read", error))?
        {
            Some(row) if row.role == MemberRole::Owner => Err(DomainError::new(
                ErrorCode::Validation_,
                "the owner cannot be removed",
            )),
            _ => Err(not_found()),
        }
    }

    /// Change one member's role.
    ///
    /// Only promotion to Owner is meaningful: the transfer demotes the old
    /// Owner and promotes an existing active member in one transaction.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound_`] when the peer is not a member,
    /// [`ErrorCode::Validation_`] when the member is not active or the role is
    /// not Owner, and an internal error when the transaction fails.
    pub fn set_role(
        &self,
        binding_id: BindingId,
        peer: &PeerId,
        role: MemberRole,
    ) -> Result<ChannelMemberRow, DomainError> {
        self.ensure_binding(binding_id)?;
        if role != MemberRole::Owner {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "only owner transfer is supported",
            ));
        }
        let Some(row) = self
            .index
            .channel_member(binding_id, peer)
            .map_err(|error| self.internal("read", error))?
        else {
            return Err(not_found());
        };
        if row.state != MemberState::Active {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "only an active member can become the owner",
            ));
        }
        self.index
            .channel_transfer_owner(binding_id, peer)
            .map_err(|error| self.internal("transfer", error))?;
        self.index
            .channel_member(binding_id, peer)
            .map_err(|error| self.internal("read_after_transfer", error))?
            .ok_or_else(|| {
                self.log
                    .error("channel.member.transfer_missing_after_write binding");
                DomainError::new(ErrorCode::InternalError, "member storage failed")
            })
    }

    /// One member row, or `None` when the peer is not a member.
    ///
    /// # Errors
    ///
    /// Returns the storage error when the row cannot be read.
    pub fn role(
        &self,
        binding_id: BindingId,
        peer: &PeerId,
    ) -> Result<Option<ChannelMemberRow>, StorageError> {
        self.index.channel_member(binding_id, peer)
    }

    /// Record one unadmitted speaker as a candidate.
    ///
    /// A row that already exists is left untouched. The cap bounds a noisy
    /// group without evicting an older candidate for a newer one.
    ///
    /// # Errors
    ///
    /// Returns the storage error when the count or the insert fails.
    pub fn record_candidate(
        &self,
        binding_id: BindingId,
        peer: &PeerId,
        display: Option<&str>,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        // The same `now` bounds both the expiry sweep and the cap count, so an
        // old candidate neither survives nor blocks a new one.
        let cutoff = candidate_cutoff(now);
        self.index.channel_insert_candidate(
            &ChannelMemberRow {
                binding_id,
                peer_id: peer.clone(),
                role: MemberRole::Member,
                state: MemberState::Candidate,
                display: sanitized_display(display, peer),
                added_at: now,
            },
            CANDIDATE_CAP,
            cutoff,
        )?;
        Ok(())
    }

    /// Reject a binding id that names no stored binding.
    fn ensure_binding(&self, binding_id: BindingId) -> Result<(), DomainError> {
        let exists = self
            .index
            .channel_binding_by_id(binding_id)
            .map_err(|error| self.internal("binding_read", error))?;
        if exists.is_none() {
            return Err(DomainError::new(
                ErrorCode::NotFound_,
                "binding does not exist",
            ));
        }
        Ok(())
    }

    /// Log one storage failure with its detail and return the opaque wire
    /// error.
    fn internal(&self, operation: &str, error: StorageError) -> DomainError {
        self.log
            .error(&format!("channel.member.{operation}_failed error={error}"));
        DomainError::new(ErrorCode::InternalError, "member storage failed")
    }
}

/// The oldest `added_at` a candidate may have and still count as live.
///
/// A clock that would overflow the subtraction yields the epoch, which keeps
/// every row live rather than expiring a candidate on a clock fault.
fn candidate_cutoff(now: Timestamp) -> Timestamp {
    now.checked_add_millis(-CANDIDATE_TTL_MS)
        .unwrap_or(Timestamp::from_millis(0))
}

/// The stable error a missing member reports.
fn not_found() -> DomainError {
    DomainError::new(ErrorCode::NotFound_, "member not found")
}

/// Sanitize a caller-supplied display, keeping `None` as "no new label".
fn sanitized_display(display: Option<&str>, peer: &PeerId) -> Option<String> {
    display.map(|raw| sanitize_label(Some(raw), peer))
}
