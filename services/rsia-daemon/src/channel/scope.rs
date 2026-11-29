//! Resolution and revalidation of a group Session's frozen tool scope
//! (spec 110.2 §3.3).
//!
//! A channel Session freezes its scope when it is created. At every turn start
//! this module re-reads that frozen row, intersects it with the binding's
//! current posture, and proves the shared directory is still the one directory
//! the owner approved. Every uncertainty closes the turn: a missing row on a
//! group turn, a closed binding, a changed or missing shared directory, a path
//! outside every root, or an escaping symlink all yield the `none` scope. The
//! turn never widens and never falls back to the full workspace roots.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::policy::GroupToolScope;
use rsia_extension::Capability;
use rsia_protocol::{
    BindingStatus, ConversationKey, GroupToolProfile, MemoryInjection, SessionId, TargetKind,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{ChannelBindingRow, ChannelSessionScopeRow};
use rsia_storage::registry::path_within;

use crate::log::DaemonLog;

/// The warn line a group turn without a frozen scope emits.
const SCOPE_MISSING: &str = "channel.scope.missing";
/// The warn line every closed group scope emits.
const SCOPE_CLOSED: &str = "channel.scope.closed";

/// Resolves one Session's frozen group scope.
pub struct GroupScopeResolver {
    index: Arc<SqliteIndex>,
    log: Option<Arc<DaemonLog>>,
}

/// The conversation facts the resolver reads alongside the scope.
///
/// They come from the same scope row and binding the scope was built from, so
/// callers that need both the scope and the prompt facts never read the rows
/// twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupConversation {
    /// Whether the turn belongs to a group conversation.
    pub group: bool,
    /// Whether the frozen binding keeps memory out of the turn.
    pub memory_off: bool,
}

/// One resolution: the scope to run with and the conversation facts.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedGroup {
    /// The scope to run with; `None` means "no narrowing".
    pub scope: Option<GroupToolScope>,
    /// The conversation facts read from the frozen rows.
    pub conversation: GroupConversation,
}

impl GroupScopeResolver {
    /// A resolver over the index and the process log.
    #[must_use]
    pub fn new(index: Arc<SqliteIndex>, log: Option<Arc<DaemonLog>>) -> Self {
        Self { index, log }
    }

    /// The scope `session` must run with.
    ///
    /// A client-origin turn with no frozen row returns `Ok(None)`, which means
    /// "no narrowing". A group turn with no frozen row fails closed to
    /// [`GroupToolScope::none`]. A frozen row intersects with the binding's
    /// current posture; every closed branch also fails closed.
    ///
    /// # Errors
    ///
    /// Returns the index's error when the scope or binding row cannot be read.
    pub fn resolve(
        &self,
        session: SessionId,
        group_origin: bool,
        preset_capabilities: &[Capability],
        workspace_roots: Vec<WorkspaceRoot>,
    ) -> Result<Option<GroupToolScope>, rsia_core::StorageError> {
        Ok(self
            .resolve_with_conversation(session, group_origin, preset_capabilities, workspace_roots)?
            .scope)
    }

    /// The scope and the conversation facts for one turn, from one pair of
    /// reads.
    ///
    /// [`Self::resolve`] is the scope-only view of this call. The returned
    /// conversation is computed from the same scope row and binding the scope
    /// used, so a caller that needs both never reads them twice.
    ///
    /// # Errors
    ///
    /// Returns the index's error when the scope or binding row cannot be read.
    pub fn resolve_with_conversation(
        &self,
        session: SessionId,
        group_origin: bool,
        preset_capabilities: &[Capability],
        workspace_roots: Vec<WorkspaceRoot>,
    ) -> Result<ResolvedGroup, rsia_core::StorageError> {
        let Some(scope) = self.index.channel_session_scope(session)? else {
            let conversation = GroupConversation {
                group: group_origin,
                memory_off: false,
            };
            if group_origin {
                self.warn(
                    SCOPE_MISSING,
                    session,
                    GroupToolProfile::None,
                    "no_frozen_scope",
                );
                return Ok(ResolvedGroup {
                    scope: Some(GroupToolScope::none(workspace_roots)),
                    conversation,
                });
            }
            return Ok(ResolvedGroup {
                scope: None,
                conversation,
            });
        };

        // A direct channel conversation also freezes a scope row, but the group
        // posture must never narrow a DM turn. Bindings are inspected before
        // the kind decides anything, so a closed or mismatched binding can
        // never fail open on a group-origin turn.
        let binding = self.index.channel_binding_by_id(scope.binding_id)?;
        let conversation = conversation_facts(&scope, binding.as_ref(), group_origin);
        let Some(binding) = binding else {
            if group_origin {
                self.warn(SCOPE_CLOSED, session, scope.tool_profile, "binding_missing");
                return Ok(ResolvedGroup {
                    scope: Some(GroupToolScope::none(workspace_roots)),
                    conversation,
                });
            }
            return Ok(ResolvedGroup {
                scope: None,
                conversation,
            });
        };
        if matches!(
            binding.status,
            BindingStatus::Frozen | BindingStatus::Deleted
        ) {
            self.warn(SCOPE_CLOSED, session, scope.tool_profile, "binding_closed");
            return Ok(ResolvedGroup {
                scope: Some(GroupToolScope::none(workspace_roots)),
                conversation,
            });
        }
        if scope.key.target_kind != TargetKind::Group || binding.target_kind != TargetKind::Group {
            if group_origin {
                self.warn(
                    SCOPE_CLOSED,
                    session,
                    scope.tool_profile,
                    "binding_not_group",
                );
                return Ok(ResolvedGroup {
                    scope: Some(GroupToolScope::none(workspace_roots)),
                    conversation,
                });
            }
            return Ok(ResolvedGroup {
                scope: None,
                conversation,
            });
        }

        let profile = intersect(scope.tool_profile, binding.tool_profile);
        match profile {
            GroupToolProfile::None => Ok(ResolvedGroup {
                scope: Some(GroupToolScope::none(workspace_roots)),
                conversation,
            }),
            GroupToolProfile::Inherit => Ok(ResolvedGroup {
                scope: Some(GroupToolScope::inherit(
                    preset_capabilities,
                    workspace_roots,
                )),
                conversation,
            }),
            GroupToolProfile::ReadOnly => {
                let shared = match self.read_only_shared(&scope, &binding) {
                    Ok(shared) => shared,
                    Err(reason) => {
                        self.warn(SCOPE_CLOSED, session, profile, reason);
                        return Ok(ResolvedGroup {
                            scope: Some(GroupToolScope::none(workspace_roots)),
                            conversation,
                        });
                    }
                };
                let Some(shared) = shared else {
                    return Ok(ResolvedGroup {
                        scope: Some(GroupToolScope::read_only(
                            preset_capabilities,
                            workspace_roots,
                            None,
                        )),
                        conversation,
                    });
                };
                match validate_shared(&workspace_roots, &shared) {
                    Ok(canonical) => Ok(ResolvedGroup {
                        scope: Some(GroupToolScope::read_only(
                            preset_capabilities,
                            workspace_roots,
                            Some(canonical),
                        )),
                        conversation,
                    }),
                    Err(reason) => {
                        self.warn(SCOPE_CLOSED, session, profile, reason);
                        Ok(ResolvedGroup {
                            scope: Some(GroupToolScope::none(workspace_roots)),
                            conversation,
                        })
                    }
                }
            }
        }
    }

    /// The shared directory a `read_only` posture pins, or why it closed.
    ///
    /// A frozen `read_only` row keeps its own directory. A binding that changed
    /// the directory while both sides are `read_only` closes the turn: the
    /// owner approved the frozen path, not the new one.
    fn read_only_shared(
        &self,
        scope: &ChannelSessionScopeRow,
        binding: &ChannelBindingRow,
    ) -> Result<Option<String>, &'static str> {
        if scope.tool_profile == GroupToolProfile::ReadOnly {
            if binding.tool_profile == GroupToolProfile::ReadOnly
                && scope.shared_root != binding.shared_root
            {
                return Err("shared_root_changed");
            }
            Ok(scope.shared_root.clone())
        } else {
            Ok(binding.shared_root.clone())
        }
    }

    fn warn(&self, code: &str, session: SessionId, profile: GroupToolProfile, reason: &str) {
        if let Some(log) = &self.log {
            // Never the absolute shared path: the reason is a fixed code.
            log.warn(&format!(
                "{code} session={session} profile={} reason={reason}",
                profile.as_str()
            ));
        }
    }
}

/// The conversation a Session belongs to.
///
/// The live conversation row is the current pointer and is preferred while it
/// exists. `/new` overwrites that row with the new Session, so a turn that
/// finishes after a switch no longer resolves by Session; the append-only
/// `channel_session_scopes` row still names the same conversation and its
/// binding, and is the fallback. `None` means the Session was never a channel
/// conversation.
///
/// # Errors
///
/// Returns the index's error when either read fails.
pub fn conversation_key(
    index: &SqliteIndex,
    session: SessionId,
) -> Result<Option<ConversationKey>, rsia_core::StorageError> {
    if let Some(row) = index.channel_conversation_by_session(session)? {
        return Ok(Some(ConversationKey::from(&row)));
    }
    Ok(index.channel_session_scope(session)?.map(|scope| scope.key))
}

/// The prompt facts for one frozen scope row and its binding.
///
/// A row and binding that disagree about being a group never count as a group
/// conversation on their own; only `group_origin` can still make the turn one.
fn conversation_facts(
    scope: &ChannelSessionScopeRow,
    binding: Option<&ChannelBindingRow>,
    group_origin: bool,
) -> GroupConversation {
    let consistent = scope.key.target_kind == TargetKind::Group
        && binding.is_none_or(|binding| binding.target_kind == TargetKind::Group);
    GroupConversation {
        group: consistent || group_origin,
        memory_off: consistent
            && binding.is_some_and(|binding| binding.memory_injection == MemoryInjection::Off),
    }
}

/// The intersection of the frozen and current postures; it never widens.
fn intersect(frozen: GroupToolProfile, current: GroupToolProfile) -> GroupToolProfile {
    match (frozen, current) {
        (GroupToolProfile::None, _) | (_, GroupToolProfile::None) => GroupToolProfile::None,
        (GroupToolProfile::ReadOnly, _) | (_, GroupToolProfile::ReadOnly) => {
            GroupToolProfile::ReadOnly
        }
        (GroupToolProfile::Inherit, GroupToolProfile::Inherit) => GroupToolProfile::Inherit,
    }
}

/// Canonicalizes `shared` (stored relative to the primary root) and proves it
/// is a strict subdirectory of one root.
fn validate_shared(roots: &[WorkspaceRoot], shared: &str) -> Result<PathBuf, &'static str> {
    let relative = Path::new(shared);
    if relative.is_absolute() {
        return Err("shared_root_absolute");
    }
    let primary = roots
        .iter()
        .find(|root| root.primary)
        .or_else(|| roots.first())
        .ok_or("no_workspace_root")?;
    let canonical =
        fs::canonicalize(primary.path.join(relative)).map_err(|_| "shared_root_missing")?;
    if !canonical.is_dir() {
        return Err("shared_root_not_directory");
    }
    let mut inside = false;
    for root in roots {
        let canonical_root = fs::canonicalize(&root.path).unwrap_or_else(|_| root.path.clone());
        if canonical == canonical_root {
            return Err("shared_root_is_a_root");
        }
        if path_within(&canonical_root, &canonical) {
            inside = true;
        }
    }
    if !inside {
        return Err("shared_root_outside_roots");
    }
    Ok(canonical)
}
