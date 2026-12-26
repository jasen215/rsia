//! Grant constraint and scope shapes referenced by 315.1.
//!
//! Owned by 316.1 §3.1; this module carries the v1 field shapes that
//! `CanonicalGrant` references. 316.1 adds the grant lifecycle on top and must
//! keep these wire shapes in lockstep.

use serde::{Deserialize, Serialize};

use super::policy::RequestDigest;
use crate::{PathAccess, SessionId, TurnId, WorkspaceId};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantConstraints {
    /// Control-plane normalized absolute path (317.1 §3.2), same form as
    /// `SessionBindingRef.cwd` (315.1 §3.3).
    pub cwd: String,
    pub path_access: Option<PathAccess>,
    pub command_prefix: Option<Vec<String>>,
    pub exact_args_digest: Option<RequestDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantScope {
    Turn {
        turn_id: TurnId,
        workspace_id: WorkspaceId,
    },
    Session {
        approval_root: SessionId,
        workspace_id: WorkspaceId,
    },
}
