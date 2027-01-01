//! v1 effective security policy, authorization and snapshot contract types
//! (spec 315.1).

pub mod decision;
pub mod grant;
pub mod policy;
pub mod prompt;
pub mod snapshot;
pub mod surface;

pub use crate::ids::{GrantId, RequestId, SnapshotId};
pub use decision::{
    AuthorityRef, AuthorizationDecision, AuthorizationVerdict, PolicyDenyReason, PolicyLayer,
    RequestedEffect, SecurityRequest, SessionBindingRef,
};
pub use grant::{
    CapabilityGrant, GrantConstraints, GrantScope, GrantSnapshot, OneShotPermit, PermitState,
};
pub use policy::{
    Action, EffectiveSecurityPolicy, EvaluatorVersion, PolicyDigest, PolicyEpoch, PolicyIntent,
    PolicyNarrowingReason, Principal, ReadScope, RequestDigest, ResourcePolicy, ResourceSelector,
    SecuritySubject, SourceTrust,
};
pub use prompt::ApprovalPrompt;
pub use snapshot::SecuritySnapshot;
pub use surface::{
    AvailabilityStatus, BackendGuarantee, ExecutionSurfaceId, ExecutionSurfaceReport,
    GuaranteeLevel, RegistrationStatus,
};
