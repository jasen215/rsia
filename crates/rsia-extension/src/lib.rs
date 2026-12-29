//! rsia-extension: the seam between the kernel and extensions.
//!
//! The seam freezes four traits: `Provider`, `ToolProvider`,
//! `ContextContributor`, and `Sandbox`. The kernel depends on these traits
//! only, never on a concrete implementation crate.
//!
//! Invariants:
//!
//! - `SeamFuture` is the only async expression. `async_trait` and hand-written
//!   boxed futures are not part of the seam.
//! - `Registration::dispose` is the only semantic unregister. `Drop` is a
//!   fallback only; a failure there records `extension.dispose_failed` and must
//!   not be relied on for semantic cleanup.
//! - In-flight calls after `dispose` complete naturally: the kernel keeps the
//!   implementation alive through an `Arc`, so the call finishes instead of
//!   being cancelled.
//! - A registration whose implementation panics three times over its lifetime is
//!   marked `Degraded` and removed from the visible set without being
//!   unregistered.
//! - Panic isolation requires `panic=unwind`. In a `panic=abort` build that
//!   protection does not exist.

mod cancel;
mod context;
mod ctx;
mod dispatch;
mod enums;
mod error;
mod future;
mod ids;
mod provider;
mod registration;
mod sandbox;
mod secret;
pub mod snapshot;
pub mod tool;

pub use cancel::{CancelFuture, CancelToken};
pub use context::{
    BacklogEntry, ContextContributor, ContextRequest, GroupPathDisplay, Segment, SegmentChannel,
    SegmentKind, SnapshotInput, dispatch_contributor,
};
pub use ctx::{CallCtx, Limits, RetryFailure, RetryRecorder};
pub use enums::{BudgetClass, Capability, RegistrationKind};
pub use error::{
    ContextError, DisposeError, ProviderError, ProviderFailure, RegistrationError, SandboxError,
    SinkClosed, ToolError,
};
pub use future::SeamFuture;
pub use ids::{ContributorId, ModuleId, ProviderId, ToolId};
pub use provider::{
    Completion, CompletionRequest, CredentialHandle, DeltaSink, FinishReason, Provider,
    ToolCallDelta, Usage,
};
pub use registration::{
    AuditKind, DEGRADE_AFTER_PANICS, Registration, RegistrationAudit, RegistrationHost,
};
pub use sandbox::{
    ApprovedPath, ClientEnv, GitAuthor, MAX_GIT_AUTHOR_VALUE_BYTES, ProtectedEntry, ProtectedKind,
    ProtectedWritePlan, ProxyEndpoint, Sandbox, SandboxCaptureTotals, SandboxEnforcement,
    SandboxOrigin, SandboxOutput, SandboxProcess, SandboxRequest, git_author_value_is_valid,
};
pub use secret::SecretValue;
pub use snapshot::{
    InstructionFile, InstructionScope, InstructionSnapshot, MemorySnapshot, RuntimeSnapshot,
    SkillEntry, SkillScope, SkillSkip, SkillSkipReason, SkillSnapshot, SkillSource,
};
pub use tool::output::{
    CaptureEdge, CaptureFacts, DEFAULT_HEAD_RATIO_BP, DEFAULT_MAX_BYTES, DEFAULT_MAX_CAPTURE_BYTES,
    DEFAULT_MAX_LINES, DigestScope, LINE_SNAP_BYTES, LinePaging, OutputLimits, ProcessError,
    ProcessedOutput, RedactionHit, RedactionKind, RedactionMode, RedactionPolicy, Retention,
    SelectionFacts, SourceKind, ToolOutputMeta, TruncatedBy,
};
pub use tool::{ToolCall, ToolProvider, ToolQuery, ToolResult, ToolSource, ToolSpec};
