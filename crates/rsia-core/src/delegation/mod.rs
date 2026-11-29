//! The delegation data contract shared by the task tools, the supervisor, and
//! the compaction pin (spec 87.2 §3.2, §3.5; 87.1 §3.4).

mod envelope;
mod result;

pub use envelope::{TaskBudget, TaskDelegateArgs, TaskEnvelope, TaskInput};
pub use result::{
    Artifact, DelegationError, DelegationErrorCode, Evidence, EvidenceKind, MAX_RESULT_BYTES,
    ResultEnvelope, TaskStatus,
};
