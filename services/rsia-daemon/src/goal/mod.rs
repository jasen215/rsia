//! The session-scoped goal: store, tool adapter, and round driver (spec 144).

mod driver;
mod methods;
mod store;
mod tool;

#[doc(hidden)]
pub use driver::drive_turn;
pub(crate) use driver::maybe_drive;
#[doc(hidden)]
pub use driver::recheck_reserved;
pub use driver::{NoQueuedInput, QueueProbe, QueuedInput};
pub use methods::{SessionGoalClearHandler, SessionGoalGetHandler};
pub use store::GoalStore;
pub use tool::GoalTool;

/// The goal tool ids a turn must hide while the round driver is disabled.
///
/// Turn start and the tooling rebuild both apply this exclusion, and they must
/// agree exactly or the frozen tool table fails its spec check.
#[must_use]
pub fn hidden_tool_ids(enabled: bool) -> Vec<rsia_extension::ToolId> {
    if enabled {
        return Vec::new();
    }
    rsia_core::tools::goal::GOAL_TOOL_IDS
        .iter()
        .map(|id| rsia_extension::ToolId::new(*id).expect("the goal tool ids are valid"))
        .collect()
}
