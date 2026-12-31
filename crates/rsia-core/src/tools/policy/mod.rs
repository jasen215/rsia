//! The tool permission, approval, and timeout layer (spec 45).
//!
//! This is a pure layer over the frozen `TurnContext`, the spec-44 `ToolSpec`,
//! and the spec-22 `ToolProvider` seam. It owns the pre-approval checks, the
//! approval decision and broker, and the execution racing that applies the
//! capability, approval, and timeout constraints mechanically before any tool
//! runs.

pub mod approval;
pub mod cache;
pub mod clock;
pub mod decision;
pub mod dispatch;
pub mod display;
pub mod error;
pub mod gate;
pub mod group;
pub mod hook;
pub mod paths;
pub mod repeat_guard;
pub mod summary;
pub mod types;

pub use approval::*;
pub use cache::*;
pub use clock::*;
pub use decision::*;
pub use dispatch::*;
pub use display::*;
pub use error::*;
pub use gate::*;
pub use group::*;
pub use hook::*;
pub use paths::*;
pub use repeat_guard::*;
pub use summary::*;
pub use types::*;
