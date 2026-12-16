//! Protected-path write enforcement under workspace-bounded execution (spec 278).
//!
//! [`policy`] freezes one call's protected-path view from the turn's
//! [`WorkspaceBoundExecution`](crate::tools::shell::WorkspaceBoundExecution)
//! posture and [`EffectiveWritableRoots`](crate::sandbox::writable::EffectiveWritableRoots).
//! [`mount_plan`] compiles that frozen view into Bubblewrap mount arguments and
//! manages host-side synthetic placeholders.

pub mod mount_plan;
pub mod policy;
