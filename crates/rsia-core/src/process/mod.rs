//! Shared child-process mechanics for the shell executor (spec 52) and the
//! sandbox backend (spec 53).
//!
//! Callers own policy: what to run, where, with which environment, and what
//! isolation to apply. This module owns the mechanics that must not diverge:
//! the process group, the deadline and cancellation sequence, and the bounded
//! per-stream capture, and the identity record that survives a daemon crash.

pub mod capture;
pub mod env;
pub mod exec;
pub mod identity;
pub mod lifecycle;
