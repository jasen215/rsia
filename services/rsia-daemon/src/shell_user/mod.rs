//! The user-originated shell escape (spec 147).
//!
//! A local TUI `!command` reaches these handlers only through the connection
//! that is attached to the session. Each connection owns at most one run; the
//! result is a daemon notification to that connection alone.

mod exec;
mod runs;

pub use exec::{ALREADY_RUNNING, UserShellCancelHandler, UserShellExecHandler};
pub use runs::UserShellRuns;
