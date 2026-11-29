//! The environment keys a child process receives by default (spec 52 §3).
//!
//! Both the shell executor and the sandbox backend pass the same allowlist;
//! the list is frozen here so the two paths cannot drift.

/// The environment keys passed by default, in stable order.
pub const PASSTHROUGH: &[&str] = &[
    "PATH", "HOME", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "SHELL", "USER",
    "LOGNAME",
];
