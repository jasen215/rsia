//! Shared guard for the "no ambient effect" claim of the pure security
//! modules (315.2 AC-12, 315.3).
//!
//! A module that must stay a pure function may not read the clock, the file
//! system, the environment or the network, and may not spawn a process or a
//! thread. The guard is a source-text scan: it fails the gate when a later
//! edit adds an ambient read to a module whose contract forbids it.
#![allow(dead_code, unused_imports)]

/// Substrings that would give a pure module an ambient input.
pub const FORBIDDEN_AMBIENT_PATTERNS: &[&str] = &[
    "std::time",
    "std::fs",
    "std::env",
    "std::net",
    "std::process",
    "std::thread",
    "SystemTime",
    "Instant",
    "rand",
    "unsafe",
    "read_to_string",
    "fs::",
    "env::",
    "net::",
    "File::",
    "Command::",
    "Utc",
    "Local::now",
];

/// Assert that every `(module name, module source)` pair is free of ambient
/// effect patterns.
pub fn assert_no_ambient_effects(modules: &[(&str, &str)]) {
    for (name, source) in modules {
        for pattern in FORBIDDEN_AMBIENT_PATTERNS {
            assert!(
                !source.contains(pattern),
                "{name} contains forbidden ambient effect pattern {pattern:?}"
            );
        }
    }
}
