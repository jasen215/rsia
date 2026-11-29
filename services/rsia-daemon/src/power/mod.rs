//! The process-wide idle-sleep inhibitor (spec 168).
//!
//! The daemon holds the platform's idle-sleep lock while any turn or cron
//! shell run is in flight, and releases it after a grace period once both are
//! idle. Cover-close, manual sleep, and low-power policy still sleep the
//! machine; recovery after a sleep belongs to 31/32.3/124/110.8.

mod backend;
mod inhibitor;

use std::time::Duration;

use rsia_core::config::PowerConfig;

pub use backend::{InhibitBackend, InhibitGuard, platform_backend};
pub use inhibitor::{DaemonWork, SleepInhibitor, WorkSignal};

/// How often the supervisor compares the work signal with the held lock.
pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(5);
/// How long the lock is kept after the last work item ends.
pub const RELEASE_GRACE: Duration = Duration::from_secs(60);

/// Whether the table and the escape hatch leave the inhibitor on.
///
/// A missing table means enabled; a non-empty `RSIA_DISABLE_POWER_INHIBIT`
/// wins over the table (spec 168 §4.1). The two off states stay distinct so the
/// startup line names the switch that turned it off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InhibitSwitch {
    /// Both switches allow the inhibitor.
    On,
    /// `prevent_sleep_while_active = false`.
    ConfigOff,
    /// `RSIA_DISABLE_POWER_INHIBIT` is set and non-empty.
    EnvOff,
}

/// Read the two switches.
#[must_use]
pub fn inhibit_switch(config: &PowerConfig, disable_env: Option<&str>) -> InhibitSwitch {
    if disable_env.is_some_and(|value| !value.is_empty()) {
        InhibitSwitch::EnvOff
    } else if config.prevent_sleep_while_active {
        InhibitSwitch::On
    } else {
        InhibitSwitch::ConfigOff
    }
}
