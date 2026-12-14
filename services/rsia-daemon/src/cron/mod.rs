//! The cron management and scheduler surface: one job's reads and writes plus
//! the tick, claim, lane, and settlement path.
//!
//! Delivery, turn observation, and recovery stages build on these seams.

mod archive;
mod delivery;
mod events;
mod executor;
pub(crate) mod methods;
mod recovery;
mod service;
mod shell;
mod status;
mod tool;

pub use archive::CronShellArchive;
pub use delivery::{
    CronDeliverySink, CronRunObserver, CronSleeper, DaemonCronDelivery, DeliveryOutcome,
    DeliveryRequest, RUN_TIMEOUT_SECONDS, ShellDelivery, TokioSleeper, TurnEndNotice,
};
pub use events::CronEventAnnouncer;
pub use executor::TickReport;
pub use recovery::{Misfire, RecoveryReport, StartupReport, classify_misfire};
pub use service::{
    CLAIM_TTL_SECONDS, CronCreate, CronPrincipal, CronService, CronServiceDeps, CronUpdate,
};
pub use shell::{
    HostShellExecutor, SHELL_TERMINATE_GRACE_MS, SandboxGateway, SandboxShellExecutor,
    ShellExecutor, ShellRunOutcome, ShellRunRequest, SystemSandboxGateway,
};

/// The hard cap on concurrent cron runs, whatever the config says.
pub const MAX_CONCURRENT_RUNS_CEILING: u32 = 32;

/// The claim TTL for one payload, in seconds.
///
/// The shell timeout is at most 3600 seconds, so its `timeout + 60` never
/// exceeds the fixed 3660-second ceiling. The function states the invariant
/// the recovery path relies on.
#[must_use]
pub fn claim_ttl_seconds(payload: &rsia_protocol::CronPayload) -> u64 {
    let base = u64::try_from(CLAIM_TTL_SECONDS).unwrap_or(3_660);
    match payload {
        rsia_protocol::CronPayload::Shell {
            timeout_seconds, ..
        } => base.max(u64::from(timeout_seconds.unwrap_or(300)).saturating_add(60)),
        rsia_protocol::CronPayload::Agent { .. } => base,
    }
}
