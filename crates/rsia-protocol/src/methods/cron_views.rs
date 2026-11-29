//! Cron result views (p130 §3.3).
//!
//! Field order follows the spec; the wire form sorts object keys, so the
//! order here is the Rust construction order used by the service layer.

use serde::{Deserialize, Serialize};

use crate::{
    CronDelivery, CronDeliveryState, CronExecution, CronJobId, CronJobStatus, CronPayload,
    CronPayloadKind, CronRule, MessageId, SessionId, Timestamp, TurnId,
};

/// The full `cron.get` / `cron.create` view, including the payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronView {
    pub id: CronJobId,
    pub title: String,
    pub payload: CronPayload,
    pub rule: CronRule,
    pub delivery: CronDelivery,
    pub session_id: SessionId,
    pub next_run_at: Timestamp,
    pub status: CronJobStatus,
    pub revision: u32,
    pub consecutive_failures: u32,
    pub last_run_at: Option<Timestamp>,
    pub last_error: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// The `cron.list` row: a [`CronView`] without the payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronSummary {
    pub id: CronJobId,
    pub title: String,
    pub payload_kind: CronPayloadKind,
    pub rule: CronRule,
    pub delivery: CronDelivery,
    pub session_id: SessionId,
    pub next_run_at: Timestamp,
    pub status: CronJobStatus,
    pub revision: u32,
    pub consecutive_failures: u32,
    pub last_run_at: Option<Timestamp>,
    pub last_error: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl From<&CronView> for CronSummary {
    fn from(view: &CronView) -> Self {
        Self {
            id: view.id,
            title: view.title.clone(),
            payload_kind: view.payload.kind(),
            rule: view.rule.clone(),
            delivery: view.delivery.clone(),
            session_id: view.session_id,
            next_run_at: view.next_run_at,
            status: view.status,
            revision: view.revision,
            consecutive_failures: view.consecutive_failures,
            last_run_at: view.last_run_at,
            last_error: view.last_error.clone(),
            created_at: view.created_at,
            updated_at: view.updated_at,
        }
    }
}

/// The `cron.update` result: whether storage changed, plus the fresh view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronUpdateResult {
    pub updated: bool,
    pub cron: CronView,
}

/// One `cron_runs` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronRunView {
    pub id: u64,
    pub job_id: CronJobId,
    pub scheduled_at: Timestamp,
    pub claimed_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub execution: Option<CronExecution>,
    pub delivery: Option<CronDeliveryState>,
    pub turn_id: Option<TurnId>,
    pub message_id: Option<MessageId>,
    pub error: Option<String>,
    pub output_excerpt: Option<String>,
}

/// The `cron.status` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronStatusView {
    pub enabled: bool,
    pub ticker_alive: bool,
    pub last_tick_at: Option<Timestamp>,
    pub next_wake_at: Option<Timestamp>,
    pub due: u32,
    pub claimed: u32,
    pub running: u32,
    pub paused: u32,
    pub ok_24h: u32,
    pub error_24h: u32,
    pub skipped_24h: u32,
    pub delivered_24h: u32,
    pub delivery_failed_24h: u32,
    pub expired_claims: u32,
    pub last_tick_error: Option<String>,
    pub bad_rows: Vec<CronBadRow>,
}

/// One active row whose stored rule cannot be used for scheduling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronBadRow {
    pub job_id: CronJobId,
    pub reason: String,
}
