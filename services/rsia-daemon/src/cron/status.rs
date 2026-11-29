//! `cron.status`: the heartbeat, the two 24-hour axes, and the bad rows.
//!
//! A bad row is never repaired or hidden: it is skipped by the scheduler and
//! by `cron.list`, reported here, and written once per job to
//! `quarantine/cron-<job_id>.json`.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use rsia_core::cron::compile_rule;
use rsia_protocol::{CronBadRow, CronStatusView, DomainError, ErrorCode};
use rsia_storage::cron::{CronJobFilter, CronJobRow};

use super::service::BadRowMemo;
use super::service::{CLAIM_TTL_SECONDS, CronService, rule_tz};
use crate::sync::lock;

/// The earliest instant the protocol accepts: `0001-01-01T00:00:00Z`.
const MIN_VALID_MS: i64 = -62_135_596_800_000;
/// The latest instant the protocol accepts: `9999-12-31T23:59:59.999Z`.
const MAX_VALID_MS: i64 = 253_402_300_799_999;

impl CronService {
    /// `cron.status`.
    ///
    /// # Errors
    ///
    /// Returns `InternalError` when a counter or the bad-row scan cannot be
    /// read. A quarantine write failure is reported through `last_tick_error`
    /// instead of failing the call.
    pub async fn status(&self) -> Result<CronStatusView, DomainError> {
        let now = self.deps.clock.now();
        let cron = self.cron_config();
        let counts = self
            .deps
            .index
            .cron_status_counts(now)
            .map_err(storage_error)?;
        let due = self.deps.index.cron_due_count(now).map_err(storage_error)?;
        let claimed = self
            .deps
            .index
            .cron_claimed_count()
            .map_err(storage_error)?;
        let paused = self.deps.index.cron_paused_count().map_err(storage_error)?;
        let ttl_ms = CLAIM_TTL_SECONDS.saturating_mul(1_000);
        let expired_claims = self
            .deps
            .index
            .cron_expired_claim_count(now, ttl_ms)
            .map_err(storage_error)?;

        let started = self.started.load(Ordering::SeqCst);
        let last_tick = *lock(&self.last_tick);
        let window = i64::try_from(self.poll_interval_ms)
            .unwrap_or(i64::MAX)
            .saturating_mul(2);
        let ticker_alive =
            started && last_tick.is_some_and(|tick| now.as_millis() - tick.as_millis() <= window);

        let signature = self
            .deps
            .index
            .cron_jobs_signature()
            .map_err(storage_error)?;
        let cached = lock(&self.bad_rows_memo)
            .as_ref()
            .filter(|memo| memo.signature == signature)
            .map(|memo| memo.rows.clone());
        if let Some(rows) = cached {
            *lock(&self.bad_rows) = rows;
        } else {
            self.scan_bad_rows().await?;
            let rows = lock(&self.bad_rows).clone();
            *lock(&self.bad_rows_memo) = Some(BadRowMemo { signature, rows });
        }
        let bad_rows = lock(&self.bad_rows).values().cloned().collect();

        Ok(CronStatusView {
            enabled: cron.enabled,
            ticker_alive,
            last_tick_at: last_tick,
            next_wake_at: *lock(&self.next_wake),
            due,
            claimed,
            running: u32::try_from(self.active_runs.load(Ordering::SeqCst)).unwrap_or(u32::MAX),
            paused,
            ok_24h: counts.ok,
            error_24h: counts.error,
            skipped_24h: counts.skipped,
            delivered_24h: counts.delivered,
            delivery_failed_24h: counts.delivery_failed,
            expired_claims,
            last_tick_error: lock(&self.last_tick_error).clone(),
            bad_rows,
        })
    }

    /// Rebuild `bad_rows` from the active rows and quarantine each new one.
    async fn scan_bad_rows(&self) -> Result<(), DomainError> {
        self.bad_row_scans.fetch_add(1, Ordering::SeqCst);
        let jobs = self
            .deps
            .index
            .cron_jobs(
                &CronJobFilter {
                    owner: None,
                    session_id: None,
                    // Every status is scanned: a corrupt paused or completed
                    // row is still a bad row an operator must see. The tick
                    // ignores non-active rows on its own.
                    status: None,
                    payload_kind: None,
                },
                None,
                u32::MAX,
            )
            .map_err(storage_error)?;
        let mut found = Vec::new();
        for job in jobs {
            if let Some(reason) = bad_reason(&job) {
                found.push((job, reason));
            }
        }
        let reasons: BTreeMap<_, _> = found
            .iter()
            .map(|(job, reason)| (job.id, reason.clone()))
            .collect();
        {
            let mut rows = lock(&self.bad_rows);
            rows.retain(|id, row| reasons.get(id) == Some(&row.reason));
        }
        for (job, reason) in &found {
            self.quarantine_bad_row(job, reason).await;
        }
        Ok(())
    }

    /// Record one bad row and write its quarantine report once per reason.
    pub(crate) async fn quarantine_bad_row(&self, job: &CronJobRow, reason: &str) {
        {
            let rows = lock(&self.bad_rows);
            if rows
                .get(&job.id)
                .is_some_and(|existing| existing.reason == reason)
            {
                return;
            }
        }
        self.write_quarantine(job, reason);
        lock(&self.bad_rows).insert(
            job.id,
            CronBadRow {
                job_id: job.id,
                reason: reason.to_owned(),
            },
        );
    }

    /// Write `quarantine/cron-<job_id>.json`; a failure only records the error.
    fn write_quarantine(&self, job: &CronJobRow, reason: &str) {
        let directory = self.deps.paths.root.join("quarantine");
        if let Err(error) = std::fs::create_dir_all(&directory) {
            self.record_tick_error(format!("quarantine directory for {}: {error}", job.id));
            return;
        }
        let payload = serde_json::json!({
            "job_id": job.id.to_string(),
            "reason": reason,
            "rule_json": job.rule_json,
            "tz": job.tz,
            "next_run_at": job.next_run_at.as_millis(),
            "detected_at": self.deps.clock.now().as_millis(),
        });
        let text = match serde_json::to_string_pretty(&payload) {
            Ok(text) => text,
            Err(error) => {
                self.record_tick_error(format!("quarantine report for {}: {error}", job.id));
                return;
            }
        };
        let path = directory.join(format!("cron-{}.json", job.id));
        if let Err(error) = std::fs::write(&path, text) {
            self.record_tick_error(format!("quarantine write {}: {error}", path.display()));
        }
    }
}

/// Why an active row cannot be scheduled, or `None` when it is healthy.
pub(super) fn bad_reason(job: &CronJobRow) -> Option<String> {
    if job.payload.is_none() {
        return Some("invalid_payload".to_owned());
    }
    let Some(rule) = &job.rule else {
        return Some("rule_json does not parse".to_owned());
    };
    if let Err(error) = compile_rule(rule) {
        return Some(error.to_string());
    }
    if job.tz != rule_tz(rule) {
        return Some("tz does not match the rule".to_owned());
    }
    if !(MIN_VALID_MS..=MAX_VALID_MS).contains(&job.next_run_at.as_millis()) {
        return Some("next_run_at is outside years 0001..9999".to_owned());
    }
    None
}

fn storage_error(error: rsia_core::StorageError) -> DomainError {
    DomainError::new(ErrorCode::InternalError, error.to_string())
}
