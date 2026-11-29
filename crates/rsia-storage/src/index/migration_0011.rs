//! Migration 0011: the `cron_jobs` and `cron_runs` tables (spec 130 §3.2).
//!
//! Jobs hold the frozen schedule and its delivery target; runs are the
//! per-occurrence ledger whose `UNIQUE(job_id, scheduled_at)` is the single
//! authority that one occurrence fires at most once. Run rows cascade with
//! their job. Every timestamp is Unix milliseconds and every identifier is
//! `TEXT`.

use rusqlite::Transaction;

use rsia_core::StorageError;

use super::{Migration, db_error};

const MIGRATION_0011: &str = r#"
CREATE TABLE cron_jobs (
  id                   TEXT PRIMARY KEY,
  owner                TEXT NOT NULL,
  agent_id             TEXT NOT NULL,
  workspace_id         TEXT,
  title                TEXT NOT NULL,
  prompt               TEXT NOT NULL,
  rule_kind            TEXT NOT NULL,
  rule_json            TEXT NOT NULL,
  tz                   TEXT,
  next_run_at          INTEGER NOT NULL,
  status               TEXT NOT NULL,
  delivery_kind        TEXT NOT NULL,
  session_id           TEXT,
  channel              TEXT,
  bot_id               TEXT,
  chat_id              TEXT,
  created_at           INTEGER NOT NULL,
  updated_at           INTEGER NOT NULL,
  revision             INTEGER NOT NULL DEFAULT 1,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  run_count            INTEGER NOT NULL DEFAULT 0,
  last_run_at          INTEGER,
  last_error           TEXT,
  claimed_at           INTEGER
);

CREATE INDEX cron_jobs_due ON cron_jobs(status, next_run_at);
CREATE INDEX cron_jobs_owner ON cron_jobs(owner, created_at);

CREATE TABLE cron_runs (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id          TEXT NOT NULL REFERENCES cron_jobs(id) ON DELETE CASCADE,
  scheduled_at    INTEGER NOT NULL,
  claimed_at      INTEGER NOT NULL,
  finished_at     INTEGER,
  execution       TEXT,
  delivery        TEXT,
  turn_id         TEXT,
  message_id      TEXT,
  error           TEXT,
  output_excerpt  TEXT,
  UNIQUE(job_id, scheduled_at)
);

CREATE INDEX cron_runs_job ON cron_runs(job_id, scheduled_at DESC);
"#;

/// Adds the two cron tables and their three indexes.
pub struct Migration0011;

impl Migration for Migration0011 {
    fn version(&self) -> u32 {
        11
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0011).map_err(db_error)
    }
}
