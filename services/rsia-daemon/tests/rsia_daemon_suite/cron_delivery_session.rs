#![allow(dead_code, unused_imports)]
//! Cron delivery into the session that created the job: a real cron turn,
//! the busy-session wait, an archived target, and the cron tool exclusion.

use crate::support;

use std::time::Duration;

use rsia_core::cron::CRON_TOOL_IDS;
use rsia_core::domain::SessionStatus;
use rsia_protocol::{ContentBlock, CronDeliveryState, CronExecution};
use rsia_storage::registry::Registry;

use support::cron::{CronHarness, CronRunFor};

fn text_of(message: &rsia_protocol::SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_cron_session_turn_appends_a_user_message_with_producer_cron() {
    let h = CronHarness::with_real_turns().await;
    let job = h.create_session_job("ping").await.unwrap();
    h.tick_at(job.next_run_at.as_millis()).await;
    h.delivery.wait_for_job(job.id).await;
    h.wait_for_turn(job.id).await;

    let message = h
        .last_cron_message(h.session())
        .expect("the cron turn appended a user message");
    assert_eq!(message.source.producer, "cron");
    assert_eq!(text_of(&message), "ping");

    let run = h.index.cron_run_for(job.id).unwrap().expect("a run");
    assert_eq!(run.delivery, Some(CronDeliveryState::Delivered));
    assert!(run.message_id.is_some());
    assert!(run.turn_id.is_some());
    assert_eq!(run.message_id, Some(message.id));
    assert_eq!(run.turn_id, Some(h.last_turn_id()));
}

#[tokio::test]
async fn a_busy_session_waits_for_the_next_turn_boundary_without_cancelling() {
    let h = CronHarness::with_real_turns_holding().await;
    let job = h.create_session_job("ping").await.unwrap();
    let active = h.start_client_turn_and_hold().await;
    h.tick_at(job.next_run_at.as_millis()).await;

    let run = h.index.cron_run_for(job.id).unwrap().expect("a run");
    assert!(run.finished_at.is_none());
    assert_eq!(h.active_turn(), Some(active));
    assert!(h.last_cron_message(h.session()).is_none());

    h.finish_client_turn(active).await;
    h.delivery.wait_for_job(job.id).await;
    let run = h.index.cron_run_for(job.id).unwrap().expect("a run");
    assert_eq!(run.delivery, Some(CronDeliveryState::Delivered));
    assert_eq!(
        h.messages(h.session())
            .iter()
            .filter(|message| message.source.producer == "cron")
            .count(),
        1,
        "a retry must not append a second cron message"
    );
    assert_eq!(
        h.last_cron_message(h.session())
            .expect("the cron turn appended a user message")
            .source
            .producer,
        "cron"
    );
}

#[tokio::test]
async fn an_archived_session_fails_delivery_and_never_resurrects_it() {
    let h = CronHarness::with_real_turns().await;
    let job = h.create_session_job("ping").await.unwrap();
    h.registry.archive_session(h.session()).unwrap();
    h.tick_at(job.next_run_at.as_millis()).await;
    tokio::time::timeout(Duration::from_secs(5), h.delivery.wait_for_job(job.id))
        .await
        .expect("an archived target settles without waiting out the budget");

    let run = h.index.cron_run_for(job.id).unwrap().expect("a run");
    assert_eq!(run.delivery, Some(CronDeliveryState::Failed));
    assert_eq!(run.execution, Some(CronExecution::Error));
    assert_eq!(h.session_status(), SessionStatus::Archived);
    assert!(h.messages(h.session()).is_empty());
}

#[tokio::test]
async fn an_archived_during_the_wait_fails_instead_of_starting_a_turn() {
    let h = CronHarness::with_real_turns_holding().await;
    let job = h.create_session_job("ping").await.unwrap();
    let active = h.start_client_turn_and_hold().await;
    h.tick_at(job.next_run_at.as_millis()).await;

    let real = h.delivery.real().expect("real turns");
    tokio::time::timeout(Duration::from_secs(5), async {
        while real.waiting() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the delivery waits on the busy session");

    h.registry.archive_session(h.session()).unwrap();
    h.finish_client_turn(active).await;

    let outcome = tokio::time::timeout(Duration::from_secs(5), h.delivery.wait_for_job(job.id))
        .await
        .expect("the archived target settles without waiting out the budget");
    assert_eq!(outcome.delivery, CronDeliveryState::Failed);
    assert_eq!(outcome.error.as_deref(), Some("session_unavailable"));
    assert!(
        h.last_cron_message(h.session()).is_none(),
        "an archived session must not receive a cron turn"
    );
}

#[tokio::test]
async fn a_cron_origin_turn_never_sees_cron_tools() {
    let h = CronHarness::with_real_turns().await;
    let job = h.create_session_job("ping").await.unwrap();
    h.tick_at(job.next_run_at.as_millis()).await;

    let visible = h.visible_tool_ids_for_last_turn().await;
    assert!(!visible.is_empty(), "the cron turn offered no tools");
    assert!(
        !visible
            .iter()
            .any(|id| CRON_TOOL_IDS.contains(&id.as_str())),
        "cron tools leaked into the cron turn: {visible:?}"
    );
}
