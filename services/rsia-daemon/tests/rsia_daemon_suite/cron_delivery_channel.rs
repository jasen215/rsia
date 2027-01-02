//! Channel delivery for cron runs (spec 130 §4.2, Task 10).
//!
//! Every service-level test creates the job through `CronService::create` and
//! fires it through `CronService::tick`, so the run passes
//! `run_claimed`/`finish_run` and the job accounting is the production path. A
//! channel fire is outbound-only: it enqueues the reminder into the channel
//! outbox and records `execution = not_required` on both outcomes.

#![allow(dead_code)]

use crate::support;

use std::sync::Arc;

use rsia_daemon::{
    CronDeliverySink, CronRunObserver, DaemonCronDelivery, DeliveryOutcome, DeliveryRequest,
    TokioSleeper, TurnEndNotice,
};
use rsia_extension::CancelToken;
use rsia_protocol::{
    BotId, ChannelId, CronDeliveryState, CronExecution, CronJobId, SessionId, TargetKind,
    Timestamp, TurnId,
};
use support::cron::CronHarness;

fn telegram() -> ChannelId {
    ChannelId::new("telegram")
}

async fn fire(harness: &CronHarness, job_id: CronJobId) {
    harness.tick_until_run(job_id).await;
}

#[tokio::test]
async fn a_named_bot_receives_the_prompt() {
    let harness = CronHarness::with_channel().await;
    let job = harness
        .create_channel_job(&telegram(), Some("pa"), "peer_1", "drink water")
        .await
        .expect("the channel job is created");

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.delivery, Some(CronDeliveryState::Delivered));
    assert_eq!(run.execution, Some(CronExecution::NotRequired));
    assert_eq!(run.error, None);
    assert_eq!(harness.outbox_bot_ids(), vec![BotId::new("pa")]);
}

#[tokio::test]
async fn an_unnamed_bot_is_inferred_from_the_only_conversation() {
    let harness = CronHarness::with_two_telegram_bots().await;
    harness.seed_conversation(&telegram(), "pa", TargetKind::Direct, "peer_1");
    let job = harness
        .create_channel_job(&telegram(), None, "peer_1", "drink water")
        .await
        .expect("the channel job is created");

    fire(&harness, job.id).await;

    assert_eq!(harness.outbox_bot_ids(), vec![BotId::new("pa")]);
}

#[tokio::test]
async fn a_named_bot_wins_over_another_bots_history() {
    let harness = CronHarness::with_two_telegram_bots().await;
    harness.seed_conversation(&telegram(), "pb", TargetKind::Direct, "peer_1");
    let job = harness
        .create_channel_job(&telegram(), Some("pa"), "peer_1", "drink water")
        .await
        .expect("the channel job is created");

    fire(&harness, job.id).await;

    assert_eq!(harness.outbox_bot_ids(), vec![BotId::new("pa")]);
}

#[tokio::test]
async fn an_unknown_target_without_history_is_unknown_bot() {
    let harness = CronHarness::with_two_telegram_bots().await;
    let job = harness
        .create_channel_job(&telegram(), None, "peer_1", "drink water")
        .await
        .expect("the channel job is created");

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.delivery, Some(CronDeliveryState::Failed));
    assert_eq!(run.execution, Some(CronExecution::NotRequired));
    assert_eq!(run.error.as_deref(), Some("cron_channel_unknown_bot"));
    let stored = harness
        .index
        .cron_job(job.id)
        .expect("job reads")
        .expect("job");
    assert_eq!(stored.consecutive_failures, 1);
    assert_eq!(
        stored.last_error.as_deref(),
        Some("cron_channel_unknown_bot")
    );
    assert!(harness.outbox_bot_ids().is_empty());
}

#[tokio::test]
async fn an_unpublished_named_bot_is_unknown_bot() {
    let harness = CronHarness::with_channel().await;
    let job = harness
        .create_channel_job(&telegram(), Some("pb"), "peer_1", "drink water")
        .await
        .expect("the channel job is created");

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.delivery, Some(CronDeliveryState::Failed));
    assert_eq!(run.execution, Some(CronExecution::NotRequired));
    assert_eq!(run.error.as_deref(), Some("cron_channel_unknown_bot"));
    assert!(harness.outbox_bot_ids().is_empty());
}

#[tokio::test]
async fn two_configured_bots_for_one_target_are_ambiguous_and_count_as_a_failure() {
    let harness = CronHarness::with_two_telegram_bots().await;
    harness.seed_conversation(&telegram(), "pa", TargetKind::Direct, "peer_1");
    harness.seed_conversation(&telegram(), "pb", TargetKind::Direct, "peer_1");
    let job = harness
        .create_channel_job(&telegram(), None, "peer_1", "drink water")
        .await
        .expect("the channel job is created");

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.delivery, Some(CronDeliveryState::Failed));
    assert_eq!(run.execution, Some(CronExecution::NotRequired));
    assert_eq!(run.error.as_deref(), Some("cron_channel_ambiguous"));
    let stored = harness
        .index
        .cron_job(job.id)
        .expect("job reads")
        .expect("job");
    assert_eq!(stored.consecutive_failures, 1);
    assert_eq!(stored.last_error.as_deref(), Some("cron_channel_ambiguous"));
    assert!(harness.outbox_bot_ids().is_empty());
}

#[tokio::test]
async fn a_channel_success_clears_the_failure_streak() {
    let harness = CronHarness::with_two_telegram_bots().await;
    harness.seed_conversation(&telegram(), "pa", TargetKind::Direct, "peer_1");
    harness.seed_conversation(&telegram(), "pb", TargetKind::Direct, "peer_1");
    let job = harness
        .create_channel_job(&telegram(), None, "peer_1", "drink water")
        .await
        .expect("the channel job is created");

    harness.tick_until_run(job.id).await;

    let failed = harness
        .index
        .cron_job(job.id)
        .expect("job reads")
        .expect("job");
    assert_eq!(failed.consecutive_failures, 1);
    assert_eq!(failed.last_error.as_deref(), Some("cron_channel_ambiguous"));

    harness.remove_conversation(&telegram(), "pb", "peer_1");
    let next = failed.next_run_at.as_millis();
    harness.tick_at(next).await;
    harness.wait_for_turn(job.id).await;

    let recovered = harness
        .index
        .cron_job(job.id)
        .expect("job reads")
        .expect("job");
    assert_eq!(recovered.consecutive_failures, 0);
    assert_eq!(recovered.last_error, None);
    assert_eq!(harness.outbox_bot_ids(), vec![BotId::new("pa")]);
}

#[tokio::test]
async fn two_rows_for_one_bot_are_not_ambiguous() {
    let harness = CronHarness::with_channel().await;
    harness.seed_conversation(&telegram(), "pa", TargetKind::Direct, "peer_1");
    harness.seed_conversation(&telegram(), "pa", TargetKind::Group, "peer_1");
    let job = harness
        .create_channel_job(&telegram(), None, "peer_1", "drink water")
        .await
        .expect("the channel job is created");

    fire(&harness, job.id).await;

    assert_eq!(harness.outbox_bot_ids(), vec![BotId::new("pa")]);
}

#[tokio::test]
async fn a_missing_channel_service_is_unavailable_without_a_turn() {
    let harness = CronHarness::with_real_turns().await;
    let job = harness
        .create_channel_job(&telegram(), Some("pa"), "peer_1", "drink water")
        .await
        .expect("the channel job is created");
    let before = harness.messages(harness.session()).len();

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.delivery, Some(CronDeliveryState::Failed));
    assert_eq!(run.execution, Some(CronExecution::NotRequired));
    assert_eq!(run.error.as_deref(), Some("cron_channel_unavailable"));
    assert_eq!(harness.active_turn(), None, "no turn starts");
    assert_eq!(
        harness.messages(harness.session()).len(),
        before,
        "no session message"
    );
}

/// Sink-level because the service accepts an empty `chat_id` and the resolver
/// is the only layer that parses it; this pins `InvalidTarget` without a
/// second copy of the job accounting covered above.
#[tokio::test]
async fn an_empty_chat_id_is_an_invalid_target_at_the_resolver() {
    use rsia_protocol::{
        CronDelivery, CronJobStatus, CronPayload, CronPayloadKind, CronRule, CronShellOutputFormat,
    };
    use rsia_storage::cron::{CronJobRow, CronRunRow};
    use rsia_storage::registry::Registry;
    use support::channel_fixture::{ChannelFixture, telegram_bot};

    struct NoopObserver;
    impl CronRunObserver for NoopObserver {
        fn watch(&self, _: SessionId, _: TurnId, _: i64) {}
        fn unwatch(&self, _: SessionId, _: TurnId) {}
        fn wait_for_end(
            &self,
            _: SessionId,
            _: TurnId,
        ) -> tokio::sync::oneshot::Receiver<TurnEndNotice> {
            let (sender, receiver) = tokio::sync::oneshot::channel();
            drop(sender);
            receiver
        }
    }

    let fixture = ChannelFixture::new(vec![telegram_bot("pa")], Vec::new());
    let delivery = DaemonCronDelivery::new(
        Arc::clone(&fixture.base.runtime),
        Arc::new(fixture.base.handler()),
        Arc::clone(&fixture.base.runtime.clock),
        Arc::new(TokioSleeper),
    );
    delivery.attach_channels(&fixture.service);
    let stored = fixture
        .base
        .registry
        .get_session(fixture.base.session)
        .expect("the fixture session");
    let job = CronJobRow {
        id: CronJobId::new(),
        owner: "local".to_owned(),
        agent_id: stored.agent_id,
        workspace_id: Some(stored.workspace_id),
        title: "reminder".to_owned(),
        prompt: "drink water".to_owned(),
        payload_kind: Some(CronPayloadKind::Agent),
        payload: Some(CronPayload::Agent {
            prompt: "drink water".to_owned(),
        }),
        shell_command: None,
        shell_output_format: CronShellOutputFormat::Wrapped,
        shell_timeout_seconds: 300,
        rule_json: String::new(),
        rule: Some(CronRule::Every { every_seconds: 60 }),
        tz: None,
        next_run_at: Timestamp::from_millis(0),
        status: CronJobStatus::Active,
        delivery: CronDelivery::Channel {
            channel: telegram(),
            bot_id: Some(BotId::new("pa")),
            chat_id: String::new(),
        },
        session_id: fixture.base.session,
        created_at: Timestamp::from_millis(0),
        updated_at: Timestamp::from_millis(0),
        revision: 1,
        consecutive_failures: 0,
        run_count: 0,
        last_run_at: None,
        last_error: None,
        claimed_at: None,
    };
    let run = CronRunRow {
        id: 1,
        job_id: job.id,
        scheduled_at: Timestamp::from_millis(0),
        claimed_at: Timestamp::from_millis(0),
        finished_at: None,
        execution: None,
        delivery: None,
        turn_id: None,
        message_id: None,
        error: None,
        output_excerpt: None,
    };
    let outcome: DeliveryOutcome = delivery
        .deliver(DeliveryRequest {
            job: &job,
            run: &run,
            observer: &NoopObserver,
            cancel: CancelToken::new(),
        })
        .await;
    assert_eq!(outcome.delivery, CronDeliveryState::Failed);
    assert_eq!(outcome.execution, Some(CronExecution::NotRequired));
    assert_eq!(
        outcome.error.as_deref(),
        Some("cron_channel_invalid_target")
    );
}
