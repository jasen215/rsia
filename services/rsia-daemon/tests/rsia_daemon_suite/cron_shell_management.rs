//! `CronService` payload validation, defaults, and kind switching
//! (spec 130.1 §3.2, §4.2).

#![allow(dead_code)]

use crate::support;

use rsia_daemon::{CronCreate, CronPrincipal};
use rsia_protocol::{
    CronDelivery, CronPayload, CronPayloadKind, CronRule, CronShellOutputFormat, ErrorCode,
};

use support::cron::CronHarness;

#[tokio::test]
async fn a_shell_job_without_overrides_takes_the_config_defaults() {
    let h = CronHarness::new();
    h.apply_config(|c| c.shell.default_timeout_seconds = 600);
    let view = h.create_shell("echo ok", None).await.unwrap();
    assert_eq!(
        view.payload,
        CronPayload::Shell {
            command: "echo ok".into(),
            output_format: Some(CronShellOutputFormat::Wrapped),
            timeout_seconds: Some(600),
        }
    );
    assert_eq!(view.delivery, CronDelivery::None);
}

#[tokio::test]
async fn shell_rejects_agent_delivery_and_agent_rejects_none() {
    let h = CronHarness::new();
    for delivery in [
        CronDelivery::Session,
        CronDelivery::Isolated {
            parent_session_id: h.session(),
        },
    ] {
        let error = h.create_shell("echo ok", Some(delivery)).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidParams);
    }
    let error = h
        .cron
        .create(
            &CronPrincipal::Operator,
            CronCreate {
                title: "agent".into(),
                payload: CronPayload::Agent {
                    prompt: "ping".into(),
                },
                rule: CronRule::Every { every_seconds: 60 },
                delivery: Some(CronDelivery::None),
                session_id: Some(h.session()),
                paused: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidParams);
}

#[tokio::test]
async fn switching_payload_kind_clears_the_other_columns_and_defaults_delivery() {
    let h = CronHarness::new();
    let agent = h
        .create(CronRule::Every { every_seconds: 60 })
        .await
        .unwrap();
    let shell = h
        .update_payload(
            agent.id,
            agent.revision,
            CronPayload::Shell {
                command: "echo ok".into(),
                output_format: None,
                timeout_seconds: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(shell.cron.payload.shell().unwrap().0, "echo ok");
    assert_eq!(shell.cron.delivery, CronDelivery::None);
    let stored = h.index.cron_job(agent.id).unwrap().unwrap();
    assert_eq!(stored.prompt, "");
    assert_eq!(stored.shell_command.as_deref(), Some("echo ok"));
    let back = h
        .update_payload(
            agent.id,
            shell.cron.revision,
            CronPayload::Agent {
                prompt: "ping".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(back.cron.delivery, CronDelivery::Session);
    assert!(matches!(back.cron.payload, CronPayload::Agent { .. }));
    let stored = h.index.cron_job(agent.id).unwrap().unwrap();
    assert_eq!(stored.prompt, "ping");
    assert_eq!(stored.shell_command, None);
}

#[tokio::test]
async fn editing_a_shell_command_without_flags_keeps_the_existing_timeout_and_format() {
    let h = CronHarness::new();
    let view = h
        .create_shell_with("echo a", CronShellOutputFormat::Raw, 120)
        .await
        .unwrap();
    let edited = h
        .update_payload(
            view.id,
            view.revision,
            CronPayload::Shell {
                command: "echo b".into(),
                output_format: None,
                timeout_seconds: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        edited.cron.payload,
        CronPayload::Shell {
            command: "echo b".into(),
            output_format: Some(CronShellOutputFormat::Raw),
            timeout_seconds: Some(120),
        }
    );
}

#[tokio::test]
async fn the_list_filter_selects_shell_jobs() {
    let h = CronHarness::new();
    h.create(CronRule::Every { every_seconds: 60 })
        .await
        .unwrap();
    h.create_shell("echo ok", None).await.unwrap();
    let page = h.list_by_kind(CronPayloadKind::Shell).await.unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].payload_kind, CronPayloadKind::Shell);
}

#[tokio::test]
async fn an_invalid_command_is_cron_invalid_rule() {
    let h = CronHarness::new();
    let error = h.create_shell("   ", None).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::CronInvalidRule);
    assert_eq!(error.details.as_ref().unwrap()["field"], "shell_command");
}
