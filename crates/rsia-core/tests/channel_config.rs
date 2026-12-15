#![allow(dead_code, unused_imports)]
//! The `[channels]` table: parsing, syntax, and pure validation
//! (spec 110 §3.5, §3.6 rules 1, 2, 13, 16).

use rsia_core::config::*;
use rsia_protocol::{BotId, ChannelDomain, ChannelId, ErrorCode};

const AGENT: &str = "agent-a";
const WORKSPACE: &str = "workspace-a";
const OTHER_WORKSPACE: &str = "workspace-b";

/// Load one `config.toml` document from a temporary root.
fn load(text: &str) -> Result<DeploymentConfig, ConfigError> {
    let root = tempfile::tempdir().expect("temporary root");
    std::fs::write(root.path().join("config.toml"), text).expect("config.toml");
    load_deployment(root.path())
}

/// One bot table with the mandatory fields and an optional trailing block.
fn bot(name: &str, app_id: &str, secret_ref: &str, extra: &str) -> String {
    format!(
        "[channels.feishu.{name}]\n\
         agent_id = \"{AGENT}\"\n\
         workspace_id = \"{WORKSPACE}\"\n\
         app_id = \"{app_id}\"\n\
         app_secret_ref = \"{secret_ref}\"\n\
         {extra}"
    )
}

/// A document with the master switch and the given bot tables.
fn document(bots: &[String]) -> String {
    format!("[channels.feishu]\nenabled = true\n\n{}", bots.join("\n"))
}

/// Resolve the bots of one document.
fn resolved(text: &str) -> Vec<ResolvedBot> {
    let deployment = load(text).expect("the document loads");
    deployment
        .channels
        .expect("the channels table exists")
        .resolve()
        .expect("the document resolves")
}

#[test]
fn channels_table_is_optional_and_absent_means_no_bots() {
    let root = tempfile::tempdir().expect("temporary root");
    assert!(
        load_deployment(root.path())
            .expect("builtin")
            .channels
            .is_none()
    );
    assert!(load("").expect("empty document").channels.is_none());
}

#[test]
fn bot_id_syntax_is_config_invalid() {
    let text = format!(
        "[channels.feishu]\nenabled = true\n\n[channels.feishu.\"Work Bot\"]\n\
         agent_id = \"{AGENT}\"\nworkspace_id = \"{WORKSPACE}\"\n\
         app_id = \"cli_x\"\napp_secret_ref = \"keychain:channel-feishu-work\"\n"
    );
    let error = load(&text).expect_err("the bot id is invalid");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(error.field.as_deref(), Some("channels.feishu.Work Bot"));
}

#[test]
fn duplicate_app_id_within_a_channel_is_config_invalid_for_the_second_bot() {
    let text = document(&[
        bot("pa", "cli_shared", "keychain:channel-feishu-pa", ""),
        bot("work", "cli_shared", "keychain:channel-feishu-work", ""),
    ]);
    let error = load(&text).expect_err("the app id is not unique");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(error.field.as_deref(), Some("channels.feishu.work.app_id"));
}

#[test]
fn part_interval_ms_defaults_to_500_and_rejects_out_of_range() {
    let default = document(&[bot("pa", "cli_x", "keychain:channel-feishu-pa", "")]);
    assert_eq!(resolved(&default)[0].part_interval_ms, 500);

    for value in [0, 5_001] {
        let text = document(&[bot(
            "pa",
            "cli_x",
            "keychain:channel-feishu-pa",
            &format!("part_interval_ms = {value}\n"),
        )]);
        let error = load(&text).expect_err("part_interval_ms is out of range");
        assert_eq!(error.code, ErrorCode::ConfigInvalid);
        assert_eq!(
            error.field.as_deref(),
            Some("channels.feishu.pa.part_interval_ms")
        );
    }
    for value in [1, 5_000] {
        let text = document(&[bot(
            "pa",
            "cli_x",
            "keychain:channel-feishu-pa",
            &format!("part_interval_ms = {value}\n"),
        )]);
        let bot = &resolved(&text)[0];
        assert_eq!(bot.part_interval_ms, value);
    }
}

#[test]
fn the_removed_max_parts_key_is_a_config_error() {
    let text = document(&[bot(
        "pa",
        "cli_x",
        "keychain:channel-feishu-pa",
        "max_parts = 8\n",
    )]);
    let error = load(&text).expect_err("max_parts no longer exists");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert!(
        error.message.contains("max_parts"),
        "the rejected key is named: {}",
        error.message
    );
}

#[test]
fn keychain_secret_ref_must_equal_channel_feishu_bot() {
    let accepted = document(&[bot("pa", "cli_x", "keychain:channel-feishu-pa", "")]);
    let BotCredential::Feishu { app_secret_ref, .. } = &resolved(&accepted)[0].credential else {
        panic!("a Feishu bot carries a Feishu credential");
    };
    assert_eq!(app_secret_ref, "keychain:channel-feishu-pa");

    let rejected = document(&[bot("work", "cli_x", "keychain:channel-feishu-pa", "")]);
    let error = load(&rejected).expect_err("the keychain account names another bot");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(
        error.field.as_deref(),
        Some("channels.feishu.work.app_secret_ref")
    );
}

#[test]
fn approval_timeout_defaults_to_300_and_accepts_1_through_3600() {
    let default = document(&[bot("pa", "cli_x", "keychain:channel-feishu-pa", "")]);
    assert_eq!(resolved(&default)[0].approval_timeout_secs, 300);

    for timeout in [1, 300, 3600] {
        let text = document(&[bot(
            "pa",
            "cli_x",
            "keychain:channel-feishu-pa",
            &format!("approval_timeout_secs = {timeout}\n"),
        )]);
        assert_eq!(resolved(&text)[0].approval_timeout_secs, timeout);
    }

    for timeout in [0, 3601] {
        let text = document(&[bot(
            "pa",
            "cli_x",
            "keychain:channel-feishu-pa",
            &format!("approval_timeout_secs = {timeout}\n"),
        )]);
        let error = load(&text).expect_err("approval_timeout_secs is out of range");
        assert_eq!(error.code, ErrorCode::ConfigInvalid);
        assert_eq!(
            error.field.as_deref(),
            Some("channels.feishu.pa.approval_timeout_secs")
        );
    }
}

#[test]
fn channel_secret_refs_accept_the_derived_keychain_and_store_entries() {
    for accepted in ["keychain:channel-feishu-pa", "store:channels/feishu/pa"] {
        let text = document(&[bot("pa", "cli_x", accepted, "")]);
        assert_eq!(resolved(&text)[0].bot_id, BotId::new("pa"), "{accepted}");
    }
    for rejected in [
        "keychain:other-account",
        "store:channels/feishu/work",
        "store:channels/telegram/pa",
    ] {
        let text = document(&[bot("pa", "cli_x", rejected, "")]);
        let error = load(&text).expect_err("the secret reference is invalid");
        assert_eq!(error.code, ErrorCode::ConfigInvalid);
        assert_eq!(
            error.field.as_deref(),
            Some("channels.feishu.pa.app_secret_ref")
        );
    }
}

#[test]
fn a_telegram_bot_accepts_its_derived_store_entry() {
    let text = telegram_document(&[telegram_bot("work", "store:channels/telegram/work", "")]);
    let bot = &resolved(&text)[0];
    assert_eq!(
        bot.credential,
        BotCredential::Telegram {
            bot_token_ref: "store:channels/telegram/work".into(),
            api_base: DEFAULT_TELEGRAM_API_BASE.into(),
            proxy: None,
        }
    );
}

#[test]
fn ack_emoji_defaults_and_is_capped_at_64_characters() {
    let default = document(&[bot("pa", "cli_x", "keychain:channel-feishu-pa", "")]);
    assert_eq!(
        resolved(&default)[0].credential.ack_emoji(),
        Some("OneSecond")
    );

    let capped = "x".repeat(64);
    let accepted = document(&[bot(
        "pa",
        "cli_x",
        "keychain:channel-feishu-pa",
        &format!("ack_emoji = \"{capped}\"\n"),
    )]);
    assert_eq!(
        resolved(&accepted)[0].credential.ack_emoji(),
        Some(capped.as_str())
    );

    let too_long = "x".repeat(65);
    let rejected = document(&[bot(
        "pa",
        "cli_x",
        "keychain:channel-feishu-pa",
        &format!("ack_emoji = \"{too_long}\"\n"),
    )]);
    let error = load(&rejected).expect_err("ack_emoji is too long");
    assert_eq!(error.field.as_deref(), Some("channels.feishu.pa.ack_emoji"));
}

#[test]
fn domain_defaults_to_feishu_and_accepts_lark() {
    let absent = document(&[bot("pa", "cli_x", "keychain:channel-feishu-pa", "")]);
    let BotCredential::Feishu { domain, .. } = &resolved(&absent)[0].credential else {
        panic!("a Feishu bot carries a Feishu credential");
    };
    assert_eq!(*domain, ChannelDomain::Feishu);

    let lark = document(&[bot(
        "pa",
        "cli_x",
        "keychain:channel-feishu-pa",
        "domain = \"lark\"\n",
    )]);
    let BotCredential::Feishu { domain, .. } = &resolved(&lark)[0].credential else {
        panic!("a Feishu bot carries a Feishu credential");
    };
    assert_eq!(*domain, ChannelDomain::Lark);

    let unknown = document(&[bot(
        "pa",
        "cli_x",
        "keychain:channel-feishu-pa",
        "domain = \"telegram\"\n",
    )]);
    let error = load(&unknown).expect_err("telegram is not a domain");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(error.field.as_deref(), Some("channels.feishu.pa.domain"));
}

#[test]
fn master_and_bot_switches_are_and() {
    let master_off = format!(
        "[channels.feishu]\nenabled = false\n\n{}",
        bot(
            "pa",
            "cli_x",
            "keychain:channel-feishu-pa",
            "enabled = true\n"
        )
    );
    assert!(!resolved(&master_off)[0].enabled);

    let bot_off = format!(
        "[channels.feishu]\nenabled = true\n\n{}",
        bot(
            "pa",
            "cli_x",
            "keychain:channel-feishu-pa",
            "enabled = false\n"
        )
    );
    assert!(!resolved(&bot_off)[0].enabled);

    let both_on = format!(
        "[channels.feishu]\nenabled = true\n\n{}",
        bot(
            "pa",
            "cli_x",
            "keychain:channel-feishu-pa",
            "enabled = true\n"
        )
    );
    assert!(resolved(&both_on)[0].enabled);
}

#[test]
fn streaming_defaults_to_false_and_is_parsed_per_bot() {
    let default = document(&[bot("pa", "cli_x", "keychain:channel-feishu-pa", "")]);
    assert!(!resolved(&default)[0].streaming);

    let text = document(&[
        bot(
            "work",
            "cli_w",
            "keychain:channel-feishu-work",
            "streaming = true\n",
        ),
        bot("pa", "cli_p", "keychain:channel-feishu-pa", ""),
    ]);
    let bots = resolved(&text);
    assert!(
        bots.iter()
            .find(|b| b.bot_id.as_str() == "work")
            .unwrap()
            .streaming
    );
    assert!(
        !bots
            .iter()
            .find(|b| b.bot_id.as_str() == "pa")
            .unwrap()
            .streaming
    );
}

#[test]
fn heartbeat_defaults_true_and_rejects_a_non_boolean() {
    let default = document(&[bot("pa", "cli_x", "keychain:channel-feishu-pa", "")]);
    assert!(resolved(&default)[0].heartbeat);

    let off = document(&[bot(
        "pa",
        "cli_x",
        "keychain:channel-feishu-pa",
        "heartbeat = false\n",
    )]);
    assert!(!resolved(&off)[0].heartbeat);

    let non_bool = document(&[bot(
        "pa",
        "cli_x",
        "keychain:channel-feishu-pa",
        "heartbeat = \"yes\"\n",
    )]);
    let error = load(&non_bool).expect_err("heartbeat must be a bool");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);

    let unknown = document(&[bot(
        "pa",
        "cli_x",
        "keychain:channel-feishu-pa",
        "heartbeat_interval = 30\n",
    )]);
    let error = load(&unknown).expect_err("unknown keys are still rejected");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
}

#[test]
fn app_identity_is_derived_and_target_change_keeps_it() {
    let first = document(&[bot("pa", "cli_x", "keychain:channel-feishu-pa", "")]);
    assert_eq!(resolved(&first)[0].app_identity, "feishu:cli_x");

    let moved = format!(
        "[channels.feishu]\nenabled = true\n\n[channels.feishu.pa]\n\
         agent_id = \"{AGENT}\"\nworkspace_id = \"{OTHER_WORKSPACE}\"\n\
         app_id = \"cli_x\"\napp_secret_ref = \"keychain:channel-feishu-pa\"\n"
    );
    assert_eq!(resolved(&moved)[0].app_identity, "feishu:cli_x");
}

#[test]
fn approval_buttons_defaults_to_true_and_is_parsed_per_bot() {
    let default = document(&[bot("pa", "cli_x", "keychain:channel-feishu-pa", "")]);
    assert!(resolved(&default)[0].approval_buttons);

    let text = document(&[bot(
        "work",
        "cli_w",
        "keychain:channel-feishu-work",
        "approval_buttons = false\n",
    )]);
    assert!(!resolved(&text)[0].approval_buttons);

    let bad = document(&[bot(
        "pa",
        "cli_x",
        "keychain:channel-feishu-pa",
        "approval_buttons = \"yes\"\n",
    )]);
    assert!(load(&bad).is_err(), "the value must be a boolean");
}

/// One Telegram bot table with the mandatory fields and an optional block.
fn telegram_bot(name: &str, token_ref: &str, extra: &str) -> String {
    format!(
        "[channels.telegram.{name}]\n\
         agent_id = \"{AGENT}\"\nworkspace_id = \"{WORKSPACE}\"\n\
         bot_token_ref = \"{token_ref}\"\n{extra}"
    )
}

/// A document with the Telegram master switch and the given bot tables.
fn telegram_document(bots: &[String]) -> String {
    format!("[channels.telegram]\nenabled = true\n\n{}", bots.join("\n"))
}

#[test]
fn telegram_table_parses_a_bot_with_defaults() {
    let text = telegram_document(&[telegram_bot("pa", "keychain:channel-telegram-pa", "")]);
    let bots = resolved(&text);
    let bot = bots.last().unwrap();
    assert_eq!(bot.channel_id, ChannelId::new("telegram"));
    assert_eq!(
        bot.credential,
        BotCredential::Telegram {
            bot_token_ref: "keychain:channel-telegram-pa".into(),
            api_base: DEFAULT_TELEGRAM_API_BASE.into(),
            proxy: None,
        }
    );
    assert_eq!(bot.part_interval_ms, 500);
    assert!(bot.approval_buttons);
    assert!(!bot.streaming);
    assert_eq!(bot.approval_timeout_secs, 300);
    assert_eq!(bot.app_identity, "telegram:keychain:channel-telegram-pa");
}

#[test]
fn telegram_api_base_must_be_absolute_and_must_not_contain_a_bot_segment() {
    for bad in [
        "api.telegram.org",
        "https://api.telegram.org/bot123:abc",
        "ftp://example.test",
    ] {
        let text = telegram_document(&[telegram_bot(
            "pa",
            "keychain:channel-telegram-pa",
            &format!("api_base = \"{bad}\"\n"),
        )]);
        let error = load(&text).expect_err("the api base is invalid");
        assert_eq!(error.code, ErrorCode::ConfigInvalid);
        assert_eq!(
            error.field.as_deref(),
            Some("channels.telegram.pa.api_base")
        );
    }

    let trailing = telegram_document(&[telegram_bot(
        "pa",
        "keychain:channel-telegram-pa",
        "api_base = \"https://api.telegram.org/\"\n",
    )]);
    let BotCredential::Telegram { api_base, .. } = &resolved(&trailing)[0].credential else {
        panic!("a Telegram bot carries a Telegram credential");
    };
    assert_eq!(api_base, "https://api.telegram.org");
}

#[test]
fn telegram_proxy_must_be_a_url() {
    let bad = telegram_document(&[telegram_bot(
        "pa",
        "keychain:channel-telegram-pa",
        "proxy = \"127.0.0.1:1080\"\n",
    )]);
    let error = load(&bad).expect_err("the proxy has no scheme");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(error.field.as_deref(), Some("channels.telegram.pa.proxy"));

    let good = telegram_document(&[telegram_bot(
        "pa",
        "keychain:channel-telegram-pa",
        "proxy = \"socks5h://127.0.0.1:1080\"\n",
    )]);
    let BotCredential::Telegram { proxy, .. } = &resolved(&good)[0].credential else {
        panic!("a Telegram bot carries a Telegram credential");
    };
    assert_eq!(proxy.as_deref(), Some("socks5h://127.0.0.1:1080"));
}

#[test]
fn telegram_keychain_ref_names_its_bot() {
    let accepted = telegram_document(&[telegram_bot("pa", "keychain:channel-telegram-pa", "")]);
    let BotCredential::Telegram { bot_token_ref, .. } = &resolved(&accepted)[0].credential else {
        panic!("a Telegram bot carries a Telegram credential");
    };
    assert_eq!(bot_token_ref, "keychain:channel-telegram-pa");

    let rejected = telegram_document(&[telegram_bot("work", "keychain:channel-feishu-pa", "")]);
    let error = load(&rejected).expect_err("the keychain account names another bot");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(
        error.field.as_deref(),
        Some("channels.telegram.work.bot_token_ref")
    );
}

#[test]
fn telegram_keychain_refs_are_unique_per_bot() {
    let text = telegram_document(&[
        telegram_bot("pa", "keychain:channel-telegram-pa", ""),
        telegram_bot("work", "keychain:channel-telegram-work", ""),
    ]);
    let bots = resolved(&text);
    assert_eq!(bots.len(), 2);
    assert_ne!(bots[0].app_identity, bots[1].app_identity);
}

#[test]
fn a_bot_id_is_unique_across_platforms() {
    let text = format!(
        "[channels.feishu]\nenabled = true\n\n{}\n[channels.telegram]\nenabled = true\n\n{}",
        bot("pa", "cli_x", "keychain:channel-feishu-pa", ""),
        telegram_bot("pa", "keychain:channel-telegram-pa", "")
    );
    let error = load(&text).expect_err("the bot id repeats");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(error.field.as_deref(), Some("channels.telegram.pa"));
}

#[test]
fn an_unknown_telegram_key_is_rejected() {
    let text = telegram_document(&[telegram_bot(
        "pa",
        "keychain:channel-telegram-pa",
        "ack_emoji = \"OneSecond\"\n",
    )]);
    let error = load(&text).expect_err("ack_emoji is not a Telegram key");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert!(
        error.message.contains("ack_emoji"),
        "the rejected key is named: {}",
        error.message
    );
}

#[test]
fn has_bots_sees_either_platform() {
    let feishu_only = ChannelsConfig::default();
    assert!(!feishu_only.has_bots());

    let feishu: ChannelsConfig = toml::from_str(&format!(
        "[feishu]\nenabled = true\n\n\
         [feishu.pa]\nagent_id = \"{AGENT}\"\nworkspace_id = \"{WORKSPACE}\"\n\
         app_id = \"cli_x\"\napp_secret_ref = \"keychain:channel-feishu-pa\"\n"
    ))
    .expect("a Feishu-only table");
    assert!(feishu.has_bots());

    let telegram: ChannelsConfig = toml::from_str(&format!(
        "[telegram]\nenabled = true\n\n\
         [telegram.pa]\nagent_id = \"{AGENT}\"\nworkspace_id = \"{WORKSPACE}\"\n\
         bot_token_ref = \"keychain:channel-telegram-pa\"\n"
    ))
    .expect("a Telegram-only table");
    assert!(telegram.has_bots());

    let empty: ChannelsConfig =
        toml::from_str("[feishu]\n[telegram]\n").expect("two empty platform tables");
    assert!(!empty.has_bots());
}

#[test]
fn an_empty_feishu_table_is_absent_from_the_serialized_document() {
    let config: ChannelsConfig = toml::from_str(&format!(
        "[feishu]\n[telegram]\nenabled = true\n\n\
         [telegram.pa]\nagent_id = \"{AGENT}\"\nworkspace_id = \"{WORKSPACE}\"\n\
         bot_token_ref = \"keychain:channel-telegram-pa\"\n"
    ))
    .expect("an empty Feishu table and one Telegram bot");
    let value = serde_json::to_value(&config).expect("the table serializes");
    assert!(
        value.get("feishu").is_none(),
        "an empty Feishu table never serializes: {value}"
    );
    assert!(value.get("telegram").is_some());
}

#[test]
fn keychain_account_names_the_platform_and_bot() {
    assert_eq!(
        keychain_account("telegram", &BotId::new("pa")),
        "channel-telegram-pa"
    );
}

#[test]
fn a_channel_keychain_reference_uses_the_derived_account() {
    let accepted = load(&document(&[bot(
        "pa",
        "cli_x",
        "keychain:channel-feishu-pa",
        "",
    )]));
    assert!(accepted.is_ok(), "{:?}", accepted.err());
    let error = load(&document(&[bot(
        "pa",
        "cli_x",
        "keychain:channel-feishu-work",
        "",
    )]))
    .expect_err("the keychain account names another bot");
    assert!(
        error.message.contains("channel-feishu-pa"),
        "{}",
        error.message
    );
}

#[test]
fn feishu_reports_app_id_before_a_bad_part_interval() {
    let text = document(&[bot(
        "pa",
        "",
        "keychain:channel-feishu-pa",
        "part_interval_ms = 0\n",
    )]);
    let error = load(&text).expect_err("app_id is empty");
    assert_eq!(
        error.field.as_deref(),
        Some("channels.feishu.pa.app_id"),
        "the Feishu validation order is unchanged"
    );
}
