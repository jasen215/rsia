#![allow(dead_code, unused_imports)]
use rsia_core::config::{
    SecretSource, channel_account, channel_entry_id, is_valid_env_name, is_valid_provider_id,
};

#[test]
fn parses_the_two_accepted_schemes() {
    assert_eq!(
        SecretSource::parse("keychain:main", "main"),
        Ok(SecretSource::Keychain {
            provider_id: "main".into()
        })
    );
    assert_eq!(
        SecretSource::parse("store:providers/main", "main"),
        Ok(SecretSource::Store {
            entry_id: "providers/main".into()
        })
    );
}

#[test]
fn rejects_unknown_and_removed_schemes() {
    for raw in ["vault:x", "sk-live", "", "env:X", "file:/tmp/key"] {
        let error = SecretSource::parse(raw, "main").unwrap_err();
        assert_eq!(error.field(), Some("secret_ref"), "{raw:?}");
    }
}

#[test]
fn keychain_id_must_equal_its_own_provider() {
    assert!(SecretSource::parse("keychain:other", "main").is_err());
    assert!(SecretSource::parse("keychain:", "main").is_err());
}

#[test]
fn capture_names_must_be_posix_identifiers() {
    for name in ["", "1X", "A-B", "A B", "A.B"] {
        assert!(!is_valid_env_name(name), "{name:?}");
    }
    for name in ["_A", "a1", "A_B9"] {
        assert!(is_valid_env_name(name), "{name:?}");
    }
}

#[test]
fn provider_ids_stay_within_the_existing_shape() {
    assert!(is_valid_provider_id("a"));
    assert!(is_valid_provider_id("main-1_x"));
    assert!(!is_valid_provider_id("Main"));
    assert!(!is_valid_provider_id("-a"));
    assert!(!is_valid_provider_id(""));
}

#[test]
fn channel_derivations_are_pinned_together() {
    assert_eq!(channel_account("feishu", "pa"), "channel-feishu-pa");
    assert_eq!(
        channel_account("telegram", "work-bot"),
        "channel-telegram-work-bot"
    );
    assert_eq!(channel_entry_id("feishu", "pa"), "channels/feishu/pa");
}

#[test]
fn store_entries_must_name_the_owning_provider() {
    let error = SecretSource::parse("store:providers/other", "main").unwrap_err();
    assert_eq!(error.field(), Some("secret_ref"));
    assert!(
        error.message.contains("providers/main"),
        "{}",
        error.message
    );
}

#[test]
fn a_bare_api_key_names_the_capture_path() {
    let error = SecretSource::parse("sk-live-abc", "main").unwrap_err();
    assert!(
        error.message.contains("provider add main --from-env"),
        "{}",
        error.message
    );
}

#[test]
fn channel_references_use_the_derived_keychain_account() {
    assert_eq!(
        SecretSource::parse_channel("keychain:channel-feishu-pa", "feishu", "pa"),
        Ok(SecretSource::Keychain {
            provider_id: "channel-feishu-pa".into()
        })
    );
    assert!(SecretSource::parse_channel("keychain:other", "feishu", "pa").is_err());
    let legacy = SecretSource::parse_channel("env:FEISHU_SECRET", "feishu", "pa").unwrap_err();
    assert!(
        legacy.message.contains("store:channels/<channel>/<bot_id>"),
        "{}",
        legacy.message
    );
    assert!(
        legacy
            .message
            .contains("rsia channel set-key <channel> <bot_id>"),
        "{}",
        legacy.message
    );
}

#[test]
fn channel_references_accept_the_derived_store_entry() {
    assert_eq!(
        SecretSource::parse_channel("store:channels/feishu/pa", "feishu", "pa"),
        Ok(SecretSource::Store {
            entry_id: "channels/feishu/pa".into()
        })
    );
    for raw in [
        "store:channels/feishu/work",
        "store:channels/telegram/pa",
        "store:providers/pa",
        "store:channels/feishu",
        "store:",
    ] {
        let error = SecretSource::parse_channel(raw, "feishu", "pa").unwrap_err();
        assert_eq!(error.field(), Some("secret_ref"));
        assert!(
            error.message.contains("channels/feishu/pa"),
            "{raw}: {}",
            error.message
        );
        assert!(
            error.message.contains("rsia channel set-key feishu pa"),
            "{raw}: {}",
            error.message
        );
    }
}

#[test]
fn a_legacy_env_reference_names_the_capture_path() {
    for raw in ["env:OPENAI_API_KEY", "file:/run/credentials/rsia.env"] {
        let error = SecretSource::parse(raw, "main").unwrap_err();
        assert_eq!(error.field(), Some("secret_ref"));
        assert!(error.message.contains("provider add"), "{}", error.message);
        assert!(error.message.contains("--from-env"), "{}", error.message);
    }
}

#[test]
fn managed_references_accept_every_writable_shape() {
    for raw in [
        "keychain:main",
        "keychain:channel-feishu-work",
        "store:providers/main",
        "store:channels/feishu/work",
        "store:mcp/github",
    ] {
        assert!(SecretSource::parse_managed(raw).is_ok(), "{raw}");
    }
}

#[test]
fn managed_references_reject_removed_and_unsafe_forms() {
    for raw in [
        "env:OPENAI_API_KEY",
        "file:/tmp/key",
        "vault:main",
        "sk-live-abc",
        "keychain:",
        "store:",
        "store:../escape",
        "store:a//b",
        "store:a/../b",
        "store:a\\b",
        "store:a\"b",
    ] {
        assert!(SecretSource::parse_managed(raw).is_err(), "{raw}");
    }
}

#[test]
fn only_keychain_and_store_remain() {
    assert!(SecretSource::parse("keychain:main", "main").is_ok());
    assert!(SecretSource::parse("store:providers/main", "main").is_ok());
    assert!(SecretSource::parse("vault:main", "main").is_err());
}
