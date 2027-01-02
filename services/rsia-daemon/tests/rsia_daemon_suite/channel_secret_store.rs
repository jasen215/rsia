#![allow(dead_code, unused_imports)]
//! Channel adapters resolve their credentials from the managed store (spec 33.4
//! AC-1/3/4).

#![cfg(unix)]

use std::path::Path;

use rsia_core::config::load_deployment;
use rsia_daemon::channel::factory::{AdapterFactory, ChannelAdapterFactory};
use rsia_daemon::channel::settings::BotSettings;
use rsia_extension::SecretValue;
use rsia_protocol::ChannelId;
use rsia_provider::secret::{InMemorySecretStore, SecretSource, SecretStore, SystemSecretStore};

const DOCUMENT: &str = r#"
[channels.feishu]
enabled = true

[channels.feishu.pa]
agent_id = "agent-a"
workspace_id = "workspace-a"
app_id = "cli_a1b2c3"
app_secret_ref = "store:channels/feishu/pa"

[channels.telegram]
enabled = true

[channels.telegram.work]
agent_id = "agent-a"
workspace_id = "workspace-a"
bot_token_ref = "store:channels/telegram/work"
"#;

fn root_with_document() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a data root");
    std::fs::write(dir.path().join("config.toml"), DOCUMENT).expect("config.toml");
    dir
}

fn bots(root: &Path) -> Vec<BotSettings> {
    let deployment = load_deployment(root).expect("the document loads");
    deployment
        .channels
        .expect("channels")
        .resolve()
        .expect("the bots resolve")
        .iter()
        .map(BotSettings::from_resolved)
        .collect()
}

fn entry(platform: &str, bot: &str) -> SecretSource {
    SecretSource::Store {
        entry_id: format!("channels/{platform}/{bot}"),
    }
}

fn put(root: &Path, source: &SecretSource, value: &str) {
    SystemSecretStore::new(root)
        .put(source, SecretValue::new(value))
        .expect("the value is stored");
}

/// `ChannelAdapter` is not `Debug`, so `Result::expect_err` cannot be used.
fn create_error(
    factory: &ChannelAdapterFactory,
    settings: &BotSettings,
) -> rsia_channel::ChannelError {
    match factory.create(settings) {
        Ok(_) => panic!("the adapter must not build"),
        Err(error) => error,
    }
}

fn fleet(root: &Path) -> ChannelAdapterFactory {
    ChannelAdapterFactory::new(std::sync::Arc::new(SystemSecretStore::new(root)))
}

#[tokio::test]
async fn store_channel_references_resolve_through_the_managed_store() {
    let dir = root_with_document();
    put(dir.path(), &entry("feishu", "pa"), "feishu-app-secret");
    put(dir.path(), &entry("telegram", "work"), "123:telegram-token");
    let factory = fleet(dir.path());
    for bot in bots(dir.path()) {
        let adapter = factory.create(&bot).expect("the adapter builds");
        assert_eq!(adapter.id(), bot.key.channel_id);
    }
}

#[tokio::test]
async fn a_missing_store_entry_is_reported_as_missing() {
    let dir = root_with_document();
    put(dir.path(), &entry("telegram", "work"), "123:telegram-token");
    let factory = fleet(dir.path());
    let feishu = bots(dir.path())
        .into_iter()
        .find(|bot| bot.key.channel_id == ChannelId::new("feishu"))
        .expect("the feishu bot");
    let error = create_error(&factory, &feishu);
    assert_eq!(error.label(), "missing");
}

#[tokio::test]
async fn a_lost_master_key_is_reported_as_corrupt() {
    let dir = root_with_document();
    put(dir.path(), &entry("feishu", "pa"), "feishu-app-secret");
    std::fs::remove_file(dir.path().join("secrets/master_key")).expect("remove the key");
    let factory = fleet(dir.path());
    let feishu = bots(dir.path())
        .into_iter()
        .find(|bot| bot.key.channel_id == ChannelId::new("feishu"))
        .expect("the feishu bot");
    let error = create_error(&factory, &feishu);
    assert_eq!(error.label(), "corrupt");
}

#[tokio::test]
async fn a_store_reference_never_falls_back_to_the_keychain() {
    // The store holds only the keychain accounts the `keychain:` references
    // would have used. The factory must ask for the `store:` entries and
    // report them missing, never read a keychain value. An in-memory store
    // keeps the test off the real OS keychain, which would block without a
    // login session.
    let store = std::sync::Arc::new(InMemorySecretStore::new());
    for (channel, bot, value) in [
        ("feishu", "pa", "feishu-app-secret"),
        ("telegram", "work", "123:keychain-token"),
    ] {
        store.insert(
            SecretSource::Keychain {
                provider_id: rsia_core::config::channel_account(channel, bot),
            },
            value,
        );
    }
    let factory = ChannelAdapterFactory::new(store);
    let dir = root_with_document();
    for bot in bots(dir.path()) {
        let error = create_error(&factory, &bot);
        assert_eq!(error.label(), "missing", "{}", bot.key.bot_id);
    }
}
