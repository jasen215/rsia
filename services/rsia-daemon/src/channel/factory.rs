//! The adapter factory (spec 110 §3.4).
//!
//! The lifecycle service never reads a secret reference: it asks the factory
//! for one adapter, and the factory resolves the reference through the injected
//! secret store and builds the platform client. Tests install a fake factory,
//! so the lifecycle is observable without a network.

use std::sync::Arc;

use rsia_channel::feishu::{
    FeishuAdapter, FeishuAdapterConfig, FeishuApi, FeishuApiConfig, ReqwestHttp, TungsteniteSocket,
};
use rsia_channel::telegram::{
    ReqwestTelegramHttp, TelegramAdapter, TelegramAdapterConfig, TelegramApi, TelegramApiConfig,
};
use rsia_channel::{ChannelAdapter, ChannelError, SecretFailure};
use rsia_core::config::BotCredential;
use rsia_extension::SecretValue;
use rsia_provider::secret::{SecretError, SecretSource, SecretStore};

use crate::channel::settings::BotSettings;

/// Builds one running adapter for one configured bot.
pub trait AdapterFactory: Send + Sync {
    /// Build the adapter for `settings`.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::Config`] when the secret reference cannot be
    /// resolved, [`ChannelError::Secret`] carrying the stable class when the
    /// store cannot serve it, and [`ChannelError::Transport`] when the HTTP
    /// client cannot be built.
    fn create(&self, settings: &BotSettings) -> Result<Arc<dyn ChannelAdapter>, ChannelError>;
}

/// The production factory: resolves the credential and builds a platform
/// adapter over the real transport.
pub struct ChannelAdapterFactory {
    secrets: Arc<dyn SecretStore>,
}

impl ChannelAdapterFactory {
    /// Build the factory over the process secret store.
    #[must_use]
    pub fn new(secrets: Arc<dyn SecretStore>) -> Self {
        Self { secrets }
    }

    /// Resolve one bot's credential from its reference.
    ///
    /// The reference must name this bot's own entry: the channel comes from the
    /// settings rather than a per-arm literal, so a future channel cannot
    /// validate against the wrong namespace. `field` names the authored field
    /// in a rejection.
    fn resolve_secret(
        &self,
        reference: &str,
        settings: &BotSettings,
        field: &str,
    ) -> Result<SecretValue, ChannelError> {
        let source = SecretSource::parse_channel(
            reference,
            settings.key.channel_id.as_str(),
            settings.key.bot_id.as_str(),
        )
        .map_err(|_| ChannelError::Config(format!("{field} is not resolvable")))?;
        self.secrets
            .get(&source)
            .map_err(|error| ChannelError::Secret(secret_class(error)))
    }
}

impl AdapterFactory for ChannelAdapterFactory {
    fn create(&self, settings: &BotSettings) -> Result<Arc<dyn ChannelAdapter>, ChannelError> {
        match &settings.credential {
            BotCredential::Feishu {
                app_id,
                domain,
                app_secret_ref,
                ack_emoji,
            } => {
                // The secret reference is validated by config apply; a failure
                // here means the deployment outlived the reference, and the
                // detail never contains the value or the reference.
                let secret = self.resolve_secret(app_secret_ref, settings, "app_secret_ref")?;
                let client = FeishuApi::new(
                    Arc::new(ReqwestHttp::new()?),
                    FeishuApiConfig {
                        domain: *domain,
                        app_id: app_id.clone(),
                        app_secret: secret,
                    },
                );
                let adapter = FeishuAdapter::new(
                    FeishuAdapterConfig {
                        bot_id: settings.key.bot_id.clone(),
                        app_id: app_id.clone(),
                        domain: *domain,
                        ack_emoji: ack_emoji.clone(),
                        approval_buttons: settings.approval_buttons,
                        heartbeat: settings.heartbeat,
                    },
                    Arc::new(client),
                    Arc::new(TungsteniteSocket::new()),
                );
                Ok(Arc::new(adapter))
            }
            BotCredential::Telegram {
                bot_token_ref,
                api_base,
                proxy,
            } => {
                let token = self.resolve_secret(bot_token_ref, settings, "bot_token_ref")?;
                let client = TelegramApi::new(
                    Arc::new(ReqwestTelegramHttp::new(proxy.as_deref())?),
                    TelegramApiConfig {
                        api_base: api_base.clone(),
                        bot_token: token,
                    },
                );
                Ok(Arc::new(TelegramAdapter::new(
                    TelegramAdapterConfig {
                        bot_id: settings.key.bot_id.clone(),
                        approval_buttons: settings.approval_buttons,
                    },
                    Arc::new(client),
                )))
            }
        }
    }
}

/// The stable `ChannelError::Secret` class for one store failure.
///
/// No backend message and no value cross this boundary: only the class is
/// logged and reported as the degraded reason. This vocabulary spells a missing
/// entry `missing`; `SecretError::as_str` spells the same failure `not_found`
/// for the log lines the store itself writes.
fn secret_class(error: SecretError) -> SecretFailure {
    match error {
        SecretError::NotFound => SecretFailure::Missing,
        SecretError::Corrupt => SecretFailure::Corrupt,
        SecretError::Insecure => SecretFailure::Insecure,
        SecretError::Denied => SecretFailure::Denied,
        SecretError::Unavailable => SecretFailure::Unavailable,
        SecretError::Backend => SecretFailure::Backend,
    }
}

#[cfg(test)]
mod tests {
    use rsia_channel::BotTarget;
    use rsia_protocol::{AgentId, BotId, ChannelId, WorkspaceId};
    use rsia_provider::secret::{InMemorySecretStore, SecretError, SecretState, SecretValue};

    use super::*;
    use crate::channel::settings::BotKey;
    use rsia_core::config::DEFAULT_TELEGRAM_API_BASE;

    #[test]
    fn the_factory_builds_a_telegram_adapter() {
        let store = Arc::new(InMemorySecretStore::new());
        let source =
            SecretSource::parse("keychain:channel-telegram-pa", "channel-telegram-pa").unwrap();
        store.insert(source, "123:abc");
        let bot_id = BotId::new("pa");
        let channel_id = ChannelId::new("telegram");
        let settings = BotSettings {
            key: BotKey {
                channel_id: channel_id.clone(),
                bot_id: bot_id.clone(),
            },
            enabled: true,
            target: BotTarget {
                channel_id,
                bot_id,
                agent_id: AgentId::parse("agent-a").unwrap(),
                workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
                preset_id: None,
                app_identity: "telegram:keychain:channel-telegram-pa".into(),
            },
            credential: BotCredential::Telegram {
                bot_token_ref: "keychain:channel-telegram-pa".into(),
                api_base: DEFAULT_TELEGRAM_API_BASE.into(),
                proxy: None,
            },
            part_interval_ms: 500,
            streaming: false,
            heartbeat: false,
            approval_timeout_secs: 300,
            approval_buttons: true,
        };
        let adapter = ChannelAdapterFactory::new(store)
            .create(&settings)
            .expect("the factory builds a Telegram adapter");
        assert_eq!(adapter.id(), ChannelId::new("telegram"));
        assert!(!adapter.capabilities().supports_ack_reaction);
        assert!(adapter.capabilities().supports_message_edit);
    }

    /// A `BotSettings` whose Telegram credential points at `reference`.
    fn store_settings(channel: &str, bot_id: &str, reference: &str) -> BotSettings {
        let channel_id = ChannelId::new(channel);
        let bot_id = BotId::new(bot_id);
        BotSettings {
            key: BotKey {
                channel_id: channel_id.clone(),
                bot_id: bot_id.clone(),
            },
            enabled: true,
            target: BotTarget {
                channel_id,
                bot_id,
                agent_id: AgentId::parse("agent-a").unwrap(),
                workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
                preset_id: None,
                app_identity: format!("{channel}:{reference}"),
            },
            credential: BotCredential::Telegram {
                bot_token_ref: reference.into(),
                api_base: DEFAULT_TELEGRAM_API_BASE.into(),
                proxy: None,
            },
            part_interval_ms: 500,
            streaming: false,
            heartbeat: false,
            approval_timeout_secs: 300,
            approval_buttons: true,
        }
    }

    /// A store that fails every call with one fixed class.
    struct ErrorStore(SecretError);

    impl SecretStore for ErrorStore {
        fn get(&self, _: &SecretSource) -> Result<SecretValue, SecretError> {
            Err(self.0)
        }

        fn put(&self, _: &SecretSource, _: SecretValue) -> Result<(), SecretError> {
            Err(self.0)
        }

        fn delete(&self, _: &SecretSource) -> Result<bool, SecretError> {
            Err(self.0)
        }

        fn describe(&self, _: &SecretSource) -> Result<SecretState, SecretError> {
            Err(self.0)
        }
    }

    /// `ChannelAdapter` is not `Debug`, so `Result::expect_err` cannot be used.
    fn create_error(factory: &ChannelAdapterFactory, settings: &BotSettings) -> ChannelError {
        match factory.create(settings) {
            Ok(_) => panic!("the adapter must not build"),
            Err(error) => error,
        }
    }

    #[test]
    fn a_missing_store_entry_is_reported_as_missing() {
        let settings = store_settings("telegram", "work", "store:channels/telegram/work");
        let error = create_error(
            &ChannelAdapterFactory::new(Arc::new(InMemorySecretStore::new())),
            &settings,
        );
        assert_eq!(error.label(), "missing");
        assert!(matches!(
            error,
            ChannelError::Secret(SecretFailure::Missing)
        ));
    }

    #[test]
    fn every_store_failure_maps_onto_its_degraded_class() {
        let settings = store_settings("telegram", "work", "store:channels/telegram/work");
        for (failure, class) in [
            (SecretError::NotFound, SecretFailure::Missing),
            (SecretError::Corrupt, SecretFailure::Corrupt),
            (SecretError::Insecure, SecretFailure::Insecure),
            (SecretError::Denied, SecretFailure::Denied),
            (SecretError::Unavailable, SecretFailure::Unavailable),
            (SecretError::Backend, SecretFailure::Backend),
        ] {
            let error = create_error(
                &ChannelAdapterFactory::new(Arc::new(ErrorStore(failure))),
                &settings,
            );
            assert_eq!(error.label(), class.as_str(), "{failure:?}");
            assert!(matches!(error, ChannelError::Secret(actual) if actual == class));
        }
    }
}
