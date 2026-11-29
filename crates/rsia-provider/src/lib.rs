//! The OpenAI-compatible provider adapter (spec 32).

pub mod attribution;
pub mod catalog;
pub mod classify;
pub mod client;
pub mod config;
pub mod diagnostics;
pub mod exchange;
pub mod mapping;
pub mod oauth;
pub mod registry;
pub mod request;
pub mod reqwest_transport;
pub mod retry;
pub mod secret;
pub mod stream;
pub mod template;
pub mod test;
pub mod transport;
pub mod usage;

pub use client::OpenAiCompatibleProvider;
pub use config::base_url_is_loopback;
pub use registry::{ProviderBuilder, ProviderRegistry, ProviderSet, ProviderSnapshot};
pub use request::map_messages;
pub use rsia_core::context::turn_context::host_iana_time_zone;
pub use secret::{InMemorySecretStore, SecretError, SecretSource, SecretState, SecretStore};
pub use template::{PROVIDER_TEMPLATES, ProviderTemplate, provider_template};
