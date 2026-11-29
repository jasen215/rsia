//! The production [`SystemSecretStore`] that dispatches by source (spec 33 §3).

use std::path::PathBuf;

use rsia_extension::SecretValue;

use crate::secret::{
    KeychainStore, SecretError, SecretSource, SecretState, SecretStore, StoreSecretStore,
};

/// Routes each reference to the one backend that serves its scheme.
#[derive(Debug, Clone)]
pub struct SystemSecretStore {
    store: StoreSecretStore,
}

impl SystemSecretStore {
    /// Creates the production store rooted at the daemon data root.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            store: StoreSecretStore::new(root),
        }
    }
}

impl SecretStore for SystemSecretStore {
    fn get(&self, source: &SecretSource) -> Result<SecretValue, SecretError> {
        match source {
            SecretSource::Keychain { .. } => KeychainStore.get(source),
            SecretSource::Store { .. } => self.store.get(source),
        }
    }

    fn put(&self, source: &SecretSource, value: SecretValue) -> Result<(), SecretError> {
        match source {
            SecretSource::Keychain { .. } => KeychainStore.put(source, value),
            SecretSource::Store { .. } => self.store.put(source, value),
        }
    }

    fn delete(&self, source: &SecretSource) -> Result<bool, SecretError> {
        match source {
            SecretSource::Keychain { .. } => KeychainStore.delete(source),
            SecretSource::Store { .. } => self.store.delete(source),
        }
    }

    fn describe(&self, source: &SecretSource) -> Result<SecretState, SecretError> {
        match source {
            SecretSource::Keychain { .. } => KeychainStore.describe(source),
            SecretSource::Store { .. } => self.store.describe(source),
        }
    }
}

/// The keyring backend compiled into this build.
#[cfg(target_os = "macos")]
#[must_use]
pub fn backend_name() -> &'static str {
    "apple-native"
}

/// The keyring backend compiled into this build.
#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
#[must_use]
pub fn backend_name() -> &'static str {
    "secret-service"
}

/// The keyring backend compiled into this build.
#[cfg(not(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
#[must_use]
pub fn backend_name() -> &'static str {
    "none"
}
