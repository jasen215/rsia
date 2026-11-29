//! An in-memory [`SecretStore`] for tests and fixtures.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rsia_extension::SecretValue;

use crate::secret::{SecretError, SecretSource, SecretState, SecretStore};

/// A store backed by a map, never touching the OS.
///
/// It exists for tests: [`Self::insert`] seeds an entry without going through
/// the keychain-only [`SecretStore::put`] restriction.
#[derive(Debug, Default)]
pub struct InMemorySecretStore {
    entries: Mutex<HashMap<SecretSource, String>>,
}

impl InMemorySecretStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds or replaces one entry directly, bypassing `put`'s keychain check.
    pub fn insert(&self, source: SecretSource, value: impl Into<String>) {
        self.entries().insert(source, value.into());
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<SecretSource, String>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl SecretStore for InMemorySecretStore {
    fn get(&self, source: &SecretSource) -> Result<SecretValue, SecretError> {
        self.entries()
            .get(source)
            .cloned()
            .map(SecretValue::new)
            .ok_or(SecretError::NotFound)
    }

    fn put(&self, source: &SecretSource, value: SecretValue) -> Result<(), SecretError> {
        if !is_writable(source) {
            return Err(SecretError::Backend);
        }
        self.entries()
            .insert(source.clone(), value.expose().to_owned());
        Ok(())
    }

    fn delete(&self, source: &SecretSource) -> Result<bool, SecretError> {
        if !is_writable(source) {
            return Err(SecretError::Backend);
        }
        Ok(self.entries().remove(source).is_some())
    }

    fn describe(&self, source: &SecretSource) -> Result<SecretState, SecretError> {
        let present = self.entries().contains_key(source);
        Ok(if present {
            SecretState::Present
        } else {
            SecretState::Absent
        })
    }
}

/// Only keychain and managed-store entries are writable.
fn is_writable(source: &SecretSource) -> bool {
    matches!(
        source,
        SecretSource::Keychain { .. } | SecretSource::Store { .. }
    )
}
