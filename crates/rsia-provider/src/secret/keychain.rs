//! A bounded keychain backend for `keychain:` references (spec 33 §3).
//!
//! The macOS Keychain and the Linux Secret Service are reached only through
//! the fixed `rsia.provider` service and the provider's own `provider_id` as
//! the account. Reads run inside [`run_bounded`], so a locked or hung backend
//! becomes [`SecretError::Unavailable`] instead of stalling the caller. No
//! keyring message is ever formatted into a returned value or a log line.

/// Reads and writes `keychain:` entries in the provider keychain service.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeychainStore;

/// The targets that build a keyring backend.
#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
mod keyring_backend {
    use rsia_extension::SecretValue;

    use crate::secret::{
        KEYCHAIN_TIMEOUT, PROVIDER_KEYCHAIN_SERVICE, SecretError, SecretSource, SecretState,
        SecretStore, run_bounded,
    };

    use super::KeychainStore;

    /// The fixed service and the account derived from a `keychain:` source.
    fn account(source: &SecretSource) -> Result<(String, String), SecretError> {
        match source {
            SecretSource::Keychain { provider_id } => {
                Ok((PROVIDER_KEYCHAIN_SERVICE.to_owned(), provider_id.clone()))
            }
            _ => Err(SecretError::Backend),
        }
    }

    fn open_entry(service: &str, account: &str) -> Result<keyring::Entry, SecretError> {
        keyring::Entry::new(service, account).map_err(map_keyring_error)
    }

    impl SecretStore for KeychainStore {
        fn get(&self, source: &SecretSource) -> Result<SecretValue, SecretError> {
            let (service, account) = account(source)?;
            run_bounded(KEYCHAIN_TIMEOUT, move || {
                let entry = open_entry(&service, &account)?;
                let password = entry.get_password().map_err(map_keyring_error)?;
                Ok(SecretValue::new(password))
            })
            .unwrap_or(Err(SecretError::Unavailable))
        }

        fn put(&self, source: &SecretSource, value: SecretValue) -> Result<(), SecretError> {
            let (service, account) = account(source)?;
            run_bounded(KEYCHAIN_TIMEOUT, move || {
                let entry = open_entry(&service, &account)?;
                entry
                    .set_password(value.expose())
                    .map_err(map_keyring_error)
            })
            .unwrap_or(Err(SecretError::Unavailable))
        }

        fn delete(&self, source: &SecretSource) -> Result<bool, SecretError> {
            let (service, account) = account(source)?;
            run_bounded(KEYCHAIN_TIMEOUT, move || {
                let entry = open_entry(&service, &account)?;
                match entry.delete_credential() {
                    Ok(()) => Ok(true),
                    Err(keyring::Error::NoEntry) => Ok(false),
                    Err(error) => Err(map_keyring_error(error)),
                }
            })
            .unwrap_or(Err(SecretError::Unavailable))
        }

        fn describe(&self, source: &SecretSource) -> Result<SecretState, SecretError> {
            match self.get(source) {
                // The value is dropped without being returned or logged.
                Ok(_) => Ok(SecretState::Present),
                Err(SecretError::NotFound) => Ok(SecretState::Absent),
                Err(error) => Err(error),
            }
        }
    }

    /// Maps one keyring failure onto the payload-free taxonomy.
    ///
    /// This is the only place a `keyring::Error` is inspected. The keyring
    /// value is consumed, so its message cannot escape through the result.
    #[must_use]
    pub fn map_keyring_error(error: keyring::Error) -> SecretError {
        match error {
            keyring::Error::NoEntry => SecretError::NotFound,
            keyring::Error::BadEncoding(_) => SecretError::Corrupt,
            keyring::Error::NoStorageAccess(_) => SecretError::Denied,
            keyring::Error::PlatformFailure(_) => SecretError::Unavailable,
            _ => SecretError::Backend,
        }
    }
}

/// The targets without a keyring dependency.
#[cfg(not(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
mod unsupported {
    use rsia_extension::SecretValue;

    use crate::secret::{SecretError, SecretSource, SecretState, SecretStore};

    use super::KeychainStore;

    impl SecretStore for KeychainStore {
        fn get(&self, _source: &SecretSource) -> Result<SecretValue, SecretError> {
            Err(SecretError::Unavailable)
        }

        fn put(&self, _source: &SecretSource, _value: SecretValue) -> Result<(), SecretError> {
            Err(SecretError::Unavailable)
        }

        fn delete(&self, _source: &SecretSource) -> Result<bool, SecretError> {
            Err(SecretError::Unavailable)
        }

        fn describe(&self, _source: &SecretSource) -> Result<SecretState, SecretError> {
            Ok(SecretState::Unsupported)
        }
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub use keyring_backend::map_keyring_error;
