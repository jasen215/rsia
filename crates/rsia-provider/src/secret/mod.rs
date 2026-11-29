//! Secret references, the failure taxonomy, and the secret store seam (spec 33).

pub mod bounded;
pub mod error;
pub mod keychain;
pub mod memory;
pub mod owner;
pub mod scrubber;
pub mod store;
pub mod system;

pub use bounded::{KEYCHAIN_TIMEOUT, run_bounded};
pub use error::SecretError;
pub use keychain::KeychainStore;
#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub use keychain::map_keyring_error;
pub use memory::InMemorySecretStore;
pub use owner::foreign_root_owner;
pub use rsia_core::config::{
    SecretSource, channel_account, channel_entry_id, is_valid_env_name, is_valid_provider_id,
};
pub use scrubber::SecretScrubber;
pub use store::{
    CREDENTIALS_FILE, MASTER_KEY_BYTES, MASTER_KEY_FILE, SECRETS_DIR, SecretDirState,
    StoreSecretStore, WRITE_LOCK_FILE, inspect_secrets_dir,
};
pub use system::{SystemSecretStore, backend_name};

pub use rsia_extension::SecretValue;
use rsia_protocol::SecretStateView;

/// The fixed keychain service for provider credentials.
pub const PROVIDER_KEYCHAIN_SERVICE: &str = "rsia.provider";

/// The largest secret accepted by a store, in bytes.
pub const MAX_SECRET_BYTES: usize = 8192;

/// Presence of a secret, reported without reading its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretState {
    /// The backend holds an entry.
    Present,
    /// The backend has no entry, and a write would create one.
    Absent,
    /// The backend cannot serve this source on this platform.
    Unsupported,
}

/// The wire view of a state. It lives here because `SecretState` is local to
/// this crate and the orphan rule forbids the impl elsewhere.
impl From<SecretState> for SecretStateView {
    fn from(state: SecretState) -> Self {
        match state {
            SecretState::Present => Self::Present,
            SecretState::Absent => Self::Absent,
            SecretState::Unsupported => Self::Unsupported,
        }
    }
}

/// Reads, writes, and inspects provider credentials.
///
/// Every method takes the validated [`SecretSource`] rather than a raw
/// reference, so a store can never reach a keychain entry outside
/// `rsia.provider` or a variable outside the requested name.
pub trait SecretStore: Send + Sync {
    /// Reads the value once. Callers must not cache the plaintext.
    fn get(&self, source: &SecretSource) -> Result<SecretValue, SecretError>;

    /// Replaces the whole value. Implementations must not read-modify-write.
    fn put(&self, source: &SecretSource, value: SecretValue) -> Result<(), SecretError>;

    /// Deletes the entry, returning whether one was removed.
    fn delete(&self, source: &SecretSource) -> Result<bool, SecretError>;

    /// Reports presence without returning the value.
    ///
    /// A store may read and validate an entry here so a corrupt or insecure
    /// entry is reported before a request, but the value is discarded and
    /// never logged.
    fn describe(&self, source: &SecretSource) -> Result<SecretState, SecretError>;
}
