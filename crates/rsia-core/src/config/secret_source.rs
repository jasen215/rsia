//! Validation of `secret_ref` into a [`SecretSource`] (spec 33 §3).

use std::fmt;

use super::ConfigError;

/// The field path every reference failure is attributed to.
const SECRET_REF_FIELD: &str = "secret_ref";

/// One validated secret reference.
///
/// The keychain service is fixed at `rsia.provider`; a source never falls back
/// from one scheme to another. A `store` source names an entry in the shared
/// managed credential store, so it is not confined to the provider namespace.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SecretSource {
    /// A keychain entry.
    ///
    /// The account is derived from the consumer: a provider id for
    /// `[[providers]]`, `channel-<channel>-<bot>` for a channel bot, or the MCP
    /// server name for `mcp.servers[].bearer_token`.
    Keychain {
        /// The keychain account the owning consumer derives.
        provider_id: String,
    },
    /// An entry in the managed, encrypted credential store.
    Store {
        /// The entry id. For a provider it must equal `providers/<provider_id>`;
        /// for a channel bot, `channels/<channel>/<bot_id>` from
        /// `channel_entry_id`; for an MCP OAuth bundle, `mcp/<server>`, written
        /// directly by the OAuth store.
        entry_id: String,
    },
}

impl SecretSource {
    /// Parses `keychain:<provider_id>` or `store:providers/<provider_id>`.
    ///
    /// `provider_id` is the id of the `[[providers]]` entry that owns the
    /// reference; a `keychain:` id must equal it.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError::invalid("secret_ref", ..)` for a removed `env:` or
    /// `file:` scheme, a bare API key, an unknown scheme, a mismatched
    /// keychain id, or a store entry that names another provider.
    pub fn parse(raw: &str, provider_id: &str) -> Result<Self, ConfigError> {
        if raw.starts_with("env:") || raw.starts_with("file:") {
            return Err(invalid(
                "env: and file: secret references were removed; capture the value with \
                 `rsia provider add --from-env <NAME>`",
            ));
        }
        if !raw.contains(':') {
            return Err(invalid(format!(
                "secret_ref must be `keychain:<provider_id>` or `store:providers/<provider_id>`; \
                 a bare API key is stored by `rsia provider add {provider_id} --from-env <NAME>` \
                 (or --api-key)"
            )));
        }
        if let Some(id) = raw.strip_prefix("keychain:") {
            if !is_valid_provider_id(id) {
                return Err(invalid("keychain account must be a valid provider_id"));
            }
            if id != provider_id {
                return Err(invalid(
                    "keychain account must equal the owning provider's provider_id",
                ));
            }
            return Ok(Self::Keychain {
                provider_id: id.to_owned(),
            });
        }
        if let Some(entry_id) = raw.strip_prefix("store:") {
            let expected = format!("providers/{provider_id}");
            if entry_id != expected {
                return Err(invalid(format!(
                    "store entry must be {expected:?} for provider {provider_id}"
                )));
            }
            return Ok(Self::Store {
                entry_id: entry_id.to_owned(),
            });
        }
        Err(invalid(
            "secret_ref must be `keychain:<provider_id>` or `store:providers/<provider_id>`",
        ))
    }

    /// Parse a channel bot's reference. `keychain:` must name the account
    /// derived from `(channel, bot_id)`; `store:` must name the entry derived by
    /// `channel_entry_id`.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError::invalid("secret_ref", ..)` when the keychain
    /// account or store entry does not match the derived one, or when the
    /// scheme is unknown.
    pub fn parse_channel(raw: &str, channel: &str, bot_id: &str) -> Result<Self, ConfigError> {
        if raw.starts_with("env:") || raw.starts_with("file:") {
            return Err(invalid(
                "env: and file: channel secret references were removed; use \
                 `keychain:<channel account>` or `store:channels/<channel>/<bot_id>`, \
                 written by `rsia channel set-key <channel> <bot_id>`",
            ));
        }
        let account = super::channel_account(channel, bot_id);
        if let Some(raw_account) = raw.strip_prefix("keychain:") {
            if raw_account != account {
                return Err(invalid(format!(
                    "keychain account for this bot must be {account:?}"
                )));
            }
            return Ok(Self::Keychain {
                provider_id: account,
            });
        }
        if let Some(entry_id) = raw.strip_prefix("store:") {
            let expected = super::channel_entry_id(channel, bot_id);
            if entry_id != expected {
                return Err(invalid(format!(
                    "store entry for this bot must be {expected:?}; write it with \
                     `rsia channel set-key {channel} {bot_id}`"
                )));
            }
            return Ok(Self::Store {
                entry_id: entry_id.to_owned(),
            });
        }
        Err(invalid(
            "channel secret must be `keychain:<channel account>` or \
             `store:channels/<channel>/<bot_id>`",
        ))
    }

    /// Parses any reference a daemon-owned writer may store, without assuming
    /// which consumer owns it.
    ///
    /// `keychain:<account>` accepts any valid provider id, since a channel bot's
    /// account (`channel-<channel>-<bot>`) already satisfies that shape. `store:`
    /// accepts any safe relative entry path, including the provider, channel, and
    /// MCP namespaces.
    ///
    /// # Errors
    ///
    /// Returns `ConfigError::invalid("secret_ref", ..)` for a removed `env:` or
    /// `file:` scheme, a bare API key, an unknown scheme, an invalid keychain
    /// account, or a store entry that is empty, over 256 bytes, or not a safe
    /// relative path.
    pub fn parse_managed(raw: &str) -> Result<Self, ConfigError> {
        if raw.starts_with("env:") || raw.starts_with("file:") {
            return Err(invalid(
                "env: and file: secret references were removed; capture the value with \
                 `rsia provider add --from-env <NAME>`",
            ));
        }
        if let Some(account) = raw.strip_prefix("keychain:") {
            if !is_valid_provider_id(account) {
                return Err(invalid("keychain account must be a valid provider_id"));
            }
            return Ok(Self::Keychain {
                provider_id: account.to_owned(),
            });
        }
        if let Some(entry_id) = raw.strip_prefix("store:") {
            if !is_valid_store_entry_id(entry_id) {
                return Err(invalid(
                    "store entry must be a relative path of ASCII alphanumerics, \
                     `_`, `-`, `.`, or `/`, at most 256 bytes",
                ));
            }
            return Ok(Self::Store {
                entry_id: entry_id.to_owned(),
            });
        }
        Err(invalid(
            "secret_ref must be `keychain:<account>` or `store:<entry>`",
        ))
    }

    /// Renders the reference back into its configuration form.
    ///
    /// The result never contains a secret value, so it is safe to log.
    #[must_use]
    pub fn ref_string(&self) -> String {
        match self {
            Self::Keychain { provider_id } => format!("keychain:{provider_id}"),
            Self::Store { entry_id } => format!("store:{entry_id}"),
        }
    }
}

impl fmt::Display for SecretSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.ref_string())
    }
}

/// Whether `id` matches the existing provider id shape `[a-z0-9][a-z0-9_-]{0,63}`.
#[must_use]
pub fn is_valid_provider_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first_ok = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    if !first_ok(bytes[0]) {
        return false;
    }
    bytes
        .iter()
        .all(|&byte| first_ok(byte) || byte == b'_' || byte == b'-')
}

/// Whether `name` is a POSIX identifier usable as an environment variable.
#[must_use]
pub fn is_valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Whether `entry` names a valid managed store entry.
///
/// An entry is a relative, `/`-separated path of at most 256 bytes built from
/// ASCII alphanumerics, `_`, `-`, `.`, and `/`. Every segment must be non-empty
/// and must not be `.` or `..`, so it can never escape the store namespace.
fn is_valid_store_entry_id(entry: &str) -> bool {
    if entry.is_empty() || entry.len() > 256 {
        return false;
    }
    let allowed =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/');
    if !entry.bytes().all(allowed) {
        return false;
    }
    entry
        .split('/')
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::invalid(SECRET_REF_FIELD, message)
}
