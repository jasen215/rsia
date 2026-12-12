//! Operator-registered host SSH profiles (spec 259 §5.2).
//!
//! A profile carries only configuration. The daemon never reads key contents;
//! [`ResolvedSshHost::validate_files`] proves the two files exist and are
//! readable at the moment an execution needs them, so a missing key does not
//! invalidate an otherwise valid deployment document.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::ConfigError;

/// The longest `timeout_ms` a host profile may declare.
pub const SSH_HOST_TIMEOUT_MAX_MS: u64 = 600_000;
/// The longest accepted literal address, in bytes.
pub const SSH_HOST_ADDRESS_MAX_BYTES: usize = 253;
/// The longest accepted remote user name, in bytes.
pub const SSH_HOST_USER_MAX_BYTES: usize = 64;

/// The `[ssh]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct SshProfileTable {
    /// The operator-registered profiles, keyed by id.
    pub hosts: BTreeMap<String, SshHostConfig>,
}

/// One `[ssh.hosts.<id>]` table as written by the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshHostConfig {
    /// The literal host name or IP address.
    pub address: String,
    /// The remote login name.
    pub user: String,
    /// The remote SSH port.
    pub port: u16,
    /// The unencrypted private key file the host OpenSSH client reads.
    pub identity_file: String,
    /// The host key database the host OpenSSH client reads.
    pub known_hosts: String,
    /// The upper bound for one operation, in milliseconds.
    pub timeout_ms: u64,
}

/// One profile after syntax validation and path expansion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSshHost {
    /// The table key.
    pub id: String,
    /// The literal host name or IP address.
    pub address: String,
    /// The remote login name.
    pub user: String,
    /// The remote SSH port.
    pub port: u16,
    /// The absolute path of the private key file.
    pub identity_file: PathBuf,
    /// The absolute path of the known-hosts file.
    pub known_hosts: PathBuf,
    /// The upper bound for one operation, in milliseconds.
    pub timeout_ms: u64,
}

impl SshProfileTable {
    /// Resolve every profile against the process home directory.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` naming `ssh.hosts.<id>.<field>` for a malformed
    /// id, address, user, port, timeout, or path. File existence is checked by
    /// [`ResolvedSshHost::validate_files`], not here.
    pub fn resolve(&self) -> Result<BTreeMap<String, ResolvedSshHost>, ConfigError> {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        self.resolve_with_home(home.as_deref())
    }

    /// [`SshProfileTable::resolve`] with an explicit home for `~` expansion.
    ///
    /// # Errors
    ///
    /// Same as [`SshProfileTable::resolve`].
    pub fn resolve_with_home(
        &self,
        home: Option<&Path>,
    ) -> Result<BTreeMap<String, ResolvedSshHost>, ConfigError> {
        let mut resolved = BTreeMap::new();
        for (id, config) in &self.hosts {
            if !is_valid_host_id(id) {
                return Err(ConfigError::invalid(
                    format!("ssh.hosts.{id}"),
                    "host id must match [a-z0-9][a-z0-9_-]{0,63}",
                ));
            }
            resolved.insert(id.clone(), resolve_one(id, config, home)?);
        }
        Ok(resolved)
    }
}

impl ResolvedSshHost {
    /// The stable digest of every field that enters an approval binding.
    ///
    /// The canonical paths are already stored in the profile, so a symlink
    /// target change moves the hash when the profile is re-resolved.
    #[must_use]
    pub fn profile_hash(&self) -> String {
        let mut buffer = Vec::new();
        push_str(&mut buffer, &self.id);
        push_str(&mut buffer, &self.address);
        push_str(&mut buffer, &self.user);
        push_u64(&mut buffer, u64::from(self.port));
        push_str(&mut buffer, &self.identity_file.to_string_lossy());
        push_str(&mut buffer, &self.known_hosts.to_string_lossy());
        push_u64(&mut buffer, self.timeout_ms);
        format!(
            "sha256:{}",
            crate::surface::sha256_hex_parts(&[buffer.as_slice()])
        )
    }

    /// Prove the two files exist, are regular files, and can be opened.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` naming the profile field. The key contents are
    /// never read.
    pub fn validate_files(&self) -> Result<(), ConfigError> {
        validate_readable_file(&self.identity_file, &self.field("identity_file"))?;
        validate_readable_file(&self.known_hosts, &self.field("known_hosts"))?;
        Ok(())
    }

    /// Reject a file that resolves inside one of the workspace write roots.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` naming the profile field when a canonical path
    /// starts with a canonical write root.
    pub fn validate_outside(&self, write_roots: &[PathBuf]) -> Result<(), ConfigError> {
        for root in write_roots {
            let root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            if canonical_or_lexical(&self.identity_file).starts_with(&root) {
                return Err(ConfigError::invalid(
                    self.field("identity_file"),
                    "identity_file must live outside the workspace write roots",
                ));
            }
            if canonical_or_lexical(&self.known_hosts).starts_with(&root) {
                return Err(ConfigError::invalid(
                    self.field("known_hosts"),
                    "known_hosts must live outside the workspace write roots",
                ));
            }
        }
        Ok(())
    }

    fn field(&self, name: &str) -> String {
        format!("ssh.hosts.{}.{name}", self.id)
    }
}

impl super::DeploymentConfig {
    /// Resolve the configured host profiles; an absent table is empty.
    ///
    /// # Errors
    ///
    /// Returns the same syntax errors as [`SshProfileTable::resolve`].
    pub fn ssh_profiles(&self) -> Result<BTreeMap<String, ResolvedSshHost>, ConfigError> {
        match &self.ssh {
            Some(table) => table.resolve(),
            None => Ok(BTreeMap::new()),
        }
    }
}

fn resolve_one(
    id: &str,
    config: &SshHostConfig,
    home: Option<&Path>,
) -> Result<ResolvedSshHost, ConfigError> {
    let field = |name: &str| format!("ssh.hosts.{id}.{name}");
    validate_address(&config.address)
        .map_err(|message| ConfigError::invalid(field("address"), message))?;
    validate_user(&config.user).map_err(|message| ConfigError::invalid(field("user"), message))?;
    if config.port == 0 {
        return Err(ConfigError::invalid(
            field("port"),
            "port must be between 1 and 65535",
        ));
    }
    if !(1..=SSH_HOST_TIMEOUT_MAX_MS).contains(&config.timeout_ms) {
        return Err(ConfigError::invalid(
            field("timeout_ms"),
            format!("timeout_ms must be between 1 and {SSH_HOST_TIMEOUT_MAX_MS}"),
        ));
    }
    let identity_file = resolve_path(&field("identity_file"), &config.identity_file, home, false)?;
    let known_hosts = resolve_path(&field("known_hosts"), &config.known_hosts, home, true)?;
    Ok(ResolvedSshHost {
        id: id.to_owned(),
        address: config.address.clone(),
        user: config.user.clone(),
        port: config.port,
        identity_file,
        known_hosts,
        timeout_ms: config.timeout_ms,
    })
}

fn resolve_path(
    field: &str,
    raw: &str,
    home: Option<&Path>,
    known_hosts: bool,
) -> Result<PathBuf, ConfigError> {
    let expanded = expand_home(raw, home)
        .ok_or_else(|| ConfigError::invalid(field, "path must be absolute or start with ~/"))?;
    if !expanded.is_absolute() {
        return Err(ConfigError::invalid(field, "path must be absolute"));
    }
    if expanded
        .to_string_lossy()
        .chars()
        .any(|ch| ch.is_control() || ch == '\0')
    {
        return Err(ConfigError::invalid(
            field,
            "path must not contain control characters",
        ));
    }
    if known_hosts
        && expanded
            .to_string_lossy()
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '\'' | '"'))
    {
        return Err(ConfigError::invalid(
            field,
            "known_hosts path must not contain whitespace or quotes",
        ));
    }
    Ok(fs::canonicalize(&expanded).unwrap_or(expanded))
}

fn expand_home(raw: &str, home: Option<&Path>) -> Option<PathBuf> {
    if raw == "~" {
        return home.map(Path::to_path_buf);
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return home.map(|home| home.join(rest));
    }
    if raw.starts_with('~') {
        return None;
    }
    Some(PathBuf::from(raw))
}

fn validate_address(address: &str) -> Result<(), &'static str> {
    if address.is_empty() {
        return Err("address must not be empty");
    }
    if address.len() > SSH_HOST_ADDRESS_MAX_BYTES {
        return Err("address is too long");
    }
    if address.starts_with('-') {
        return Err("address must not start with '-'");
    }
    if address
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '@' | '/'))
    {
        return Err("address must be a literal host or IP");
    }
    Ok(())
}

fn validate_user(user: &str) -> Result<(), &'static str> {
    if user.is_empty() {
        return Err("user must not be empty");
    }
    if user.len() > SSH_HOST_USER_MAX_BYTES {
        return Err("user is too long");
    }
    if user.starts_with('-') {
        return Err("user must not start with '-'");
    }
    if user.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("user must not contain whitespace or control characters");
    }
    Ok(())
}

fn validate_readable_file(path: &Path, field: &str) -> Result<(), ConfigError> {
    let metadata = fs::metadata(path)
        .map_err(|error| ConfigError::invalid(field, format!("{}: {error}", path.display())))?;
    if !metadata.is_file() {
        return Err(ConfigError::invalid(field, "path must be a regular file"));
    }
    fs::File::open(path)
        .map(drop)
        .map_err(|error| ConfigError::invalid(field, format!("{}: {error}", path.display())))
}

fn canonical_or_lexical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn is_valid_host_id(id: &str) -> bool {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    id.len() <= 64
        && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'))
}

fn push_str(buffer: &mut Vec<u8>, text: &str) {
    buffer.extend_from_slice(&(text.len() as u64).to_le_bytes());
    buffer.extend_from_slice(text.as_bytes());
}

fn push_u64(buffer: &mut Vec<u8>, value: u64) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::{ResolvedSshHost, SshHostConfig, SshProfileTable};

    fn config(id: &str, root: &TempDir) -> SshProfileTable {
        let identity = root.path().join("id_ed25519");
        let known = root.path().join("known_hosts");
        fs::write(&identity, b"key").expect("identity");
        fs::write(&known, b"host ssh-ed25519 AAAA\n").expect("known_hosts");
        SshProfileTable {
            hosts: [(
                id.to_owned(),
                SshHostConfig {
                    address: "github.com".into(),
                    user: "git".into(),
                    port: 22,
                    identity_file: identity.to_string_lossy().into_owned(),
                    known_hosts: known.to_string_lossy().into_owned(),
                    timeout_ms: 30_000,
                },
            )]
            .into(),
        }
    }

    fn resolved(id: &str, root: &TempDir) -> ResolvedSshHost {
        config(id, root)
            .resolve_with_home(Some(root.path()))
            .expect("resolves")
            .remove(id)
            .expect("profile")
    }

    #[test]
    fn a_profile_resolves_to_canonical_absolute_paths() {
        let root = tempfile::tempdir().unwrap();
        let host = resolved("github", &root);
        assert_eq!(
            host.identity_file,
            fs::canonicalize(root.path().join("id_ed25519")).unwrap()
        );
        assert_eq!(
            host.known_hosts,
            fs::canonicalize(root.path().join("known_hosts")).unwrap()
        );
    }

    #[test]
    fn a_tilde_path_expands_under_the_supplied_home() {
        let root = tempfile::tempdir().unwrap();
        let ssh = root.path().join(".ssh");
        fs::create_dir_all(&ssh).unwrap();
        fs::write(ssh.join("id_ed25519"), b"key").unwrap();
        fs::write(ssh.join("known_hosts"), b"host ssh-ed25519 AAAA\n").unwrap();
        let table = SshProfileTable {
            hosts: [(
                "github".into(),
                SshHostConfig {
                    address: "github.com".into(),
                    user: "git".into(),
                    port: 22,
                    identity_file: "~/.ssh/id_ed25519".into(),
                    known_hosts: "~/.ssh/known_hosts".into(),
                    timeout_ms: 1_000,
                },
            )]
            .into(),
        };
        let host = table
            .resolve_with_home(Some(root.path()))
            .expect("resolves")
            .remove("github")
            .expect("profile");
        assert_eq!(
            host.identity_file,
            fs::canonicalize(ssh.join("id_ed25519")).unwrap()
        );
        assert_eq!(
            host.known_hosts,
            fs::canonicalize(ssh.join("known_hosts")).unwrap()
        );
    }

    #[test]
    fn an_unknown_field_is_rejected() {
        let text = r#"
hosts:
  github:
    address: github.com
    user: git
    port: 22
    identity_file: /tmp/id
    known_hosts: /tmp/known
    timeout_ms: 1000
    identity: nope
"#;
        let error = serde_yaml_ng::from_str::<SshProfileTable>(text).unwrap_err();
        assert!(error.to_string().contains("identity"), "{error}");
    }

    #[test]
    fn an_address_with_an_option_or_slash_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        for address in ["-oProxyCommand=x", "host/path", "user@host", "host name"] {
            let mut table = config("github", &root);
            table.hosts.get_mut("github").unwrap().address = address.into();
            assert!(
                table.resolve_with_home(Some(root.path())).is_err(),
                "{address}"
            );
        }
    }

    #[test]
    fn a_user_that_starts_with_a_dash_or_has_whitespace_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        for user in ["-git", "g it", "git\n"] {
            let mut table = config("github", &root);
            table.hosts.get_mut("github").unwrap().user = user.into();
            assert!(
                table.resolve_with_home(Some(root.path())).is_err(),
                "{user:?}"
            );
        }
    }

    #[test]
    fn a_zero_port_or_zero_timeout_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let mut table = config("github", &root);
        table.hosts.get_mut("github").unwrap().port = 0;
        assert!(table.resolve_with_home(Some(root.path())).is_err());

        let mut table = config("github", &root);
        table.hosts.get_mut("github").unwrap().timeout_ms = 0;
        assert!(table.resolve_with_home(Some(root.path())).is_err());

        let mut table = config("github", &root);
        table.hosts.get_mut("github").unwrap().timeout_ms = 600_001;
        assert!(table.resolve_with_home(Some(root.path())).is_err());
    }

    #[test]
    fn a_missing_identity_or_known_hosts_file_is_reported_at_runtime() {
        let root = tempfile::tempdir().unwrap();
        let mut host = resolved("github", &root);
        host.identity_file = root.path().join("missing-key");
        let error = host.validate_files().unwrap_err();
        assert_eq!(
            error.field.as_deref(),
            Some("ssh.hosts.github.identity_file")
        );

        let mut host = resolved("github", &root);
        host.known_hosts = root.path().join("missing-known");
        let error = host.validate_files().unwrap_err();
        assert_eq!(error.field.as_deref(), Some("ssh.hosts.github.known_hosts"));
    }

    #[test]
    fn an_identity_path_with_control_or_a_known_hosts_path_with_whitespace_quote_or_control_is_rejected()
     {
        let root = tempfile::tempdir().unwrap();
        let mut table = config("github", &root);
        table.hosts.get_mut("github").unwrap().identity_file = "/tmp/id\n".into();
        assert!(table.resolve_with_home(Some(root.path())).is_err());

        for known in ["/tmp/known host", "/tmp/known\"host", "/tmp/known\nhost"] {
            let mut table = config("github", &root);
            table.hosts.get_mut("github").unwrap().known_hosts = known.into();
            assert!(
                table.resolve_with_home(Some(root.path())).is_err(),
                "{known:?}"
            );
        }
    }

    #[test]
    fn a_profile_hash_changes_when_any_field_changes() {
        let root = tempfile::tempdir().unwrap();
        let base = resolved("github", &root);
        let original = base.profile_hash();
        assert_eq!(original, base.profile_hash());

        let mut changed = base.clone();
        changed.address = "gitlab.com".into();
        assert_ne!(changed.profile_hash(), original);
        let mut changed = base.clone();
        changed.user = "root".into();
        assert_ne!(changed.profile_hash(), original);
        let mut changed = base.clone();
        changed.port = 2222;
        assert_ne!(changed.profile_hash(), original);
        let mut changed = base.clone();
        changed.identity_file = root.path().join("other-key");
        assert_ne!(changed.profile_hash(), original);
        let mut changed = base.clone();
        changed.known_hosts = root.path().join("other-known");
        assert_ne!(changed.profile_hash(), original);
        let mut changed = base.clone();
        changed.timeout_ms = 1;
        assert_ne!(changed.profile_hash(), original);
    }

    #[test]
    fn an_identity_or_known_hosts_inside_a_write_root_is_refused_at_runtime() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let link = root.path().join("linked-key");
        std::os::unix::fs::symlink(workspace.join("key"), &link).unwrap();
        fs::write(workspace.join("key"), b"key").unwrap();
        let mut host = resolved("github", &root);
        host.identity_file = link;
        let error = host
            .validate_outside(std::slice::from_ref(&workspace))
            .unwrap_err();
        assert_eq!(
            error.field.as_deref(),
            Some("ssh.hosts.github.identity_file")
        );

        let key = root.path().join("inside-known");
        fs::write(&key, b"host ssh-ed25519 AAAA\n").unwrap();
        let mut host = resolved("github", &root);
        let outside = tempfile::tempdir().unwrap();
        let outside_key = outside.path().join("id_ed25519");
        fs::write(&outside_key, b"key").unwrap();
        host.identity_file = outside_key;
        host.known_hosts = key;
        let error = host
            .validate_outside(&[root.path().to_path_buf()])
            .unwrap_err();
        assert_eq!(error.field.as_deref(), Some("ssh.hosts.github.known_hosts"));
    }
}
