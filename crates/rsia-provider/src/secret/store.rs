//! The managed, encrypted credential store for `store:` references (spec 33).
//!
//! Every entry lives in one TOML file under `<root>/secrets/credentials`, with
//! each value sealed by ChaCha20-Poly1305 under a 32-byte key in
//! `<root>/secrets/master_key`. The directory, both files, and the write lock
//! are private: a looser mode or a foreign owner is reported as
//! [`SecretError::Insecure`] and never read.
//!
//! A `put` or `delete` holds an exclusive `flock` on
//! `<root>/secrets/credentials.lock` across the whole read-modify-write, so
//! concurrent writers cannot lose each other's entries. The new document is
//! written to a unique temporary file, synced, renamed over `credentials`, and
//! the directory is synced, so a reader never sees a torn file.

use std::path::{Path, PathBuf};

#[cfg(not(unix))]
use rsia_extension::SecretValue;

use crate::secret::{SecretError, SecretSource};
#[cfg(not(unix))]
use crate::secret::{SecretState, SecretStore};

/// The directory under the data root that holds the key and credentials.
pub const SECRETS_DIR: &str = "secrets";

/// The file holding the raw 32-byte store key.
pub const MASTER_KEY_FILE: &str = "master_key";

/// The TOML file holding the encrypted entries.
pub const CREDENTIALS_FILE: &str = "credentials";

/// The file whose exclusive lock serializes writers.
pub const WRITE_LOCK_FILE: &str = "credentials.lock";

/// The exact length of the store key, in bytes.
pub const MASTER_KEY_BYTES: usize = 32;

/// The sealed-value prefix; anything else is corrupt.
const CIPHERTEXT_PREFIX: &str = "rsenc1:";

/// The ChaCha20-Poly1305 nonce length, in bytes.
const NONCE_BYTES: usize = 12;

/// The file format version this build writes.
const FORMAT_VERSION: u32 = 1;

/// A hard ceiling on the credentials document, far above any real store.
const MAX_CREDENTIALS_BYTES: u64 = 16 * 1024 * 1024;

/// The state of `<root>/secrets` as the doctor sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretDirState {
    /// The directory does not exist yet.
    Absent,
    /// The directory, key, and credentials are usable.
    Ready,
    /// A file or directory has loose permissions or a foreign owner.
    Insecure,
    /// The directory has no key yet, so nothing has been stored.
    MissingKey,
    /// A key or credentials document exists but cannot be used.
    Corrupt,
}

/// A [`SecretStore`] over the managed, encrypted credential directory.
#[derive(Debug, Clone)]
pub struct StoreSecretStore {
    root: PathBuf,
}

impl StoreSecretStore {
    /// Creates a store rooted at the daemon data root.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The directory holding the key and credentials.
    #[must_use]
    pub fn secrets_dir(&self) -> PathBuf {
        self.root.join(SECRETS_DIR)
    }

    fn credentials_path(&self) -> PathBuf {
        self.secrets_dir().join(CREDENTIALS_FILE)
    }

    fn master_key_path(&self) -> PathBuf {
        self.secrets_dir().join(MASTER_KEY_FILE)
    }

    fn lock_path(&self) -> PathBuf {
        self.secrets_dir().join(WRITE_LOCK_FILE)
    }
}

/// The on-disk credentials document.
#[derive(serde::Serialize, serde::Deserialize)]
struct CredentialsFile {
    version: u32,
    #[serde(default)]
    entries: Vec<CredentialEntry>,
}

/// One sealed entry: a stable id and the `rsenc1:` ciphertext.
#[derive(serde::Serialize, serde::Deserialize)]
struct CredentialEntry {
    id: String,
    value: String,
}

impl CredentialsFile {
    fn empty() -> Self {
        Self {
            version: FORMAT_VERSION,
            entries: Vec::new(),
        }
    }
}

/// The entry id a source names, rejecting sources that are not `store:`.
fn entry_id(source: &SecretSource) -> Result<&str, SecretError> {
    match source {
        SecretSource::Store { entry_id } => Ok(entry_id),
        _ => Err(SecretError::Backend),
    }
}

#[cfg(unix)]
mod unix {
    use std::fs::{File, Metadata, OpenOptions, symlink_metadata};
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use base64::Engine as _;
    use chacha20poly1305::aead::Aead;
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
    use rustix::fs::{FlockOperation, Mode, OFlags};

    use rsia_extension::SecretValue;

    use crate::secret::{
        MAX_SECRET_BYTES, SecretError, SecretSource, SecretState, SecretStore, StoreSecretStore,
    };

    use super::{
        CIPHERTEXT_PREFIX, CREDENTIALS_FILE, CredentialEntry, CredentialsFile, FORMAT_VERSION,
        MASTER_KEY_BYTES, MASTER_KEY_FILE, MAX_CREDENTIALS_BYTES, NONCE_BYTES, SecretDirState,
        entry_id,
    };

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn euid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// Rejects a directory that is a symlink, not a directory, loose, or foreign.
    fn check_secrets_dir(dir: &Path) -> Result<(), SecretError> {
        let meta = std::fs::symlink_metadata(dir).map_err(|error| map_io(&error))?;
        if !meta.is_dir() {
            return Err(SecretError::Corrupt);
        }
        check_private(&meta, true)
    }

    /// Rejects loose permission bits or a foreign owner.
    fn check_private(meta: &Metadata, directory: bool) -> Result<(), SecretError> {
        if meta.mode() & 0o077 != 0 {
            return Err(SecretError::Insecure);
        }
        if meta.uid() != euid() {
            return Err(SecretError::Insecure);
        }
        if directory && !meta.is_dir() {
            return Err(SecretError::Corrupt);
        }
        Ok(())
    }

    /// Opens a file without following a final symlink.
    fn open_no_follow(path: &Path, flags: OFlags) -> Result<File, SecretError> {
        let fd = rustix::fs::open(
            path,
            flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(map_errno)?;
        Ok(File::from(fd))
    }

    /// Reads the key, requiring a regular, private, exactly-32-byte file.
    fn load_key(path: &Path) -> Result<[u8; MASTER_KEY_BYTES], SecretError> {
        // Callers only reach this once `credentials` exists, so an absent key
        // means the store lost its key, not that it is empty.
        let mut file = open_no_follow(path, OFlags::RDONLY).map_err(|error| match error {
            SecretError::NotFound => SecretError::Corrupt,
            other => other,
        })?;
        let meta = file.metadata().map_err(|error| map_io(&error))?;
        if !meta.is_file() || meta.len() != MASTER_KEY_BYTES as u64 {
            return Err(SecretError::Corrupt);
        }
        check_private(&meta, false)?;
        let mut key = [0_u8; MASTER_KEY_BYTES];
        file.read_exact(&mut key)
            .map_err(|_| SecretError::Corrupt)?;
        Ok(key)
    }

    /// Loads the credentials document, validating its ownership and mode.
    fn load_document(path: &Path) -> Result<CredentialsFile, SecretError> {
        let mut file = open_no_follow(path, OFlags::RDONLY)?;
        let meta = file.metadata().map_err(|error| map_io(&error))?;
        if !meta.is_file() || meta.len() > MAX_CREDENTIALS_BYTES {
            return Err(SecretError::Corrupt);
        }
        check_private(&meta, false)?;
        let mut bytes = Vec::with_capacity(meta.len().min(4096) as usize);
        file.read_to_end(&mut bytes)
            .map_err(|error| map_io(&error))?;
        let text = std::str::from_utf8(&bytes).map_err(|_| SecretError::Corrupt)?;
        let document: CredentialsFile = toml::from_str(text).map_err(|_| SecretError::Corrupt)?;
        if document.version != FORMAT_VERSION {
            return Err(SecretError::Corrupt);
        }
        Ok(document)
    }

    /// Opens and validates the write-lock file, then takes the exclusive lock.
    ///
    /// The returned handle owns the lock; dropping it releases it.
    fn lock_for_write(path: &Path) -> Result<File, SecretError> {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32);
        let file = options.open(path).map_err(|error| map_io(&error))?;
        let meta = file.metadata().map_err(|error| map_io(&error))?;
        if !meta.is_file() {
            return Err(SecretError::Insecure);
        }
        check_private(&meta, false)?;
        rustix::fs::flock(&file, FlockOperation::LockExclusive)
            .map_err(|_| SecretError::Backend)?;
        Ok(file)
    }

    /// Decrypts one sealed value.
    fn open_value(key: &[u8; MASTER_KEY_BYTES], sealed: &str) -> Result<SecretValue, SecretError> {
        let encoded = sealed
            .strip_prefix(CIPHERTEXT_PREFIX)
            .ok_or(SecretError::Corrupt)?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| SecretError::Corrupt)?;
        if bytes.len() < NONCE_BYTES + 16 {
            return Err(SecretError::Corrupt);
        }
        let (nonce, ciphertext) = bytes.split_at(NONCE_BYTES);
        let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| SecretError::Corrupt)?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce), ciphertext)
            .map_err(|_| SecretError::Corrupt)?;
        let text = String::from_utf8(plaintext).map_err(|_| SecretError::Corrupt)?;
        if text.len() > MAX_SECRET_BYTES {
            return Err(SecretError::Corrupt);
        }
        Ok(SecretValue::new(text))
    }

    /// Seals one plaintext value under a fresh nonce.
    fn seal_value(
        key: &[u8; MASTER_KEY_BYTES],
        value: &SecretValue,
    ) -> Result<String, SecretError> {
        let mut nonce = [0_u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|_| SecretError::Backend)?;
        let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| SecretError::Backend)?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), value.expose().as_bytes())
            .map_err(|_| SecretError::Backend)?;
        let mut sealed = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ciphertext);
        Ok(format!(
            "{CIPHERTEXT_PREFIX}{}",
            base64::engine::general_purpose::STANDARD.encode(sealed)
        ))
    }

    /// Writes the document to a unique temp file, then renames it into place.
    fn store_document(dir: &Path, document: &CredentialsFile) -> Result<(), SecretError> {
        let text = toml::to_string(document).map_err(|_| SecretError::Backend)?;
        let path = dir.join(temp_name());
        let result = write_and_rename(dir, &path, text.as_bytes());
        if result.is_err() {
            let _ = std::fs::remove_file(&path);
        }
        result
    }

    fn temp_name() -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        format!(
            ".{CREDENTIALS_FILE}.{}.{nanos}.{counter}",
            std::process::id()
        )
    }

    fn write_and_rename(dir: &Path, path: &Path, bytes: &[u8]) -> Result<(), SecretError> {
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32);
        let mut file = options.open(path).map_err(|error| map_io(&error))?;
        file.write_all(bytes).map_err(|error| map_io(&error))?;
        file.sync_all().map_err(|error| map_io(&error))?;
        drop(file);
        std::fs::rename(path, dir.join(CREDENTIALS_FILE)).map_err(|error| map_io(&error))?;
        File::open(dir)
            .and_then(|handle| handle.sync_all())
            .map_err(|error| map_io(&error))
    }

    /// Creates the key with `O_EXCL`, returning it after a sync.
    fn create_key(path: &Path) -> Result<[u8; MASTER_KEY_BYTES], SecretError> {
        let mut key = [0_u8; MASTER_KEY_BYTES];
        getrandom::fill(&mut key).map_err(|_| SecretError::Backend)?;
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32);
        let mut file = options.open(path).map_err(|error| map_io(&error))?;
        let written = file
            .write_all(&key)
            .and_then(|()| file.sync_all())
            .map_err(|error| map_io(&error));
        if written.is_err() {
            drop(file);
            let _ = std::fs::remove_file(path);
        }
        written?;
        Ok(key)
    }

    /// Resolves the key for a write: load, create, or fail on a lost key.
    fn key_for_write(
        key_path: &Path,
        credentials_exist: bool,
    ) -> Result<[u8; MASTER_KEY_BYTES], SecretError> {
        match symlink_metadata(key_path) {
            Ok(meta) => {
                if !meta.is_file() || meta.len() != MASTER_KEY_BYTES as u64 {
                    return Err(SecretError::Corrupt);
                }
                check_private(&meta, false)?;
                load_key(key_path)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                if credentials_exist {
                    return Err(SecretError::Corrupt);
                }
                create_key(key_path)
            }
            Err(_) => Err(SecretError::Backend),
        }
    }

    /// Reads one entry value; `Ok(None)` means the entry is absent.
    fn read_entry(
        dir: &Path,
        credentials: &Path,
        key_path: &Path,
        id: &str,
    ) -> Result<Option<SecretValue>, SecretError> {
        if !path_exists(dir)? {
            return Ok(None);
        }
        check_secrets_dir(dir)?;
        if !path_exists(credentials)? {
            return Ok(None);
        }
        let document = load_document(credentials)?;
        let Some(entry) = document.entries.iter().find(|entry| entry.id == id) else {
            return Ok(None);
        };
        let key = load_key(key_path)?;
        open_value(&key, &entry.value).map(Some)
    }

    fn create_secrets_dir(dir: &Path) -> Result<(), SecretError> {
        match std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
        {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(map_io(&error)),
        }
        check_secrets_dir(dir)
    }

    /// Distinguishes "absent" from a stat failure that must not be mistaken
    /// for an empty store.
    fn path_exists(path: &Path) -> Result<bool, SecretError> {
        match symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(map_io(&error)),
        }
    }

    impl SecretStore for StoreSecretStore {
        fn get(&self, source: &SecretSource) -> Result<SecretValue, SecretError> {
            let id = entry_id(source)?;
            match read_entry(
                &self.secrets_dir(),
                &self.credentials_path(),
                &self.master_key_path(),
                id,
            )? {
                Some(value) => Ok(value),
                None => Err(SecretError::NotFound),
            }
        }

        fn put(&self, source: &SecretSource, value: SecretValue) -> Result<(), SecretError> {
            let id = entry_id(source)?;
            if value.expose().len() > MAX_SECRET_BYTES {
                return Err(SecretError::Insecure);
            }
            let dir = self.secrets_dir();
            create_secrets_dir(&dir)?;
            let credentials = self.credentials_path();
            let key_path = self.master_key_path();
            let _lock = lock_for_write(&self.lock_path())?;

            let credentials_exist = path_exists(&credentials)?;
            let mut document = if credentials_exist {
                load_document(&credentials)?
            } else {
                CredentialsFile::empty()
            };
            let key = key_for_write(&key_path, credentials_exist)?;
            let sealed = seal_value(&key, &value)?;
            match document.entries.iter_mut().find(|entry| entry.id == id) {
                Some(entry) => entry.value = sealed,
                None => document.entries.push(CredentialEntry {
                    id: id.to_owned(),
                    value: sealed,
                }),
            }
            store_document(&dir, &document)
        }

        fn delete(&self, source: &SecretSource) -> Result<bool, SecretError> {
            let id = entry_id(source)?;
            let dir = self.secrets_dir();
            if !path_exists(&dir)? {
                return Ok(false);
            }
            check_secrets_dir(&dir)?;
            let _lock = lock_for_write(&self.lock_path())?;
            let credentials = self.credentials_path();
            if !path_exists(&credentials)? {
                return Ok(false);
            }
            let key_path = self.master_key_path();
            let mut document = load_document(&credentials)?;
            // A lost key is reported, matching the read path.
            load_key(&key_path)?;
            let before = document.entries.len();
            document.entries.retain(|entry| entry.id != id);
            if document.entries.len() == before {
                return Ok(false);
            }
            store_document(&dir, &document)?;
            Ok(true)
        }

        fn describe(&self, source: &SecretSource) -> Result<SecretState, SecretError> {
            let id = entry_id(source)?;
            let dir = self.secrets_dir();
            if !path_exists(&dir)? {
                return Ok(SecretState::Absent);
            }
            match read_entry(&dir, &self.credentials_path(), &self.master_key_path(), id)? {
                Some(_) => Ok(SecretState::Present),
                None => Ok(SecretState::Absent),
            }
        }
    }

    /// Classifies `<root>/secrets` for the doctor.
    pub(super) fn inspect(root: &Path) -> SecretDirState {
        let dir = root.join(super::SECRETS_DIR);
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            return SecretDirState::Absent;
        };
        if !meta.is_dir() {
            return SecretDirState::Corrupt;
        }
        if check_private(&meta, true).is_err() {
            return SecretDirState::Insecure;
        }
        let key_path = dir.join(MASTER_KEY_FILE);
        let credentials_path = dir.join(CREDENTIALS_FILE);
        let key = std::fs::symlink_metadata(&key_path).ok();
        let credentials = std::fs::symlink_metadata(&credentials_path).ok();

        match (&credentials, &key) {
            (None, None) => return SecretDirState::MissingKey,
            (Some(_), None) => return SecretDirState::Corrupt,
            _ => {}
        }
        if let Some(key) = &key {
            if !key.is_file() || key.len() != MASTER_KEY_BYTES as u64 {
                return SecretDirState::Corrupt;
            }
            if check_private(key, false).is_err() {
                return SecretDirState::Insecure;
            }
        }
        if credentials.is_some() {
            if let Ok(meta) = std::fs::symlink_metadata(&credentials_path)
                && check_private(&meta, false).is_err()
            {
                return SecretDirState::Insecure;
            }
            if load_document(&credentials_path).is_err() {
                return SecretDirState::Corrupt;
            }
        }
        SecretDirState::Ready
    }

    fn map_errno(error: rustix::io::Errno) -> SecretError {
        match error {
            rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR => SecretError::NotFound,
            rustix::io::Errno::ACCESS | rustix::io::Errno::PERM => SecretError::Denied,
            rustix::io::Errno::LOOP | rustix::io::Errno::NAMETOOLONG => SecretError::Insecure,
            _ => SecretError::Backend,
        }
    }

    fn map_io(error: &std::io::Error) -> SecretError {
        match error.kind() {
            ErrorKind::NotFound => SecretError::NotFound,
            ErrorKind::PermissionDenied => SecretError::Denied,
            _ => SecretError::Backend,
        }
    }
}

/// Classifies `<root>/secrets` without reading any value.
#[cfg(unix)]
#[must_use]
pub fn inspect_secrets_dir(root: &Path) -> SecretDirState {
    unix::inspect(root)
}

/// Classifies `<root>/secrets` without reading any value.
#[cfg(not(unix))]
#[must_use]
pub fn inspect_secrets_dir(root: &Path) -> SecretDirState {
    if root.join(SECRETS_DIR).is_dir() {
        SecretDirState::Ready
    } else {
        SecretDirState::Absent
    }
}

#[cfg(not(unix))]
impl SecretStore for StoreSecretStore {
    fn get(&self, source: &SecretSource) -> Result<SecretValue, SecretError> {
        entry_id(source)?;
        Err(SecretError::Unavailable)
    }

    fn put(&self, source: &SecretSource, _value: SecretValue) -> Result<(), SecretError> {
        entry_id(source)?;
        Err(SecretError::Unavailable)
    }

    fn delete(&self, source: &SecretSource) -> Result<bool, SecretError> {
        entry_id(source)?;
        Err(SecretError::Unavailable)
    }

    fn describe(&self, source: &SecretSource) -> Result<SecretState, SecretError> {
        entry_id(source)?;
        Ok(SecretState::Unsupported)
    }
}
