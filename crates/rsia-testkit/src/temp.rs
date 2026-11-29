//! Temporary data roots.

#![expect(
    clippy::panic,
    reason = "creating a fixture root is test setup; a failure there has no recovery path"
)]

use std::path::{Path, PathBuf};

/// A temporary directory used as an RSIA data root.
///
/// The directory is removed on `close`, on `Drop`, or kept by `persist`.
/// `Drop` never panics: a removal failure is printed so the original test
/// failure stays visible.
#[derive(Debug)]
pub struct TempDataDir {
    inner: Option<tempfile::TempDir>,
}

impl TempDataDir {
    /// Creates a temporary root.
    ///
    /// # Panics
    ///
    /// Panics when the system cannot create a temporary directory.
    #[must_use]
    pub fn new(prefix: &str) -> Self {
        Self::try_new(prefix).unwrap_or_else(|error| {
            panic!("failed to create temporary data dir with prefix `{prefix}`: {error}")
        })
    }

    /// Creates a temporary root, returning the OS error instead of panicking.
    ///
    /// # Errors
    ///
    /// Returns the `tempfile` error when creation fails.
    pub fn try_new(prefix: &str) -> std::io::Result<Self> {
        tempfile::Builder::new()
            .prefix(prefix)
            .tempdir()
            .map(|inner| Self { inner: Some(inner) })
    }

    /// The root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        self.inner
            .as_ref()
            .expect("TempDataDir is only empty after close or persist")
            .path()
    }

    /// Keeps the directory and returns its path.
    #[must_use]
    pub fn persist(mut self) -> PathBuf {
        self.inner
            .take()
            .expect("TempDataDir is only empty after close or persist")
            .keep()
    }

    /// Removes the directory now.
    ///
    /// # Errors
    ///
    /// Returns the removal error.
    pub fn close(mut self) -> std::io::Result<()> {
        match self.inner.take() {
            Some(inner) => inner.close(),
            None => Ok(()),
        }
    }
}

impl Drop for TempDataDir {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let path = inner.path().to_path_buf();
            if let Err(error) = inner.close() {
                eprintln!(
                    "rsia-testkit: failed to remove temporary data dir {}: {error}",
                    path.display()
                );
            }
        }
    }
}
