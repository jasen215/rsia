//! Per-execution Unix socket lifecycle shared by credential forwarding and the
//! SSH agent relay.
//!
//! One guard owns the bound socket, makes it owner-only, aborts its server task
//! when dropped, and removes the path. Callers supply only the accept loop.

use std::path::{Path, PathBuf};

/// The libc `sun_path` bound, including the terminating NUL.
pub const SUN_PATH_MAX: usize = 103;

/// Whether `path` fits the Unix socket address bound.
#[must_use]
pub fn path_fits(path: &Path) -> bool {
    path.as_os_str().len() < SUN_PATH_MAX
}

/// One execution's bound Unix socket.
#[cfg(unix)]
pub struct ExecSocket {
    task: tokio::task::JoinHandle<()>,
    path: PathBuf,
}

#[cfg(unix)]
impl ExecSocket {
    /// Bind `path`, restrict it to the owner, and start `serve` with the
    /// listener.
    ///
    /// # Errors
    ///
    /// Returns the bind or permission error when the socket cannot be created.
    pub async fn spawn<F, Fut>(path: &Path, serve: F) -> std::io::Result<Self>
    where
        F: FnOnce(tokio::net::UnixListener) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        use std::os::unix::fs::PermissionsExt as _;

        let listener = tokio::net::UnixListener::bind(path)?;
        if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(path);
            return Err(error);
        }
        let task = tokio::spawn(serve(listener));
        Ok(Self {
            task,
            path: path.to_path_buf(),
        })
    }
}

#[cfg(unix)]
impl Drop for ExecSocket {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn the_sun_path_budget_counts_the_nul_byte() {
        assert!(path_fits(Path::new(&"a".repeat(102))));
        assert!(!path_fits(Path::new(&"a".repeat(103))));
    }

    #[tokio::test]
    async fn the_socket_is_owner_only_and_removed_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".a");
        let socket = ExecSocket::spawn(&path, |listener| async move {
            let _ = listener.accept().await;
        })
        .await
        .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        drop(socket);
        assert!(!path.exists());
    }
}
