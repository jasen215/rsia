//! The collaborators a caching service is assembled from.
//!
//! [`SystemBuilders`] is the production builder factory. The remaining types
//! never touch the host file system, so the cache and probe-order tests do not
//! depend on an installed backend.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_extension::{
    CallCtx, Sandbox, SandboxEnforcement, SandboxError, SandboxOutput, SandboxRequest, SeamFuture,
};

use super::backend::{CandidateBuilder, HandleProtected, SystemCandidateBuilder};
use super::git::HostAuthorProbe;
use super::launcher::{Launcher, LauncherKind, Locator, RejectReason};
use super::platform::Platform;
use super::{RuleSet, SandboxBackend, SandboxConfig, SandboxPaths};

/// Builds the candidate builder for one configuration.
///
/// A service derives a child per session configuration; the factory lets the
/// child rebuild the production collaborators against its own config while
/// sharing the process-wide seams.
pub(super) trait BuilderFactory: Send + Sync {
    /// Build the candidate builder for `config`.
    fn build(
        &self,
        config: &SandboxConfig,
        host_author: Arc<dyn HostAuthorProbe>,
        cli: Option<&Path>,
        credential_gh: Option<&Path>,
        protected: Option<HandleProtected>,
    ) -> Arc<dyn CandidateBuilder>;
}

/// The production builder factory.
pub(super) struct SystemBuilders {
    pub(super) platform: Platform,
    pub(super) locator: Arc<dyn Locator>,
    pub(super) paths: SandboxPaths,
    pub(super) workspace_cwd: PathBuf,
}

impl SystemBuilders {
    pub(super) fn new(platform: Platform, locator: Arc<dyn Locator>, paths: SandboxPaths) -> Self {
        Self {
            platform,
            locator,
            paths,
            workspace_cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")),
        }
    }
}

impl BuilderFactory for SystemBuilders {
    fn build(
        &self,
        config: &SandboxConfig,
        host_author: Arc<dyn HostAuthorProbe>,
        cli: Option<&Path>,
        credential_gh: Option<&Path>,
        protected: Option<HandleProtected>,
    ) -> Arc<dyn CandidateBuilder> {
        let supervisor = match config.network_egress {
            super::NetworkEgress::Proxy => cli.map(Path::to_path_buf),
            _ => None,
        };
        Arc::new(
            SystemCandidateBuilder {
                platform: self.platform,
                workspace_cwd: self.workspace_cwd.clone(),
                locator: Arc::clone(&self.locator),
                data_root: self.paths.data_root.clone(),
                probe_timeout_ms: config.probe_timeout_ms,
                supervisor,
                host_author,
                credential_gh: credential_gh.map(Path::to_path_buf),
                protected: None,
            }
            .with_protected(protected),
        )
    }
}

/// A factory that ignores the configuration and returns one fixed builder.
pub(super) struct FixedBuilderFactory(pub(super) Arc<dyn CandidateBuilder>);

impl BuilderFactory for FixedBuilderFactory {
    fn build(
        &self,
        _config: &SandboxConfig,
        _host_author: Arc<dyn HostAuthorProbe>,
        _cli: Option<&Path>,
        _credential_gh: Option<&Path>,
        _protected: Option<HandleProtected>,
    ) -> Arc<dyn CandidateBuilder> {
        Arc::clone(&self.0)
    }
}

/// A locator that always finds the launcher, for tests.
pub(super) struct AlwaysLocator;

impl Locator for AlwaysLocator {
    fn locate(
        &self,
        backend: SandboxBackend,
        _platform: Platform,
        _cwd: &std::path::Path,
        _timeout_ms: u64,
    ) -> Result<Launcher, RejectReason> {
        Ok(Launcher {
            path: PathBuf::from("/usr/bin/bwrap"),
            kind: kind_of(backend),
            version: Some("0.9.0".to_owned()),
        })
    }
}

/// A locator that resolves exactly one configured launcher path.
pub(super) struct FixedLauncherLocator {
    path: PathBuf,
}

impl FixedLauncherLocator {
    /// Resolve exactly `path`, whatever the backend asks for.
    pub(super) fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Locator for FixedLauncherLocator {
    fn locate(
        &self,
        backend: SandboxBackend,
        _platform: Platform,
        _cwd: &std::path::Path,
        _timeout_ms: u64,
    ) -> Result<Launcher, RejectReason> {
        Ok(Launcher {
            path: self.path.clone(),
            kind: kind_of(backend),
            version: None,
        })
    }
}

/// The launcher kind a backend pairs with.
const fn kind_of(backend: SandboxBackend) -> LauncherKind {
    match backend {
        SandboxBackend::Seatbelt => LauncherKind::Seatbelt,
        _ => LauncherKind::Bubblewrap,
    }
}

/// A builder whose sandbox answers the self-test canaries correctly, for tests.
pub(super) struct SelfTestPassBuilder;

impl CandidateBuilder for SelfTestPassBuilder {
    fn build(
        &self,
        _backend: SandboxBackend,
        _ruleset: &RuleSet,
        _config: &SandboxConfig,
    ) -> Result<Arc<dyn Sandbox>, RejectReason> {
        Ok(Arc::new(SelfTestPassSandbox))
    }
}

/// A builder that records every ruleset it is handed and can fail on demand.
#[cfg(test)]
#[derive(Default)]
pub(super) struct SpyBuilder {
    calls: std::sync::atomic::AtomicUsize,
    fail: std::sync::atomic::AtomicBool,
    writes: std::sync::Mutex<Vec<Vec<PathBuf>>>,
}

#[cfg(test)]
impl SpyBuilder {
    pub(super) fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(super) fn set_fail(&self, fail: bool) {
        self.fail.store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    pub(super) fn writes(&self) -> Vec<Vec<PathBuf>> {
        self.writes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
impl CandidateBuilder for SpyBuilder {
    fn build(
        &self,
        _backend: SandboxBackend,
        ruleset: &RuleSet,
        _config: &SandboxConfig,
    ) -> Result<Arc<dyn Sandbox>, RejectReason> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.writes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(ruleset.write.clone());
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(RejectReason {
                code: "spy_rejected",
                detail: "injected builder failure".to_owned(),
            });
        }
        Ok(Arc::new(SelfTestPassSandbox))
    }
}

/// A sandbox that passes the self-test (including the spec 139 egress leg)
/// without isolating anything.
pub(super) struct SelfTestPassSandbox;

impl Sandbox for SelfTestPassSandbox {
    fn execute(
        &self,
        req: SandboxRequest,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<SandboxOutput, SandboxError>> {
        // The allow canary is the only leg whose path names `allowed`. The
        // egress leg (spec 139) runs `/usr/bin/perl -e <loopback script>`, so
        // recognise it by its launcher and report the round trip completed.
        // Without this a `NetworkEgress::Allow` probe rejects every candidate
        // and reports `Unavailable` instead of the file-only promise it models.
        let launcher = req.argv.first().map(String::as_str).unwrap_or_default();
        let target = req.argv.get(1).cloned().unwrap_or_default();
        let output = if target.contains("allowed") || launcher == "/usr/bin/perl" {
            SandboxOutput::new(0, b"canary\n".to_vec(), Vec::new())
        } else if target.starts_with("/proc/") {
            // The Linux process canary reads the host daemon's
            // `/proc/<pid>/cmdline`. An isolated pid namespace answers ENOENT,
            // and that is the only answer `selftest::process_verdict` accepts:
            // EACCES still proves the host `/proc` is mounted.
            SandboxOutput::new(
                1,
                Vec::new(),
                format!("cat: {target}: No such file or directory").into_bytes(),
            )
        } else {
            SandboxOutput::new(1, Vec::new(), b"Permission denied".to_vec())
        };
        Box::pin(async move { Ok(output) })
    }

    fn enforcement(&self) -> SandboxEnforcement {
        SandboxEnforcement::Full
    }
}
