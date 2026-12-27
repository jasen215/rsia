//! The caching sandbox service (spec 53 §4.4 items 20 and 23, §4.5).
//!
//! The daemon owns one service. Startup runs the cheap probe. The first
//! `prepare` for a workspace runs the full self-tested probe and caches its
//! report and sandbox together; `security.status` reads that cache. `invalidate`
//! and `record_runner_fault` drop the entry so the next prepare probes again.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rsia_extension::{ProxyEndpoint, Sandbox, SandboxEnforcement};
use rsia_protocol::BlobRef;
use rsia_protocol::SandboxMode;
use rsia_protocol::methods::views::SandboxStatusView;
use rsia_protocol::security::ReadScope;

use super::backend::{CandidateBuilder, HandleProtected};
use super::bridge::{AlwaysReadyBridge, BridgeProbe, SystemBridgeProbe, locate_supervisor};
use super::cache::{ProbeCache, ProbeKey};
use super::clock::{Clock, SystemClock};
use super::config::{NetworkPolicy, SandboxConfig};
use super::env::{EnvView, SystemEnv};
use super::full_probe::{ProbeContext, ProbeResult, full_probe_with_writable};
use super::git::{HostAuthorProbe, NoHostAuthorProbe, SystemHostAuthorProbe};
use super::launcher::{Locator, SystemLocator};
use super::platform::{Platform, PlatformInfo};
use super::probe::cheap_report;
use super::protected_fs::mount_plan::SyntheticGuard;
use super::ruleset::{ProbeError, RuleSet, SandboxPaths};
use super::service_support::{
    AlwaysLocator, BuilderFactory, FixedBuilderFactory, FixedLauncherLocator, SelfTestPassBuilder,
    SystemBuilders,
};
use super::status::{unprobed_view, view_of};
use super::writable::EffectiveWritableRoots;
use super::{HostTools, NoopAudit, ProbeReport, SandboxAuditSink, SandboxBackend, SandboxFacts};
use crate::domain::WorkspaceRoot;
use crate::permissions::ExternalRoot;

/// A completed probe: the report and the sandbox it describes.
#[derive(Clone)]
pub struct SandboxSession {
    /// The report `security.status` and the tool gate read.
    pub report: Arc<ProbeReport>,
    /// The sandbox a selected backend executes through; absent for `None`.
    pub sandbox: Option<Arc<dyn Sandbox>>,
}

impl SandboxSession {
    fn from_result(result: ProbeResult) -> Self {
        Self {
            report: result.report,
            sandbox: result.sandbox,
        }
    }
}

/// The production bridge preflight.
///
/// A missing supervisor resolves to the bare name so the spawn fails at
/// preflight time with the fixed `supervisor` step, rather than silently
/// skipping the bridge.
fn system_bridge_probe(supervisor: Option<PathBuf>) -> Arc<dyn BridgeProbe> {
    Arc::new(SystemBridgeProbe {
        supervisor: supervisor.unwrap_or_else(|| PathBuf::from("rsia")),
    })
}

/// One session proxy as an execution needs it.
///
/// The endpoint is the host proxy's loopback listener; the socket is the
/// bridge transport a bubblewrap supervisor connects to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySession {
    /// The endpoint this execution must name.
    pub endpoint: ProxyEndpoint,
    /// The host proxy's unix socket, when it bound one.
    pub bridge_socket: Option<PathBuf>,
}

/// Whether the report was probed under the configuration's egress policy.
///
/// A cached report describes the policy it ran under. Serving one probed under
/// a different policy would describe capabilities the current configuration
/// never established, so `prepare` re-probes instead.
pub(super) fn egress_matches(report: &ProbeReport, config: &SandboxConfig) -> bool {
    config.permits_report(report)
}

/// The caching owner of the sandbox probe.
pub struct SandboxService {
    config: SandboxConfig,
    paths: SandboxPaths,
    info: PlatformInfo,
    locator: Arc<dyn Locator>,
    builder: Arc<dyn BuilderFactory>,
    env: Arc<dyn EnvView>,
    clock: Arc<dyn Clock>,
    audit: Arc<dyn SandboxAuditSink>,
    bridge: Arc<dyn BridgeProbe>,
    host_author: Arc<dyn HostAuthorProbe>,
    cli: Option<PathBuf>,
    credential_gh: Option<PathBuf>,
    cheap: Mutex<Option<Arc<ProbeReport>>>,
    cache: ProbeCache,
    children: Mutex<HashMap<BlobRef, Arc<SandboxService>>>,
    probe_count: AtomicUsize,
}

/// The collaborators a service is built from.
struct Seams {
    locator: Arc<dyn Locator>,
    builder: Arc<dyn BuilderFactory>,
    env: Arc<dyn EnvView>,
    clock: Arc<dyn Clock>,
    audit: Arc<dyn SandboxAuditSink>,
    bridge: Arc<dyn BridgeProbe>,
    host_author: Arc<dyn HostAuthorProbe>,
    cli: Option<PathBuf>,
    credential_gh: Option<PathBuf>,
}

impl SandboxService {
    /// The production service.
    #[must_use]
    pub fn new(
        config: SandboxConfig,
        paths: SandboxPaths,
        platform: PlatformInfo,
        audit: Arc<dyn SandboxAuditSink>,
        host_tools: HostTools,
    ) -> Self {
        let locator: Arc<dyn Locator> = Arc::new(SystemLocator::default());
        let builder = Arc::new(SystemBuilders::new(
            platform.platform,
            Arc::clone(&locator),
            paths.clone(),
        ));
        let cli = locate_supervisor();
        Self::with_parts(
            config,
            paths,
            platform,
            Seams {
                locator,
                builder,
                env: Arc::new(SystemEnv),
                clock: Arc::new(SystemClock),
                audit,
                bridge: system_bridge_probe(cli.clone()),
                host_author: Arc::new(SystemHostAuthorProbe::new(host_tools.git)),
                cli,
                credential_gh: host_tools.gh,
            },
        )
    }

    /// A deterministic service for tests: the locator always finds a launcher
    /// and the builder returns a sandbox that passes the self-test, so the
    /// cache tests never depend on an installed backend.
    #[must_use]
    pub fn for_test(config: SandboxConfig, paths: SandboxPaths, platform: PlatformInfo) -> Self {
        Self::with_parts(
            config,
            paths,
            platform,
            Seams {
                locator: Arc::new(AlwaysLocator),
                builder: Arc::new(FixedBuilderFactory(Arc::new(SelfTestPassBuilder))),
                env: Arc::new(SystemEnv),
                clock: Arc::new(SystemClock),
                audit: Arc::new(NoopAudit),
                bridge: Arc::new(AlwaysReadyBridge),
                host_author: Arc::new(NoHostAuthorProbe),
                cli: locate_supervisor(),
                credential_gh: None,
            },
        )
    }

    /// A service with the real launcher search and an injected environment.
    #[must_use]
    pub fn for_test_with_env(
        config: SandboxConfig,
        paths: SandboxPaths,
        platform: PlatformInfo,
        env: Arc<dyn EnvView>,
    ) -> Self {
        let locator: Arc<dyn Locator> = Arc::new(SystemLocator::with_env(Arc::clone(&env)));
        let builder = Arc::new(SystemBuilders::new(
            platform.platform,
            Arc::clone(&locator),
            paths.clone(),
        ));
        Self::with_parts(
            config,
            paths,
            platform,
            Seams {
                locator,
                builder,
                env,
                clock: Arc::new(SystemClock),
                audit: Arc::new(NoopAudit),
                bridge: Arc::new(AlwaysReadyBridge),
                host_author: Arc::new(NoHostAuthorProbe),
                cli: locate_supervisor(),
                credential_gh: None,
            },
        )
    }

    /// A service whose launcher search is replaced by one fixed path.
    #[must_use]
    pub fn for_test_with_launcher(
        config: SandboxConfig,
        paths: SandboxPaths,
        platform: PlatformInfo,
        launcher: PathBuf,
    ) -> Self {
        let locator: Arc<dyn Locator> = Arc::new(FixedLauncherLocator::new(launcher));
        let builder = Arc::new(SystemBuilders::new(
            platform.platform,
            Arc::clone(&locator),
            paths.clone(),
        ));
        Self::with_parts(
            config,
            paths,
            platform,
            Seams {
                locator,
                builder,
                env: Arc::new(SystemEnv),
                clock: Arc::new(SystemClock),
                audit: Arc::new(NoopAudit),
                bridge: Arc::new(AlwaysReadyBridge),
                host_author: Arc::new(NoHostAuthorProbe),
                cli: locate_supervisor(),
                credential_gh: None,
            },
        )
    }

    /// Replace the candidate builder on a service this test constructed.
    ///
    /// A test hook: the cache race tests need a builder that can pause inside a
    /// probe. Production never calls it.
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_builder(mut self, builder: Arc<dyn CandidateBuilder>) -> Self {
        self.builder = Arc::new(FixedBuilderFactory(builder));
        self
    }

    /// Replace the bridge preflight on a service this test constructed.
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_bridge(mut self, bridge: Arc<dyn BridgeProbe>) -> Self {
        self.bridge = bridge;
        self
    }

    /// Replace the host identity probe on a service this test constructed.
    ///
    /// A test hook: the acceptance tests inject a fixed identity so they never
    /// read or depend on the test machine's `~/.gitconfig`.
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_host_author(mut self, probe: Arc<dyn HostAuthorProbe>) -> Self {
        self.host_author = probe;
        self
    }

    /// Replace the resolved `rsia` executable on a service this test built.
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_cli(mut self, cli: Option<PathBuf>) -> Self {
        self.cli = cli;
        self
    }

    /// Replace the host `gh` executable on a service this test built.
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_credential_gh(mut self, gh: PathBuf) -> Self {
        self.credential_gh = Some(gh);
        self
    }

    /// Replace the failed-report TTL on a service this test constructed.
    ///
    /// A test hook: the recovery test needs a TTL short enough to observe.
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_failed_probe_ttl(mut self, ttl: std::time::Duration) -> Self {
        self.cache.set_failed_ttl(ttl);
        self
    }

    fn with_parts(
        config: SandboxConfig,
        paths: SandboxPaths,
        info: PlatformInfo,
        seams: Seams,
    ) -> Self {
        Self {
            config,
            paths,
            info,
            locator: seams.locator,
            builder: seams.builder,
            env: seams.env,
            clock: seams.clock,
            audit: seams.audit,
            bridge: seams.bridge,
            host_author: seams.host_author,
            cli: seams.cli,
            credential_gh: seams.credential_gh,
            cheap: Mutex::new(None),
            cache: ProbeCache::new(),
            children: Mutex::new(HashMap::new()),
            probe_count: AtomicUsize::new(0),
        }
    }

    /// Run the cheap startup probe and store its report.
    ///
    /// Called by daemon startup, before any workspace root exists.
    pub fn cheap_probe(&self) -> Arc<ProbeReport> {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        let report = Arc::new(cheap_report(
            &self.config,
            &self.info,
            self.locator.as_ref(),
            &cwd,
            self.clock.as_ref(),
        ));
        if let Ok(mut slot) = self.cheap.lock() {
            *slot = Some(Arc::clone(&report));
        }
        report
    }

    /// The configuration this service probes under.
    #[must_use]
    pub fn config(&self) -> &SandboxConfig {
        &self.config
    }

    /// The instance data root, which owns the per-call private directories.
    #[must_use]
    pub fn data_root(&self) -> &Path {
        &self.paths.data_root
    }

    /// The child service for `config`, creating it once per distinct config.
    ///
    /// A child shares this service's platform, paths, locator, environment,
    /// clock, audit sink, and bridge preflight, but keeps its own probe cache
    /// and counter, so two session policies can never serve each other's
    /// report. An equal configuration returns this service unchanged.
    #[must_use]
    pub fn for_config(self: &Arc<Self>, config: &SandboxConfig) -> Arc<Self> {
        if config == &self.config {
            return Arc::clone(self);
        }
        let hash = config.hash();
        if let Some(child) = self
            .children
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&hash)
        {
            return Arc::clone(child);
        }
        let child = Arc::new(Self::with_parts(
            config.clone(),
            self.paths.clone(),
            self.info.clone(),
            Seams {
                locator: Arc::clone(&self.locator),
                builder: Arc::clone(&self.builder),
                env: Arc::clone(&self.env),
                clock: Arc::clone(&self.clock),
                audit: Arc::clone(&self.audit),
                bridge: Arc::clone(&self.bridge),
                host_author: Arc::clone(&self.host_author),
                cli: self.cli.clone(),
                credential_gh: self.credential_gh.clone(),
            },
        ));
        let mut children = self
            .children
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(children.entry(hash).or_insert(child))
    }

    /// Returns the service for `config` with `read_scope` injected.
    ///
    /// When the configuration already carries `read_scope`, this delegates
    /// without cloning, so the common scoped path stays allocation-free
    /// (spec 309 §2.1).
    #[must_use]
    pub fn for_config_with_read_scope(
        self: &Arc<Self>,
        config: &SandboxConfig,
        read_scope: ReadScope,
    ) -> Arc<Self> {
        if config.read_scope == read_scope {
            return self.for_config(config);
        }
        let mut config = config.clone();
        config.read_scope = read_scope;
        self.for_config(&config)
    }

    /// Return the cached session for this workspace and mode, probing on a miss.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] when the ruleset cannot be built.
    pub async fn prepare(
        &self,
        roots: &[WorkspaceRoot],
        mode: SandboxMode,
    ) -> Result<SandboxSession, ProbeError> {
        self.prepare_with_proxy(roots, mode, None).await
    }

    /// Return the cached session, starting the probe with `proxy` when the
    /// egress policy needs an endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] when the ruleset cannot be built, or when a
    /// `proxy` policy is prepared without an endpoint on a host that needs one.
    /// A container posture never bridges, so it reports the deferred bridge
    /// instead of failing the preparation.
    pub async fn prepare_with_proxy(
        &self,
        roots: &[WorkspaceRoot],
        mode: SandboxMode,
        proxy: Option<ProxySession>,
    ) -> Result<SandboxSession, ProbeError> {
        self.prepare_with_protected(roots, mode, proxy, None).await
    }

    /// Return the cached session, optionally attaching the turn's frozen
    /// protected-write view to the prepared handle (spec 278 §4.1).
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] when the ruleset cannot be built, the probe fails,
    /// or the handle cannot be rebuilt with the protected view.
    pub async fn prepare_with_protected(
        &self,
        roots: &[WorkspaceRoot],
        mode: SandboxMode,
        proxy: Option<ProxySession>,
        protected: Option<HandleProtected>,
    ) -> Result<SandboxSession, ProbeError> {
        let writable =
            EffectiveWritableRoots::resolve(roots, mode, &self.config.extra_write_paths, &[], None);
        let (session, _writable) = self
            .prepare_with_writable(roots, mode, proxy, protected, &writable)
            .await?;
        Ok(session)
    }

    /// Prepare one turn from a caller-supplied writable snapshot.
    ///
    /// The baseline snapshot drives the probe and is cached unchanged; the
    /// returned snapshot carries the selected backend's private temp, and the
    /// returned sandbox is rebuilt from that same snapshot whenever a private
    /// temp or protected attach applies.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] when the ruleset cannot be built, the probe fails,
    /// or the handle cannot be rebuilt from the actual snapshot.
    pub async fn prepare_with_writable(
        &self,
        roots: &[WorkspaceRoot],
        mode: SandboxMode,
        proxy: Option<ProxySession>,
        protected: Option<HandleProtected>,
        baseline: &EffectiveWritableRoots,
    ) -> Result<(SandboxSession, EffectiveWritableRoots), ProbeError> {
        // Warn-only crash sweep of orphaned synthetic placeholders from dead sessions.
        // Only relevant when protected writes are active (Bubblewrap with a carrier).
        if protected.is_some() {
            let exec_base = super::writable::exec_base(&self.paths.data_root);
            let swept = SyntheticGuard::sweep_orphans(&exec_base);
            if swept > 0 {
                tracing::warn!(
                    stage = "lifecycle",
                    swept,
                    exec_base = %exec_base.display(),
                    "swept orphaned synthetic placeholders from dead sessions"
                );
            }
        }
        if self.config.network_egress == super::NetworkEgress::Proxy
            && proxy.is_none()
            && !matches!(
                self.info.platform,
                Platform::Container | Platform::ContainerUnresolved
            )
        {
            return Err(ProbeError::Io {
                detail: "proxy_unavailable".to_owned(),
            });
        }
        let key = ProbeKey::new(
            self.info.platform,
            &self.config,
            roots,
            mode,
            &self.paths.data_root,
        );
        let probe = || async {
            self.probe_count.fetch_add(1, Ordering::Relaxed);
            self.run_full_probe(roots, mode, proxy.clone(), baseline)
                .await
        };
        let session = self.cache.get_or_probe(key.clone(), probe).await?;
        let session = if egress_matches(&session.report, &self.config) {
            session
        } else {
            // A stale policy: drop it and probe once more under the current config.
            self.invalidate();
            let session = self.cache.get_or_probe(key, probe).await?;
            if egress_matches(&session.report, &self.config) {
                session
            } else {
                // The probe cannot prove the current policy; never serve it.
                self.invalidate();
                return Err(ProbeError::Io {
                    detail: "network_egress_mismatch".to_owned(),
                });
            }
        };
        let actual = baseline
            .clone()
            .for_backend(session.report.selected, &self.paths.data_root);
        let protected =
            protected.map(|handle| handle.with_roots_fingerprint(actual.fingerprint.clone()));
        let needs_rebind = actual.private_temp.is_some() || protected.is_some();
        let session = if needs_rebind {
            self.rebind_with_writable(&session, roots, &[], mode, protected, &actual)?
        } else {
            session
        };
        Ok((session, actual))
    }

    /// The cached full report, or the cheap report before the first prepare.
    #[must_use]
    pub fn status_view(&self) -> Option<SandboxStatusView> {
        self.current_report()
            .map(|report| view_of(&report, &self.config))
    }

    /// The status view for this configuration, probed or not.
    ///
    /// Unlike [`Self::status_view`], this always yields a view: before any
    /// probe it states the requested policy and names the missing probe.
    #[must_use]
    pub fn session_status_view(&self) -> SandboxStatusView {
        self.status_view()
            .unwrap_or_else(|| unprobed_view(&self.config, self.clock.now()))
    }

    /// The model-visible facts for one turn under `mode`.
    ///
    /// A cheap report cannot prove the selected backend, its enforcement, or
    /// the egress policy, so this reads only the cache a full self-tested probe
    /// filled. It also requires that probe to have run under `mode`: facts from
    /// another mode describe a different ruleset. Before a matching full probe
    /// it returns `None`, and the policy segment then states the mode alone
    /// rather than implying facts that were never proved.
    #[must_use]
    pub fn facts(&self, mode: SandboxMode) -> Option<SandboxFacts> {
        self.cache.latest_for(mode).map(|report| SandboxFacts {
            mode,
            enforcement: report.enforcement,
            backend: report.selected,
            files: report.dimensions.files,
            network_egress: report.network_egress,
            proxy_hosts: (report.network_egress == super::NetworkEgress::Proxy).then(|| {
                self.config
                    .policy
                    .as_ref()
                    .map_or(0, NetworkPolicy::allow_count)
            }),
        })
    }

    /// Drop the cached probe; the next prepare self-tests again.
    pub fn invalidate(&self) {
        self.cache.invalidate();
    }

    /// Rebuilds the sandbox for the same report with `external` roots mounted.
    ///
    /// This reuses the probed backend and its report; it never self-tests
    /// again. `DangerFullAccess` returns the session unchanged, because no
    /// sandbox means the rules decide only whether to ask. A session without a
    /// sandbox is returned unchanged for the same reason.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] when the ruleset cannot be built or the selected
    /// backend cannot be rebuilt.
    pub fn rebind(
        &self,
        session: &SandboxSession,
        roots: &[WorkspaceRoot],
        external: &[ExternalRoot],
        mode: SandboxMode,
    ) -> Result<SandboxSession, ProbeError> {
        self.rebind_with_protected(session, roots, external, mode, None)
    }

    /// Rebuilds the sandbox for the same report from an explicit writable
    /// snapshot, without re-resolving any path.
    ///
    /// This reuses the probed backend and its report; it never self-tests
    /// again. `DangerFullAccess` and a session without a sandbox are returned
    /// unchanged, because no sandbox means the rules decide only whether to
    /// ask. The caller-supplied snapshot is the only source of write roots and
    /// private temp, so the builder sees exactly what was passed in.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] when the ruleset cannot be built or the selected
    /// backend cannot be rebuilt.
    pub fn rebind_with_writable(
        &self,
        session: &SandboxSession,
        roots: &[WorkspaceRoot],
        external: &[ExternalRoot],
        mode: SandboxMode,
        protected: Option<HandleProtected>,
        writable: &EffectiveWritableRoots,
    ) -> Result<SandboxSession, ProbeError> {
        if mode == SandboxMode::DangerFullAccess || session.sandbox.is_none() {
            return Ok(session.clone());
        }
        let protected =
            protected.map(|handle| handle.with_roots_fingerprint(writable.fingerprint.clone()));
        let ruleset = RuleSet::build_with_writable(
            &self.config,
            roots,
            external,
            mode,
            &self.paths,
            self.env.as_ref(),
            self.cli.as_deref(),
            writable,
        )?;
        let builder = self.builder.build(
            &self.config,
            Arc::clone(&self.host_author),
            self.cli.as_deref(),
            self.credential_gh.as_deref(),
            protected,
        );
        let sandbox = builder
            .build(session.report.selected, &ruleset, &self.config)
            .map_err(|reason| ProbeError::Io {
                detail: format!("{}: {}", reason.code, reason.detail),
            })?;
        Ok(SandboxSession {
            report: Arc::clone(&session.report),
            sandbox: Some(sandbox),
        })
    }

    /// Rebuilds the sandbox for the same report with `external` roots mounted
    /// and an optional frozen protected-write view carried onto the new handle
    /// (spec 278 §4.1).
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] when the ruleset cannot be built or the selected
    /// backend cannot be rebuilt.
    pub fn rebind_with_protected(
        &self,
        session: &SandboxSession,
        roots: &[WorkspaceRoot],
        external: &[ExternalRoot],
        mode: SandboxMode,
        protected: Option<HandleProtected>,
    ) -> Result<SandboxSession, ProbeError> {
        let writable = EffectiveWritableRoots::resolve(
            roots,
            mode,
            &self.config.extra_write_paths,
            external,
            None,
        )
        .for_backend(session.report.selected, &self.paths.data_root);
        self.rebind_with_writable(session, roots, external, mode, protected, &writable)
    }

    /// A runtime runner fault was observed; the next prepare probes again.
    pub fn record_runner_fault(&self) {
        self.invalidate();
    }

    /// How many full probes this service has run. A test counter.
    #[doc(hidden)]
    #[must_use]
    pub fn probe_count(&self) -> usize {
        self.probe_count.load(Ordering::Relaxed)
    }

    /// The selected backend's fixed identifier.
    #[must_use]
    pub fn selected_str(&self) -> &'static str {
        self.current_report()
            .map_or(SandboxBackend::None, |report| report.selected)
            .as_str()
    }

    /// The selected backend's aggregate enforcement identifier.
    #[must_use]
    pub fn enforcement_str(&self) -> &'static str {
        self.current_report()
            .map_or(SandboxEnforcement::Unavailable, |report| report.enforcement)
            .as_str()
    }

    async fn run_full_probe(
        &self,
        roots: &[WorkspaceRoot],
        mode: SandboxMode,
        proxy: Option<ProxySession>,
        writable: &EffectiveWritableRoots,
    ) -> Result<SandboxSession, ProbeError> {
        let (endpoint, bridge_socket) = match proxy {
            Some(proxy) => (Some(proxy.endpoint), proxy.bridge_socket),
            None => (None, None),
        };
        let builder = self.builder.build(
            &self.config,
            Arc::clone(&self.host_author),
            self.cli.as_deref(),
            self.credential_gh.as_deref(),
            None,
        );
        let result = full_probe_with_writable(
            &self.config,
            roots,
            mode,
            &self.paths,
            &ProbeContext {
                env: self.env.as_ref(),
                info: &self.info,
                locator: self.locator.as_ref(),
                builder: builder.as_ref(),
                clock: self.clock.as_ref(),
                audit: self.audit.as_ref(),
                proxy: endpoint,
                bridge: self.bridge.as_ref(),
                bridge_socket,
                tool: self.cli.as_deref(),
            },
            writable,
        )
        .await?;
        Ok(SandboxSession::from_result(result))
    }

    fn current_report(&self) -> Option<Arc<ProbeReport>> {
        if let Some(report) = self.cache.latest() {
            return Some(report);
        }
        self.cheap.lock().ok().and_then(|slot| slot.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{PlatformInfo, SandboxPaths, SandboxService, egress_matches};
    use crate::sandbox::{
        BackendPreference, NetworkEgress, Platform, ProbeReport, SandboxBackend, SandboxConfig,
        SandboxDimensions,
    };
    use rsia_extension::SandboxEnforcement;

    #[test]
    fn a_child_configuration_keeps_the_daemon_scope_host_tools() {
        let service = std::sync::Arc::new(SandboxService::new(
            SandboxConfig::default(),
            SandboxPaths {
                data_root: PathBuf::from("/t/data"),
                socket: PathBuf::from("/t/s.sock"),
            },
            PlatformInfo {
                platform: Platform::Linux,
                kernel: None,
                os: "linux".into(),
                container: None,
            },
            std::sync::Arc::new(crate::sandbox::NoopAudit),
            crate::sandbox::HostTools {
                gh: Some(PathBuf::from("/opt/gh")),
                git: Some(PathBuf::from("/opt/git")),
            },
        ));
        let other = SandboxConfig {
            probe_timeout_ms: 9_999,
            ..SandboxConfig::default()
        };
        let child = service.for_config(&other);
        assert_eq!(child.credential_gh, Some(PathBuf::from("/opt/gh")));
        assert!(std::sync::Arc::ptr_eq(
            &child.host_author,
            &service.host_author
        ));
    }

    #[test]
    fn the_test_seams_store_the_cli_and_gh_paths() {
        let service = SandboxService::for_test_with_launcher(
            SandboxConfig::default(),
            SandboxPaths {
                data_root: PathBuf::from("/t/data"),
                socket: PathBuf::from("/t/s.sock"),
            },
            PlatformInfo {
                platform: Platform::Linux,
                kernel: None,
                os: "linux".into(),
                container: None,
            },
            PathBuf::from("/t/fake-bwrap"),
        )
        .with_test_cli(Some(PathBuf::from("/opt/rsia")))
        .with_test_credential_gh(PathBuf::from("/opt/gh"));

        assert_eq!(service.cli.as_deref(), Some(Path::new("/opt/rsia")));
        assert_eq!(service.credential_gh, Some(PathBuf::from("/opt/gh")));
    }

    pub(super) fn probe_report(config: &SandboxConfig) -> ProbeReport {
        ProbeReport {
            requested: BackendPreference::Auto,
            selected: SandboxBackend::Seatbelt,
            enforcement: SandboxEnforcement::Partial,
            dimensions: SandboxDimensions::full(),
            attempts: Vec::new(),
            fallback: false,
            abi: None,
            kernel: None,
            platform: "macos".to_owned(),
            probed_at: rsia_protocol::Timestamp::from_millis(0),
            config_hash: config.hash(),
            network_egress: NetworkEgress::Deny,
            bridge: None,
        }
    }

    #[test]
    fn a_report_probed_under_another_configuration_is_not_accepted() {
        let config = SandboxConfig::default();
        let other = SandboxConfig {
            probe_timeout_ms: 9_999,
            ..SandboxConfig::default()
        };
        let report = probe_report(&config);
        assert!(egress_matches(&report, &config));
        assert!(!egress_matches(
            &ProbeReport {
                config_hash: other.hash(),
                ..report
            },
            &config
        ));
    }

    #[test]
    fn the_egress_field_no_longer_decides_report_validity() {
        let config = SandboxConfig {
            network_egress: NetworkEgress::Allow,
            ..SandboxConfig::default()
        };
        let mut report = probe_report(&config);
        assert!(egress_matches(&report, &config));
        report.network_egress = NetworkEgress::Deny;
        assert!(egress_matches(&report, &config));
        report.config_hash = SandboxConfig::default().hash();
        assert!(!egress_matches(&report, &config));
    }
}

#[cfg(test)]
mod writable_snapshot_tests {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use super::tests::probe_report;
    use super::*;
    use crate::domain::WorkspaceRoot;
    use crate::permissions::ExternalRoot;
    use crate::sandbox::backend::CandidateBuilder;
    use crate::sandbox::git::HostAuthorProbe;
    use crate::sandbox::service_support::{BuilderFactory, SelfTestPassSandbox, SpyBuilder};
    use crate::sandbox::writable::{EffectiveWritableRoots, PrivateTempRoot};
    use crate::sandbox::{
        BackendPreference, NetworkEgress, Platform, ProbeReport, SandboxBackend, SandboxConfig,
        SandboxDimensions,
    };
    use rsia_protocol::PermissionRuleId;
    use rsia_protocol::RootMode;

    struct CapturingBuilderFactory {
        inner: Arc<SpyBuilder>,
        protected_calls: Mutex<Vec<Option<HandleProtected>>>,
    }

    impl CapturingBuilderFactory {
        fn new(inner: Arc<SpyBuilder>) -> Self {
            Self {
                inner,
                protected_calls: Mutex::new(Vec::new()),
            }
        }

        fn protected_calls(&self) -> Vec<Option<HandleProtected>> {
            self.protected_calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    impl BuilderFactory for CapturingBuilderFactory {
        fn build(
            &self,
            _config: &SandboxConfig,
            _host_author: Arc<dyn HostAuthorProbe>,
            _cli: Option<&Path>,
            _credential_gh: Option<&Path>,
            protected: Option<HandleProtected>,
        ) -> Arc<dyn CandidateBuilder> {
            self.protected_calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(protected);
            Arc::clone(&self.inner) as Arc<dyn CandidateBuilder>
        }
    }

    async fn seed_cache(
        service: &SandboxService,
        roots: &[WorkspaceRoot],
        mode: SandboxMode,
        selected: SandboxBackend,
        config: &SandboxConfig,
    ) -> (Arc<ProbeReport>, SandboxSession) {
        let key = ProbeKey::new(
            service.info.platform,
            config,
            roots,
            mode,
            &service.paths.data_root,
        );
        let report = Arc::new(ProbeReport {
            selected,
            ..probe_report(config)
        });
        let sandbox = match selected {
            // A Host (None) backend builds no sandbox; mirror the real probe.
            SandboxBackend::None => None,
            _ => Some(Arc::new(SelfTestPassSandbox) as Arc<dyn rsia_extension::Sandbox>),
        };
        let session = SandboxSession {
            report: Arc::clone(&report),
            sandbox,
        };
        service
            .cache
            .get_or_probe(key, || async { Ok(session.clone()) })
            .await
            .expect("seed cache");
        (report, session)
    }

    fn workspace(path: &str) -> Vec<WorkspaceRoot> {
        vec![WorkspaceRoot {
            path: PathBuf::from(path),
            mode: RootMode::Rw,
            primary: true,
        }]
    }

    fn linux_info() -> PlatformInfo {
        PlatformInfo {
            platform: Platform::Linux,
            kernel: None,
            os: "linux".into(),
            container: None,
        }
    }

    fn session_for(selected: SandboxBackend, config: &SandboxConfig) -> SandboxSession {
        SandboxSession {
            report: Arc::new(ProbeReport {
                selected,
                ..probe_report(config)
            }),
            sandbox: Some(Arc::new(SelfTestPassSandbox)),
        }
    }

    fn expected_write(
        paths: &SandboxPaths,
        env: &dyn EnvView,
        writable: &EffectiveWritableRoots,
        roots: &[WorkspaceRoot],
        external: &[ExternalRoot],
    ) -> Vec<PathBuf> {
        RuleSet::build_with_writable(
            &SandboxConfig::default(),
            roots,
            external,
            SandboxMode::WorkspaceWrite,
            paths,
            env,
            None,
            writable,
        )
        .expect("ruleset builds")
        .write
    }

    #[test]
    fn for_backend_preserves_the_frozen_roots() {
        let data_root = PathBuf::from("/t/data");
        let roots = workspace("/t/ws");
        let extra = vec![PathBuf::from("/t/extra")];
        let external = vec![ExternalRoot {
            path: PathBuf::from("/t/ext"),
            mode: RootMode::Rw,
            rule_id: PermissionRuleId::new(),
        }];
        let baseline = EffectiveWritableRoots::resolve(
            &roots,
            SandboxMode::WorkspaceWrite,
            &extra,
            &external,
            None,
        );
        let bwrap = baseline
            .clone()
            .for_backend(SandboxBackend::Bubblewrap, &data_root);
        let seatbelt = bwrap
            .clone()
            .for_backend(SandboxBackend::Seatbelt, &data_root);

        assert_eq!(baseline.workspace, bwrap.workspace);
        assert_eq!(baseline.extra, bwrap.extra);
        assert_eq!(baseline.external, bwrap.external);
        assert_eq!(bwrap.workspace, seatbelt.workspace);
        assert_eq!(bwrap.extra, seatbelt.extra);
        assert_eq!(bwrap.external, seatbelt.external);
        assert_ne!(baseline.fingerprint, bwrap.fingerprint);
        assert_ne!(bwrap.fingerprint, seatbelt.fingerprint);
        assert_eq!(
            bwrap.private_temp,
            PrivateTempRoot::for_backend(SandboxBackend::Bubblewrap, &data_root)
        );

        let readonly = EffectiveWritableRoots::resolve(
            &roots,
            SandboxMode::ReadOnly,
            &extra,
            &external,
            PrivateTempRoot::for_backend(SandboxBackend::Bubblewrap, &data_root),
        );
        assert_eq!(readonly.private_temp, None);
        let readonly = readonly.for_backend(SandboxBackend::Bubblewrap, &data_root);
        assert_eq!(readonly.private_temp, None);
        let host = baseline
            .clone()
            .for_backend(SandboxBackend::None, &data_root);
        assert_eq!(host.private_temp, None);
        assert_eq!(host.workspace, baseline.workspace);
    }

    #[test]
    fn rebind_builds_exactly_the_supplied_writable_snapshot() {
        let temp = tempfile::tempdir().expect("tempdir");
        let ws = temp.path().join("ws");
        std::fs::create_dir_all(&ws).expect("ws");
        let roots = vec![WorkspaceRoot {
            path: ws.clone(),
            mode: RootMode::Rw,
            primary: true,
        }];
        let paths = SandboxPaths {
            data_root: temp.path().join("data"),
            socket: temp.path().join("s.sock"),
        };
        let config = SandboxConfig::default();
        let spy = Arc::new(SpyBuilder::default());
        let service = SandboxService::for_test(config.clone(), paths.clone(), linux_info())
            .with_test_builder(spy.clone());
        let session = session_for(SandboxBackend::Bubblewrap, &config);

        let a = EffectiveWritableRoots::resolve(
            &roots,
            SandboxMode::WorkspaceWrite,
            &[],
            &[],
            PrivateTempRoot::for_backend(SandboxBackend::Bubblewrap, &paths.data_root),
        )
        .for_backend(SandboxBackend::Bubblewrap, &paths.data_root);
        let b =
            EffectiveWritableRoots::resolve(&roots, SandboxMode::WorkspaceWrite, &[], &[], None)
                .for_backend(SandboxBackend::Seatbelt, &paths.data_root);

        let external = Vec::new();
        service
            .rebind_with_writable(
                &session,
                &roots,
                &external,
                SandboxMode::WorkspaceWrite,
                None,
                &a,
            )
            .expect("rebind a");
        service
            .rebind_with_writable(
                &session,
                &roots,
                &external,
                SandboxMode::WorkspaceWrite,
                None,
                &b,
            )
            .expect("rebind b");

        let writes = spy.writes();
        assert_eq!(writes.len(), 2);
        assert_eq!(
            writes[0],
            expected_write(&paths, service.env.as_ref(), &a, &roots, &external)
        );
        assert_eq!(
            writes[1],
            expected_write(&paths, service.env.as_ref(), &b, &roots, &external)
        );
    }

    #[tokio::test]
    async fn snapshot_builder_failures_are_not_retried_or_cached_as_grants() {
        let temp = tempfile::tempdir().expect("tempdir");
        let ws = temp.path().join("ws");
        std::fs::create_dir_all(&ws).expect("ws");
        let roots = vec![WorkspaceRoot {
            path: ws,
            mode: RootMode::Rw,
            primary: true,
        }];
        let paths = SandboxPaths {
            data_root: temp.path().join("data"),
            socket: temp.path().join("s.sock"),
        };
        let config = SandboxConfig::default();
        let spy = Arc::new(SpyBuilder::default());
        let service = SandboxService::for_test(config.clone(), paths.clone(), linux_info())
            .with_test_builder(spy.clone());
        let (seeded_report, _seeded_session) = seed_cache(
            &service,
            &roots,
            SandboxMode::WorkspaceWrite,
            SandboxBackend::Bubblewrap,
            &config,
        )
        .await;
        let baseline =
            EffectiveWritableRoots::resolve(&roots, SandboxMode::WorkspaceWrite, &[], &[], None);
        let writable = baseline
            .clone()
            .for_backend(SandboxBackend::Bubblewrap, &paths.data_root);
        let seed = HandleProtected {
            protected_fingerprint: "protected".to_owned(),
            roots_fingerprint: String::new(),
            workspace_generation: 5,
        };

        // Fail the rebind against the seeded cached baseline report/session.
        spy.set_fail(true);
        assert!(
            service
                .prepare_with_writable(
                    &roots,
                    SandboxMode::WorkspaceWrite,
                    None,
                    Some(seed),
                    &baseline,
                )
                .await
                .is_err()
        );
        assert_eq!(spy.calls(), 1);
        assert_eq!(service.probe_count(), 0);
        let latest = service.cache.latest().expect("seeded report retained");
        assert!(
            Arc::ptr_eq(&latest, &seeded_report),
            "failed builder rebind must keep original cached report identity"
        );

        // Next call succeeds reusing the same cached report without a new probe.
        spy.set_fail(false);
        let (session, actual) = service
            .prepare_with_writable(&roots, SandboxMode::WorkspaceWrite, None, None, &baseline)
            .await
            .expect("prepare succeeds reusing cached report");
        assert_eq!(service.probe_count(), 0);
        assert_eq!(spy.calls(), 2);
        assert!(Arc::ptr_eq(&session.report, &seeded_report));
        assert_eq!(actual.private_temp, writable.private_temp);
    }

    #[tokio::test]
    async fn initial_sandbox_and_protected_handle_share_the_selected_backend_snapshot() {
        let temp = tempfile::tempdir().expect("tempdir");
        let ws = temp.path().join("ws");
        std::fs::create_dir_all(&ws).expect("ws");
        let roots = vec![WorkspaceRoot {
            path: ws,
            mode: RootMode::Rw,
            primary: true,
        }];
        let paths = SandboxPaths {
            data_root: temp.path().join("data"),
            socket: temp.path().join("s.sock"),
        };
        let config = SandboxConfig::default();
        let spy = Arc::new(SpyBuilder::default());
        let service = SandboxService::for_test(config.clone(), paths.clone(), linux_info())
            .with_test_builder(spy.clone());
        let baseline =
            EffectiveWritableRoots::resolve(&roots, SandboxMode::WorkspaceWrite, &[], &[], None);

        let (session, actual) = service
            .prepare_with_writable(&roots, SandboxMode::WorkspaceWrite, None, None, &baseline)
            .await
            .expect("prepare");

        let expected_temp = PrivateTempRoot::for_backend(session.report.selected, &paths.data_root);
        assert_eq!(actual.private_temp, expected_temp);
        let writes = spy.writes();
        assert_eq!(
            writes.last().expect("builder called").clone(),
            expected_write(&paths, service.env.as_ref(), &actual, &roots, &[])
        );
    }

    #[tokio::test]
    async fn seatbelt_protected_fingerprint_matches_the_turn_policy() {
        for selected in [SandboxBackend::Seatbelt, SandboxBackend::Bubblewrap] {
            let temp = tempfile::tempdir().expect("tempdir");
            let ws = temp.path().join("ws");
            std::fs::create_dir_all(&ws).expect("ws");
            let roots = vec![WorkspaceRoot {
                path: ws,
                mode: RootMode::Rw,
                primary: true,
            }];
            let paths = SandboxPaths {
                data_root: temp.path().join("data"),
                socket: temp.path().join("s.sock"),
            };
            let config = SandboxConfig::default();
            let spy = Arc::new(SpyBuilder::default());
            let factory = Arc::new(CapturingBuilderFactory::new(Arc::clone(&spy)));
            let mut service = SandboxService::for_test(config.clone(), paths.clone(), linux_info());
            service.builder = factory.clone();
            let (_seeded_report, _seeded_session) = seed_cache(
                &service,
                &roots,
                SandboxMode::WorkspaceWrite,
                selected,
                &config,
            )
            .await;
            let baseline = EffectiveWritableRoots::resolve(
                &roots,
                SandboxMode::WorkspaceWrite,
                &[],
                &[],
                None,
            );
            let seed = HandleProtected {
                protected_fingerprint: "protected".to_owned(),
                roots_fingerprint: String::new(),
                workspace_generation: 7,
            };

            let (session, actual) = service
                .prepare_with_writable(
                    &roots,
                    SandboxMode::WorkspaceWrite,
                    None,
                    Some(seed.clone()),
                    &baseline,
                )
                .await
                .expect("prepare");

            assert_eq!(service.probe_count(), 0);
            assert_eq!(session.report.selected, selected);
            assert_eq!(
                actual.private_temp,
                PrivateTempRoot::for_backend(selected, &paths.data_root)
            );
            assert_ne!(actual.fingerprint, baseline.fingerprint);
            let captured = factory
                .protected_calls()
                .last()
                .expect("builder factory called")
                .clone()
                .expect("protected handle passed to builder");
            assert_eq!(captured.roots_fingerprint, actual.fingerprint);
            assert_eq!(captured.protected_fingerprint, seed.protected_fingerprint);
            assert_eq!(captured.workspace_generation, seed.workspace_generation);
            let invocation_ws = temp.path().join("invocation-ws");
            std::fs::create_dir_all(&invocation_ws).expect("invocation workspace");
            let mut invocation_roots = roots.clone();
            invocation_roots.push(WorkspaceRoot {
                path: invocation_ws,
                mode: RootMode::Rw,
                primary: false,
            });
            let invocation = EffectiveWritableRoots::resolve(
                &invocation_roots,
                SandboxMode::WorkspaceWrite,
                &[],
                &[],
                actual.private_temp.clone(),
            );
            service
                .rebind_with_writable(
                    &session,
                    &invocation_roots,
                    &[],
                    SandboxMode::WorkspaceWrite,
                    Some(captured),
                    &invocation,
                )
                .expect("rebind with another writable workspace");
            let rebound = factory
                .protected_calls()
                .last()
                .expect("rebind builder called")
                .clone()
                .expect("protected rebound handle");
            assert_eq!(
                rebound.roots_fingerprint, invocation.fingerprint,
                "protected carrier validation must receive the invocation snapshot, not the turn fingerprint"
            );
            assert_ne!(rebound.roots_fingerprint, actual.fingerprint);
            let writes = spy.writes();
            assert_eq!(
                writes.last().expect("builder called").clone(),
                expected_write(
                    &paths,
                    service.env.as_ref(),
                    &invocation,
                    &invocation_roots,
                    &[]
                )
            );
        }
    }

    #[tokio::test]
    async fn host_and_readonly_snapshots_keep_no_private_temp() {
        let temp = tempfile::tempdir().expect("tempdir");
        let ws = temp.path().join("ws");
        std::fs::create_dir_all(&ws).expect("ws");
        let roots = vec![WorkspaceRoot {
            path: ws,
            mode: RootMode::Rw,
            primary: true,
        }];
        let paths = SandboxPaths {
            data_root: temp.path().join("data"),
            socket: temp.path().join("s.sock"),
        };
        let config = SandboxConfig::default();
        let seed = HandleProtected {
            protected_fingerprint: "protected".to_owned(),
            roots_fingerprint: String::new(),
            workspace_generation: 3,
        };

        // Explicit Host/None backend: no private temp and unchanged workspace roots.
        let host_spy = Arc::new(SpyBuilder::default());
        let host_factory = Arc::new(CapturingBuilderFactory::new(Arc::clone(&host_spy)));
        let mut host_service =
            SandboxService::for_test(config.clone(), paths.clone(), linux_info());
        host_service.builder = host_factory.clone();
        let _ = seed_cache(
            &host_service,
            &roots,
            SandboxMode::WorkspaceWrite,
            SandboxBackend::None,
            &config,
        )
        .await;
        let baseline =
            EffectiveWritableRoots::resolve(&roots, SandboxMode::WorkspaceWrite, &[], &[], None);
        let (host_session, host_actual) = host_service
            .prepare_with_writable(
                &roots,
                SandboxMode::WorkspaceWrite,
                None,
                Some(seed.clone()),
                &baseline,
            )
            .await
            .expect("host prepare");
        assert_eq!(host_service.probe_count(), 0);
        assert_eq!(host_session.report.selected, SandboxBackend::None);
        assert_eq!(host_actual.private_temp, None);
        assert_eq!(host_actual.workspace, baseline.workspace);
        assert_eq!(host_actual.write_roots(), baseline.write_roots());
        assert!(
            host_session.sandbox.is_none(),
            "a Host (None) backend must not build a sandbox"
        );
        assert!(
            host_factory.protected_calls().is_empty(),
            "a Host (None) backend must not invoke the candidate builder"
        );

        // Explicit ReadOnly mode: no private temp and no writable roots.
        let ro_spy = Arc::new(SpyBuilder::default());
        let ro_factory = Arc::new(CapturingBuilderFactory::new(Arc::clone(&ro_spy)));
        let mut ro_service = SandboxService::for_test(config.clone(), paths.clone(), linux_info());
        ro_service.builder = ro_factory.clone();
        let _ = seed_cache(
            &ro_service,
            &roots,
            SandboxMode::ReadOnly,
            SandboxBackend::Bubblewrap,
            &config,
        )
        .await;
        let readonly =
            EffectiveWritableRoots::resolve(&roots, SandboxMode::ReadOnly, &[], &[], None);
        let (ro_session, ro_actual) = ro_service
            .prepare_with_writable(&roots, SandboxMode::ReadOnly, None, Some(seed), &readonly)
            .await
            .expect("readonly prepare");
        assert_eq!(ro_service.probe_count(), 0);
        assert_eq!(ro_session.report.selected, SandboxBackend::Bubblewrap);
        assert_eq!(ro_actual.private_temp, None);
        assert!(ro_actual.workspace.is_empty());
        assert!(ro_actual.extra.is_empty());
        assert!(ro_actual.external.is_empty());
        assert!(ro_actual.write_roots().is_empty());
        let ro_captured = ro_factory
            .protected_calls()
            .last()
            .expect("builder factory called")
            .clone()
            .expect("protected handle passed to builder");
        assert_eq!(ro_captured.roots_fingerprint, ro_actual.fingerprint);
        assert!(ro_spy.writes().last().expect("builder called").is_empty());
        let _ = SandboxDimensions::full();
        let _ = SandboxEnforcement::Full;
        let _ = BackendPreference::Auto;
        let _ = NetworkEgress::Deny;
    }
}
