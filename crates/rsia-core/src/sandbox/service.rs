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

use rsia_extension::ProxyEndpoint;
use rsia_extension::{Sandbox, SandboxEnforcement};
use rsia_protocol::BlobRef;
use rsia_protocol::SandboxMode;
use rsia_protocol::methods::views::SandboxStatusView;

use super::backend::{CandidateBuilder, HandleProtected};
use super::bridge::{AlwaysReadyBridge, BridgeProbe, SystemBridgeProbe, locate_supervisor};
use super::cache::{ProbeCache, ProbeKey};
use super::clock::{Clock, SystemClock};
use super::config::{NetworkPolicy, SandboxConfig};
use super::env::{EnvView, SystemEnv};
use super::full_probe::{ProbeContext, ProbeResult, full_probe};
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
            self.run_full_probe(roots, mode, proxy.clone()).await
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
        self.attach_protected(session, roots, mode, protected)
    }

    fn attach_protected(
        &self,
        session: SandboxSession,
        roots: &[WorkspaceRoot],
        mode: SandboxMode,
        protected: Option<HandleProtected>,
    ) -> Result<SandboxSession, ProbeError> {
        let Some(protected) = protected else {
            return Ok(session);
        };
        if mode == SandboxMode::DangerFullAccess || session.sandbox.is_none() {
            return Ok(session);
        }
        let ruleset = RuleSet::build(&self.config, roots, mode, &self.paths, self.env.as_ref())?;
        let builder = self.builder.build(
            &self.config,
            Arc::clone(&self.host_author),
            self.cli.as_deref(),
            self.credential_gh.as_deref(),
            Some(protected),
        );
        let sandbox = builder
            .build(session.report.selected, &ruleset, &self.config)
            .map_err(|reason| ProbeError::Io {
                detail: format!("{}: {}", reason.code, reason.detail),
            })?;
        Ok(SandboxSession {
            report: session.report,
            sandbox: Some(sandbox),
        })
    }

    /// The cached full report, or the cheap report before the first prepare.
    #[must_use]
    pub fn status_view(&self) -> Option<SandboxStatusView> {
        self.current_report()
            .map(|report| view_of(&report, self.config.scratch_tmp))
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
        if mode == SandboxMode::DangerFullAccess || session.sandbox.is_none() {
            return Ok(session.clone());
        }
        let ruleset = RuleSet::build_with_external(
            &self.config,
            roots,
            external,
            mode,
            &self.paths,
            self.env.as_ref(),
            self.cli.as_deref(),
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
        let result = full_probe(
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

    fn probe_report(config: &SandboxConfig) -> ProbeReport {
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
