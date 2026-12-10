//! The channel fixture over the real method fixture (spec 110 §3.3, §4.1).
//!
//! The fixture builds the same real data root the method tests use, but routes
//! the session event fan-out through [`ChannelEventHub`] so the channel
//! service's event loop sees the turns its ingress starts. A fake adapter
//! factory records every send, so the acceptance suite can assert the outbox
//! without a network.
//!
//! The fixture publishes its channel document through an isolated
//! `ConfigService` and publication store, not the runtime's own. It therefore
//! exercises channel reconciliation from a published snapshot, not the
//! production file-to-publication path that reads `config.toml` and advances
//! the shared generation.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_channel::{
    BotTarget, ChannelAdapter, ChannelDomain, ChannelError, InboundEvent, IngestOutcome,
};
use rsia_core::EventStore;
use rsia_core::config::{BotCredential, DEFAULT_TELEGRAM_API_BASE};
use rsia_core::tools::policy::ChannelApprovalDelivery;
use rsia_daemon::channel::draft::DraftRegistry;
use rsia_daemon::channel::factory::AdapterFactory;
use rsia_daemon::channel::outbox::OutboxService;
use rsia_daemon::channel::reactions::ReactionService;
use rsia_daemon::channel::service::{ChannelService, ChannelServiceDeps};
use rsia_daemon::channel::settings::{AdapterLookup, BotKey, BotSettings};
use rsia_daemon::turn::TurnStartHandler;
use rsia_daemon::{
    ChannelEventHub, ConfigApplyOutcome, ConfigApplyRequest, ConfigService, ConfigServiceError,
    PublicationStore,
};
use rsia_protocol::{AgentId, BotId, ChannelId, SessionEvent, WorkspaceId};
use rsia_storage::SqliteIndex;
use rsia_storage::registry::{RegisterWorkspace, Registry};
use rsia_testkit::ScriptedTurn;

use super::channel_service::{FakeAdapter, FakeFactory, build_config_with_store};
use super::method_fixture::Fixture;

/// How long a fixture assertion polls before failing.
const POLL_DEADLINE: Duration = Duration::from_secs(2);

/// The polling interval.
const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// One bot's settings, with a placeholder target the fixture materializes.
///
/// `new` registers one agent and one workspace per distinct
/// `(agent_id, workspace_id)` pair and rewrites the settings to the created
/// ids, so a caller never needs the base fixture's internal ids. Two bots with
/// two [`bot`] values therefore resolve two distinct targets.
#[must_use]
pub fn bot(name: &str) -> BotSettings {
    let channel_id = ChannelId::new("feishu");
    let bot_id = BotId::new(name);
    BotSettings {
        key: BotKey {
            channel_id: channel_id.clone(),
            bot_id: bot_id.clone(),
        },
        enabled: true,
        target: BotTarget {
            channel_id,
            bot_id,
            agent_id: AgentId::parse(&format!("agent-{name}")).unwrap(),
            workspace_id: WorkspaceId::parse(&format!("workspace-{name}")).unwrap(),
            preset_id: None,
            app_identity: String::new(),
        },
        credential: BotCredential::Feishu {
            app_id: format!("cli_{name}"),
            domain: ChannelDomain::Feishu,
            app_secret_ref: format!("keychain:channel-feishu-{name}"),
            ack_emoji: "OneSecond".to_string(),
        },
        part_interval_ms: 500,
        streaming: false,
        heartbeat: true,
        approval_timeout_secs: 300,
        approval_buttons: true,
    }
}

/// One Telegram bot's settings, with a placeholder target the fixture
/// materializes.
#[must_use]
pub fn telegram_bot(name: &str) -> BotSettings {
    let channel_id = ChannelId::new("telegram");
    let bot_id = BotId::new(name);
    BotSettings {
        key: BotKey {
            channel_id: channel_id.clone(),
            bot_id: bot_id.clone(),
        },
        enabled: true,
        target: BotTarget {
            channel_id,
            bot_id,
            agent_id: AgentId::parse(&format!("agent-{name}")).unwrap(),
            workspace_id: WorkspaceId::parse(&format!("workspace-{name}")).unwrap(),
            preset_id: None,
            app_identity: String::new(),
        },
        credential: BotCredential::Telegram {
            bot_token_ref: format!("keychain:channel-telegram-{name}"),
            api_base: DEFAULT_TELEGRAM_API_BASE.into(),
            proxy: None,
        },
        part_interval_ms: 500,
        streaming: false,
        heartbeat: false,
        approval_timeout_secs: 300,
        approval_buttons: true,
    }
}

/// The real channel runtime, a fake adapter per bot, and the method fixture.
pub struct ChannelFixture {
    /// The real data root, runtime, and scripted provider.
    pub base: Fixture,
    /// The real channel service over `base`.
    pub service: Arc<ChannelService>,
    /// The adapter the factory returns for each configured bot.
    pub adapters: BTreeMap<BotKey, Arc<FakeAdapter>>,
    /// The factory, so a test can script a bot's adapter before `start`.
    pub factory: Arc<FakeFactory>,
    /// A second workspace a target-only change can point at.
    pub other_workspace: WorkspaceId,
    /// A receipt service over the same index and fake adapters, for the
    /// startup sweep the hidden service cannot be reached through.
    pub reactions: Arc<ReactionService>,
    /// An outbox over the same index and fake adapters, so a test can drain
    /// without racing the service's own workers.
    pub outbox: Arc<OutboxService>,
    /// The `[channels]` publication the service resolves from.
    config: Arc<ConfigService>,
    /// The provider-only document the base fixture published.
    base_document: String,
    /// The bots the fixture reconciled at construction.
    bots: Vec<BotSettings>,
    /// The workspace roots the materialized targets point at.
    _workspace_roots: Vec<tempfile::TempDir>,
}

impl ChannelFixture {
    /// Build the fixture for `bots` and scripted `turns`.
    ///
    /// The base fixture writes its own `config.toml`; this constructor
    /// overwrites it with the provider block plus one `[channels.<platform>]`
    /// table per platform and one bot table per bot, then opens a second
    /// `ConfigService` over the same paths.
    /// The runtime's own config service is untouched.
    pub fn new(bots: Vec<BotSettings>, turns: Vec<ScriptedTurn>) -> Self {
        let (base, hub) = Fixture::new_with_channel_events(turns);
        let (bots, mut workspace_roots) = materialize_targets(&base, bots);
        let (other_workspace, other_root) = create_workspace(&base);
        workspace_roots.push(other_root);
        let runtime_config = std::fs::read_to_string(base.paths.root.join("config.toml"))
            .expect("the fixture config");
        std::fs::write(
            base.paths.root.join("config.toml"),
            render_document(&runtime_config, true, &bots),
        )
        .expect("write the channel fixture config");
        // The `[channels]` publication lives in its own store, so the shared
        // index keeps the base fixture's generation. The runtime's
        // `TurnContextService` reads that generation, so a fixture-only
        // document must not advance it.
        let channel_index = Arc::new(
            SqliteIndex::open(base.paths.root.join("channel-fixture.db"))
                .expect("the channel fixture index"),
        );
        let config = Arc::new(build_config_with_store(
            &base,
            channel_index as Arc<dyn PublicationStore>,
        ));
        config
            .reconcile_startup()
            .expect("the channel fixture configuration reconciles");
        // The runtime's own `TurnContextService` reads `config.toml` from disk
        // and refuses a generation that disagrees with its published snapshot.
        // Restore the document the base fixture published, so only the channel
        // service sees the `[channels]` tables it just reconciled.
        std::fs::write(base.paths.root.join("config.toml"), &runtime_config)
            .expect("restore the fixture config");

        let factory = Arc::new(FakeFactory::new());
        let mut adapters = BTreeMap::new();
        for settings in &bots {
            adapters.insert(settings.key.clone(), factory.preload(settings.key.clone()));
        }
        let factory_handle = Arc::clone(&factory);
        let service = ChannelService::new(ChannelServiceDeps {
            index: Arc::clone(&base.index),
            registry: Arc::clone(&base.registry) as Arc<dyn Registry>,
            start: Arc::new(TurnStartHandler::new(Arc::clone(&base.runtime))),
            runtime: Arc::clone(&base.runtime),
            clock: Arc::clone(&base.runtime.clock),
            log: Arc::clone(&base.runtime.log),
            config: Arc::clone(&config),
            factory: factory as Arc<dyn AdapterFactory>,
            events: hub,
        });
        // Startup installs the channel delivery on the process approval sender;
        // the fixture mirrors it so a channel route reaches the outbox.
        base.approval_sender.install_channel_delivery(
            Arc::clone(service.approval()) as Arc<dyn ChannelApprovalDelivery>
        );
        let lookup = Arc::new(FakeLookup {
            adapters: adapters
                .iter()
                .map(|(key, adapter)| (key.clone(), Arc::clone(adapter) as Arc<dyn ChannelAdapter>))
                .collect(),
        });
        let reactions = Arc::new(ReactionService::new(
            Arc::clone(&base.index),
            Arc::clone(&base.runtime.clock),
            Arc::clone(&base.runtime.log),
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
        ));
        let drafts = Arc::new(DraftRegistry::new(
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            Arc::clone(&base.runtime.log),
        ));
        let outbox = Arc::new(OutboxService::new(
            Arc::clone(&base.index),
            Arc::clone(&base.runtime.clock),
            Arc::clone(&base.runtime.log),
            lookup,
            drafts,
        ));
        Self {
            base,
            service,
            adapters,
            factory: factory_handle,
            other_workspace,
            reactions,
            outbox,
            config,
            base_document: runtime_config,
            bots,
            _workspace_roots: workspace_roots,
        }
    }

    /// The configuration service the channel runtime reads.
    ///
    /// Apply a new deployment document here and then call
    /// `service.reload(&config.snapshot().0)` to exercise a configuration
    /// change without the reload watch.
    #[must_use]
    pub fn config(&self) -> &Arc<ConfigService> {
        &self.config
    }

    /// The bots the fixture reconciled at construction.
    #[must_use]
    pub fn bots(&self) -> Vec<BotSettings> {
        self.bots.clone()
    }

    /// The current deployment document, master switch on.
    #[must_use]
    pub fn document(&self) -> String {
        self.render(true, &self.bots)
    }

    /// Render a deployment document over the fixture's provider block.
    ///
    /// A lifecycle test mutates [`Self::bots`] and passes the result here, so
    /// the document keeps the real provider while one channel field changes.
    #[must_use]
    pub fn render(&self, master: bool, bots: &[BotSettings]) -> String {
        render_document(&self.base_document, master, bots)
    }

    /// Apply one deployment document to the fixture's `ConfigService`.
    ///
    /// The provider-only document is restored on disk afterwards, because the
    /// runtime's turn context compares `config.toml` with the generation it
    /// published from the shared index; the channel service keeps the new
    /// snapshot in memory, where `reload` reads it.
    ///
    /// # Errors
    ///
    /// Returns the publication error, leaving the snapshot and every slot
    /// untouched.
    pub fn apply(&self, text: &str) -> Result<ConfigApplyOutcome, ConfigServiceError> {
        let outcome = self.config.apply(ConfigApplyRequest {
            generation: None,
            dry_run: false,
            content: Some(text.to_string()),
            expected_version: None,
        });
        std::fs::write(
            self.base.paths.root.join("config.toml"),
            &self.base_document,
        )
        .expect("restore the fixture config");
        outcome
    }

    /// Reload the channel service from the currently published snapshot.
    pub async fn reload(&self) {
        let snapshot = self.config.snapshot().0;
        self.service.reload(&snapshot).await;
    }

    /// One stored bot state row.
    #[must_use]
    pub fn state(&self, bot: &str) -> Option<rsia_storage::channel::ChannelStateRow> {
        self.base
            .index
            .channel_state(&ChannelId::new("feishu"), &BotId::new(bot))
            .expect("read the channel state")
    }

    /// Start the service (once) and admit one event through its ingress.
    pub async fn ingest(
        &self,
        bot: &BotKey,
        event: InboundEvent,
    ) -> Result<IngestOutcome, ChannelError> {
        assert_eq!(
            event.bot_id, bot.bot_id,
            "the event must name the bot it is ingested for"
        );
        self.service.start().await;
        self.service.ingest(event).await
    }

    /// Wake the outbox and send every due part for `bot`.
    pub async fn drain(&self, bot: &BotKey) {
        self.service.start().await;
        let outbox = self.service.outbox();
        outbox.waker().notify_waiters();
        let _ = outbox.drain_bot(bot, 0).await;
    }

    /// Whether any session in the data root has a `TurnStart`.
    #[must_use]
    pub fn turn_started(&self) -> bool {
        self.has_event(|event| matches!(event, SessionEvent::TurnStart { .. }))
    }

    /// Whether any session in the data root has a `TurnEnd`.
    #[must_use]
    pub fn turn_finished(&self) -> bool {
        self.has_event(|event| matches!(event, SessionEvent::TurnEnd { .. }))
    }

    /// The number of `channel_outbox` rows.
    #[must_use]
    pub fn outbox_rows(&self) -> i64 {
        self.base
            .index
            .with_connection(|conn| {
                conn.query_row("SELECT count(*) FROM channel_outbox", [], |row| row.get(0))
            })
            .expect("count channel_outbox")
    }

    /// Poll `check` until it holds, failing after two seconds.
    pub async fn wait_until<F>(&self, what: &str, mut check: F)
    where
        F: FnMut() -> bool,
    {
        let deadline = Instant::now() + POLL_DEADLINE;
        while Instant::now() < deadline {
            if check() {
                return;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
        panic!("{what} did not happen within {POLL_DEADLINE:?}");
    }

    fn has_event(&self, wanted: impl Fn(&SessionEvent) -> bool) -> bool {
        let sessions: Vec<String> = self
            .base
            .index
            .with_connection(|conn| {
                let mut statement = conn.prepare("SELECT id FROM sessions")?;
                let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .expect("list sessions");
        sessions.into_iter().any(|text| {
            let Ok(session) = rsia_protocol::SessionId::parse(&text) else {
                return false;
            };
            let Ok(events) = self.base.store.read_from(session, 0, 4096) else {
                return false;
            };
            events.iter().any(|event| wanted(&event.event))
        })
    }
}

/// Build a channel runtime over an existing fixture, for the cron harness.
///
/// The fixture owns the data root and the turn runtime; this function only
/// publishes a `[channels]` document and builds the service over it. The
/// caller keeps the returned workspace roots alive.
pub(crate) fn build_channel_runtime(
    base: &Fixture,
    bots: Vec<BotSettings>,
) -> (
    Arc<ChannelService>,
    BTreeMap<BotKey, Arc<FakeAdapter>>,
    Vec<tempfile::TempDir>,
) {
    let (bots, workspace_roots) = materialize_targets(base, bots);
    let runtime_config =
        std::fs::read_to_string(base.paths.root.join("config.toml")).expect("the fixture config");
    std::fs::write(
        base.paths.root.join("config.toml"),
        render_document(&runtime_config, true, &bots),
    )
    .expect("write the channel fixture config");
    // The `[channels]` publication lives in its own store, so the shared index
    // keeps the base fixture's generation.
    let channel_index = Arc::new(
        SqliteIndex::open(base.paths.root.join("channel-fixture.db"))
            .expect("the channel fixture index"),
    );
    let config = Arc::new(build_config_with_store(
        base,
        channel_index as Arc<dyn PublicationStore>,
    ));
    config
        .reconcile_startup()
        .expect("the channel fixture configuration reconciles");
    std::fs::write(base.paths.root.join("config.toml"), &runtime_config)
        .expect("restore the fixture config");

    let factory = Arc::new(FakeFactory::new());
    let adapters: BTreeMap<BotKey, Arc<FakeAdapter>> = bots
        .iter()
        .map(|settings| (settings.key.clone(), factory.preload(settings.key.clone())))
        .collect();
    let service = ChannelService::new(ChannelServiceDeps {
        index: Arc::clone(&base.index),
        registry: Arc::clone(&base.registry) as Arc<dyn Registry>,
        start: Arc::new(TurnStartHandler::new(Arc::clone(&base.runtime))),
        runtime: Arc::clone(&base.runtime),
        clock: Arc::clone(&base.runtime.clock),
        log: Arc::clone(&base.runtime.log),
        config,
        factory: factory as Arc<dyn AdapterFactory>,
        events: Arc::new(ChannelEventHub::new()),
    });
    (service, adapters, workspace_roots)
}

/// The adapter lookup the fixture's standalone receipt service reads.
///
/// The sweep and withdrawal only need `adapter`; settings and keys stay empty
/// because the real service owns the configured slots.
struct FakeLookup {
    adapters: BTreeMap<BotKey, Arc<dyn ChannelAdapter>>,
}

impl AdapterLookup for FakeLookup {
    fn adapter(&self, key: &BotKey) -> Option<Arc<dyn ChannelAdapter>> {
        self.adapters.get(key).cloned()
    }

    fn settings(&self, _key: &BotKey) -> Option<Arc<BotSettings>> {
        None
    }

    fn keys(&self) -> Vec<BotKey> {
        self.adapters.keys().cloned().collect()
    }
}

/// Register one agent and workspace per distinct placeholder target.
fn materialize_targets(
    base: &Fixture,
    bots: Vec<BotSettings>,
) -> (Vec<BotSettings>, Vec<tempfile::TempDir>) {
    let mut resolved: BTreeMap<(AgentId, WorkspaceId), (AgentId, WorkspaceId)> = BTreeMap::new();
    let mut roots = Vec::new();
    let bots = bots
        .into_iter()
        .map(|mut settings| {
            let requested = (
                settings.target.agent_id.clone(),
                settings.target.workspace_id.clone(),
            );
            let (agent, workspace) = resolved
                .entry(requested.clone())
                .or_insert_with(|| {
                    let (target, root) = create_target(base, requested);
                    roots.push(root);
                    target
                })
                .clone();
            settings.target.agent_id = agent;
            settings.target.workspace_id = workspace;
            settings.target.channel_id = settings.key.channel_id.clone();
            settings.target.bot_id = settings.key.bot_id.clone();
            settings.target.app_identity = match &settings.credential {
                BotCredential::Feishu { app_id, domain, .. } => {
                    format!("{}:{}", domain.as_str(), app_id)
                }
                BotCredential::Telegram { bot_token_ref, .. } => {
                    format!("telegram:{bot_token_ref}")
                }
            };
            settings
        })
        .collect();
    (bots, roots)
}

/// Create one agent and one workspace for a placeholder target.
fn create_target(
    base: &Fixture,
    requested: (AgentId, WorkspaceId),
) -> ((AgentId, WorkspaceId), tempfile::TempDir) {
    let agent = AgentId::parse(&format!("fixture-{}", requested.0)).unwrap();
    let config_path = base.paths.root.join("config.toml");
    let mut text = std::fs::read_to_string(&config_path).expect("the fixture config");
    text.push_str(&format!(
        "\n[agents.{agent}]\nname = \"fixture-{}\"\nworkspace_mode = \"follow\"\n",
        requested.0
    ));
    std::fs::write(&config_path, text).expect("append the fixture agent");
    // The channel targets are validated against the registry before the new
    // deployment is projected, so the row must exist before reconcile.
    rsia_testkit::seed_agent(
        base.registry.as_ref(),
        agent.clone(),
        rsia_testkit::agent_config(agent.clone(), &format!("fixture-{}", requested.0)),
    )
    .expect("the fixture agent");
    let root = tempfile::Builder::new()
        .prefix("rsia-channel-fixture-")
        .tempdir_in("/tmp")
        .expect("the fixture workspace root");
    let workspace = base
        .registry
        .register_workspace(RegisterWorkspace {
            path: root.path().to_path_buf(),
            to: None,
            id: None,
            name: None,
            mode: Some(rsia_protocol::RootMode::Rw),
            trust: Some(rsia_protocol::WorkspaceTrust::Trusted),
        })
        .expect("the fixture workspace");
    ((agent, workspace.id), root)
}

/// Register one extra workspace, for a target-only reload.
fn create_workspace(base: &Fixture) -> (WorkspaceId, tempfile::TempDir) {
    let root = tempfile::Builder::new()
        .prefix("rsia-channel-other-")
        .tempdir_in("/tmp")
        .expect("the second workspace root");
    let workspace = base
        .registry
        .register_workspace(RegisterWorkspace {
            path: root.path().to_path_buf(),
            to: None,
            id: None,
            name: None,
            mode: Some(rsia_protocol::RootMode::Rw),
            trust: Some(rsia_protocol::WorkspaceTrust::Trusted),
        })
        .expect("the second workspace");
    (workspace.id, root)
}

/// Append the `[channels]` document to the fixture's provider block.
fn render_document(base: &str, master: bool, bots: &[BotSettings]) -> String {
    let mut text = base.to_owned();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    let platforms: std::collections::BTreeSet<&ChannelId> = bots
        .iter()
        .map(|settings| &settings.key.channel_id)
        .collect();
    for channel_id in platforms {
        text.push_str(&format!("\n[channels.{channel_id}]\nenabled = {master}\n"));
    }
    for settings in bots {
        let channel_id = &settings.key.channel_id;
        let bot_id = &settings.key.bot_id;
        let agent_id = &settings.target.agent_id;
        let workspace_id = &settings.target.workspace_id;
        let common = format!(
            "\n[channels.{channel_id}.{bot_id}]\nagent_id = \"{agent_id}\"\n\
             workspace_id = \"{workspace_id}\"\n"
        );
        match &settings.credential {
            BotCredential::Feishu {
                app_id,
                domain,
                app_secret_ref,
                ack_emoji,
            } => text.push_str(&format!(
                "{common}app_id = \"{app_id}\"\napp_secret_ref = \"{app_secret_ref}\"\n\
                 domain = \"{}\"\nack_emoji = \"{ack_emoji}\"\n",
                domain.as_str(),
            )),
            BotCredential::Telegram {
                bot_token_ref,
                api_base,
                proxy,
            } => {
                text.push_str(&format!(
                    "{common}bot_token_ref = \"{bot_token_ref}\"\napi_base = \"{api_base}\"\n"
                ));
                if let Some(proxy) = proxy {
                    text.push_str(&format!("proxy = \"{proxy}\"\n"));
                }
            }
        }
        text.push_str(&format!(
            "part_interval_ms = {}\nstreaming = {}\nenabled = {}\n",
            settings.part_interval_ms, settings.streaming, settings.enabled,
        ));
    }
    text
}

/// One event with every field chosen by the caller.
///
/// `received_at` comes from the fixture's runtime clock, so the event is
/// stamped on the same timeline the service compares it against.
#[must_use]
pub fn event(
    fixture: &ChannelFixture,
    bot: &BotKey,
    peer: &str,
    text: Option<&str>,
    is_direct: bool,
    external_id: &str,
) -> InboundEvent {
    InboundEvent {
        channel_id: bot.channel_id.clone(),
        bot_id: bot.bot_id.clone(),
        external_id: external_id.to_string(),
        platform_message_id: format!("om_{external_id}"),
        sender_id: rsia_protocol::PeerId::new(peer),
        sender_name: None,
        target_kind: Some(if is_direct {
            rsia_protocol::TargetKind::Direct
        } else {
            rsia_protocol::TargetKind::Group
        }),
        target_id: if is_direct {
            rsia_protocol::PeerId::new(peer)
        } else {
            rsia_protocol::PeerId::new(format!("oc_{peer}"))
        },
        target_label: None,
        thread_id: None,
        parent_message_id: None,
        root_message_id: None,
        mentions_bot: false,
        bot_identity_known: true,
        sender_is_bot: false,
        text: text.map(str::to_string),
        received_at: fixture.base.runtime.clock.now(),
    }
}
