//! Channel target validation at `config.apply` (spec 110 rules 13, 16; AC-4,
//! AC-5) and the generation feed a channel runtime subscribes to.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::sync::Arc;

use rsia_core::domain::WorkspaceMode;
use rsia_core::turn::SystemClock;
use rsia_daemon::{
    ConfigApplyRequest, ConfigService, ConfigServiceDeps, ConfigServiceError, DaemonLog,
    ProviderFactory, PublicationStore, PublicationWriter,
};
use rsia_protocol::{AgentId, ErrorCode, RootMode, WorkspaceId};
use rsia_provider::ProviderBuilder;
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::reqwest_transport::ReqwestTransport;
use rsia_storage::registry::{RegisterWorkspace, Registry, RegistryService};
use rsia_storage::{DataPaths, Overrides, PlatformEnv, SqliteIndex, resolve_with};
use tempfile::TempDir;

/// The Agent table every applied document carries, so the projection keeps the
/// row instead of clearing it.
const AGENT_TABLE: &str = "\n[agents.agent-a]\nname = \"Pa\"\nworkspace_mode = \"follow\"\n\n";

fn write_config(root: &std::path::Path, text: &str) {
    std::fs::write(root.join("config.toml"), text).expect("config.toml");
}

/// A real data root with one registered agent and one registered workspace.
struct Harness {
    _root: TempDir,
    _project: TempDir,
    paths: DataPaths,
    index: Arc<SqliteIndex>,
    registry: Arc<RegistryService>,
    log: Arc<DaemonLog>,
    builder: Arc<dyn ProviderFactory>,
    agent: AgentId,
    workspace: WorkspaceId,
}

impl Harness {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("temporary data root");
        let paths = resolve_with(
            &Overrides {
                root: Some(root.path().to_path_buf()),
                socket: None,
            },
            &PlatformEnv::default(),
        )
        .expect("paths");
        std::fs::create_dir_all(&paths.root).expect("data root");
        let index = Arc::new(SqliteIndex::open(&paths.db).expect("index"));
        let registry = Arc::new(RegistryService::open(paths.clone()).expect("registry"));
        let agent = AgentId::parse("agent-a").unwrap();
        let mut agent_config = rsia_testkit::agent_config(agent.clone(), "Pa");
        agent_config.workspace_mode = WorkspaceMode::Follow;
        rsia_testkit::seed_agent(registry.as_ref(), agent.clone(), agent_config).expect("agent");
        write_config(&paths.root, AGENT_TABLE);
        let project = tempfile::tempdir().expect("project root");
        let workspace = registry
            .register_workspace(RegisterWorkspace {
                path: project.path().to_path_buf(),
                to: None,
                id: None,
                name: None,
                mode: Some(RootMode::Rw),
                trust: Some(rsia_protocol::WorkspaceTrust::Trusted),
            })
            .expect("workspace")
            .id;
        let log = Arc::new(DaemonLog::open(&paths.logs).expect("log"));
        let builder = Arc::new(ProviderBuilder {
            transport: Arc::new(ReqwestTransport::new().expect("HTTP client")),
            diagnostics: Arc::new(NoDiagnostics),
            limits_observer: None,
        });
        Self {
            _root: root,
            _project: project,
            paths,
            index,
            registry,
            log,
            builder: builder as Arc<dyn ProviderFactory>,
            agent,
            workspace,
        }
    }

    fn service(&self) -> ConfigService {
        ConfigService::open(ConfigServiceDeps {
            paths: self.paths.clone(),
            store: Arc::clone(&self.index) as Arc<dyn PublicationStore>,
            registry: Some(Arc::clone(&self.registry) as Arc<dyn Registry>),
            builder: Arc::clone(&self.builder),
            clock: Arc::new(SystemClock),
            log: Arc::clone(&self.log),
            env: Arc::new(BTreeMap::<String, String>::new()),
            writer: Arc::new(rsia_storage::paths::PlatformFs) as Arc<dyn PublicationWriter>,
        })
    }

    /// A service reconciled against the current files, so one generation is
    /// published before the test applies another document.
    fn reconciled(&self) -> ConfigService {
        let service = self.service();
        service.reconcile_startup().expect("reconcile");
        service
    }

    /// One `[channels]` document with a single `work` bot.
    fn channel_document(&self, agent: AgentId, workspace: WorkspaceId, app_id: &str) -> String {
        format!(
            "{AGENT_TABLE}[channels.feishu]\nenabled = true\n\n[channels.feishu.work]\n\
             agent_id = \"{agent}\"\nworkspace_id = \"{workspace}\"\n\
             app_id = \"{app_id}\"\napp_secret_ref = \"keychain:channel-feishu-work\"\n"
        )
    }

    /// The same document with an explicit part interval.
    fn channel_document_with_interval(
        &self,
        agent: AgentId,
        workspace: WorkspaceId,
        app_id: &str,
        part_interval_ms: u32,
    ) -> String {
        format!(
            "{AGENT_TABLE}[channels.feishu]\nenabled = true\n\n[channels.feishu.work]\n\
             agent_id = \"{agent}\"\nworkspace_id = \"{workspace}\"\n\
             app_id = \"{app_id}\"\napp_secret_ref = \"keychain:channel-feishu-work\"\n\
             part_interval_ms = {part_interval_ms}\n"
        )
    }

    /// One apply with the given document and no preconditions.
    fn apply(service: &ConfigService, text: String) -> Result<(), ConfigServiceError> {
        service
            .apply(ConfigApplyRequest {
                generation: None,
                dry_run: false,
                content: Some(text),
                expected_version: None,
            })
            .map(|_| ())
    }
}

#[test]
fn part_interval_out_of_range_rejects_the_apply() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let generation = service.snapshot().1;
    let document = harness
        .channel_document(harness.agent.clone(), harness.workspace.clone(), "cli_x")
        .replace("app_secret_ref", "part_interval_ms = 5_001\napp_secret_ref");
    let error = Harness::apply(&service, document).expect_err("out of range");
    assert_eq!(
        invalid_field(error),
        "channels.feishu.work.part_interval_ms"
    );
    assert_eq!(service.snapshot().1, generation, "no new publication");
}

/// The `ConfigInvalid` field of one failed apply.
fn invalid_field(error: ConfigServiceError) -> String {
    match error {
        ConfigServiceError::Invalid(error) => {
            assert_eq!(error.code, ErrorCode::ConfigInvalid);
            error.field.expect("the failure names a field")
        }
        other => panic!("expected ConfigInvalid, got {other}"),
    }
}

#[test]
fn missing_agent_fails_config_apply_and_old_config_keeps_serving() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let before = service.snapshot().1;
    let missing = AgentId::parse("missing").unwrap();
    let text = harness.channel_document(missing, harness.workspace.clone(), "cli_x");

    let error = Harness::apply(&service, text).expect_err("the agent does not exist");
    assert_eq!(
        invalid_field(error),
        "channels.feishu.work.agent_id".to_owned()
    );

    let (snapshot, generation) = service.snapshot();
    assert_eq!(generation, before, "a failed apply keeps the generation");
    assert!(
        snapshot.deployment.channels.is_none(),
        "a failed apply keeps the old deployment"
    );
    assert!(service.status().expect("status").error.is_some());
}

#[test]
fn missing_workspace_fails_config_apply() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let before = service.snapshot().1;
    let text = harness.channel_document(
        harness.agent.clone(),
        WorkspaceId::parse("workspace-b").unwrap(),
        "cli_x",
    );

    let error = Harness::apply(&service, text).expect_err("the workspace does not exist");
    assert_eq!(
        invalid_field(error),
        "channels.feishu.work.workspace_id".to_owned()
    );
    assert_eq!(service.snapshot().1, before);
}

#[test]
fn duplicate_app_id_fails_config_apply_with_second_bot_field() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let text = format!(
        "{AGENT_TABLE}[channels.feishu]\nenabled = true\n\n\
         [channels.feishu.pa]\nagent_id = \"{}\"\nworkspace_id = \"{}\"\n\
         app_id = \"cli_shared\"\napp_secret_ref = \"keychain:channel-feishu-pa\"\n\n\
         [channels.feishu.work]\nagent_id = \"{}\"\nworkspace_id = \"{}\"\n\
         app_id = \"cli_shared\"\napp_secret_ref = \"keychain:channel-feishu-work\"\n",
        harness.agent.clone(),
        harness.workspace.clone(),
        harness.agent.clone(),
        harness.workspace.clone(),
    );

    let error = Harness::apply(&service, text).expect_err("the app id is not unique");
    assert_eq!(
        invalid_field(error),
        "channels.feishu.work.app_id".to_owned()
    );
}

#[tokio::test]
async fn a_successful_apply_notifies_subscribers_of_the_new_generation() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let mut receiver = service.subscribe();
    let before = service.snapshot().1;

    Harness::apply(
        &service,
        "[context]\nagent_instructions = 5000\n".to_owned(),
    )
    .expect("a hot change applies");

    receiver.changed().await.expect("the generation changed");
    let after = service.snapshot().1;
    assert!(after > before, "a hot change claims a new generation");
    assert_eq!(*receiver.borrow_and_update(), after);
}

#[tokio::test]
async fn a_channel_only_edit_advances_the_generation_digest_and_wakes_subscribers() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let mut receiver = service.subscribe();
    let base_generation = service.snapshot().1;

    let first = harness.channel_document(harness.agent.clone(), harness.workspace.clone(), "cli_x");
    Harness::apply(&service, first.clone()).expect("the channel configuration applies");
    receiver
        .changed()
        .await
        .expect("the first channel publication wakes subscribers");
    let first_generation = service.snapshot().1;
    assert!(first_generation > base_generation);
    let first_digest = service.snapshot().0.digest().expect("the digest");
    assert_eq!(*receiver.borrow_and_update(), first_generation);

    Harness::apply(&service, first).expect("the identical document is a no-op");
    assert!(
        !receiver.has_changed().expect("the generation feed is open"),
        "a no-op apply must not wake subscribers"
    );
    assert_eq!(service.snapshot().1, first_generation);
    assert_eq!(
        service.snapshot().0.digest().expect("the digest"),
        first_digest
    );

    let second = harness.channel_document_with_interval(
        harness.agent.clone(),
        harness.workspace.clone(),
        "cli_x",
        1_200,
    );
    Harness::apply(&service, second).expect("the channel-only edit applies");
    receiver
        .changed()
        .await
        .expect("the channel-only edit wakes subscribers");
    let second_generation = service.snapshot().1;
    assert!(second_generation > first_generation);
    assert_ne!(
        service.snapshot().0.digest().expect("the digest"),
        first_digest,
        "a channel-only edit must change the publication digest"
    );
    assert_eq!(*receiver.borrow_and_update(), second_generation);
}

#[test]
fn an_agent_and_a_channel_that_references_it_apply_in_one_document() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let before = service.snapshot().1;
    let scout = AgentId::parse("scout").unwrap();
    let text = format!(
        "[agents.scout]\nname = \"Scout\"\nworkspace_mode = \"follow\"\n\n\
         [channels.feishu]\nenabled = true\n\n[channels.feishu.work]\n\
         agent_id = \"{scout}\"\nworkspace_id = \"{}\"\napp_id = \"cli_x\"\n\
         app_secret_ref = \"keychain:channel-feishu-work\"\n",
        harness.workspace
    );

    Harness::apply(&service, text).expect("the Agent and its channel publish together");
    let (snapshot, generation) = service.snapshot();
    assert!(generation > before, "the apply claims a new generation");
    assert!(
        snapshot.agents().contains_key(&scout),
        "the new Agent is published"
    );
    let bots = snapshot
        .deployment
        .channels
        .as_ref()
        .expect("the channel is published")
        .resolve()
        .expect("the channel document is valid");
    assert_eq!(bots.len(), 1);
    assert_eq!(bots[0].agent_id, scout);
    assert!(
        harness.registry.get_agent(scout).is_ok(),
        "the new Agent row is projected"
    );
}

#[test]
fn a_channel_that_references_an_agent_the_document_drops_is_rejected() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let before = service.snapshot().1;
    // `agent-a` still has a registry row from the previous publication, but
    // the candidate document no longer declares it.
    let text = format!(
        "[agents.scout]\nname = \"Scout\"\nworkspace_mode = \"follow\"\n\n\
         [channels.feishu]\nenabled = true\n\n[channels.feishu.work]\n\
         agent_id = \"{}\"\nworkspace_id = \"{}\"\napp_id = \"cli_x\"\n\
         app_secret_ref = \"keychain:channel-feishu-work\"\n",
        harness.agent, harness.workspace
    );

    let error =
        Harness::apply(&service, text).expect_err("the Agent set follows the candidate document");
    assert_eq!(
        invalid_field(error),
        "channels.feishu.work.agent_id".to_owned()
    );
    assert_eq!(
        service.snapshot().1,
        before,
        "a rejected document claims no generation"
    );
}
