//! `skills.list` serves the merged catalog of the global root and every known
//! workspace root without descriptions (spec 126).

pub mod support;

use std::fs;
use std::path::Path;
use std::sync::Arc;

use rsia_daemon::skills::SkillsListHandler;
use rsia_daemon::{ConnectionContext, DaemonShared, Handler, RequestMeta};
use rsia_protocol::{
    ErrorCode, RootMode, SessionId, SkillName, SkillsList, WorkspaceId, WorkspaceTrust,
};
use rsia_storage::registry::{RegisterWorkspace, Registry};
use serde_json::json;
use support::method_fixture::Fixture;

/// Write `<dir>/SKILL.md` so the skill name is the directory name.
fn write_skill(dir: &Path, name: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("SKILL.md"),
        format!("---\nname: {name}\ndescription: \"fixture\"\n---\nbody\n"),
    )
    .unwrap();
}

/// The workspace skill root under the fixture data root.
fn workspace_skills(fixture: &Fixture, workspace: WorkspaceId) -> std::path::PathBuf {
    fixture
        .paths
        .workspaces
        .join(workspace.to_string())
        .join("skills")
}

/// A connection with no session binding; `skills.list` reads no connection
/// state.
fn context(fixture: &Fixture) -> ConnectionContext {
    fixture.bare_conn()
}

/// The names a handler serves one connection, decoded from the wire value.
async fn names(shared: Arc<DaemonShared>, conn: &ConnectionContext) -> Vec<String> {
    let value = SkillsListHandler::new(shared)
        .handle(json!({}), &RequestMeta::default(), conn)
        .await
        .unwrap();
    let list: SkillsList = serde_json::from_value(value).unwrap();
    list.names
        .iter()
        .map(SkillName::as_str)
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn lists_names_from_global_and_known_workspaces_without_descriptions() {
    let fixture = Fixture::new(Vec::new());
    let shared = fixture.shared(true);
    let cache = shared
        .turn
        .as_ref()
        .expect("the fixture shared state has a turn runtime")
        .context
        .skills();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let project = tempfile::tempdir().unwrap();
    write_skill(
        &project
            .path()
            .join(".agents")
            .join("skills")
            .join("project-one"),
        "project-one",
    );
    cache.note_workspace(rsia_daemon::KnownWorkspace {
        id: workspace.clone(),
        primary_root: project.path().to_path_buf(),
        listed: true,
    });
    write_skill(&fixture.paths.skills.join("global-one"), "global-one");
    write_skill(
        &workspace_skills(&fixture, workspace.clone()).join("workspace-one"),
        "workspace-one",
    );

    let conn = context(&fixture);
    let value = SkillsListHandler::new(shared)
        .handle(json!({}), &RequestMeta::default(), &conn)
        .await
        .unwrap();

    let list: SkillsList = serde_json::from_value(value).unwrap();
    assert_eq!(
        list.names.iter().map(SkillName::as_str).collect::<Vec<_>>(),
        ["global-one", "project-one", "workspace-one"],
        "a listed workspace contributes its central and project-root skills"
    );
    assert_eq!(
        serde_json::to_value(&list).unwrap(),
        json!({ "names": ["global-one", "project-one", "workspace-one"] }),
        "the response carries names only"
    );
}

#[tokio::test]
async fn lists_the_global_root_when_no_workspace_is_known() {
    let fixture = Fixture::new(Vec::new());
    let shared = fixture.shared(true);
    let cache = shared
        .turn
        .as_ref()
        .expect("the fixture shared state has a turn runtime")
        .context
        .skills();
    assert!(
        cache.known_workspaces().is_empty(),
        "the fixture starts with no noted workspace"
    );
    write_skill(&fixture.paths.skills.join("global-one"), "global-one");

    let conn = context(&fixture);
    let value = SkillsListHandler::new(shared)
        .handle(json!({}), &RequestMeta::default(), &conn)
        .await
        .unwrap();

    let list: SkillsList = serde_json::from_value(value).unwrap();
    assert_eq!(
        list.names.iter().map(SkillName::as_str).collect::<Vec<_>>(),
        ["global-one"],
        "the global-only branch must list, not return nothing"
    );
}

#[tokio::test]
async fn a_name_in_two_roots_appears_once_in_sorted_order() {
    let fixture = Fixture::new(Vec::new());
    let shared = fixture.shared(true);
    let cache = shared
        .turn
        .as_ref()
        .expect("the fixture shared state has a turn runtime")
        .context
        .skills();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let project = tempfile::tempdir().unwrap();
    cache.note_workspace(rsia_daemon::KnownWorkspace {
        id: workspace.clone(),
        primary_root: project.path().to_path_buf(),
        listed: true,
    });
    // Discovery order is global then workspace, and each root scans in
    // directory order: zeta-global, shared, alpha-workspace. The sorted
    // answer differs from that order and holds `shared` once.
    write_skill(&fixture.paths.skills.join("zeta-global"), "zeta-global");
    write_skill(&fixture.paths.skills.join("shared"), "shared");
    write_skill(
        &workspace_skills(&fixture, workspace.clone()).join("alpha-workspace"),
        "alpha-workspace",
    );
    write_skill(
        &workspace_skills(&fixture, workspace.clone()).join("shared"),
        "shared",
    );

    let conn = context(&fixture);
    let value = SkillsListHandler::new(shared)
        .handle(json!({}), &RequestMeta::default(), &conn)
        .await
        .unwrap();

    let list: SkillsList = serde_json::from_value(value).unwrap();
    assert_eq!(
        list.names.iter().map(SkillName::as_str).collect::<Vec<_>>(),
        ["alpha-workspace", "shared", "zeta-global"],
        "the union is sorted and a name found in both roots appears once"
    );
}

#[tokio::test]
async fn an_unlisted_workspace_lists_only_its_own_project_root() {
    let fixture = Fixture::new(Vec::new());
    let shared = fixture.shared(true);
    let cache = shared
        .turn
        .as_ref()
        .expect("the fixture shared state has a turn runtime")
        .context
        .skills();
    let outer = tempfile::tempdir().unwrap();
    let project = outer.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let workspace = WorkspaceId::ephemeral(&project.to_string_lossy());
    write_skill(&project.join(".agents").join("skills").join("real"), "real");
    write_skill(&project.join("skills").join("dotless"), "dotless");
    write_skill(
        &outer.path().join(".agents").join("skills").join("parent"),
        "parent",
    );
    cache.note_workspace(rsia_daemon::KnownWorkspace {
        id: workspace,
        primary_root: project,
        listed: false,
    });

    let conn = context(&fixture);
    let value = SkillsListHandler::new(shared)
        .handle(json!({}), &RequestMeta::default(), &conn)
        .await
        .unwrap();

    let list: SkillsList = serde_json::from_value(value).unwrap();
    assert_eq!(
        list.names.iter().map(SkillName::as_str).collect::<Vec<_>>(),
        ["real"],
        "only the primary root's .agents/skills is read"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_global_symlink_to_a_shared_checkout_is_listed() {
    use std::os::unix::fs::symlink;

    // The reported layout: real skills live in a shared checkout
    // (`~/.agents/skills`), and the global root only holds links to them
    // (spec 34.4 AC-6). The global root has no rsia writer, so the link is the
    // user's own path choice and the name must appear.
    let fixture = Fixture::new(Vec::new());
    let checkout = tempfile::tempdir().unwrap();
    write_skill(&checkout.path().join("writing-skills"), "writing-skills");
    // The fixture creates the data root but not the global skills directory,
    // so create the link's parent before linking the shared checkout into it.
    std::fs::create_dir_all(&fixture.paths.skills).unwrap();
    symlink(
        checkout.path().join("writing-skills"),
        fixture.paths.skills.join("writing-skills"),
    )
    .unwrap();

    let conn = context(&fixture);
    let value = SkillsListHandler::new(fixture.shared(true))
        .handle(json!({}), &RequestMeta::default(), &conn)
        .await
        .unwrap();

    let list: SkillsList = serde_json::from_value(value).unwrap();
    assert_eq!(
        list.names.iter().map(SkillName::as_str).collect::<Vec<_>>(),
        ["writing-skills"],
        "a global-root link to another checkout is served"
    );
}

#[tokio::test]
async fn an_open_turn_does_not_reject_the_query() {
    let fixture = Fixture::new(Vec::new());
    let shared = fixture.shared(true);
    let gate = shared
        .turn
        .as_ref()
        .expect("the fixture shared state has a turn runtime")
        .context
        .gate();
    let _lease = gate
        .begin(fixture.session)
        .expect("the fixture session has no open turn");
    assert!(gate.is_open(fixture.session));

    let conn = context(&fixture);
    let value = SkillsListHandler::new(Arc::clone(&shared))
        .handle(json!({}), &RequestMeta::default(), &conn)
        .await
        .expect("skills.list is read-only even while a turn is open");
    let list: SkillsList = serde_json::from_value(value).unwrap();
    assert!(list.names.is_empty(), "no skill roots were written");
}

#[tokio::test]
async fn a_bound_connection_lists_only_its_session_catalog() {
    let fixture = Fixture::new(Vec::new());
    let shared = fixture.shared(true);
    let cache = shared
        .turn
        .as_ref()
        .expect("the fixture shared state has a turn runtime")
        .context
        .skills();
    let workspace = fixture.workspace.clone();
    let project_root = fixture
        .registry
        .get_workspace(workspace.clone())
        .unwrap()
        .primary_root;

    write_skill(&fixture.paths.skills.join("global-a"), "global-a");
    write_skill(&fixture.paths.skills.join("global-b"), "global-b");
    write_skill(
        &workspace_skills(&fixture, workspace.clone()).join("central-a"),
        "central-a",
    );
    write_skill(&project_root.join(".agents/skills/project-a"), "project-a");
    write_skill(&project_root.join(".agents/skills/project-b"), "project-b");

    let b_project = tempfile::tempdir().unwrap();
    let b = fixture
        .registry
        .register_workspace(RegisterWorkspace {
            path: b_project.path().to_path_buf(),
            to: None,
            id: Some("workspace-b".to_owned()),
            name: None,
            mode: Some(RootMode::Rw),
            trust: Some(WorkspaceTrust::Trusted),
        })
        .unwrap();
    for index in 0..5 {
        let name = format!("b-{index}");
        write_skill(&workspace_skills(&fixture, b.id.clone()).join(&name), &name);
    }
    cache.note_workspace(rsia_daemon::KnownWorkspace {
        id: workspace.clone(),
        primary_root: project_root.clone(),
        listed: true,
    });
    cache.note_workspace(rsia_daemon::KnownWorkspace {
        id: b.id.clone(),
        primary_root: b_project.path().to_path_buf(),
        listed: true,
    });

    assert_eq!(
        names(Arc::clone(&shared), &fixture.conn()).await,
        [
            "central-a",
            "global-a",
            "global-b",
            "project-a",
            "project-b"
        ],
        "the bound session sees only its own effective catalog"
    );
    assert_eq!(
        names(Arc::clone(&shared), &fixture.bare_conn()).await.len(),
        10,
        "an unbound connection keeps the daemon-wide union"
    );
}

#[tokio::test]
async fn an_untrusted_bound_workspace_omits_the_project_root() {
    let fixture = Fixture::new(Vec::new());
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    let shared = fixture.shared(true);
    let workspace = fixture.workspace.clone();
    let project_root = fixture
        .registry
        .get_workspace(workspace.clone())
        .unwrap()
        .primary_root;

    write_skill(&fixture.paths.skills.join("global-a"), "global-a");
    write_skill(
        &workspace_skills(&fixture, workspace.clone()).join("central-a"),
        "central-a",
    );
    write_skill(&project_root.join(".agents/skills/project-a"), "project-a");

    assert_eq!(
        names(shared, &fixture.conn()).await,
        ["central-a", "global-a"],
        "an untrusted checkout contributes no project skills"
    );
}

#[tokio::test]
async fn an_ephemeral_bound_workspace_lists_only_global() {
    let fixture = Fixture::new_with_ephemeral_workspace(Vec::new());
    let shared = fixture.shared(true);
    let binding = fixture.registry.session_binding(fixture.session).unwrap();
    let generation = fixture
        .registry
        .resolve_workspace_generation(binding.workspace_id.clone(), binding.workspace_generation)
        .unwrap();
    let project_root = generation.primary_root().unwrap();

    write_skill(&fixture.paths.skills.join("global-a"), "global-a");
    write_skill(
        &workspace_skills(&fixture, binding.workspace_id.clone()).join("central-a"),
        "central-a",
    );
    write_skill(&project_root.join(".agents/skills/project-a"), "project-a");

    assert_eq!(
        names(shared, &fixture.conn()).await,
        ["global-a"],
        "an ephemeral workspace contributes neither central nor project roots"
    );
}

#[tokio::test]
async fn a_bound_connection_with_no_session_row_is_a_wire_error() {
    let fixture = Fixture::new(Vec::new());
    let conn = fixture.bare_conn();
    conn.attach_session(SessionId::new()).unwrap();
    let error = SkillsListHandler::new(fixture.shared(true))
        .handle(json!({}), &RequestMeta::default(), &conn)
        .await
        .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::NotFound_);
}
