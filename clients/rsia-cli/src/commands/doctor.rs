//! `rsia doctor`: report the health of the local install and the daemon
//! connection without leaking secrets (spec 41 §5).
//!
//! Checks run in a fixed order: `data_dir`, `config`, `keychain`, `secrets`,
//! `disk`, `socket`, `agents`,
//! `workspace_memory_over_budget`, `security`, `sandbox`, `ssh_agent`, `mcp`,
//! `cron`, and `version`; Linux also runs `userns` after `secrets`.
//! A check reports one of [`CheckStatus`]; `unavailable` means a source this
//! install cannot serve and never fails the command. The keychain check
//! reports each configured consumer's state from the daemon view without
//! reporting a value, and the secrets check narrows that view to references the
//! managed store owns. The sandbox check reads the daemon's cached probe and warns
//! rather than fails when enforcement is incomplete. The MCP check reports the
//! configured server states and never fails. The SSH agent check reports
//! whether `SSH_AUTH_SOCK` is set and how many identities `ssh-add -l` lists,
//! and warns rather than fails so a host without an agent still passes. The
//! agents check reports the configured count and warns about dangling
//! Workspace or Preset references a hand edit introduced. The workspace memory
//! check names every workspace whose `MEMORY.md` no longer fits the injectable
//! budget. The cron check reports ticker health, bad rows, paused jobs, and
//! expired claims.

use std::fmt::Write;
use std::path::Path;

use rsia_protocol::security::ExecutionSurfaceReport;
use rsia_protocol::{
    AgentView, CronStatusView, DaemonHealthView, EnforcementView, McpServerState,
    McpServerStatusView, NetworkEgressView, NetworkProxyStatusView, SandboxBackendView,
    ScratchTmpView, SecurityStatusView,
};
use rsia_provider::config::{DeploymentReadError, derived_allow, load_deployment, read_deployment};
use serde::Serialize;
use serde_json::json;

use crate::cli::{GlobalArgs, OutputMode};
use crate::workspace::Catalog;

mod credentials;
mod security;

use super::client::connect_one_shot;
use super::{CliError, success_envelope, write_json};
use credentials::credential_checks;

/// The health of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
    Unavailable,
}

impl CheckStatus {
    /// The stable status word for text and JSON output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Unavailable => "unavailable",
        }
    }
}

/// One named, self-contained check result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

/// The local, synchronous checks: `data_dir`, `config`, `disk`, and on Linux
/// `userns`.
///
/// `disk` reports the space left on the data root's volume. `userns` reports
/// whether an unprivileged user namespace can be created, which is what the
/// bubblewrap proxy bridge needs. The credential checks need the daemon, so
/// they run as asynchronous checks in [`run`].
#[must_use]
pub fn local_checks(root: &Path, config: &Path) -> Vec<Check> {
    let mut checks = vec![check_data_dir(root), check_config(config)];
    extend_local_checks(&mut checks, root);
    checks
}

/// Append the checks only one platform can make.
///
/// Split out so the shared list stays identical everywhere and the mutating
/// push is not a conditional statement inside it. `disk` runs on every Unix
/// platform; `userns` is Linux-only.
fn extend_local_checks(checks: &mut Vec<Check>, root: &Path) {
    #[cfg(unix)]
    checks.push(check_disk(root));
    #[cfg(target_os = "linux")]
    checks.push(check_userns());
}

/// `userns`: whether this kernel lets an unprivileged process create a user
/// namespace.
///
/// The bridged bubblewrap path builds its network namespace from the
/// supervisor, so a kernel that forbids unprivileged namespaces (or an AppArmor
/// policy that restricts them) has no bridge, and `egress = "proxy"` falls back
/// to an unavailable sandbox rather than a working one.
#[cfg(target_os = "linux")]
fn check_userns() -> Check {
    let max = std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok());
    let restricted =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .map(|value| value.trim() == "1")
            .unwrap_or(false);
    userns_verdict(max, restricted)
}

/// The `userns` verdict for one kernel state.
///
/// Pure so both dialects can be pinned on any host.
#[cfg(any(target_os = "linux", test))]
#[must_use]
fn userns_verdict(max: Option<u64>, restricted: bool) -> Check {
    let name = "userns";
    if restricted {
        return Check {
            name,
            status: CheckStatus::Warn,
            detail: "kernel.apparmor_restrict_unprivileged_userns=1; a proxy \
                     sandbox cannot build its network namespace"
                .to_string(),
        };
    }
    match max {
        Some(0) => Check {
            name,
            status: CheckStatus::Warn,
            detail: "user.max_user_namespaces=0; a proxy sandbox cannot build \
                     its network namespace"
                .to_string(),
        },
        Some(count) => Check {
            name,
            status: CheckStatus::Ok,
            detail: format!("user.max_user_namespaces={count}"),
        },
        None => Check {
            name,
            status: CheckStatus::Unavailable,
            detail: "user.max_user_namespaces unreadable".to_string(),
        },
    }
}

/// `data_dir`: `ok` when `root` exists and a probe write succeeds, `fail`
/// otherwise.
fn check_data_dir(root: &Path) -> Check {
    let name = "data_dir";
    if !root.is_dir() {
        return Check {
            name,
            status: CheckStatus::Fail,
            detail: "missing".to_string(),
        };
    }
    let probe = root.join(format!(
        ".rsia-doctor-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let written = std::fs::write(&probe, b"ok").and_then(|()| std::fs::remove_file(&probe));
    match written {
        Ok(()) => Check {
            name,
            status: CheckStatus::Ok,
            detail: "writable".to_string(),
        },
        Err(_) => Check {
            name,
            status: CheckStatus::Fail,
            detail: format!(
                "{} is not writable; repair with: chmod u+rwx {}",
                root.display(),
                root.display()
            ),
        },
    }
}

/// `config`: `ok` when the file exists, is non-empty, and parses, `warn` when
/// absent, `fail` when it is empty, unreadable, or does not parse. Parsing
/// goes through the same lenient projection `check_agents` reads (spec 74 §3).
fn check_config(config: &Path) -> Check {
    let name = "config";
    if !config.exists() {
        return Check {
            name,
            status: CheckStatus::Warn,
            detail: "missing".to_string(),
        };
    }
    match std::fs::read(config) {
        Ok(bytes) if !bytes.is_empty() => check_config_parses(config),
        Ok(_) => Check {
            name,
            status: CheckStatus::Fail,
            detail: "empty".to_string(),
        },
        Err(_) => Check {
            name,
            status: CheckStatus::Fail,
            detail: "unreadable".to_string(),
        },
    }
}

/// The parse half of `config`: a non-empty file must parse (spec 74 §3).
///
/// `read_deployment` is the projection `check_agents` already reads, so one
/// parse names the field path for both checks, and the hint turns that into a
/// command the user can run.
fn check_config_parses(config: &Path) -> Check {
    let name = "config";
    match read_deployment(config) {
        Ok(_) => Check {
            name,
            status: CheckStatus::Ok,
            detail: "readable".to_string(),
        },
        Err(DeploymentReadError::Parse(detail)) => Check {
            name,
            status: CheckStatus::Fail,
            detail: format!("{detail}; run rsia config validate for the offending field"),
        },
        Err(DeploymentReadError::Io(detail)) => Check {
            name,
            status: CheckStatus::Fail,
            detail,
        },
    }
}

/// The smallest free space the `disk` check reports as `ok`: 256 MiB, room for
/// the event log, the SQLite index, and blob writes. The threshold is the
/// implementation plan's; spec 74 pins only the failure hint.
const DISK_MIN_FREE_BYTES: u64 = 256 * 1024 * 1024;

/// `disk`: `ok` while the data root's volume has at least `DISK_MIN_FREE_BYTES`
/// available to unprivileged users, `fail` below it, `unavailable` when the
/// volume cannot be queried (spec 74 §3).
#[cfg(unix)]
fn check_disk(root: &Path) -> Check {
    disk_verdict(disk_free_bytes(root), root)
}

/// Free bytes on `root`'s volume, available to unprivileged users.
#[cfg(unix)]
fn disk_free_bytes(root: &Path) -> Option<u64> {
    let stats = rustix::fs::statvfs(root).ok()?;
    Some(stats.f_bavail.saturating_mul(stats.f_frsize))
}

/// The `disk` verdict for one free-byte count.
///
/// Pure so every state can be pinned without a volume fixture.
#[must_use]
fn disk_verdict(free: Option<u64>, root: &Path) -> Check {
    let name = "disk";
    let Some(free) = free else {
        return Check {
            name,
            status: CheckStatus::Unavailable,
            detail: "the volume's free space cannot be queried".to_string(),
        };
    };
    let mib = free / (1024 * 1024);
    if free < DISK_MIN_FREE_BYTES {
        Check {
            name,
            status: CheckStatus::Fail,
            detail: format!(
                "{mib} MiB free on {}; free space on this volume — rsia needs room                  for the event log and SQLite index",
                root.display()
            ),
        }
    } else {
        Check {
            name,
            status: CheckStatus::Ok,
            detail: format!("{mib} MiB free"),
        }
    }
}

/// `socket`: `ok` when `daemon.health` answers with a valid payload,
/// `unavailable` when the daemon cannot be reached, `fail` when it answers
/// with an unexpected payload.
///
/// The decoded view is returned beside the check so a later check can read its
/// fields without asking the daemon again: `daemon.health` now scans the
/// listed memory files, and a second call would pay for that scan twice.
async fn check_socket(connection: &GlobalArgs) -> (Check, Option<DaemonHealthView>) {
    let name = "socket";
    let client = match connect_one_shot(connection).await {
        Ok(client) => client,
        Err(CliError::Unavailable(_)) => {
            return (
                Check {
                    name,
                    status: CheckStatus::Unavailable,
                    detail: super::credential::start_daemon_hint().to_string(),
                },
                None,
            );
        }
        Err(error) => {
            return (
                Check {
                    name,
                    status: CheckStatus::Fail,
                    detail: format!("connect failed: {error}"),
                },
                None,
            );
        }
    };
    let health = client.request("daemon.health", json!({})).await;
    let _ = client.close().await;
    match health {
        Ok(value) => match serde_json::from_value::<DaemonHealthView>(value) {
            Ok(view) => (
                Check {
                    name,
                    status: CheckStatus::Ok,
                    detail: "reachable".to_string(),
                },
                Some(view),
            ),
            Err(_) => (
                Check {
                    name,
                    status: CheckStatus::Fail,
                    detail: "unexpected payload".to_string(),
                },
                None,
            ),
        },
        Err(_) => (
            Check {
                name,
                status: CheckStatus::Fail,
                detail: "daemon.health failed".to_string(),
            },
            None,
        ),
    }
}

/// `agents`: report the configured Agent count and any dangling cross-document
/// reference a hand edit introduced.
///
/// A missing `config.toml` is `0 agents`. A parse failure is `unavailable`.
/// `default_workspace_id` is checked against the local `workspace_list.json`;
/// `default_preset_id` and `allowed_preset_ids` are checked against the
/// `AgentView.presets` from the wired `agent.get`. (`preset.list` is a catalog
/// method with no daemon handler, so it cannot be used.) Cross-document
/// references never block publication, so both are warnings. An Agent and a
/// Workspace that pin each other inconsistently are also a warning, in both
/// directions: the two defaults are independent documents. When the daemon is
/// unreachable the check is `unavailable` and keeps the Workspace findings in
/// its detail.
async fn check_agents(connection: &GlobalArgs, root: &Path) -> Check {
    let name = "agents";
    let path = super::config::config_file(root);
    let view = match read_deployment(&path) {
        Ok(Some(view)) => view,
        Ok(None) => {
            return Check {
                name,
                status: CheckStatus::Ok,
                detail: "0 agents".to_string(),
            };
        }
        Err(DeploymentReadError::Parse(detail)) => {
            return Check {
                name,
                status: CheckStatus::Unavailable,
                detail,
            };
        }
        Err(DeploymentReadError::Io(detail)) => {
            return Check {
                name,
                status: CheckStatus::Unavailable,
                detail,
            };
        }
    };
    if let Some(default) = &view.default_agent
        && !view.agents.contains_key(default)
    {
        return Check {
            name,
            status: CheckStatus::Warn,
            detail: format!("dangling_default_agent {default}"),
        };
    }
    if view.agents.is_empty() {
        return Check {
            name,
            status: CheckStatus::Ok,
            detail: "0 agents".to_string(),
        };
    }

    let mut findings = Vec::new();
    match Catalog::load(root) {
        Ok(catalog) => {
            for (agent_id, agent) in &view.agents {
                if let Some(workspace_id) = &agent.default_workspace_id
                    && catalog.get(workspace_id.clone()).is_none()
                {
                    findings.push(format!("dangling_workspace {agent_id} {workspace_id}"));
                }
            }
            // Agent -> Workspace: a pinned Workspace that pins a different
            // Agent back. A missing Workspace is already a dangling finding.
            for (agent_id, agent) in &view.agents {
                let Some(workspace_id) = &agent.default_workspace_id else {
                    continue;
                };
                let Some(entry) = catalog.get(workspace_id.clone()) else {
                    continue;
                };
                if let Some(workspace_default) = &entry.default_agent_id
                    && workspace_default != agent_id
                {
                    findings.push(format!(
                        "default_mismatch agent {agent_id} workspace {workspace_id} \
                         workspace-default {workspace_default}"
                    ));
                }
            }
            // Workspace -> Agent: the opposite direction, for a Workspace that
            // pins an Agent bound elsewhere, or absent from the config (skipped).
            for entry in catalog.entries() {
                let Some(agent_id) = &entry.default_agent_id else {
                    continue;
                };
                let Some(agent) = view.agents.get(agent_id) else {
                    continue;
                };
                let Some(agent_workspace) = &agent.default_workspace_id else {
                    continue;
                };
                if agent_workspace != &entry.id {
                    findings.push(format!(
                        "default_mismatch workspace {} agent {agent_id} \
                         agent-default {agent_workspace}",
                        entry.id
                    ));
                }
            }
        }
        Err(error) => {
            return Check {
                name,
                status: CheckStatus::Unavailable,
                detail: format!("workspace list unavailable: {error}"),
            };
        }
    }

    let needs_presets = view
        .agents
        .values()
        .any(|agent| agent.default_preset_id.is_some() || !agent.allowed_preset_ids.is_empty());
    if needs_presets {
        let client = match connect_one_shot(connection).await {
            Ok(client) => client,
            Err(_) => {
                findings.push("daemon unreachable".to_string());
                return Check {
                    name,
                    status: CheckStatus::Unavailable,
                    detail: findings.join(", "),
                };
            }
        };
        let mut failures = Vec::new();
        for (agent_id, agent) in &view.agents {
            if agent.default_preset_id.is_none() && agent.allowed_preset_ids.is_empty() {
                continue;
            }
            match agent_get(&client, agent_id).await {
                Ok(agent_view) => {
                    let registered = |preset_id: &rsia_protocol::PresetId| {
                        agent_view
                            .presets
                            .iter()
                            .any(|entry| entry.preset_id == *preset_id)
                    };
                    if let Some(preset_id) = &agent.default_preset_id
                        && !registered(preset_id)
                    {
                        findings.push(format!("dangling_preset {agent_id} {preset_id}"));
                    }
                    for preset_id in &agent.allowed_preset_ids {
                        if !registered(preset_id) {
                            findings.push(format!("dangling_preset {agent_id} {preset_id}"));
                        }
                    }
                }
                Err(detail) => failures.push(detail),
            }
        }
        let _ = client.close().await;
        if !failures.is_empty() {
            findings.extend(failures);
            return Check {
                name,
                status: CheckStatus::Unavailable,
                detail: findings.join(", "),
            };
        }
    }

    if findings.is_empty() {
        Check {
            name,
            status: CheckStatus::Ok,
            detail: agent_count(view.agents.len()),
        }
    } else {
        Check {
            name,
            status: CheckStatus::Warn,
            detail: findings.join(", "),
        }
    }
}

/// One Agent's `agent.get` view. `agent.get` is the wired method that carries
/// the registered Preset refs; `preset.list` returns `NotImplemented`.
async fn agent_get(
    client: &rsia_client::Client,
    agent_id: &rsia_protocol::AgentId,
) -> Result<AgentView, String> {
    let value = client
        .request("agent.get", json!({ "agent_id": agent_id }))
        .await
        .map_err(|error| format!("agent.get for {agent_id}: {error}"))?;
    serde_json::from_value(value)
        .map_err(|error| format!("agent.get for {agent_id}: invalid result: {error}"))
}

/// `N agents`, with the singular form for one.
fn agent_count(count: usize) -> String {
    if count == 1 {
        "1 agent".to_string()
    } else {
        format!("{count} agents")
    }
}

/// `workspace_memory_over_budget`: name the workspaces whose memory file
/// exceeds the injectable slice.
///
/// Rendering is deliberately daemon-free so the unit tests need no
/// connection: `ok` when the list is empty, `warn` with the ids otherwise.
fn check_workspace_memory(over: &[String]) -> Check {
    let name = "workspace_memory_over_budget";
    if over.is_empty() {
        Check {
            name,
            status: CheckStatus::Ok,
            detail: "within budget".to_string(),
        }
    } else {
        Check {
            name,
            status: CheckStatus::Warn,
            detail: format!(
                "over budget: {}; not injected next turn, compress or remove entries",
                over.join(", ")
            ),
        }
    }
}

/// Render the over-budget list from an already-decoded `daemon.health` view.
///
/// Returns `unavailable` when `check_socket` could not decode a view, so the
/// command never spends a second scan on the same question.
fn check_workspace_memory_from_view(health: Option<&DaemonHealthView>) -> Check {
    match health {
        Some(view) => check_workspace_memory(&view.workspace_memory_over_budget),
        None => Check {
            name: "workspace_memory_over_budget",
            status: CheckStatus::Unavailable,
            detail: "daemon unreachable".to_string(),
        },
    }
}

/// `sandbox`: report the daemon's cached probe result.
///
/// The check never reports `fail`: an unreachable daemon, a missing payload,
/// or incomplete enforcement is a warning at most, so it cannot change the
/// process exit code. Every detail names the shell-only coverage, except the
/// additive derived-allow clause, which reports configuration, not coverage.
fn check_sandbox(
    security: Result<&SecurityStatusView, &'static str>,
    root: &Path,
    config: &Path,
) -> Check {
    let name = "sandbox";
    let coverage = coverage_tokens(security.ok().and_then(|view| view.surfaces.as_deref()));
    let view = match security {
        Ok(view) => view,
        Err(detail) => {
            return Check {
                name,
                status: CheckStatus::Unavailable,
                detail: format!("{detail}; {coverage}"),
            };
        }
    };
    let Some(sandbox) = view.sandbox.as_ref() else {
        return Check {
            name,
            status: CheckStatus::Unavailable,
            detail: format!("status did not report sandbox; {coverage}"),
        };
    };
    let mut detail = sandbox_detail(
        sandbox.enforcement,
        sandbox.network_egress,
        sandbox.network_proxy.as_ref(),
        sandbox.selected.as_str(),
        &sandbox.reasons,
    );
    let asks = sandbox.network_egress == Some(NetworkEgressView::Proxy)
        && asks_for_private_targets(config);
    append_private_target_hint(&mut detail, sandbox.network_egress, asks);
    if let Some(clause) = derived_allow_clause(root, sandbox.network_egress) {
        detail.push_str("; ");
        detail.push_str(&clause);
    }
    if let Some(clause) = scratch_clause(sandbox.selected, sandbox.scratch_tmp) {
        detail.push_str("; ");
        detail.push_str(&clause);
    }
    detail.push_str("; ");
    detail.push_str(&coverage);
    let status = match sandbox.enforcement {
        EnforcementView::Full => CheckStatus::Ok,
        EnforcementView::Partial => CheckStatus::Warn,
        EnforcementView::Unavailable if is_not_yet_probed(&sandbox.reasons) => CheckStatus::Ok,
        EnforcementView::Unavailable => CheckStatus::Warn,
    };
    Check {
        name,
        status,
        detail,
    }
}

/// The flat coverage tokens `doctor` appends to the `sandbox` line (spec 315.5
/// §3.2 rule 3, 318 §3.1).
///
/// The four tokens read only the top-level `surfaces` field. A missing or empty
/// list reports `unavailable` for all four; a non-empty list maps each row by
/// id ascending. A row is covered only when its id is in the v1 word list and
/// it is registered; unknown enums and unknown ids fail closed into `uncovered`
/// rather than showing as covered.
fn coverage_tokens(surfaces: Option<&[ExecutionSurfaceReport]>) -> String {
    const UNAVAILABLE: &str = "surfaces=unavailable uncovered=unavailable not_available=unavailable not_enforced=unavailable";
    let Some(rows) = surfaces.filter(|rows| !rows.is_empty()) else {
        return UNAVAILABLE.to_owned();
    };
    let mut covered: Vec<&str> = Vec::new();
    let mut uncovered: Vec<&str> = Vec::new();
    let mut not_available: Vec<&str> = Vec::new();
    let mut not_enforced: Vec<&str> = Vec::new();
    for row in rows {
        let id = row.id.0.as_str();
        if row.id.is_v1_known() && row.registration.is_registered() {
            covered.push(id);
            if !row.availability.is_available() {
                not_available.push(id);
            }
            if !row
                .guarantee
                .as_ref()
                .is_some_and(|guarantee| guarantee.level.is_enforced())
            {
                not_enforced.push(id);
            }
        } else {
            uncovered.push(id);
        }
    }
    for set in [
        &mut covered,
        &mut uncovered,
        &mut not_available,
        &mut not_enforced,
    ] {
        set.sort_unstable();
    }
    let join = |set: &[&str]| {
        if set.is_empty() {
            "none".to_owned()
        } else {
            set.join(",")
        }
    };
    format!(
        "surfaces={} uncovered={} not_available={} not_enforced={}",
        join(&covered),
        join(&uncovered),
        join(&not_available),
        join(&not_enforced)
    )
}

/// The scratch clause `doctor` appends to the sandbox line (spec 178 §4.5).
///
/// Bubblewrap's `/tmp` is always the per-execution private directory, so the
/// Linux row states that fact instead of the macOS configuration axis. Since
/// 309.1 made `allow` the default, a resolved `deny` can only come from an
/// explicit configuration value, so the label does not mark it as configured.
fn scratch_clause(selected: SandboxBackendView, state: Option<ScratchTmpView>) -> Option<String> {
    match selected {
        SandboxBackendView::Bubblewrap => Some("scratch: private (always)".to_owned()),
        SandboxBackendView::Landlock
        | SandboxBackendView::Firejail
        | SandboxBackendView::Seatbelt
        | SandboxBackendView::Docker
        | SandboxBackendView::DockerRuntime
        | SandboxBackendView::None => {
            let label = match state? {
                ScratchTmpView::Deny => "deny",
                ScratchTmpView::Allow => "allow",
                ScratchTmpView::Granted => "granted (escalate, this exec)",
            };
            Some(format!("scratch: {label}"))
        }
    }
}

/// Whether the local policy asks for askable-private targets (spec 45.6 §2).
///
/// The daemon reports no `on_denied` in `security.status`, so `doctor` reads
/// the same `config.toml` the daemon loads. Any read or parse failure means
/// "not ask" and keeps the detail unchanged.
fn asks_for_private_targets(config: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(config) else {
        return false;
    };
    let Ok(document) = text.parse::<toml_edit::DocumentMut>() else {
        return false;
    };
    document
        .get("sandbox")
        .and_then(|item| item.get("network"))
        .and_then(|item| item.get("policy"))
        .and_then(|item| item.get("on_denied"))
        .and_then(|item| item.as_str())
        == Some("ask")
}

/// The derived-allow clause `doctor` appends to the sandbox line.
///
/// The daemon reports no derived list in `security.status`, so `doctor` reads
/// the same `config.toml` with the same pure derivation. Returns `None` outside
/// proxy egress or when `config.toml` cannot be loaded. A missing file loads the
/// builtin defaults, so it reports `derived allow: none` rather than omitting
/// the clause.
fn derived_allow_clause(config_root: &Path, egress: Option<NetworkEgressView>) -> Option<String> {
    if egress != Some(NetworkEgressView::Proxy) {
        return None;
    }
    let deployment = load_deployment(config_root).ok()?;
    let entries = derived_allow(&deployment);
    if entries.is_empty() {
        return Some("derived allow: none".to_owned());
    }
    let listed = entries
        .iter()
        .map(|entry| {
            format!(
                "{} ({}, {})",
                entry.host,
                entry.source,
                entry.shape.as_str()
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!("derived allow: {listed}"))
}

/// Append the in-session approval hint for loopback and LAN services.
fn append_private_target_hint(detail: &mut String, egress: Option<NetworkEgressView>, asks: bool) {
    if egress == Some(NetworkEgressView::Proxy) && asks {
        detail.push_str(
            "; loopback/LAN services can be approved in-session, or listed under \
             sandbox.network.policy.allow",
        );
    }
}

/// The deferred backend registry's one-line `doctor` summary (spec 53.1
/// §4.2). Recovery conditions live in that section, not in the status line.
const DEFERRED_REGISTRY: &str = "; deferred: docker (no v0.2 consumer), landlock (Partial unused), \
     firejail (no consumer), windows (mechanism undecided); recovery conditions in spec 53.1 §4.2";

/// The sandbox detail line `doctor` prints for one reported state.
///
/// A bridged `proxy` sandbox names the fixed sandbox-side endpoint, and a probe
/// that skipped the bridge names the step it stopped at. Neither is a failure:
/// the command warns about incomplete enforcement and never exits non-zero for
/// it. A container posture names the signals, the deployment's boundary, and
/// the deferred backends; an unresolved detection names the contradiction.
#[must_use]
fn sandbox_detail(
    enforcement: EnforcementView,
    egress: Option<NetworkEgressView>,
    proxy: Option<&NetworkProxyStatusView>,
    selected: &str,
    reasons: &[String],
) -> String {
    if selected == "docker_runtime" {
        let enforcement = match enforcement {
            EnforcementView::Full => "full",
            EnforcementView::Partial => "partial",
            EnforcementView::Unavailable => "unavailable",
        };
        // Mirrors `SHELL_DEPLOYMENT_BOUNDARY` in `rsia-core`'s surface report.
        let mut detail = format!(
            "container runtime (docker_runtime); boundary established by the deployment, not rsia; \
             {enforcement}; shell only"
        );
        if let Some(reason) = reasons
            .iter()
            .find(|reason| reason.starts_with("docker-runtime: "))
        {
            detail.push_str("; ");
            detail.push_str(&reason["docker-runtime: ".len()..]);
        }
        if reasons
            .iter()
            .any(|reason| reason.contains("proxy_bridge_deferred"))
        {
            detail.push_str("; proxy egress deferred");
        }
        detail.push_str(DEFERRED_REGISTRY);
        return detail;
    }
    if let Some(reason) = reasons
        .iter()
        .find(|reason| reason.starts_with("container_unresolved: "))
    {
        let mut detail = format!(
            "container detection inconclusive ({reason}); rsia enforces nothing; shell only"
        );
        detail.push_str(DEFERRED_REGISTRY);
        return detail;
    }
    let mut detail = match enforcement {
        EnforcementView::Full => format!("full ({selected}); shell only"),
        EnforcementView::Partial => match egress {
            Some(NetworkEgressView::Allow) => {
                format!("files enforced; network not isolated; {selected}; shell only")
            }
            Some(NetworkEgressView::Proxy) => {
                let mut detail = format!(
                    "files enforced; network restricted to a proxy allowlist; {selected}; shell only"
                );
                if proxy.is_some_and(|proxy| !proxy.listening) {
                    detail.push_str("; no active session proxy");
                }
                if let Some(bridge) = proxy.and_then(|proxy| proxy.bridge.as_ref()) {
                    detail.push_str(&format!("; bridge {}", bridge.listen));
                    if !bridge.ready {
                        detail.push_str(" (not ready)");
                    }
                }
                detail
            }
            _ => format!(
                "partial ({selected}); shell only; refused commands need a different command"
            ),
        },
        EnforcementView::Unavailable => sandbox_unavailable_detail(reasons),
    };
    // The identifier is frozen by spec 139.2 §3.4 and matches
    // `rsia_core::sandbox::PROXY_BRIDGE_UNAVAILABLE`; the CLI does not depend on
    // core, and the Linux acceptance test runs the real probe.
    if let Some(step) = reasons.iter().find_map(|reason| {
        reason
            .strip_prefix("proxy_bridge_unavailable: ")
            .filter(|step| !step.is_empty())
    }) {
        detail.push_str(&format!("; proxy bridge unavailable: {step}"));
    }
    // These mirror `rsia_core::sandbox::status::{SESSION_POLICY_SNAPSHOT,
    // PROCESS_DEFAULT_POLICY}`; the CLI does not depend on core.
    if reasons
        .iter()
        .any(|reason| reason == "session_policy_snapshot")
    {
        detail.push_str("; this session's policy was snapshotted at creation");
    } else if reasons
        .iter()
        .any(|reason| reason == "process_default_policy")
    {
        detail.push_str("; other sessions may use their own snapshotted policy");
    }
    detail
}

/// The `unavailable` line, split by what the report actually proves.
///
/// Before the first self-test the report says `not_probed`, and the cheap
/// startup probe says `selftest_pending`. Neither is a missing launcher, so the
/// install hint would send the operator to the wrong place; the next sandboxed
/// turn runs the self-test. A completed probe that failed names its attempt
/// detail, which is the only actionable identifier the status view carries.
fn sandbox_unavailable_detail(reasons: &[String]) -> String {
    if reasons.iter().any(|reason| reason == "not_probed") {
        return "no probe has run yet; shell only".to_owned();
    }
    if is_not_yet_probed(reasons) {
        return "not self-tested yet; the next sandboxed turn runs the self-test; shell only"
            .to_owned();
    }
    let ids = failure_ids(reasons);
    if ids.iter().any(|id| id.starts_with("launcher_")) {
        return format!(
            "launcher problem: {}; install bubblewrap (Linux) or check sandbox-exec (macOS); \
             shell only; other backends are deferred to spec 53.1",
            ids.join(", ")
        );
    }
    if ids.iter().any(|id| id.starts_with("selftest_")) {
        return format!("self-test failed: {}; shell only", ids.join(", "));
    }
    if ids.is_empty() {
        return "unavailable; shell only; other backends are deferred to spec 53.1".to_owned();
    }
    format!("reasons: {}; shell only", ids.join(", "))
}

/// Whether no probe has classified this configuration yet.
fn is_not_yet_probed(reasons: &[String]) -> bool {
    reasons.iter().any(|reason| reason == "not_probed")
        || (reasons.iter().any(|reason| reason == "selftest_pending")
            && !failure_ids(reasons)
                .iter()
                .any(|id| id.starts_with("selftest_")))
}

/// The reasons that describe an attempt, without bookkeeping entries.
fn failure_ids(reasons: &[String]) -> Vec<&str> {
    reasons
        .iter()
        .map(String::as_str)
        .filter(|reason| {
            !matches!(
                *reason,
                "covers_shell_only"
                    | "process_default_policy"
                    | "session_policy_snapshot"
                    | "auto_none"
                    | "selected_none"
                    | "configured_none"
                    | "selftest_pending"
                    | "not_probed"
            ) && !reason.starts_with("proxy_bridge_unavailable: ")
        })
        .collect()
}

/// Read `security.status` once and share the error wording between checks.
async fn security_status(connection: &GlobalArgs) -> Result<SecurityStatusView, &'static str> {
    let client = connect_one_shot(connection)
        .await
        .map_err(|_| "daemon unreachable")?;
    let status = client.request("security.status", json!({})).await;
    let _ = client.close().await;
    let value = status.map_err(|_| "security.status failed")?;
    serde_json::from_value(value).map_err(|_| "unexpected security.status payload")
}

/// How many per-server entries a detail names before the rest collapse to
/// `+N`.
const MAX_MCP_DETAIL_ENTRIES: usize = 3;

/// `mcp`: report the state of the configured MCP servers.
///
/// The check never reports `fail`. The priority is fixed: `not configured`
/// when the payload omits `mcp`, `warn` when any server is `failed` or
/// `unavailable`, `warn` naming the login command while any server is
/// `auth_required`, `unavailable` while any server is still `starting`, then
/// `unavailable` when every server is `disabled`, and otherwise `ok` with the
/// ready server and tool counts.
fn check_mcp(security: Result<&SecurityStatusView, &'static str>) -> Check {
    let name = "mcp";
    let view = match security {
        Ok(view) => view,
        Err(detail) => {
            return Check {
                name,
                status: CheckStatus::Unavailable,
                detail: detail.to_string(),
            };
        }
    };
    let Some(servers) = view.mcp.as_ref() else {
        return Check {
            name,
            status: CheckStatus::Unavailable,
            detail: "not configured".to_string(),
        };
    };

    let unhealthy: Vec<String> = servers
        .iter()
        .filter(|server| {
            matches!(
                server.state,
                McpServerState::Failed | McpServerState::Unavailable
            )
        })
        .map(|server| format!("{}:{}", server.name, server.state.as_str()))
        .collect();
    if !unhealthy.is_empty() {
        return Check {
            name,
            status: CheckStatus::Warn,
            detail: join_unhealthy(unhealthy),
        };
    }

    let auth_required: Vec<String> = servers
        .iter()
        .filter(|server| server.state == McpServerState::AuthRequired)
        .map(|server| format!("{} (rsia mcp login {})", server.name, server.name))
        .collect();
    if !auth_required.is_empty() {
        return Check {
            name,
            status: CheckStatus::Warn,
            detail: format!(
                "login required: {}",
                join_capped(auth_required, MAX_MCP_DETAIL_ENTRIES)
            ),
        };
    }

    let starting: Vec<&str> = servers
        .iter()
        .filter(|server| server.state == McpServerState::Starting)
        .map(|server| server.name.as_str())
        .collect();
    if !starting.is_empty() {
        let shown = starting
            .iter()
            .take(MAX_MCP_DETAIL_ENTRIES)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        let extra = starting.len().saturating_sub(MAX_MCP_DETAIL_ENTRIES);
        let detail = if extra == 0 {
            format!("starting: {shown}")
        } else {
            format!("starting: {shown}, +{extra}")
        };
        return Check {
            name,
            status: CheckStatus::Unavailable,
            detail,
        };
    }

    if !servers.is_empty()
        && servers
            .iter()
            .all(|server| server.state == McpServerState::Disabled)
    {
        return Check {
            name,
            status: CheckStatus::Unavailable,
            detail: "all disabled".to_string(),
        };
    }

    let mut ready = 0usize;
    let mut tool_count = 0usize;
    for server in servers
        .iter()
        .filter(|server: &&McpServerStatusView| server.state == McpServerState::Ready)
    {
        ready += 1;
        tool_count += server.tool_count;
    }
    Check {
        name,
        status: CheckStatus::Ok,
        detail: format!("{ready} servers, {tool_count} tools"),
    }
}

/// Join at most [`MAX_MCP_DETAIL_ENTRIES`] `name:state` entries with `,`,
/// collapsing the rest into `,+N`.
fn join_unhealthy(entries: Vec<String>) -> String {
    join_capped(entries, MAX_MCP_DETAIL_ENTRIES)
}

/// Join at most `max` entries with `,`, collapsing the rest into `,+N`.
fn join_capped(entries: Vec<String>, max: usize) -> String {
    let extra = entries.len().saturating_sub(max);
    let mut shown = entries;
    shown.truncate(max);
    let mut detail = shown.join(",");
    if extra > 0 {
        detail.push_str(&format!(",+{extra}"));
    }
    detail
}

/// How many bad rows a detail names before the rest collapse to `+N`.
const MAX_CRON_BAD_ROWS: usize = 3;

/// Read `cron.status` once; the error text never names a path or prompt.
async fn cron_status(connection: &GlobalArgs) -> Result<CronStatusView, &'static str> {
    let client = connect_one_shot(connection)
        .await
        .map_err(|_| "daemon unreachable")?;
    let status = client.request("cron.status", json!({})).await;
    let _ = client.close().await;
    let value = status.map_err(|_| "cron.status failed")?;
    serde_json::from_value(value).map_err(|_| "unexpected cron.status payload")
}

/// The `cron` verdict for one status view.
///
/// The priority is fixed: a disabled ticker is not a fault, a stale heartbeat
/// fails, and the remaining faults warn in the order an operator must act:
/// the last tick error, bad rows, paused jobs, then expired claims. Otherwise
/// `ok` reports the counts.
#[must_use]
fn cron_verdict(view: &CronStatusView) -> Check {
    let name = "cron";
    if !view.enabled {
        return Check {
            name,
            status: CheckStatus::Unavailable,
            detail: "disabled".to_string(),
        };
    }
    if !view.ticker_alive {
        return Check {
            name,
            status: CheckStatus::Fail,
            detail: "ticker heartbeat stale".to_string(),
        };
    }
    if let Some(error) = &view.last_tick_error {
        return Check {
            name,
            status: CheckStatus::Warn,
            detail: format!("last tick: {error}"),
        };
    }
    if !view.bad_rows.is_empty() {
        let entries: Vec<String> = view
            .bad_rows
            .iter()
            .map(|row| format!("{}:{}", row.job_id, row.reason))
            .collect();
        let detail = format!("bad rows: {}", join_capped(entries, MAX_CRON_BAD_ROWS));
        return Check {
            name,
            status: CheckStatus::Warn,
            detail,
        };
    }
    if view.paused > 0 {
        return Check {
            name,
            status: CheckStatus::Warn,
            detail: format!("paused jobs: {}", view.paused),
        };
    }
    if view.expired_claims > 0 {
        return Check {
            name,
            status: CheckStatus::Warn,
            detail: format!("expired claims: {}", view.expired_claims),
        };
    }
    Check {
        name,
        status: CheckStatus::Ok,
        detail: format!(
            "due={} claimed={} running={} paused={} ok/error/skipped={}/{}/{} \
             delivered/failed={}/{}",
            view.due,
            view.claimed,
            view.running,
            view.paused,
            view.ok_24h,
            view.error_24h,
            view.skipped_24h,
            view.delivered_24h,
            view.delivery_failed_24h,
        ),
    }
}

/// `cron`: report ticker health, bad rows, paused jobs, and expired claims.
///
/// A connection failure is `unavailable`, never `fail`: the socket check
/// already reports an unreachable daemon, and doctor must not fail twice.
async fn check_cron(connection: &GlobalArgs) -> Check {
    let name = "cron";
    match cron_status(connection).await {
        Ok(view) => cron_verdict(&view),
        Err(detail) => Check {
            name,
            status: CheckStatus::Unavailable,
            detail: detail.to_string(),
        },
    }
}

/// `version`: `ok` when the daemon lock record's version matches this client,
/// `fail` on a mismatch with the restart command, `unavailable` without a
/// readable record (spec 74 §3).
///
/// The lock is the one place a running daemon records its own build, so this
/// check never spends a wire round-trip and answers even while the daemon is
/// stopped.
fn check_version(root: &Path) -> Check {
    version_verdict(
        super::lock::read_lock(root).version.as_deref(),
        env!("CARGO_PKG_VERSION"),
    )
}

/// The `version` verdict for one recorded daemon version.
///
/// Pure so both sides can be pinned without a daemon.
#[must_use]
fn version_verdict(recorded: Option<&str>, client: &str) -> Check {
    let name = "version";
    let Some(recorded) = recorded else {
        return Check {
            name,
            status: CheckStatus::Unavailable,
            detail: "no readable daemon.lock version; start the daemon, then run                      rsia doctor again"
                .to_string(),
        };
    };
    if recorded == client {
        Check {
            name,
            status: CheckStatus::Ok,
            detail: format!("client and daemon both {client}"),
        }
    } else {
        Check {
            name,
            status: CheckStatus::Fail,
            detail: format!(
                "client {client} but daemon {recorded}; restart the daemon: \
                 `rsia daemon restart`"
            ),
        }
    }
}

/// `ssh_agent`: whether the client can reach an agent with identities.
///
/// A missing socket, an empty agent, and an unreachable agent all warn rather
/// than fail: an agent is convenient for GitHub and remote hosts, not required
/// by the client itself. A missing `ssh-add` is `unavailable`.
fn check_ssh_agent() -> Check {
    let name = "ssh_agent";
    if std::env::var_os("SSH_AUTH_SOCK").is_none() {
        return Check {
            name,
            status: CheckStatus::Warn,
            detail: "agent_missing; start the client from a shell with an SSH agent or run ssh-add"
                .to_string(),
        };
    }
    match std::process::Command::new("ssh-add").arg("-l").output() {
        Ok(output) if output.status.success() => {
            let count = String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter(|line| !line.trim().is_empty())
                .count();
            if count == 0 {
                Check {
                    name,
                    status: CheckStatus::Warn,
                    detail: "agent_empty; add a key with: ssh-add".to_string(),
                }
            } else {
                Check {
                    name,
                    status: CheckStatus::Ok,
                    detail: format!("identities={count}"),
                }
            }
        }
        Ok(output) if output.status.code() == Some(1) => Check {
            name,
            status: CheckStatus::Warn,
            detail: "agent_empty; add a key with: ssh-add".to_string(),
        },
        Ok(_) => Check {
            name,
            status: CheckStatus::Warn,
            detail: "agent_unreachable".to_string(),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Check {
            name,
            status: CheckStatus::Unavailable,
            detail: "ssh-add not found".to_string(),
        },
        Err(_) => Check {
            name,
            status: CheckStatus::Warn,
            detail: "agent_unreachable".to_string(),
        },
    }
}

/// Format the caller's ordered report groups without reading or rewriting checks.
fn format_text(groups: &[(&str, &[Check])]) -> String {
    let mut output = String::new();
    let mut counts = [0usize; 4];
    for (title, checks) in groups {
        if checks.is_empty() {
            continue;
        }
        if !output.is_empty() {
            output.push('\n');
        }
        // Writing to String is infallible; fmt::Write returns Result for general sinks.
        writeln!(output, "{title}").ok();
        for check in *checks {
            counts[check.status as usize] += 1;
            writeln!(
                output,
                "  [{}] {}: {}",
                check.status.as_str(),
                check.name,
                check.detail
            )
            .ok();
        }
    }
    if !output.is_empty() {
        output.push('\n');
    }
    let [ok, warn, fail, unavailable] = counts;
    writeln!(
        output,
        "Summary: {ok} ok, {warn} warn, {fail} fail, {unavailable} unavailable"
    )
    .ok();
    output
}

/// `rsia doctor`: run every check, print the report, and return the process
/// exit code.
///
/// Exit codes: any `fail` -> 1; else a `socket` check reporting `unavailable`
/// (an unreachable daemon) -> 3; else 0.
pub async fn run(connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;

    // Validate `--socket` together with `--root` first so that pair is exit 2
    // before the data root is ever consulted, matching `status`.
    if let Err(error) = connection.socket() {
        eprintln!("{error}");
        return error.exit_code();
    }
    let root = match connection.data_root() {
        Ok(root) => root,
        Err(error) => {
            let error = CliError::from_client(error);
            eprintln!("{error}");
            return error.exit_code();
        }
    };

    let config = super::config::config_file(&root);
    let mut checks = local_checks(&root, &config);
    let (keychain, secrets, credentials) = credential_checks(&connection).await;
    // The credential checks belong after `config` and before `socket`, so they
    // are inserted rather than appended: Linux appends `userns` locally.
    checks.insert(2, keychain);
    checks.insert(3, secrets);
    let (socket, health) = check_socket(&connection).await;
    checks.push(socket);
    checks.push(check_agents(&connection, &root).await);
    checks.push(check_workspace_memory_from_view(health.as_ref()));
    // One `security.status` answers the `security`, `sandbox`, and `mcp`
    // checks; a failed read is shared with the same wording.
    let security_view = security_status(&connection).await;
    let security_view = security_view.as_ref().map_err(|detail| *detail);
    checks.push(security::check_security(
        security_view,
        credentials.as_ref(),
        &config,
    ));
    checks.push(check_sandbox(security_view, &root, &config));
    checks.push(check_ssh_agent());
    checks.push(check_mcp(security_view));
    checks.push(check_cron(&connection).await);
    checks.push(check_version(&root));

    let exit = exit_code(&checks);

    if json {
        write_json(&success_envelope(json!({ "checks": checks })));
    } else if !connection.output.quiet {
        if connection.output.mode == OutputMode::Text {
            let mut storage = Vec::new();
            let mut security = Vec::new();
            let mut runtime = Vec::new();
            for check in checks {
                match check.name {
                    "data_dir" | "config" | "disk" => storage.push(check),
                    "keychain" | "secrets" | "userns" | "security" | "sandbox" => {
                        security.push(check);
                    }
                    "socket"
                    | "version"
                    | "agents"
                    | "workspace_memory_over_budget"
                    | "ssh_agent"
                    | "mcp"
                    | "cron" => runtime.push(check),
                    _ => {}
                }
            }
            let groups = [
                ("Storage", storage.as_slice()),
                ("Security & Credentials", security.as_slice()),
                ("Daemon & Runtime", runtime.as_slice()),
            ];
            print!("{}", format_text(&groups));
        } else {
            for check in checks {
                println!("{} {} {}", check.status.as_str(), check.name, check.detail);
            }
        }
    }

    exit
}

/// The process exit code for a completed check list.
#[must_use]
fn exit_code(checks: &[Check]) -> u8 {
    if checks.iter().any(|check| check.status == CheckStatus::Fail) {
        return 1;
    }
    if checks
        .iter()
        .any(|check| check.name == "socket" && check.status == CheckStatus::Unavailable)
    {
        return 3;
    }
    0
}

#[cfg(test)]
mod tests {
    use rsia_protocol::security::{
        AvailabilityStatus, BackendGuarantee, ExecutionSurfaceId, GuaranteeLevel,
        RegistrationStatus,
    };

    use super::*;

    #[test]
    fn text_omits_empty_groups_and_preserves_within_group_order() {
        let storage = [Check {
            name: "disk",
            status: CheckStatus::Ok,
            detail: "12345 MiB free".to_owned(),
        }];
        let security: [Check; 0] = [];
        let runtime = [Check {
            name: "socket",
            status: CheckStatus::Warn,
            detail: "reachable with warning".to_owned(),
        }];
        let text = format_text(&[
            ("Storage", &storage[..]),
            ("Security & Credentials", &security[..]),
            ("Daemon & Runtime", &runtime[..]),
        ]);
        assert_eq!(
            text,
            "Storage\n  [ok] disk: 12345 MiB free\n\n\
             Daemon & Runtime\n  [warn] socket: reachable with warning\n\n\
             Summary: 1 ok, 1 warn, 0 fail, 0 unavailable\n"
        );
        assert!(!text.contains("Security & Credentials"));
        assert_eq!(
            format_text(&[]),
            "Summary: 0 ok, 0 warn, 0 fail, 0 unavailable\n"
        );
        assert_eq!(
            format_text(&[("Storage", &security)]),
            "Summary: 0 ok, 0 warn, 0 fail, 0 unavailable\n"
        );
    }

    #[test]
    fn text_preserves_detail_and_names_beyond_column_widths() {
        let detail = "keep  spaces; `rsia daemon start`\nnext line";
        let long_name = "workspace_memory_over_budget_plus_extra_name";
        let checks = [Check {
            name: long_name,
            status: CheckStatus::Unavailable,
            detail: detail.to_owned(),
        }];
        let text = format_text(&[("Daemon & Runtime", &checks)]);
        assert_eq!(
            text,
            format!(
                "Daemon & Runtime\n  [{}] {}: {}\n\nSummary: 0 ok, 0 warn, 0 fail, 1 unavailable\n",
                "unavailable", long_name, detail
            )
        );
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn summary_counts_each_status_in_fixed_order() {
        let statuses = [
            CheckStatus::Ok,
            CheckStatus::Warn,
            CheckStatus::Fail,
            CheckStatus::Unavailable,
            CheckStatus::Ok,
            CheckStatus::Fail,
            CheckStatus::Fail,
        ];
        let checks: Vec<_> = statuses
            .into_iter()
            .map(|status| Check {
                name: "test",
                status,
                detail: String::new(),
            })
            .collect();
        let text = format_text(&[("Storage", &checks)]);
        assert_eq!(
            text.lines().filter(|line| line.starts_with("  ")).count(),
            statuses.len(),
            "{text:?}"
        );
        assert_eq!(
            text.lines().find(|line| line.starts_with("  ")),
            Some("  [ok] test: ")
        );
        assert_eq!(
            text.lines().last(),
            Some("Summary: 2 ok, 1 warn, 3 fail, 1 unavailable")
        );
    }

    fn proxy_status(listening: bool) -> rsia_protocol::NetworkProxyStatusView {
        rsia_protocol::NetworkProxyStatusView {
            listening,
            bridge: None,
        }
    }

    #[test]
    fn doctor_reports_the_scratch_state() {
        assert_eq!(
            scratch_clause(SandboxBackendView::Seatbelt, Some(ScratchTmpView::Deny)).as_deref(),
            Some("scratch: deny")
        );
        assert_eq!(
            scratch_clause(SandboxBackendView::Seatbelt, Some(ScratchTmpView::Allow)).as_deref(),
            Some("scratch: allow")
        );
        assert_eq!(
            scratch_clause(SandboxBackendView::Seatbelt, Some(ScratchTmpView::Granted)).as_deref(),
            Some("scratch: granted (escalate, this exec)")
        );
        assert_eq!(
            scratch_clause(SandboxBackendView::Bubblewrap, Some(ScratchTmpView::Deny)).as_deref(),
            Some("scratch: private (always)")
        );
    }

    #[test]
    fn a_proxy_partial_backend_explains_the_allowlist() {
        let detail = sandbox_detail(
            EnforcementView::Partial,
            Some(NetworkEgressView::Proxy),
            Some(&proxy_status(true)),
            "seatbelt",
            &[],
        );
        assert!(detail.contains("proxy allowlist"), "{detail}");
        assert!(detail.contains("shell only"), "{detail}");
        assert!(!detail.contains("full"), "{detail}");
    }

    #[test]
    fn a_proxy_that_is_not_listening_is_not_reported_as_failure() {
        let detail = sandbox_detail(
            EnforcementView::Partial,
            Some(NetworkEgressView::Proxy),
            Some(&proxy_status(false)),
            "seatbelt",
            &[],
        );
        assert!(detail.contains("no active session proxy"), "{detail}");
    }

    #[test]
    fn a_bridged_bubblewrap_names_the_fixed_endpoint() {
        let proxy = rsia_protocol::NetworkProxyStatusView {
            listening: true,
            bridge: Some(rsia_protocol::BridgeStatusView {
                listen: "127.0.0.1:3128".to_owned(),
                ready: true,
            }),
        };
        let detail = sandbox_detail(
            EnforcementView::Partial,
            Some(NetworkEgressView::Proxy),
            Some(&proxy),
            "bubblewrap",
            &[],
        );
        assert!(detail.contains("bridge 127.0.0.1:3128"), "{detail}");
        assert!(!detail.contains("not ready"), "{detail}");
    }

    #[test]
    fn a_skipped_bridge_names_the_step_it_stopped_at() {
        let detail = sandbox_detail(
            EnforcementView::Unavailable,
            Some(NetworkEgressView::Proxy),
            None,
            "none",
            &[
                "proxy_bridge_unavailable: userns".to_owned(),
                "selected_none".to_owned(),
            ],
        );
        assert!(
            detail.contains("proxy bridge unavailable: userns"),
            "{detail}"
        );
    }

    #[test]
    fn the_process_default_policy_names_other_sessions() {
        let detail = sandbox_detail(
            EnforcementView::Unavailable,
            Some(NetworkEgressView::Deny),
            None,
            "none",
            &[
                "process_default_policy".to_owned(),
                "covers_shell_only".to_owned(),
            ],
        );
        assert!(detail.contains("own snapshotted policy"), "{detail}");
    }

    #[test]
    fn an_unprobed_sandbox_is_not_reported_as_a_missing_launcher() {
        let detail = sandbox_detail(
            EnforcementView::Unavailable,
            Some(NetworkEgressView::Proxy),
            None,
            "none",
            &["not_probed".to_owned(), "covers_shell_only".to_owned()],
        );
        assert!(detail.contains("no probe has run yet"), "{detail}");
        assert!(!detail.contains("install bubblewrap"), "{detail}");
    }

    #[test]
    fn a_self_test_pending_sandbox_names_the_next_turn() {
        let detail = sandbox_detail(
            EnforcementView::Unavailable,
            Some(NetworkEgressView::Proxy),
            None,
            "none",
            &[
                "selftest_pending".to_owned(),
                "auto_none".to_owned(),
                "covers_shell_only".to_owned(),
            ],
        );
        assert!(detail.contains("next sandboxed turn"), "{detail}");
        assert!(!detail.contains("install bubblewrap"), "{detail}");
    }

    #[test]
    fn a_failed_self_test_names_the_attempt_reason() {
        let detail = sandbox_detail(
            EnforcementView::Unavailable,
            Some(NetworkEgressView::Proxy),
            None,
            "none",
            &[
                "selftest_proxy_denial".to_owned(),
                "selected_none".to_owned(),
                "covers_shell_only".to_owned(),
            ],
        );
        assert!(detail.contains("selftest_proxy_denial"), "{detail}");
        assert!(!detail.contains("selected_none"), "{detail}");
    }

    #[test]
    fn a_launcher_failure_names_the_install_hint() {
        let detail = sandbox_detail(
            EnforcementView::Unavailable,
            Some(NetworkEgressView::Deny),
            None,
            "none",
            &[
                "launcher_missing: bwrap was not found".to_owned(),
                "selected_none".to_owned(),
                "covers_shell_only".to_owned(),
            ],
        );
        assert!(
            detail.contains("launcher problem: launcher_missing"),
            "{detail}"
        );
        assert!(detail.contains("install bubblewrap"), "{detail}");
    }

    #[test]
    fn a_session_policy_snapshot_names_the_creation_moment() {
        let detail = sandbox_detail(
            EnforcementView::Partial,
            Some(NetworkEgressView::Proxy),
            Some(&proxy_status(true)),
            "seatbelt",
            &[
                "not_probed".to_owned(),
                "session_policy_snapshot".to_owned(),
                "covers_shell_only".to_owned(),
            ],
        );
        assert!(detail.contains("snapshotted at creation"), "{detail}");
    }

    #[test]
    fn a_container_posture_names_the_deployment_boundary_and_signals() {
        let detail = sandbox_detail(
            EnforcementView::Partial,
            Some(NetworkEgressView::Deny),
            None,
            "docker_runtime",
            &[
                "docker-runtime: dockerenv=present cgroup=0::/docker/abc boundary=deployment rsia=no_second_layer".to_owned(),
                "covers_shell_only".to_owned(),
            ],
        );
        assert!(detail.contains("docker_runtime"), "{detail}");
        assert!(
            detail.contains("boundary established by the deployment"),
            "{detail}"
        );
        assert!(detail.contains("dockerenv=present"), "{detail}");
        assert!(
            detail.contains("deferred: docker (no v0.2 consumer)"),
            "{detail}"
        );
        assert!(
            detail.contains("recovery conditions in spec 53.1 §4.2"),
            "{detail}"
        );
        assert!(!detail.contains("files enforced"), "{detail}");
    }

    #[test]
    fn a_container_proxy_posture_names_the_deferred_bridge() {
        let detail = sandbox_detail(
            EnforcementView::Partial,
            Some(NetworkEgressView::Proxy),
            None,
            "docker_runtime",
            &["docker-runtime: dockerenv=present proxy_bridge_deferred".to_owned()],
        );
        assert!(detail.contains("proxy egress deferred"), "{detail}");
    }

    #[test]
    fn unresolved_container_detection_is_explained() {
        let detail = sandbox_detail(
            EnforcementView::Unavailable,
            Some(NetworkEgressView::Deny),
            None,
            "none",
            &[
                "container_unresolved: dockerenv=present cgroup=0::/user.slice".to_owned(),
                "covers_shell_only".to_owned(),
            ],
        );
        assert!(
            detail.contains("container detection inconclusive"),
            "{detail}"
        );
        assert!(detail.contains("dockerenv=present"), "{detail}");
        assert!(
            detail.contains("deferred: docker (no v0.2 consumer)"),
            "{detail}"
        );
        assert!(
            detail.contains("recovery conditions in spec 53.1 §4.2"),
            "{detail}"
        );
    }

    #[test]
    fn userns_disabled_is_a_warning() {
        let check = userns_verdict(Some(0), false);
        assert_eq!(check.name, "userns");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check.detail.contains("max_user_namespaces"),
            "{}",
            check.detail
        );
    }

    #[test]
    fn the_apparmor_restriction_is_a_warning() {
        let check = userns_verdict(Some(1000), true);
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check
                .detail
                .contains("apparmor_restrict_unprivileged_userns"),
            "{}",
            check.detail
        );
    }

    #[test]
    fn available_namespaces_are_ok() {
        assert_eq!(userns_verdict(Some(1000), false).status, CheckStatus::Ok);
    }

    #[test]
    fn disk_verdict_is_ok_above_the_threshold() {
        let check = disk_verdict(Some(DISK_MIN_FREE_BYTES), Path::new("/data"));
        assert_eq!(check.name, "disk");
        assert_eq!(check.status, CheckStatus::Ok);
    }

    #[test]
    fn disk_verdict_fails_below_the_threshold_and_names_the_space() {
        let check = disk_verdict(Some(1024), Path::new("/data"));
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.detail.contains("/data"), "{}", check.detail);
        assert!(check.detail.contains("free"), "{}", check.detail);
        assert!(check.detail.contains("free space"), "{}", check.detail);
    }

    #[test]
    fn disk_verdict_is_unavailable_without_a_statvfs_result() {
        assert_eq!(
            disk_verdict(None, Path::new("/data")).status,
            CheckStatus::Unavailable
        );
    }

    #[test]
    fn version_verdict_is_ok_when_client_and_daemon_match() {
        let check = version_verdict(Some("0.1.0"), "0.1.0");
        assert_eq!(check.name, "version");
        assert_eq!(check.status, CheckStatus::Ok);
        assert!(check.detail.contains("0.1.0"), "{}", check.detail);
    }

    #[test]
    fn version_verdict_fails_with_both_versions_and_a_restart_command() {
        let check = version_verdict(Some("0.0.9"), "0.1.0");
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.detail.contains("client 0.1.0"), "{}", check.detail);
        assert!(check.detail.contains("daemon 0.0.9"), "{}", check.detail);
        assert!(
            check.detail.contains("rsia daemon restart"),
            "{}",
            check.detail
        );
    }

    #[test]
    fn version_verdict_is_unavailable_without_a_lock_record() {
        assert_eq!(
            version_verdict(None, "0.1.0").status,
            CheckStatus::Unavailable
        );
    }

    #[test]
    fn workspace_memory_check_is_ok_when_the_list_is_empty() {
        let check = check_workspace_memory(&[]);
        assert_eq!(check.name, "workspace_memory_over_budget");
        assert_eq!(check.status, CheckStatus::Ok);
    }

    #[test]
    fn workspace_memory_check_warns_with_the_ids() {
        let check = check_workspace_memory(&["article".to_string(), "notes".to_string()]);
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("article"), "{}", check.detail);
        assert!(check.detail.contains("notes"), "{}", check.detail);
        assert!(
            check.detail.contains("compress"),
            "the warning names the remedy: {}",
            check.detail
        );
    }

    #[test]
    fn the_doctor_reads_on_denied_ask_from_the_policy_table() {
        let dir = tempfile::tempdir().unwrap();
        let ask = dir.path().join("ask.toml");
        std::fs::write(
            &ask,
            "[sandbox.network]\negress = \"proxy\"\n\n[sandbox.network.policy]\non_denied = \"ask\"\n",
        )
        .unwrap();
        assert!(asks_for_private_targets(&ask));

        let deny = dir.path().join("deny.toml");
        std::fs::write(&deny, "[sandbox.network]\negress = \"proxy\"\n").unwrap();
        assert!(!asks_for_private_targets(&deny));
        assert!(!asks_for_private_targets(&dir.path().join("missing.toml")));
    }

    #[test]
    fn the_private_target_hint_needs_proxy_egress_and_ask_mode() {
        let mut detail = String::from("files enforced");
        append_private_target_hint(&mut detail, Some(NetworkEgressView::Proxy), true);
        assert!(detail.contains("approved in-session"), "{detail}");
        assert!(detail.contains("sandbox.network.policy.allow"), "{detail}");

        let mut quiet = String::from("files enforced");
        append_private_target_hint(&mut quiet, Some(NetworkEgressView::Proxy), false);
        append_private_target_hint(&mut quiet, Some(NetworkEgressView::Deny), true);
        assert_eq!(quiet, "files enforced");
    }

    /// A healthy scheduler: enabled, ticking, and no warning counts.
    fn healthy_cron() -> CronStatusView {
        CronStatusView {
            enabled: true,
            ticker_alive: true,
            last_tick_at: Some(rsia_protocol::Timestamp::from_millis(1_793_232_000_000)),
            next_wake_at: None,
            due: 0,
            claimed: 0,
            running: 0,
            paused: 0,
            ok_24h: 0,
            error_24h: 0,
            skipped_24h: 0,
            delivered_24h: 0,
            delivery_failed_24h: 0,
            expired_claims: 0,
            last_tick_error: None,
            bad_rows: Vec::new(),
        }
    }

    /// A job id that differs from its siblings in one digit.
    fn cron_job(n: u8) -> rsia_protocol::CronJobId {
        rsia_protocol::CronJobId::parse(&format!("01JCE7Y8Z6QK4M2N8V3T5B9X{n}B"))
            .expect("the fixture id is a ULID")
    }

    fn bad_row(n: u8, reason: &str) -> rsia_protocol::CronBadRow {
        rsia_protocol::CronBadRow {
            job_id: cron_job(n),
            reason: reason.to_string(),
        }
    }

    fn verdict(view: &CronStatusView) -> (CheckStatus, String) {
        let check = cron_verdict(view);
        assert_eq!(check.name, "cron");
        (check.status, check.detail)
    }

    #[test]
    fn cron_verdict_priority_is_fixed() {
        let mut view = healthy_cron();
        view.enabled = false;
        assert_eq!(
            verdict(&view),
            (CheckStatus::Unavailable, "disabled".to_string())
        );

        view.enabled = true;
        view.ticker_alive = false;
        assert_eq!(
            verdict(&view),
            (CheckStatus::Fail, "ticker heartbeat stale".to_string())
        );

        view.ticker_alive = true;
        view.last_tick_error = Some("storage busy".to_string());
        view.paused = 2;
        assert_eq!(
            verdict(&view),
            (CheckStatus::Warn, "last tick: storage busy".to_string())
        );

        view.last_tick_error = None;
        view.bad_rows = vec![bad_row(1, "rule unreadable")];
        assert_eq!(
            verdict(&view),
            (
                CheckStatus::Warn,
                format!("bad rows: {}:rule unreadable", cron_job(1))
            )
        );

        view.bad_rows.clear();
        view.expired_claims = 3;
        assert_eq!(
            verdict(&view),
            (CheckStatus::Warn, "paused jobs: 2".to_string())
        );

        view.paused = 0;
        assert_eq!(
            verdict(&view),
            (CheckStatus::Warn, "expired claims: 3".to_string())
        );

        view.expired_claims = 0;
        assert_eq!(
            verdict(&view),
            (
                CheckStatus::Ok,
                "due=0 claimed=0 running=0 paused=0 ok/error/skipped=0/0/0 \
                 delivered/failed=0/0"
                    .to_string()
            )
        );
    }

    #[test]
    fn a_disabled_ticker_outranks_every_other_fault() {
        let mut view = healthy_cron();
        view.enabled = false;
        view.ticker_alive = false;
        view.last_tick_error = Some("boom".to_string());
        view.bad_rows = vec![bad_row(1, "bad")];
        view.paused = 4;
        view.expired_claims = 5;
        assert_eq!(
            verdict(&view),
            (CheckStatus::Unavailable, "disabled".to_string())
        );
    }

    #[test]
    fn a_stale_ticker_outranks_a_warning() {
        let mut view = healthy_cron();
        view.ticker_alive = false;
        view.last_tick_error = Some("boom".to_string());
        assert_eq!(
            verdict(&view),
            (CheckStatus::Fail, "ticker heartbeat stale".to_string())
        );
    }

    #[test]
    fn a_tick_error_outranks_bad_rows() {
        let mut view = healthy_cron();
        view.last_tick_error = Some("boom".to_string());
        view.bad_rows = vec![bad_row(1, "bad")];
        assert_eq!(
            verdict(&view),
            (CheckStatus::Warn, "last tick: boom".to_string())
        );
    }

    #[test]
    fn bad_rows_are_capped_at_three() {
        let mut view = healthy_cron();
        view.bad_rows = (1..=5).map(|n| bad_row(n, "rule unreadable")).collect();
        let (status, detail) = verdict(&view);
        assert_eq!(status, CheckStatus::Warn);
        assert!(detail.starts_with("bad rows: "), "{detail}");
        for n in 1..=3 {
            assert!(detail.contains(&cron_job(n).to_string()), "{detail}");
        }
        assert!(!detail.contains(&cron_job(4).to_string()), "{detail}");
        assert!(detail.ends_with(",+2"), "{detail}");
    }

    #[test]
    fn exactly_three_bad_rows_are_listed_without_a_suffix() {
        let mut view = healthy_cron();
        view.bad_rows = (1..=3).map(|n| bad_row(n, "rule unreadable")).collect();
        let (status, detail) = verdict(&view);
        assert_eq!(status, CheckStatus::Warn);
        for n in 1..=3 {
            assert!(detail.contains(&cron_job(n).to_string()), "{detail}");
        }
        assert!(!detail.contains(",+0"), "{detail}");
        assert!(
            detail.ends_with(&format!("{}:rule unreadable", cron_job(3))),
            "{detail}"
        );
    }

    #[test]
    fn a_healthy_ticker_reports_the_counts() {
        let mut view = healthy_cron();
        view.due = 2;
        view.claimed = 1;
        view.running = 3;
        view.ok_24h = 4;
        view.error_24h = 5;
        view.skipped_24h = 6;
        view.delivered_24h = 7;
        view.delivery_failed_24h = 8;
        assert_eq!(
            verdict(&view),
            (
                CheckStatus::Ok,
                "due=2 claimed=1 running=3 paused=0 ok/error/skipped=4/5/6 \
                 delivered/failed=7/8"
                    .to_string()
            )
        );
    }

    #[test]
    fn the_derived_allow_list_names_each_source_and_shape() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            r#"
[[providers]]
provider_id = "example"
kind = "openai_compatible"
base_url = "https://api.example.test/v1"

[[providers.models]]
model = "example-1"
context_window = 128000
max_output_tokens = 1024

[channels.telegram.tlg]
agent_id = "agent-a"
workspace_id = "demo"
bot_token_ref = "keychain:channel-telegram-tlg"
"#,
        )
        .unwrap();
        let clause = derived_allow_clause(dir.path(), Some(NetworkEgressView::Proxy)).unwrap();
        assert!(
            clause.contains("api.example.test (providers.0.base_url, exact host)"),
            "{clause}"
        );
        assert!(
            clause.contains("api.telegram.org (DEFAULT_TELEGRAM_API_BASE, exact host)"),
            "{clause}"
        );
    }

    #[test]
    fn the_derived_allow_list_is_omitted_outside_proxy_egress() {
        let dir = tempfile::tempdir().unwrap();
        assert!(derived_allow_clause(dir.path(), Some(NetworkEgressView::Deny)).is_none());
        assert!(derived_allow_clause(dir.path(), None).is_none());
    }

    #[test]
    fn the_derived_allow_list_reports_none_and_omits_on_load_failure() {
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(
            derived_allow_clause(empty.path(), Some(NetworkEgressView::Proxy)).as_deref(),
            Some("derived allow: none")
        );
        let broken = tempfile::tempdir().unwrap();
        std::fs::write(broken.path().join("config.toml"), "not = [valid").unwrap();
        assert!(derived_allow_clause(broken.path(), Some(NetworkEgressView::Proxy)).is_none());
    }

    fn surface_row(
        id: &str,
        registration: RegistrationStatus,
        availability: AvailabilityStatus,
        guarantee: Option<BackendGuarantee>,
    ) -> ExecutionSurfaceReport {
        ExecutionSurfaceReport {
            id: ExecutionSurfaceId(id.to_owned()),
            registration,
            availability,
            guarantee,
            uncovered_reason: None,
        }
    }

    fn covered(id: &str, level: GuaranteeLevel) -> ExecutionSurfaceReport {
        surface_row(
            id,
            RegistrationStatus::Registered,
            AvailabilityStatus::Available,
            Some(BackendGuarantee {
                level,
                limitation: None,
            }),
        )
    }

    fn uncovered_row(id: &str) -> ExecutionSurfaceReport {
        ExecutionSurfaceReport {
            id: ExecutionSurfaceId(id.to_owned()),
            registration: RegistrationStatus::Unregistered,
            availability: AvailabilityStatus::Unavailable,
            guarantee: None,
            uncovered_reason: Some("not integrated in v1".to_owned()),
        }
    }

    #[test]
    fn coverage_tokens_reports_unavailable_for_absent_or_empty_surfaces() {
        let unavailable = "surfaces=unavailable uncovered=unavailable not_available=unavailable not_enforced=unavailable";
        assert_eq!(coverage_tokens(None), unavailable);
        assert_eq!(coverage_tokens(Some(&[])), unavailable);
    }

    #[test]
    fn coverage_tokens_names_each_set_sorted_and_uses_none_for_empty_sets() {
        let rows = [
            uncovered_row("git"),
            uncovered_row("cron"),
            covered("shell", GuaranteeLevel::Enforced),
            covered("fs", GuaranteeLevel::Enforced),
        ];
        assert_eq!(
            coverage_tokens(Some(&rows)),
            "surfaces=fs,shell uncovered=cron,git not_available=none not_enforced=none"
        );
        let rows = [uncovered_row("git"), uncovered_row("cron")];
        assert_eq!(
            coverage_tokens(Some(&rows)),
            "surfaces=none uncovered=cron,git not_available=none not_enforced=none"
        );
    }

    #[test]
    fn coverage_tokens_fails_closed_on_unknown_enums_and_ids() {
        let unknown_enum = surface_row(
            "shell",
            RegistrationStatus::Unknown,
            AvailabilityStatus::Unknown,
            Some(BackendGuarantee {
                level: GuaranteeLevel::Unknown,
                limitation: None,
            }),
        );
        let unknown_id = covered("future_surface", GuaranteeLevel::Enforced);
        let rows = [unknown_enum, unknown_id];
        assert_eq!(
            coverage_tokens(Some(&rows)),
            "surfaces=none uncovered=future_surface,shell not_available=none not_enforced=none"
        );

        let unknown_availability = surface_row(
            "fs",
            RegistrationStatus::Registered,
            AvailabilityStatus::Unknown,
            Some(BackendGuarantee {
                level: GuaranteeLevel::Probed,
                limitation: None,
            }),
        );
        let rows = [unknown_availability];
        assert_eq!(
            coverage_tokens(Some(&rows)),
            "surfaces=fs uncovered=none not_available=fs not_enforced=fs"
        );
    }

    #[test]
    fn coverage_tokens_treats_a_registered_row_without_guarantee_as_not_enforced() {
        let rows = [
            surface_row(
                "fs",
                RegistrationStatus::Registered,
                AvailabilityStatus::Available,
                None,
            ),
            surface_row(
                "shell",
                RegistrationStatus::Registered,
                AvailabilityStatus::Available,
                Some(BackendGuarantee {
                    level: GuaranteeLevel::Declared,
                    limitation: None,
                }),
            ),
        ];
        assert_eq!(
            coverage_tokens(Some(&rows)),
            "surfaces=fs,shell uncovered=none not_available=none not_enforced=fs,shell"
        );
        let rows = [covered("fs", GuaranteeLevel::Probed)];
        assert_eq!(
            coverage_tokens(Some(&rows)),
            "surfaces=fs uncovered=none not_available=none not_enforced=fs"
        );
    }
}
