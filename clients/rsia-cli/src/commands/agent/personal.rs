//! `rsia agent create --personal` (spec 143.2).
//!
//! The Agent's home is an internal Workspace under the data root,
//! `R/workspaces/<id>/`. This module registers that directory, writes the two
//! hand-written files (`SOUL.md` beside the workspace, `USER.md` beside the
//! config), and publishes an Agent bound `fixed` to the new Workspace with one
//! `config.apply`.
//!
//! Order matters. Every check that can fail with exit 6, and the candidate the
//! command intends to publish, are settled before the first side effect; the
//! registration is that first side effect, and `config.apply` is the commit
//! point: until it succeeds no Agent exists. A failure after the drafts are
//! written leaves them in place on purpose, because they belong to the
//! Workspace, not to the unpublished Agent row.
//!
//! The bot-id precheck and the candidate build run before registration rather
//! than after (spec 143.2 §3.4 numbers them steps 5 and 7, after step 4). Both
//! ids derive from the Agent id and the candidate comes from the authored text,
//! so neither needs the registration, and running them first keeps the "a
//! conflict writes nothing" rule true for an exhausted id space or a malformed
//! document.

use std::path::Path;

use rsia_client::Client;
use rsia_protocol::{ConfigApplyView, ErrorClass, ErrorCode, WorkspaceId, WorkspaceView};
use serde_json::json;

use crate::cli::AgentCreateOptions;
use crate::commands::agent_content::{
    AgentTable, derive_bot_id, feishu_bot_ids, feishu_master_enabled, unique_bot_id,
    with_agent_table, with_bot_skeleton,
};
use crate::commands::agent_drafts::{ensure_private_file, ensure_user_md, soul_draft};
use crate::commands::client::connect_one_shot;
use crate::commands::envelope::CliError;
use crate::commands::mint_idempotency_key;
use crate::workspace::{Catalog, CatalogError, internal_root};

use super::{CreateInputs, Created, Drafts, apply_failure, bot_exhausted, decode_apply, render};

/// Create the internal Workspace, its drafts, and the `fixed` Agent.
pub(super) async fn create(
    options: AgentCreateOptions,
    inputs: CreateInputs,
) -> Result<(), CliError> {
    let id = &options.id;
    // `parse_user` is the id space the registry's internal-root rule accepts.
    let planned = WorkspaceId::parse_user(id.as_str())
        .map_err(|error| CliError::Io(format!("cannot use `{id}` as a workspace id: {error}")))?;

    // 1. A Workspace with the same name, registered anywhere, is a conflict.
    //    Checked locally so a stopped daemon still answers, and before the
    //    registration so a conflict leaves nothing behind.
    check_workspace_name_free(&inputs.root, id.as_str())?;

    // 2. The bot id and the master switch come from the authored text, so they
    //    are settled before the registration too.
    let taken = feishu_bot_ids(&inputs.text)?;
    let bot_id =
        unique_bot_id(&taken, &derive_bot_id(id.as_str())).ok_or_else(|| bot_exhausted(id))?;
    let master_disabled = feishu_master_enabled(&inputs.text)? == Some(false);

    // 3. Build the candidate in memory. This is pure, so a malformed document
    //    (`agents` or `channels` not a table) aborts before anything is
    //    registered or written. Existing bytes are preserved.
    let internal = internal_root(&inputs.root, &planned);
    let workspace_path = internal.to_string_lossy().into_owned();
    let candidate = build_candidate(&options, &inputs, &planned, &workspace_path, &bot_id)?;

    // 4. Register the internal Workspace. The registry creates the directory
    //    with mode 0700.
    let _key = mint_idempotency_key()?;
    let client = connect_one_shot(&options.connection).await?;
    if let Err(error) = register(&client, &inputs.root, id.as_str(), &internal, &_key).await {
        let _ = client.close().await;
        return Err(error);
    }

    // 5. The drafts. Create-only: a file that already exists is kept verbatim.
    //    `soul_written` is false in that case, which the renderer reports.
    //    The draft names the Agent (the id when `--name` is omitted), so a
    //    freshly created personal Agent knows who it is.
    //    `USER.md` is shared by every Agent and is never reported: it is not
    //    this Agent's personality file.
    let display = options.name.as_deref().unwrap_or(id.as_str());
    let soul_written =
        ensure_private_file(&internal.join("SOUL.md"), &soul_draft(display, id.as_str()))?;
    let _ = ensure_user_md(&inputs.root)?;

    // 6. Publish. This is the commit point.
    let result = client
        .request("config.apply", json!({ "content": candidate }))
        .await;
    let _ = client.close().await;
    let value = result
        .map_err(CliError::from_client)
        .map_err(|error| apply_failure(error, id, Some(&bot_id)))
        .map_err(personal_apply_failure)?;
    let applied: ConfigApplyView = decode_apply(value)?;

    // 7. Render.
    render(
        &Created {
            agent_id: options.id,
            workspace_id: Some(planned),
            bot_id: Some(bot_id),
            generation: applied.generation,
            config_path: std::path::absolute(&inputs.path).unwrap_or(inputs.path),
            master_disabled,
            drafts: Some(Drafts { soul_written }),
        },
        &options.connection,
    );
    Ok(())
}

/// Reject an id whose Workspace name is already in the local registry.
///
/// A corrupt registry is a config failure (5), not an I/O one: the user's next
/// action is to repair the document, not to retry.
fn check_workspace_name_free(root: &Path, name: &str) -> Result<(), CliError> {
    let catalog = Catalog::load(root).map_err(|error| match error {
        CatalogError::Unavailable { .. } => CliError::Io(error.to_string()),
        CatalogError::InvalidDocument { .. } | CatalogError::AmbiguousAgent { .. } => {
            CliError::config_invalid(format!(
                "{error}; run `rsia workspace list` to see the registry"
            ))
        }
    })?;
    if catalog.by_name(name).is_empty() {
        return Ok(());
    }
    Err(CliError::conflict(
        "name_taken",
        format!(
            "a workspace named `{name}` is already registered; \
             choose another id or remove that workspace first"
        ),
    ))
}

/// Build the document to publish, appending the Agent table and the bot.
fn build_candidate(
    options: &AgentCreateOptions,
    inputs: &CreateInputs,
    workspace_id: &WorkspaceId,
    workspace_path: &str,
    bot_id: &str,
) -> Result<String, CliError> {
    let table = AgentTable {
        agent_id: &options.id,
        name: options.name.as_deref(),
        workspace_mode: "fixed",
        default_workspace: Some(workspace_path),
        default_workspace_id: None,
        preset_id: &inputs.preset,
        model: inputs
            .model
            .as_ref()
            .map(|(provider, model)| (provider.as_str(), model.as_str())),
    };
    let candidate = with_agent_table(&inputs.text, &table)?;
    with_bot_skeleton(&candidate, bot_id, &options.id, workspace_id)
}

/// Register `path` as the Workspace named `id`, and require the daemon to
/// confirm exactly that handle.
async fn register(
    client: &Client,
    root: &Path,
    id: &str,
    path: &Path,
    _key: &rsia_protocol::IdempotencyKey,
) -> Result<(), CliError> {
    let registered = client
        .request(
            "workspace.add",
            json!({
                "path": path.display().to_string(),
                "name": id,
            }),
        )
        .await
        .map_err(|error| registration_failure(CliError::from_client(error), root))?;
    let workspace: WorkspaceView = serde_json::from_value(registered)
        .map_err(|error| CliError::Io(format!("invalid workspace.add result: {error}")))?;
    if workspace.handle == id {
        return Ok(());
    }
    Err(CliError::Io(format!(
        "workspace.add registered `{}` instead of `{id}`; \
         this command binds only the workspace it registered, so remove \
         `{}` with `rsia workspace remove {}` and retry",
        workspace.handle, workspace.handle, workspace.handle
    )))
}

/// Say that the drafts are the only thing left when the publication failed.
///
/// The shared guidance already names `rsia config status` and
/// `rsia config apply`; this adds the personal half, because a rerun cannot
/// help here: the Workspace is registered, so the name check exits 6 first.
fn personal_apply_failure(error: CliError) -> CliError {
    match error {
        CliError::Server { mut data } => {
            data.message = format!(
                "{} SOUL.md and USER.md are kept and no Agent is published; \
                 re-running exits 6 because the workspace is already registered",
                data.message
            );
            CliError::Server { data }
        }
        other => other,
    }
}

/// Explain that a failed registration happened before anything was written.
///
/// Only a storage or internal failure earns the writability hint. A conflict
/// already says what to change, and a validation or security refusal is not
/// fixed by a writable root.
fn registration_failure(error: CliError, root: &Path) -> CliError {
    if !is_storage_like(&error) {
        return error;
    }
    let hint = format!(
        "workspace registration failed; nothing was written. \
         check that {} is writable, then retry",
        root.display()
    );
    match error {
        CliError::Server { mut data } => {
            data.message = format!("{}. {hint}", data.message);
            CliError::Server { data }
        }
        CliError::Io(message) => CliError::Io(format!("{message}. {hint}")),
        other => other,
    }
}

/// Whether the failure means the data root could not be written.
fn is_storage_like(error: &CliError) -> bool {
    match error {
        CliError::Io(_) => true,
        CliError::Server { data } => data.code.parse::<ErrorCode>().is_ok_and(|code| {
            code.class() == ErrorClass::Storage || code == ErrorCode::InternalError
        }),
        _ => false,
    }
}
