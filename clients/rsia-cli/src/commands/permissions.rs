//! `rsia permissions list|add|revoke|suggest`: manage persistent permission rules
//! (spec 45.2 §3.8).
//!
//! Parsing and row rendering live in [`rsia_client::permissions`], the same
//! frontend-neutral code the TUI `/permissions` command uses. This module only
//! connects, calls the parsed request, and prints the decoded result.

use rsia_client::permissions::{
    PermissionsRequest, added_row, candidate_rows, confirmed_row, no_candidates_row, revoked_row,
    rule_rows, session_grant_rows, suggest_labels, suggestion_header,
};
use rsia_protocol::{
    BaselineConfirmResult, ClientId, PermissionRuleView, RulesListResult, RulesRevokeResult,
    RulesSuggestResult, SessionHandle,
};
use serde_json::{Value, json};

use crate::cli::{GlobalArgs, OutputMode};

use super::ask::{ResolvedContext, resolve_context};
use super::stream::open_stream;
use super::{
    CliError, connect_one_shot, failure_envelope, print_lines, success_envelope, write_json,
};

/// `rsia permissions ...`: run one rule-management request.
pub async fn run(request: PermissionsRequest, connection: GlobalArgs) -> u8 {
    match execute(&request, &connection).await {
        Ok(result) => {
            if connection.output.mode == OutputMode::Json {
                write_json(&success_envelope(result.data));
            } else {
                print_lines(&result.lines);
            }
            0
        }
        Err(error) => {
            if connection.output.mode == OutputMode::Json {
                write_json(&failure_envelope(&error));
            }
            eprintln!("{error}");
            error.exit_code()
        }
    }
}

/// What the command prints: human rows and the same data for `--json`.
struct Rendered {
    lines: Vec<String>,
    data: Value,
}

async fn execute(
    request: &PermissionsRequest,
    connection: &GlobalArgs,
) -> Result<Rendered, CliError> {
    let params = request
        .params()
        .map_err(|error| CliError::Io(format!("invalid {} params: {error}", request.method())))?;

    // `rsia permissions confirm` is a local operator request about the data
    // root's own files, so it needs no session and no workspace (spec 325
    // §3.4.4).
    if matches!(request, PermissionsRequest::Confirm) {
        let client = connect_one_shot(connection).await?;
        let key = super::mint_idempotency_key()?;
        // A one-shot request carries its idempotency key in the params
        // (spec 41 §3.4 rule 17).
        let mut params = params;
        params["idempotency_key"] = json!(key.as_str());
        let result = client.request(request.method(), params).await;
        let _ = client.close().await;
        return result
            .map_err(CliError::from_client)
            .and_then(|value| decode(request, value));
    }

    // The rule methods read the attached session's workspace. Create one short
    // session for the resolved workspace, attach to it through the resume
    // client, run the one request, and close both connections. The session
    // carries no message and is never resumed.
    let ResolvedContext {
        socket,
        agent_id,
        workspace_id,
        cwd,
        ..
    } = resolve_context(connection, false)?;
    let create_client = connect_one_shot(connection).await?;
    let create_key = super::mint_idempotency_key()?;
    let created = create_client
        .request(
            "session.create",
            json!({
                "agent_id": agent_id,
                "workspace_id": workspace_id.map(|id| id.to_string()),
                "cwd": cwd.display().to_string(),
                "client_id": ClientId::new(),
                "idempotency_key": create_key.as_str(),
            }),
        )
        .await;
    let _ = create_client.close().await;
    let handle: SessionHandle = serde_json::from_value(created.map_err(CliError::from_client)?)
        .map_err(|error| CliError::Io(format!("invalid session.create result: {error}")))?;

    let (mut client, _events) = open_stream(socket, handle.session_id, handle.last_seq);
    client.connect().await.map_err(CliError::from_client)?;
    let result = if request.is_mutation() {
        let key = super::mint_idempotency_key()?;
        client.request(request.method(), params, Some(key)).await
    } else {
        client.request(request.method(), params, None).await
    };
    let _ = client.close().await;
    // The session is only a workspace carrier for the rule methods. Archive it
    // after the request, on a fresh one-shot connection so a closing resume
    // stream cannot swallow the delete. `session.delete` also clears the
    // session's approval cache.
    let cleanup = archive_session(connection, handle.session_id).await;
    match result {
        Ok(value) => {
            cleanup?;
            decode(request, value)
        }
        Err(error) => Err(CliError::from_client(error)),
    }
}

/// Archive the short-lived session created for one permissions call.
async fn archive_session(
    connection: &GlobalArgs,
    session: rsia_protocol::SessionId,
) -> Result<(), CliError> {
    let client = connect_one_shot(connection).await?;
    let key = super::mint_idempotency_key()?;
    let result = client
        .request(
            "session.delete",
            json!({
                "session_id": session,
                "idempotency_key": key.as_str(),
            }),
        )
        .await;
    let _ = client.close().await;
    result.map(|_| ()).map_err(CliError::from_client)
}

fn decode(request: &PermissionsRequest, value: Value) -> Result<Rendered, CliError> {
    let method = request.method();
    let invalid =
        |error: serde_json::Error| CliError::Io(format!("invalid {method} result: {error}"));
    Ok(match request {
        PermissionsRequest::List { .. } => {
            let list: RulesListResult = serde_json::from_value(value).map_err(invalid)?;
            let mut lines = rule_rows(&list);
            lines.extend(session_grant_rows(&list));
            Rendered {
                lines,
                data: serde_json::to_value(&list).map_err(invalid)?,
            }
        }
        PermissionsRequest::Add { scope, effect, .. } => {
            let rule: PermissionRuleView = serde_json::from_value(value).map_err(invalid)?;
            Rendered {
                lines: vec![added_row(*scope, *effect, &rule.summary)],
                data: serde_json::to_value(&rule).map_err(invalid)?,
            }
        }
        PermissionsRequest::Revoke { .. } => {
            let result: RulesRevokeResult = serde_json::from_value(value).map_err(invalid)?;
            Rendered {
                lines: vec![revoked_row(result.revoked)],
                data: serde_json::to_value(result).map_err(invalid)?,
            }
        }
        PermissionsRequest::Suggest {
            days, min_count, ..
        } => {
            let result: RulesSuggestResult = serde_json::from_value(value).map_err(invalid)?;
            let (days, min_count) = suggest_labels(*days, *min_count);
            let lines = if result.candidates.is_empty() {
                vec![no_candidates_row(days, min_count)]
            } else {
                let mut lines = vec![suggestion_header(days, min_count)];
                lines.extend(candidate_rows(&result, "rsia permissions"));
                lines
            };
            Rendered {
                lines,
                data: serde_json::to_value(&result).map_err(invalid)?,
            }
        }
        PermissionsRequest::Confirm => {
            let result: BaselineConfirmResult = serde_json::from_value(value).map_err(invalid)?;
            Rendered {
                lines: vec![confirmed_row(result.files, result.generation)],
                data: serde_json::to_value(result).map_err(invalid)?,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_protocol::{
        PermissionEffect, PermissionMatcherView, PermissionRuleId, PermissionScope, Timestamp,
    };

    #[test]
    fn confirm_renders_rows_and_data() {
        let value = serde_json::to_value(BaselineConfirmResult {
            files: 14,
            generation: 2,
        })
        .expect("the result serializes");
        let rendered = decode(&PermissionsRequest::Confirm, value).expect("the result decodes");
        assert_eq!(
            rendered.lines,
            vec!["confirmed 14 policy files at baseline generation 2"]
        );
        assert_eq!(rendered.data["files"], 14);
        assert_eq!(rendered.data["generation"], 2);
    }

    #[test]
    fn list_rows_and_json_carry_every_rule() {
        let request = PermissionsRequest::List {
            scope: None,
            session: None,
        };
        let value = serde_json::to_value(RulesListResult {
            generation: 3,
            rules: vec![PermissionRuleView {
                id: PermissionRuleId::new(),
                effect: PermissionEffect::Allow,
                scope: PermissionScope::Project,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec!["cargo".into(), "test".into()],
                },
                created_at: Timestamp::from_millis(0),
                expires_at: None,
                active: true,
                summary: "cargo test".into(),
            }],
            errors: Vec::new(),
            session_grants: Vec::new(),
        })
        .expect("the result serializes");
        let rendered = decode(&request, value).expect("the result decodes");
        assert_eq!(rendered.lines.len(), 1);
        assert!(rendered.lines[0].contains("command_prefix [\"cargo\",\"test\"]"));
        assert_eq!(rendered.data["generation"], 3);
    }

    #[test]
    fn add_and_revoke_print_one_line() {
        let add = PermissionsRequest::Add {
            scope: PermissionScope::Project,
            effect: PermissionEffect::Allow,
            matcher: PermissionMatcherView::Path {
                path: "/tmp/x".into(),
                access: rsia_protocol::PathAccess::Read,
            },
        };
        let id = PermissionRuleId::new();
        let view = PermissionRuleView {
            id,
            effect: PermissionEffect::Allow,
            scope: PermissionScope::Project,
            matcher: PermissionMatcherView::Path {
                path: "/tmp/x".into(),
                access: rsia_protocol::PathAccess::Read,
            },
            created_at: Timestamp::from_millis(0),
            expires_at: None,
            active: true,
            summary: "/tmp/x".into(),
        };
        let rendered = decode(&add, serde_json::to_value(view).expect("view")).expect("decode");
        assert_eq!(
            rendered.lines,
            vec!["added project rule with effect allow: /tmp/x".to_string()]
        );

        let revoke = PermissionsRequest::Revoke {
            rule_id: None,
            scope: Some(PermissionScope::Project),
            all: true,
            session: None,
            grant_id: None,
        };
        let rendered = decode(
            &revoke,
            serde_json::to_value(RulesRevokeResult { revoked: 2 }).expect("result"),
        )
        .expect("decode");
        assert_eq!(rendered.lines, vec!["revoked 2 rules".to_string()]);
    }

    #[test]
    fn session_grants_print_after_the_rule_rows() {
        let request = PermissionsRequest::List {
            scope: None,
            session: None,
        };
        let session =
            rsia_protocol::SessionId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAV").expect("a ULID");
        let value = serde_json::to_value(RulesListResult {
            generation: 1,
            rules: vec![PermissionRuleView {
                id: PermissionRuleId::new(),
                effect: PermissionEffect::Allow,
                scope: PermissionScope::Project,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec!["cargo".into()],
                },
                created_at: Timestamp::from_millis(0),
                expires_at: None,
                active: true,
                summary: "cargo".into(),
            }],
            errors: Vec::new(),
            session_grants: vec![rsia_protocol::SessionGrantView {
                rule_id: PermissionRuleId::new(),
                session_id: session,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec!["rtk".into(), "python3".into()],
                },
                summary: "rtk python3".into(),
                created_at: Timestamp::from_millis(0),
                grant_id: None,
                state: None,
                expires_at: None,
                source_approval_id: None,
                revoked_reason: None,
                revoked_at: None,
            }],
        })
        .expect("the result serializes");
        let rendered = decode(&request, value).expect("the result decodes");
        assert_eq!(rendered.lines.len(), 2);
        assert!(rendered.lines[0].contains("project"));
        assert!(rendered.lines[1].contains(&session.to_string()));
        assert!(rendered.lines[1].contains("rtk python3"));
    }
}
