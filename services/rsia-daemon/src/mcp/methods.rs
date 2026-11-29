//! The `mcp.login` protocol method.
//!
//! One method covers the whole OAuth flow: a bare request starts it, a
//! `login_id` waits for a browser login to finish, and a `login_id` plus a
//! `callback_url` completes a manual login. Every failure is mapped onto a
//! frozen error code; the fixed short summary is the only text that crosses
//! the wire, so no authorization code, state, PKCE verifier, or token can
//! appear in an error or a log line.

use std::sync::Arc;

use rsia_protocol::{ErrorCode, ErrorObject, McpLoginParams, McpLoginView};
use serde_json::Value;

use crate::handlers::{decode_params, encode};
use crate::mcp::McpHost;
use crate::mcp::host::{LoginError, LoginOutcome, LoginStart};
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};

/// `mcp.login`.
pub struct McpLoginHandler {
    host: Arc<McpHost>,
}

impl McpLoginHandler {
    /// Build the handler around the process MCP host.
    #[must_use]
    pub fn new(host: Arc<McpHost>) -> Self {
        Self { host }
    }
}

impl Handler for McpLoginHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let McpLoginParams {
                server,
                manual,
                login_id,
                callback_url,
            } = decode_params(params)?;

            match (login_id, callback_url) {
                (Some(login_id), Some(callback_url)) => {
                    let outcome = self
                        .host
                        .login_complete(&server, &login_id, &callback_url)
                        .await
                        .map_err(login_error)?;
                    encode(outcome_view(outcome, manual))
                }
                (Some(login_id), None) => {
                    let outcome = self.host.login_wait(&server, &login_id).await;
                    encode(outcome_view(outcome, manual))
                }
                _ => {
                    let started = self
                        .host
                        .login_start(&server, manual)
                        .await
                        .map_err(login_error)?;
                    encode(start_view(server, started))
                }
            }
        })
    }
}

/// The view for a login that just started: it names the pending login and the
/// URL the user must open.
fn start_view(server: String, started: LoginStart) -> McpLoginView {
    McpLoginView {
        server,
        state: started.state,
        manual: started.manual,
        tool_count: started.tool_count,
        login_id: Some(started.login_id),
        authorization_url: Some(started.authorization_url),
        error: None,
    }
}

/// The view for a wait or completion: no login is pending anymore, so both
/// the handle and the URL are omitted.
fn outcome_view(outcome: LoginOutcome, manual: bool) -> McpLoginView {
    McpLoginView {
        server: outcome.server,
        state: outcome.state,
        manual,
        tool_count: outcome.tool_count,
        login_id: None,
        authorization_url: None,
        error: outcome.error,
    }
}

/// Map one login failure onto its frozen error code.
///
/// The host already logs each operational failure once, with the step that
/// failed, so this mapping deliberately logs nothing.
fn login_error(error: LoginError) -> ErrorObject {
    match error {
        LoginError::UnknownServer => ErrorObject::from_code(ErrorCode::NotFound_, error.message()),
        LoginError::Persist | LoginError::Internal => ErrorObject::from_code(
            ErrorCode::InternalError,
            ErrorCode::InternalError.default_message(),
        ),
        LoginError::Disabled
        | LoginError::NotOAuth
        | LoginError::UnknownLogin
        | LoginError::Discovery
        | LoginError::Registration
        | LoginError::NoClient
        | LoginError::Exchange
        | LoginError::Callback => ErrorObject::from_code(ErrorCode::Validation_, error.message()),
    }
}
