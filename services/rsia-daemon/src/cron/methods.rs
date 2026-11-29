//! The eight `cron.*` protocol methods (spec 130 §3.3, §4.6 rule 1).
//!
//! This is the single-user local deployment: every protocol call runs as
//! [`CronPrincipal::Operator`]. Session principals exist only for the model
//! tools and for the service-level ownership tests, never for the wire.
//!
//! List and run pages default to 50 entries; the service clamps the value to
//! its own 100-entry ceiling. Cursors are opaque strings passed through
//! unchanged, so `CursorInvalid` and `ResyncRequired` stay service decisions.
//! Commands never set `paused` at creation and never announce `cron.changed`;
//! the service owns both.

use std::sync::Arc;

use rsia_protocol::{
    CronCreateParams, CronDeleteParams, CronGetParams, CronListParams, CronRunMode, CronRunParams,
    CronRunsParams, CronUpdateParams, NoParams, Params,
};
use serde_json::Value;

use crate::cron::service::{CronCreate, CronPrincipal, CronService, CronUpdate};
use crate::handlers::{decode_params, encode};
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};

/// The page size when the request omits `limit`.
const DEFAULT_PAGE: u32 = 50;

/// `cron.list`.
pub struct CronListHandler {
    cron: Arc<CronService>,
}

impl CronListHandler {
    /// Build the handler around `cron`.
    ///
    /// This exists so integration tests can exercise the decode-and-validate
    /// path without the router's own `validate_params`, which would hide a
    /// missing handler-side check.
    #[must_use]
    pub fn new(cron: Arc<CronService>) -> Self {
        Self { cron }
    }
}

impl Handler for CronListHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: CronListParams = decode_params(params)?;
            params.validate()?;
            let page = self
                .cron
                .list(
                    &CronPrincipal::Operator,
                    params.status,
                    params.payload_kind,
                    params.session_id,
                    params.cursor.map(|cursor| cursor.as_str().to_owned()),
                    params.limit.unwrap_or(DEFAULT_PAGE),
                )
                .await?;
            encode(&page)
        })
    }
}

/// `cron.get`.
pub struct CronGetHandler {
    cron: Arc<CronService>,
}

impl Handler for CronGetHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: CronGetParams = decode_params(params)?;
            encode(&self.cron.get(&CronPrincipal::Operator, params.id).await?)
        })
    }
}

/// `cron.create`.
pub struct CronCreateHandler {
    cron: Arc<CronService>,
}

impl Handler for CronCreateHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: CronCreateParams = decode_params(params)?;
            let view = self
                .cron
                .create(
                    &CronPrincipal::Operator,
                    CronCreate {
                        title: params.title,
                        payload: params.payload,
                        rule: params.rule,
                        delivery: params.delivery,
                        session_id: params.session_id,
                        paused: false,
                    },
                )
                .await?;
            encode(&view)
        })
    }
}

/// `cron.update`.
pub struct CronUpdateHandler {
    cron: Arc<CronService>,
}

impl Handler for CronUpdateHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: CronUpdateParams = decode_params(params)?;
            let result = self
                .cron
                .update(
                    &CronPrincipal::Operator,
                    CronUpdate {
                        id: params.id,
                        expected_revision: params.expected_revision,
                        title: params.title,
                        payload: params.payload,
                        rule: params.rule,
                        delivery: params.delivery,
                        status: params.status,
                    },
                )
                .await?;
            encode(&result)
        })
    }
}

/// `cron.delete`.
pub struct CronDeleteHandler {
    cron: Arc<CronService>,
}

impl Handler for CronDeleteHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: CronDeleteParams = decode_params(params)?;
            encode(
                self.cron
                    .delete(&CronPrincipal::Operator, params.id)
                    .await?,
            )
        })
    }
}

/// `cron.run`.
pub struct CronRunHandler {
    cron: Arc<CronService>,
}

impl Handler for CronRunHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: CronRunParams = decode_params(params)?;
            // The vocabulary has one accepted value; deserialization has
            // already rejected anything else.
            let CronRunMode::Force = params.mode;
            encode(
                &self
                    .cron
                    .force_run(&CronPrincipal::Operator, params.id)
                    .await?,
            )
        })
    }
}

/// `cron.runs`.
pub struct CronRunsHandler {
    cron: Arc<CronService>,
}

impl CronRunsHandler {
    /// Build the handler around `cron`.
    #[must_use]
    pub fn new(cron: Arc<CronService>) -> Self {
        Self { cron }
    }
}

impl Handler for CronRunsHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: CronRunsParams = decode_params(params)?;
            params.validate()?;
            let page = self
                .cron
                .runs(
                    &CronPrincipal::Operator,
                    params.id,
                    params.cursor.map(|cursor| cursor.as_str().to_owned()),
                    params.limit.unwrap_or(DEFAULT_PAGE),
                )
                .await?;
            encode(&page)
        })
    }
}

/// `cron.status`.
pub struct CronStatusHandler {
    cron: Arc<CronService>,
}

impl Handler for CronStatusHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let _: NoParams = decode_params(params)?;
            encode(&self.cron.status().await?)
        })
    }
}

/// The exact method names this module registers.
pub(crate) fn handlers(cron: Arc<CronService>) -> Vec<(&'static str, Arc<dyn Handler>)> {
    vec![
        (
            "cron.list",
            Arc::new(CronListHandler {
                cron: Arc::clone(&cron),
            }) as Arc<dyn Handler>,
        ),
        (
            "cron.status",
            Arc::new(CronStatusHandler {
                cron: Arc::clone(&cron),
            }) as Arc<dyn Handler>,
        ),
        (
            "cron.create",
            Arc::new(CronCreateHandler {
                cron: Arc::clone(&cron),
            }) as Arc<dyn Handler>,
        ),
        (
            "cron.get",
            Arc::new(CronGetHandler {
                cron: Arc::clone(&cron),
            }) as Arc<dyn Handler>,
        ),
        (
            "cron.runs",
            Arc::new(CronRunsHandler {
                cron: Arc::clone(&cron),
            }) as Arc<dyn Handler>,
        ),
        (
            "cron.update",
            Arc::new(CronUpdateHandler {
                cron: Arc::clone(&cron),
            }) as Arc<dyn Handler>,
        ),
        (
            "cron.run",
            Arc::new(CronRunHandler {
                cron: Arc::clone(&cron),
            }) as Arc<dyn Handler>,
        ),
        (
            "cron.delete",
            Arc::new(CronDeleteHandler { cron }) as Arc<dyn Handler>,
        ),
    ]
}
