//! The six channel protocol methods (spec 110 §3.5, §4.3).
//!
//! Reads map the service's rows onto the protocol views; commands execute once
//! per idempotency key and replay the stored result afterwards. The pairing
//! code itself never appears in a view or a log line: the pending list reports
//! the peer hash, and approval is the only place the plaintext is read.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rsia_protocol::{
    Ack, BindingId, ChannelBindingSetMemoryParams, ChannelBindingSetToolsParams,
    ChannelBindingView, ChannelBindingsParams, ChannelMemberAddParams, ChannelMemberListParams,
    ChannelMemberListView, ChannelMemberRemoveParams, ChannelMemberSetRoleParams,
    ChannelPairApproveParams, ChannelPairDenyParams, ChannelPairPendingParams,
    ChannelPairPendingView, ChannelStatusView, ChannelUnbindParams, Cursor, ErrorCode, ErrorObject,
    IDEMPOTENCY_WINDOW_MS, IdempotencyKey, MemberView, NoParams, Page, PendingPairing, TargetKind,
};
use rsia_storage::channel::{ChannelBindingRow, ChannelMemberRow, ChannelPairingRow};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::channel::pairing::ApproveRequest;
use crate::channel::service::ChannelService;
use crate::channel::settings::peer_hash;
use crate::handlers::{decode_params, encode, opaque_internal};
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};

/// The fixed `channel.bindings` page size.
const PAGE_SIZE: u32 = 50;

/// How many command results the replay cache keeps.
const COMMAND_CACHE_CAP: usize = 1024;

/// How long one command result is replayable.
const COMMAND_TTL: Duration = Duration::from_millis(IDEMPOTENCY_WINDOW_MS as u64);

/// One cached command result: the params hash, the encoded result, and when it
/// was stored.
type CacheEntry = (String, Value, Instant);

/// The replay cache for the three channel commands.
///
/// The key is `(method, idempotency_key)`; a reused key whose params hash
/// differs is a `VersionConflict`, so two different requests can never share a
/// stored result.
#[derive(Default)]
pub struct ChannelCommandCache {
    entries: Mutex<BTreeMap<(String, String), CacheEntry>>,
}

impl ChannelCommandCache {
    /// An empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Run one command at most once per idempotency key.
    ///
    /// The entries lock is held across the replay check, `run`, and the store,
    /// so two concurrent requests with the same key cannot both execute. The
    /// service calls `run` makes are synchronous, so no guard crosses an await.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::InvalidParams`] when the key is not a valid
    /// [`IdempotencyKey`], and [`ErrorCode::VersionConflict`] when the key was
    /// used with different parameters.
    fn run_once<F>(
        &self,
        method: &str,
        meta: &RequestMeta,
        hash: &str,
        run: F,
    ) -> Result<Value, ErrorObject>
    where
        F: FnOnce() -> Result<Value, ErrorObject>,
    {
        let Some(raw) = meta.idempotency_key.as_deref() else {
            return run();
        };
        let key = IdempotencyKey::parse(raw).map_err(|_| {
            ErrorObject::from_code(
                ErrorCode::InvalidParams,
                ErrorCode::InvalidParams.default_message(),
            )
        })?;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = (method.to_string(), key.into_string());
        if let Some((stored_hash, value, stamp)) = entries.get(&slot) {
            if stamp.elapsed() >= COMMAND_TTL {
                entries.remove(&slot);
            } else if stored_hash != hash {
                return Err(ErrorObject::from_code(
                    ErrorCode::VersionConflict,
                    ErrorCode::VersionConflict.default_message(),
                ));
            } else {
                return Ok(mark_replay(value.clone()));
            }
        }
        let value = run()?;
        entries.retain(|_, (_, _, stamp)| stamp.elapsed() < COMMAND_TTL);
        if entries.len() >= COMMAND_CACHE_CAP
            && let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, (_, _, stamp))| *stamp)
                .map(|(slot, _)| slot.clone())
        {
            entries.remove(&oldest);
        }
        entries.insert(slot, (hash.to_string(), value.clone(), Instant::now()));
        Ok(value)
    }
}

/// A replayed `Ack` reports the replay; other results carry no such field.
fn mark_replay(mut value: Value) -> Value {
    if let Some(object) = value.as_object_mut()
        && object.contains_key("idempotent_replay")
    {
        object.insert("idempotent_replay".to_string(), Value::Bool(true));
    }
    value
}

/// The SHA-256 hex over the decoded parameters' deterministic JSON encoding.
fn params_hash<T: Serialize>(params: &T) -> Result<String, ErrorObject> {
    let bytes = serde_json::to_vec(params).map_err(|_| opaque_internal())?;
    let digest = Sha256::digest(&bytes);
    let mut hash = String::with_capacity(64);
    for byte in digest {
        hash.push_str(&format!("{byte:02x}"));
    }
    Ok(hash)
}

/// The stored binding row as the protocol view.
fn binding_view(row: &ChannelBindingRow) -> ChannelBindingView {
    ChannelBindingView {
        binding_id: row.binding_id,
        channel_id: row.channel_id.clone(),
        bot_id: row.bot_id.clone(),
        target_kind: row.target_kind,
        target_id: row.target_id.clone(),
        label: row.label.clone(),
        status: row.status,
        memory_injection: row.memory_injection,
        tool_profile: row.tool_profile,
        shared_dir: row.shared_root.clone(),
        paired_at: row.paired_at,
    }
}

/// One pending row as the view: the hint never carries a raw direct id.
fn pending_view(row: &ChannelPairingRow) -> PendingPairing {
    let target_hint = match row.target_kind {
        TargetKind::Group => row.target_id.as_str().chars().take(8).collect(),
        TargetKind::Direct => peer_hash(&row.target_id),
    };
    PendingPairing {
        pending_id: row.pending_id,
        channel_id: row.channel_id.clone(),
        bot_id: row.bot_id.clone(),
        target_kind: row.target_kind,
        label: row.label.clone(),
        target_hint,
        requester_label: row.requester_label.clone(),
        created_at: row.created_at,
        expires_at: row.expires_at,
    }
}

/// An unwrapped `Ack`.
fn ack() -> Ack {
    Ack {
        accepted: true,
        idempotent_replay: false,
    }
}

/// One member row as the protocol view.
fn member_view(row: &ChannelMemberRow) -> MemberView {
    MemberView {
        peer_id: row.peer_id.clone(),
        role: row.role,
        state: row.state,
        display: row.display.clone(),
        added_at: row.added_at,
    }
}

/// `channel.status`.
pub struct ChannelStatusHandler {
    service: Arc<ChannelService>,
}

impl ChannelStatusHandler {
    /// A handler reading `service`'s bot projection.
    #[must_use]
    pub fn new(service: Arc<ChannelService>) -> Self {
        Self { service }
    }
}

impl Handler for ChannelStatusHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let _: NoParams = decode_params(params)?;
            encode(ChannelStatusView {
                bots: self.service.status(),
            })
        })
    }
}

/// `channel.bindings`.
pub struct ChannelBindingsHandler {
    service: Arc<ChannelService>,
}

impl ChannelBindingsHandler {
    /// A handler paging `service`'s bindings.
    #[must_use]
    pub fn new(service: Arc<ChannelService>) -> Self {
        Self { service }
    }
}

impl Handler for ChannelBindingsHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: ChannelBindingsParams = decode_params(params)?;
            let after = match params.cursor.as_ref() {
                None => None,
                Some(cursor) => Some(BindingId::parse(cursor.as_str()).map_err(|_| {
                    ErrorObject::from_code(
                        ErrorCode::CursorInvalid,
                        ErrorCode::CursorInvalid.default_message(),
                    )
                })?),
            };
            // One extra row decides `has_more` without a second query.
            let mut rows = self
                .service
                .bindings(
                    params.channel_id.as_ref(),
                    params.bot_id.as_ref(),
                    after,
                    PAGE_SIZE + 1,
                )
                .map_err(|_| opaque_internal())?;
            let has_more = rows.len() > PAGE_SIZE as usize;
            rows.truncate(PAGE_SIZE as usize);
            let items: Vec<ChannelBindingView> = rows.iter().map(binding_view).collect();
            let next_cursor = if has_more {
                items
                    .last()
                    .map(|item| Cursor::new(item.binding_id.to_string()))
            } else {
                None
            };
            encode(Page {
                items,
                next_cursor,
                has_more,
            })
        })
    }
}

/// `channel.pair.pending`.
pub struct ChannelPairPendingHandler {
    service: Arc<ChannelService>,
}

impl ChannelPairPendingHandler {
    /// A handler reading `service`'s pending codes.
    #[must_use]
    pub fn new(service: Arc<ChannelService>) -> Self {
        Self { service }
    }
}

impl Handler for ChannelPairPendingHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: ChannelPairPendingParams = decode_params(params)?;
            let rows = self
                .service
                .pending_pairings(params.channel_id.as_ref(), params.bot_id.as_ref())
                .map_err(|_| opaque_internal())?;
            encode(ChannelPairPendingView {
                pending: rows.iter().map(pending_view).collect(),
            })
        })
    }
}

/// `channel.pair.approve`.
pub struct ChannelPairApproveHandler {
    service: Arc<ChannelService>,
    cache: Arc<ChannelCommandCache>,
}

impl ChannelPairApproveHandler {
    /// A handler approving `service`'s codes with `cache` for replays.
    #[must_use]
    pub fn new(service: Arc<ChannelService>, cache: Arc<ChannelCommandCache>) -> Self {
        Self { service, cache }
    }
}

impl Handler for ChannelPairApproveHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            const METHOD: &str = "channel.pair.approve";
            let params: ChannelPairApproveParams = decode_params(params)?;
            let hash = params_hash(&params)?;
            self.cache.run_once(METHOD, meta, &hash, || {
                let memory_injection = params.memory_injection().ok_or_else(|| {
                    ErrorObject::from_code(ErrorCode::Validation_, "invalid memory injection")
                })?;
                let tool_profile = params.tool_profile().ok_or_else(|| {
                    ErrorObject::from_code(ErrorCode::Validation_, "invalid tool profile")
                })?;
                let request = ApproveRequest {
                    pending_id: params.pending_id,
                    code: params.code.clone(),
                    bot_id: params.bot_id.clone(),
                    owner: params.owner_peer_id.clone(),
                    memory_injection,
                    tool_profile,
                    shared_dir: params.shared_dir.clone(),
                };
                let row = self
                    .service
                    .approve_pairing(&request)
                    .map_err(ErrorObject::from)?;
                encode(binding_view(&row))
            })
        })
    }
}

/// `channel.pair.deny`.
pub struct ChannelPairDenyHandler {
    service: Arc<ChannelService>,
    cache: Arc<ChannelCommandCache>,
}

impl ChannelPairDenyHandler {
    /// A handler denying `service`'s codes with `cache` for replays.
    #[must_use]
    pub fn new(service: Arc<ChannelService>, cache: Arc<ChannelCommandCache>) -> Self {
        Self { service, cache }
    }
}

impl Handler for ChannelPairDenyHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            const METHOD: &str = "channel.pair.deny";
            let params: ChannelPairDenyParams = decode_params(params)?;
            let hash = params_hash(&params)?;
            self.cache.run_once(METHOD, meta, &hash, || {
                match (params.pending_id, params.code.as_deref()) {
                    (Some(pending_id), None) => self
                        .service
                        .deny_pending(pending_id)
                        .map_err(ErrorObject::from)?,
                    (None, Some(code)) => self
                        .service
                        .deny_pairing(code, params.bot_id.as_ref())
                        .map_err(ErrorObject::from)?,
                    _ => {
                        return Err(ErrorObject::from_code(
                            ErrorCode::Validation_,
                            "exactly one of pending_id and code is required",
                        ));
                    }
                }
                encode(ack())
            })
        })
    }
}

/// `channel.bindings.set_memory`.
pub struct ChannelBindingSetMemoryHandler {
    service: Arc<ChannelService>,
    cache: Arc<ChannelCommandCache>,
}

impl ChannelBindingSetMemoryHandler {
    /// A handler changing one binding's memory intent.
    #[must_use]
    pub fn new(service: Arc<ChannelService>, cache: Arc<ChannelCommandCache>) -> Self {
        Self { service, cache }
    }
}

impl Handler for ChannelBindingSetMemoryHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            const METHOD: &str = "channel.bindings.set_memory";
            let params: ChannelBindingSetMemoryParams = decode_params(params)?;
            let injection = params.injection().ok_or_else(|| {
                ErrorObject::from_code(ErrorCode::Validation_, "invalid memory injection")
            })?;
            let hash = params_hash(&params)?;
            self.cache.run_once(METHOD, meta, &hash, || {
                let row = self
                    .service
                    .set_binding_memory(params.binding_id, injection)
                    .map_err(ErrorObject::from)?;
                encode(binding_view(&row))
            })
        })
    }
}

/// `channel.bindings.set_tools`.
pub struct ChannelBindingSetToolsHandler {
    service: Arc<ChannelService>,
    cache: Arc<ChannelCommandCache>,
}

impl ChannelBindingSetToolsHandler {
    /// A handler changing one binding's tool intent.
    #[must_use]
    pub fn new(service: Arc<ChannelService>, cache: Arc<ChannelCommandCache>) -> Self {
        Self { service, cache }
    }
}

impl Handler for ChannelBindingSetToolsHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            const METHOD: &str = "channel.bindings.set_tools";
            let params: ChannelBindingSetToolsParams = decode_params(params)?;
            let profile = params.profile().ok_or_else(|| {
                ErrorObject::from_code(ErrorCode::Validation_, "invalid tool profile")
            })?;
            let hash = params_hash(&params)?;
            self.cache.run_once(METHOD, meta, &hash, || {
                let row = self
                    .service
                    .set_binding_tools(params.binding_id, profile, params.shared_dir.as_deref())
                    .map_err(ErrorObject::from)?;
                encode(binding_view(&row))
            })
        })
    }
}

/// `channel.unbind`.
pub struct ChannelUnbindHandler {
    service: Arc<ChannelService>,
    cache: Arc<ChannelCommandCache>,
}

impl ChannelUnbindHandler {
    /// A handler unbinding `service`'s bindings with `cache` for replays.
    #[must_use]
    pub fn new(service: Arc<ChannelService>, cache: Arc<ChannelCommandCache>) -> Self {
        Self { service, cache }
    }
}

impl Handler for ChannelUnbindHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            const METHOD: &str = "channel.unbind";
            let params: ChannelUnbindParams = decode_params(params)?;
            let hash = params_hash(&params)?;
            self.cache.run_once(METHOD, meta, &hash, || {
                self.service
                    .unbind(params.binding_id)
                    .map_err(ErrorObject::from)?;
                encode(ack())
            })
        })
    }
}

/// `channel.member.list`.
pub struct ChannelMemberListHandler {
    service: Arc<ChannelService>,
}

impl ChannelMemberListHandler {
    /// A handler listing `service`'s member rows.
    #[must_use]
    pub fn new(service: Arc<ChannelService>) -> Self {
        Self { service }
    }
}

impl Handler for ChannelMemberListHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: ChannelMemberListParams = decode_params(params)?;
            let rows = self
                .service
                .members()
                .list(params.binding_id)
                .map_err(ErrorObject::from)?;
            encode(ChannelMemberListView {
                members: rows.iter().map(member_view).collect(),
            })
        })
    }
}

/// `channel.member.add`.
pub struct ChannelMemberAddHandler {
    service: Arc<ChannelService>,
    cache: Arc<ChannelCommandCache>,
}

impl ChannelMemberAddHandler {
    /// A handler admitting members with `cache` for replays.
    #[must_use]
    pub fn new(service: Arc<ChannelService>, cache: Arc<ChannelCommandCache>) -> Self {
        Self { service, cache }
    }
}

impl Handler for ChannelMemberAddHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            const METHOD: &str = "channel.member.add";
            let params: ChannelMemberAddParams = decode_params(params)?;
            let hash = params_hash(&params)?;
            self.cache.run_once(METHOD, meta, &hash, || {
                let row = self
                    .service
                    .members()
                    .add(
                        params.binding_id,
                        &params.peer_id,
                        params.display.as_deref(),
                    )
                    .map_err(ErrorObject::from)?;
                encode(member_view(&row))
            })
        })
    }
}

/// `channel.member.remove`.
pub struct ChannelMemberRemoveHandler {
    service: Arc<ChannelService>,
    cache: Arc<ChannelCommandCache>,
}

impl ChannelMemberRemoveHandler {
    /// A handler removing members with `cache` for replays.
    #[must_use]
    pub fn new(service: Arc<ChannelService>, cache: Arc<ChannelCommandCache>) -> Self {
        Self { service, cache }
    }
}

impl Handler for ChannelMemberRemoveHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            const METHOD: &str = "channel.member.remove";
            let params: ChannelMemberRemoveParams = decode_params(params)?;
            let hash = params_hash(&params)?;
            self.cache.run_once(METHOD, meta, &hash, || {
                self.service
                    .members()
                    .remove(params.binding_id, &params.peer_id)
                    .map_err(ErrorObject::from)?;
                encode(ack())
            })
        })
    }
}

/// `channel.member.set_role`.
pub struct ChannelMemberSetRoleHandler {
    service: Arc<ChannelService>,
    cache: Arc<ChannelCommandCache>,
}

impl ChannelMemberSetRoleHandler {
    /// A handler transferring ownership with `cache` for replays.
    #[must_use]
    pub fn new(service: Arc<ChannelService>, cache: Arc<ChannelCommandCache>) -> Self {
        Self { service, cache }
    }
}

impl Handler for ChannelMemberSetRoleHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            const METHOD: &str = "channel.member.set_role";
            let params: ChannelMemberSetRoleParams = decode_params(params)?;
            let role = params.member_role().ok_or_else(|| {
                ErrorObject::from_code(ErrorCode::Validation_, "invalid member role")
            })?;
            let hash = params_hash(&params)?;
            self.cache.run_once(METHOD, meta, &hash, || {
                let row = self
                    .service
                    .members()
                    .set_role(params.binding_id, &params.peer_id, role)
                    .map_err(ErrorObject::from)?;
                encode(member_view(&row))
            })
        })
    }
}
