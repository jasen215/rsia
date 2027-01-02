//! `turn.start`: the method layer that accepts one turn and hands it to the
//! loop (spec 38 §4 rule 1).
//!
//! The handler owns everything the client's receipt depends on: the estop and
//! session gates, idempotency, the frozen context build, the user `Message`
//! and `turn.start` appends, and the `turn.started` notice. The loop runs
//! afterwards in a spawned task that holds the session's open-turn lease until
//! it closes the turn, so the receipt never waits for the provider.

use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use rsia_channel::ConversationKey;
use rsia_core::config::{RetryPolicy, SecurityProfile};
use rsia_core::context::turn_context::TurnBuild;
use rsia_core::domain::{SessionBinding, SessionStatus};
use rsia_core::goal::GOAL_ROUND_PRODUCER;
use rsia_core::permissions::{OneShotRoot, RuleValidationError};
use rsia_core::todo::is_kernel_producer;
use rsia_core::tools::fs::FsRoots;
use rsia_core::tools::goal::GoalToolFacts;
use rsia_core::turn::{AbortCell, SessionMeter, session_limit_active};
use rsia_extension::{BacklogEntry, CredentialHandle, ToolId, ToolSpec};
use rsia_protocol::attachment::{
    MAX_TURN_ATTACHMENT_BYTES, is_allowed_mime, is_image_mime, is_text_mime,
};
use rsia_protocol::methods::Params as _;
use rsia_protocol::{
    AgentId, ContentBlock, Disposition, DomainError, ErrorCode, ErrorObject, EstopScope,
    IdempotencyKey, MessageId, PresetRef, RoutePlan, SessionEvent, SessionId, SessionMessage,
    TargetKind, TurnEndReason, TurnId, TurnInput, TurnReceipt,
};
use rsia_provider::config::{ResolveError, resolve_credential};
use rsia_provider::registry::ProviderSnapshot;
use rsia_provider::secret::SecretScrubber;
use rsia_runtime::TurnEventSink;
use rsia_storage::{IdempotentCommand, execute, session_status};
use serde_json::Value;

use crate::estop;
use crate::log::LogLevel;
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use crate::subagent::{TaskDelegate, TaskToolContext, subagent_child_tools};
use crate::turn::active::TurnRegistration;
use crate::turn::journal::TurnJournal;
use crate::turn::notify::ConnectionNotifier;
use crate::turn::provider_adapter::{ResolvedProvider, TurnProvider};
use crate::turn::route::{CredentialState, RouteSlot, RouteState, RoutingProvider};
use crate::turn::run::{TurnInput as RuntimeTurnInput, TurnPorts, run_turn};
use crate::turn::runtime::TurnRuntime;
use crate::turn::tooling_hooks::turn_read_scope;
use crate::turn::{
    DaemonCompaction, DaemonEventSink, DaemonLogSink, DaemonNoticeSink, DaemonProvider,
    DaemonSessionStore, QueuedInput, TeeNotifier, ToolingDeps, ToolingError, TurnInputQueue,
    TurnNotifier, build_turn_tooling,
};
use crate::turn_context::{PrefetchedTurn, TurnContextError, TurnLease, TurnStartOptions};

/// One channel turn the queue asks the kernel to start.
///
/// The queue already froze the backlog at dequeue, so the start path never
/// reads the pending table again.
pub struct ChannelTurnInput {
    /// The session the turn runs in.
    pub session_id: SessionId,
    /// The turn id the ingress already minted.
    pub turn_id: TurnId,
    /// The conversation the message belongs to.
    pub key: ConversationKey,
    /// The user message to append.
    pub message: SessionMessage,
    /// The frozen backlog snapshot, empty when nothing was missed.
    pub backlog: Vec<BacklogEntry>,
    /// The sender whose message started the turn.
    pub sender_id: Option<rsia_protocol::PeerId>,
    /// An optional second notifier, such as a streaming draft mirror.
    pub notifier: Option<Arc<dyn TurnNotifier>>,
}

/// The method name every idempotency record is scoped by.
const METHOD: &str = "turn.start";

/// How a starting turn treats the session's parked input (spec 145 §4.4).
///
/// A queued input was submitted before the message that opens the Turn, so the
/// fold must append it first to keep submission order. Only a client
/// `turn.start` and the completion continuation fold: a queued input parked
/// during a cancelled Turn belongs to the next user turn, not to an unrelated
/// kernel follow-up or cron delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FoldMode {
    /// Leave the queue alone.
    None,
    /// Append the parked inputs before the trigger message (a new Turn).
    BeforeTrigger,
    /// Append the parked inputs after the trigger message (a continuation).
    AfterTrigger,
}

fn validation_details(details: Value) -> ErrorObject {
    ErrorObject::from_code(ErrorCode::Validation_, "validation failed").with_details(details)
}

/// `turn.start`: validate, freeze, append, and hand off.
pub struct TurnStartHandler {
    runtime: Arc<TurnRuntime>,
}

/// One turn that is durable but has not resolved its credential.
///
/// It exists so the synchronous idempotency closure can finish the durable
/// acceptance while the credential read still awaits before the receipt.
struct PendingTurn<'a> {
    session: SessionId,
    /// Whether the accepted input came from a client rather than the kernel.
    input_is_user: bool,
    /// The facts the goal tools use to gate status transitions.
    goal_turn: GoalToolFacts,
    /// The binding `start` resolved; tooling is built from this exact revision.
    binding: SessionBinding,
    turn_id: TurnId,
    input_message_id: rsia_protocol::MessageId,
    build: rsia_core::context::turn_context::TurnBuild,
    session_budget: rsia_protocol::Budget,
    max_tool_rounds: u32,
    /// The ready MCP specs the turn start froze.
    mcp_specs: Vec<ToolSpec>,
    /// The frozen group tool scope, `None` for a client-origin turn.
    group_scope: Option<rsia_core::tools::policy::GroupToolScope>,
    /// The audit facts this turn's group tool calls are logged with.
    group_audit: Option<crate::turn::GroupAuditFacts>,
    /// The group conversation a channel turn came from, `None` otherwise.
    approval_key: Option<rsia_channel::ConversationKey>,
    /// Whether this turn was started by a cron delivery.
    cron_origin: bool,
    /// Tool ids removed on top of the group scope's exclusion.
    excluded_tool_ids: Vec<ToolId>,
    /// Tool-id prefixes removed on top of the group scope's exclusion.
    excluded_tool_prefixes: Vec<String>,
    journal: TurnJournal<'a>,
    notifier: ConnectionNotifier,
    /// An optional second notifier, such as a streaming draft mirror.
    draft_notifier: Option<Arc<dyn TurnNotifier>>,
    scrubber: Arc<SecretScrubber>,
    /// The credential the turn-start prefetch resolved for the catalog read.
    credential: Option<CredentialHandle>,
    cell: Arc<AbortCell>,
    registration: TurnRegistration,
    lease: TurnLease,
    /// The validated `--add-dir` roots for this turn only.
    add_dirs: Vec<OneShotRoot>,
    /// How many parked inputs this turn folded into its first round.
    folded_inputs: u32,
}

impl PendingTurn<'_> {
    /// The receipt the caller sees; a credential failure still started a turn.
    fn receipt(&self) -> TurnReceipt {
        TurnReceipt {
            turn_id: self.turn_id,
            disposition: Disposition::Started,
            provider: Some(self.build.context.provider().to_owned()),
            model: Some(self.build.context.model().to_owned()),
            message_id: Some(self.input_message_id),
            queue_depth: 0,
        }
    }
}

/// The turn-scoped inputs `accept` needs beside the turn itself.
struct AcceptParams {
    /// The turn id the caller already minted, or `None` to mint one here.
    turn_id: Option<TurnId>,
    /// The per-turn secret scrubber shared with the spawned loop.
    scrubber: Arc<SecretScrubber>,
    /// Model limits and credential prefetched before idempotency.
    prefetched: PrefetchedTurn,
    /// The validated `--add-dir` roots for this turn only.
    add_dirs: Vec<OneShotRoot>,
    /// An optional second notifier, such as a streaming draft mirror.
    notifier: Option<Arc<dyn TurnNotifier>>,
    /// The per-turn overrides that ride beside the message.
    options: TurnStartOptions,
    /// How the first round folds the session's parked input.
    fold: FoldMode,
}

/// The frozen request facts a steered input is accepted against.
///
/// Bundled so `enqueue_steer` stays inside the argument-count lint without
/// losing the distinct identity of each fact.
struct SteerRequest<'a> {
    session: SessionId,
    binding: &'a SessionBinding,
    running: TurnId,
    input: &'a TurnInput,
    key: Option<&'a IdempotencyKey>,
    params: &'a Value,
    local_operator: bool,
}

impl TurnStartHandler {
    /// A handler over one process's turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }

    /// The whole method body.
    async fn start(
        &self,
        params: Value,
        meta: &RequestMeta,
        conn: &ConnectionContext,
    ) -> Result<Value, ErrorObject> {
        // One scrubber per turn, created before the first line this method can
        // log. `resolve_credential` registers the exact value once it is read,
        // and every later line passes through the same instance.
        let scrubber = Arc::new(SecretScrubber::new());
        let input: TurnInput =
            serde_json::from_value(params.clone()).map_err(|_| super::invalid_params())?;
        // A direct caller bypasses the router's canonicalization, so the
        // semantic check runs here too: only a user message may be appended.
        input.validate().map_err(ErrorObject::from)?;
        // A listed blob must exist and every block must describe a listed blob.
        // This runs before the add-dir resolution so a malformed manifest never
        // reads the filesystem outside the data root.
        self.validate_attachments(&input)?;
        // The synthetic path calls `accept` directly through
        // `start_follow_up`, so a wire message naming a kernel producer is
        // always forged.
        if is_kernel_producer(&input.message.source.producer) {
            return Err(super::invalid_params().with_details(serde_json::json!({
                "path": "params.message.source.producer"
            })));
        }
        // A malformed key is a parameter error regardless of the estop or
        // session state that would otherwise reject the call.
        let key = meta
            .idempotency_key
            .as_deref()
            .map(IdempotencyKey::parse)
            .transpose()
            .map_err(|_| {
                ErrorObject::from_code(ErrorCode::InvalidParams, "invalid params")
                    .with_details(serde_json::json!({ "path": "params.idempotency_key" }))
            })?;

        // `security.status` reads the same snapshot, so an engaged stop that
        // method reports is exactly one this method refuses.
        if self.estop_blocks(None, &scrubber) {
            return Err(estop_active());
        }

        let Some(session) = conn.active_session() else {
            return Err(ErrorObject::from_code(
                ErrorCode::NotFound_,
                "no session is attached to this connection",
            ));
        };
        let binding = self
            .runtime
            .registry
            .session_binding(session)
            .map_err(|error| TurnContextError::Registry(error).to_error_object())?;
        // The early gate ran before the session and agent were known; a scoped
        // stop is only visible once the binding names both.
        if self.estop_blocks(Some((session, binding.agent_id.clone())), &scrubber) {
            return Err(estop_active());
        }
        self.require_active_session(session, &scrubber)?;

        // The common `client.capabilities` -> `turn.start` order binds the
        // approver after the capability arrives; when the turn starts first,
        // re-register here so a later `approval.respond` can still route.
        self.runtime.approvals.register_if_capable(conn, session);

        // A steer joins the running turn instead of the open-turn gate: the
        // queue is the only durable effect, so it needs no context prefetch and
        // no second turn row. The receipt tells the client where it landed.
        if input.steer_when_busy
            && let Some(running) = self.runtime.active.active(session)
        {
            return self.enqueue_steer(SteerRequest {
                session,
                binding: &binding,
                running,
                input: &input,
                key: key.as_ref(),
                params: &params,
                local_operator: meta.local_operator,
            });
        }

        // `--add-dir` is Turn scope: validate every path before anything is
        // accepted, and write no rule file. A steer never carries a read root,
        // so this runs after the steer branch: a queued input must not validate
        // or log a grant it will not use. Empty `add_dirs` keeps the old
        // clients on the exact same path; only read roots need workspace roots
        // for the redundant-root filter.
        let add_dirs = if input.add_dirs.is_empty() {
            Vec::new()
        } else {
            let roots = if input.add_dirs.iter().any(|dir| !dir.write) {
                Some(self.workspace_roots(&binding, &scrubber)?)
            } else {
                None
            };
            self.resolve_add_dirs(&input.add_dirs, roots.as_ref(), &scrubber)?
        };

        // One read-only prefetch before the idempotency branch: a replay may
        // pay for it, but it must never write a second turn row.
        let prefetched = self
            .runtime
            .context
            .prefetch_model_limits(session, &scrubber)
            .await
            .map_err(|error| error.to_error_object())?;

        let Some(key) = key.as_ref() else {
            let pending = self
                .accept(
                    session,
                    binding,
                    &input,
                    AcceptParams {
                        turn_id: None,
                        scrubber: Arc::clone(&scrubber),
                        prefetched,
                        add_dirs: add_dirs.clone(),
                        notifier: None,
                        options: TurnStartOptions {
                            local_operator: meta.local_operator,
                            ..TurnStartOptions::default()
                        },
                        fold: FoldMode::BeforeTrigger,
                    },
                )
                .map_err(ErrorObject::from)?;
            let receipt = self.launch(pending).await.map_err(ErrorObject::from)?;
            return serde_json::to_value(receipt).map_err(|_| super::internal());
        };

        // A replay must return the stored receipt with `replayed`, so the flag
        // is set from whether this call ran the closure, not from the stored
        // bytes.
        let mut created: Option<TurnReceipt> = None;
        // The durable acceptance escapes the synchronous idempotency closure;
        // credential resolution and the turn task start after it returns.
        let mut pending: Option<PendingTurn<'_>> = None;
        let mut prefetched = Some(prefetched);
        // The session is part of the hashed command, so the same key reused on
        // another session is a version conflict rather than a cross-session
        // replay of this receipt.
        let scoped = serde_json::json!({
            "session_id": session.to_string(),
            "input": &params,
        });
        let command = IdempotentCommand {
            agent_id: binding.agent_id.clone(),
            key,
            method: METHOD,
            params: &scoped,
        };
        let result = execute(
            self.runtime.idempotency.as_ref(),
            self.runtime.clock.now(),
            &command,
            || {
                let accepted = self.accept(
                    session,
                    binding.clone(),
                    &input,
                    AcceptParams {
                        turn_id: None,
                        scrubber: Arc::clone(&scrubber),
                        prefetched: prefetched.take().unwrap_or_default(),
                        add_dirs,
                        notifier: None,
                        options: TurnStartOptions {
                            local_operator: meta.local_operator,
                            ..TurnStartOptions::default()
                        },
                        fold: FoldMode::BeforeTrigger,
                    },
                )?;
                let receipt = accepted.receipt();
                pending = Some(accepted);
                created = Some(receipt.clone());
                serde_json::to_value(receipt)
                    .map_err(|_| DomainError::new(ErrorCode::InternalError, "receipt encode"))
            },
        );
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                // The durable acceptance has no other owner: if the idempotency
                // record cannot be written, drive the accepted turn to a
                // terminal state before reporting the failure, so no client is
                // left with an open turn that never finishes.
                if let Some(accepted) = pending {
                    let _ = self.launch(accepted).await;
                }
                return Err(ErrorObject::from(error));
            }
        };

        match created {
            Some(receipt) => {
                if let Some(accepted) = pending {
                    self.launch(accepted).await.map_err(ErrorObject::from)?;
                }
                serde_json::to_value(receipt).map_err(|_| super::internal())
            }
            None => {
                let mut receipt: TurnReceipt = serde_json::from_value(result)
                    .map_err(|_| DomainError::new(ErrorCode::InternalError, "receipt decode"))
                    .map_err(ErrorObject::from)?;
                receipt.disposition = Disposition::Replayed;
                serde_json::to_value(receipt).map_err(|_| super::internal())
            }
        }
    }

    /// Accept one steered message into the running turn's session queue.
    ///
    /// The durable effect is the queue insert alone: no `Message` is appended
    /// and no turn row is written (spec 145 §3.1). The idempotency record makes
    /// a retried steer land once; the replay returns the stored `queued`
    /// receipt unchanged, because the message still did not open a turn
    /// (spec 145 §3.2 defines `replayed` as a turn this message opened).
    fn enqueue_steer(&self, request: SteerRequest<'_>) -> Result<Value, ErrorObject> {
        let SteerRequest {
            session,
            binding,
            running,
            input,
            key,
            params,
            local_operator,
        } = request;
        // Only a user's prose can be injected: an error message would replay a
        // provider failure into the next request as if the user wrote it.
        if input.message.is_error {
            return Err(validation_details(
                serde_json::json!({ "reason": "input_not_user" }),
            ));
        }
        let message_id = input.message.id;
        let receipt = |queue_depth: u32| TurnReceipt {
            turn_id: running,
            disposition: Disposition::Queued,
            provider: None,
            model: None,
            message_id: Some(message_id),
            queue_depth,
        };
        let encode = |queue_depth: u32| {
            serde_json::to_value(receipt(queue_depth))
                .map_err(|_| DomainError::new(ErrorCode::InternalError, "receipt encode"))
        };

        let Some(key) = key else {
            let depth = self
                .queue_input(session, running, input, local_operator)
                .map_err(ErrorObject::from)?;
            let encoded = encode(depth).map_err(|error| {
                // The client sees a failure and may retry under a fresh key;
                // leaving the input queued would inject it twice.
                self.runtime.inputs.remove(session, message_id);
                ErrorObject::from(error)
            })?;
            self.log_queued(running, message_id, depth);
            return Ok(encoded);
        };

        // The session is part of the hashed command so the same key on another
        // session is a version conflict rather than a cross-session replay.
        let scoped = serde_json::json!({
            "session_id": session.to_string(),
            "input": params,
        });
        let command = IdempotentCommand {
            agent_id: binding.agent_id.clone(),
            key,
            method: METHOD,
            params: &scoped,
        };
        // Set only when this call ran the closure, which is also the only case
        // where a later idempotency-write failure leaves an input to roll back.
        let mut queued_depth: Option<u32> = None;
        let result = execute(
            self.runtime.idempotency.as_ref(),
            self.runtime.clock.now(),
            &command,
            || {
                let depth = self.queue_input(session, running, input, local_operator)?;
                queued_depth = Some(depth);
                encode(depth)
            },
        );
        match result {
            Ok(value) => {
                if let Some(depth) = queued_depth {
                    self.log_queued(running, message_id, depth);
                }
                Ok(value)
            }
            Err(error) => {
                // The insert happened but the idempotency record did not, so
                // the input has no owner: take it back out and report failure.
                if queued_depth.is_some() {
                    self.runtime.inputs.remove(session, message_id);
                }
                Err(ErrorObject::from(error))
            }
        }
    }

    /// Append one accepted steer to the session queue.
    fn queue_input(
        &self,
        session: SessionId,
        running: TurnId,
        input: &TurnInput,
        local_operator: bool,
    ) -> Result<u32, DomainError> {
        self.runtime
            .inputs
            .enqueue(session, input.message.clone(), running, local_operator)
            .map_err(|full| {
                DomainError::new(
                    ErrorCode::TooManyRequests,
                    ErrorCode::TooManyRequests.default_message(),
                )
                .with_details(serde_json::json!({
                    "reason": "input_queue_full",
                    "depth": full.depth,
                }))
            })
    }

    /// Log one queued steer without naming the message text.
    fn log_queued(&self, turn: TurnId, message: MessageId, depth: u32) {
        self.runtime.log.line(&format!(
            "turn.input_queued turn={turn} message={message} depth={depth}"
        ));
    }

    /// Start a Turn from a kernel-authored message, with no client connection.
    ///
    /// This is the same acceptance path as `turn.start`: estop and session
    /// gates, the open-turn lease, the frozen context build, one `Message`
    /// append, one `TurnStart` append, and the usual notices. It is only for
    /// `kernel:todo`.
    pub(crate) async fn start_follow_up(
        &self,
        session: SessionId,
        message: SessionMessage,
    ) -> Result<TurnReceipt, DomainError> {
        let local_operator = self.kernel_round_local_operator(session)?;
        self.start_kernel_turn(
            session,
            message,
            None,
            None,
            TurnStartOptions {
                local_operator,
                ..TurnStartOptions::default()
            },
            FoldMode::None,
        )
        .await
    }

    /// Start the reserved goal round under its already-minted turn id.
    pub(crate) async fn start_goal_turn(
        &self,
        session: SessionId,
        turn_id: TurnId,
        message: SessionMessage,
    ) -> Result<TurnReceipt, DomainError> {
        let local_operator = self.kernel_round_local_operator(session)?;
        self.start_kernel_turn(
            session,
            message,
            Some(turn_id),
            None,
            TurnStartOptions {
                local_operator,
                ..TurnStartOptions::default()
            },
            FoldMode::None,
        )
        .await
    }

    /// The origin fact an autonomous kernel round inherits from its session.
    ///
    /// A goal or todo round has no wire request whose `local_operator` could
    /// narrow the fact, so it must not fabricate one. It reports the session's
    /// latest frozen fact instead, and a session with no prior context fails
    /// closed to `false`: an autonomous round with an unknown origin is never
    /// treated as a local-operator turn.
    fn kernel_round_local_operator(&self, session: SessionId) -> Result<bool, DomainError> {
        self.runtime
            .context
            .latest_local_operator(session)
            .map_err(|error| domain(error.to_error_object()))
            .map(|latest| latest.unwrap_or(false))
    }

    /// Start a Turn from a channel event, with the binding's turn id.
    ///
    /// The channel admission path already minted the turn id that names the
    /// inbound event, so the kernel accepts exactly that id instead of a new
    /// one. Everything else is the same kernel entry as
    /// [`Self::start_follow_up`]: no client connection and no idempotency
    /// record.
    pub async fn start_channel_turn(
        &self,
        input: ChannelTurnInput,
    ) -> Result<TurnReceipt, DomainError> {
        // Every channel-origin turn freezes the channel approval route (45.3
        // rule 1): a Direct channel turn must reach the peer that paired it,
        // not only a group freezing the Owner's prompt. Group-only behaviour
        // keys off `group_origin` and the frozen scope, never this field.
        let approval_key = Some(input.key.clone());
        let options = TurnStartOptions {
            group_origin: input.key.target_kind == TargetKind::Group,
            group_backlog: input.backlog,
            approval_key,
            sender_id: input.sender_id,
            ..TurnStartOptions::default()
        };
        self.start_kernel_turn(
            input.session_id,
            input.message,
            Some(input.turn_id),
            input.notifier,
            options,
            FoldMode::None,
        )
        .await
    }

    /// Start one turn for a cron delivery.
    ///
    /// # Errors
    ///
    /// Returns the same start errors as `turn.start`; `Conflict_` means the
    /// session already has an open turn and the delivery must retry.
    pub async fn start_cron_turn(
        &self,
        session: SessionId,
        turn_id: TurnId,
        message: SessionMessage,
        excluded_ids: &[&str],
        excluded_prefixes: &[&str],
    ) -> Result<TurnReceipt, DomainError> {
        let options = TurnStartOptions {
            cron_origin: true,
            excluded_tool_ids: excluded_ids
                .iter()
                .map(|id| {
                    ToolId::new(*id).map_err(|_| {
                        DomainError::new(ErrorCode::Validation_, format!("invalid tool id {id}"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
            excluded_tool_prefixes: excluded_prefixes
                .iter()
                .map(|prefix| (*prefix).to_string())
                .collect(),
            ..TurnStartOptions::default()
        };
        self.start_kernel_turn(
            session,
            message,
            Some(turn_id),
            None,
            options,
            FoldMode::None,
        )
        .await
    }

    /// The shared kernel entry behind `start_follow_up` and
    /// `start_channel_turn`.
    ///
    /// `turn_id` is `Some` when the caller already minted one; the acceptance
    /// body uses it instead of minting a fresh id.
    async fn start_kernel_turn(
        &self,
        session: SessionId,
        message: SessionMessage,
        turn_id: Option<TurnId>,
        notifier: Option<Arc<dyn TurnNotifier>>,
        options: TurnStartOptions,
        fold: FoldMode,
    ) -> Result<TurnReceipt, DomainError> {
        let scrubber = Arc::new(SecretScrubber::new());
        if self.estop_blocks(None, &scrubber) {
            return Err(domain(estop_active()));
        }
        let binding = self
            .runtime
            .registry
            .session_binding(session)
            .map_err(|error| domain(TurnContextError::Registry(error).to_error_object()))?;
        // The early gate saw only the global scope; the session and agent are
        // known now, so a scoped stop is decided here.
        if self.estop_blocks(Some((session, binding.agent_id.clone())), &scrubber) {
            return Err(domain(estop_active()));
        }
        self.require_active_session(session, &scrubber)
            .map_err(domain)?;
        let prefetched = self
            .runtime
            .context
            .prefetch_model_limits(session, &scrubber)
            .await
            .map_err(|error| domain(error.to_error_object()))?;
        // The channel producer names the bot and the TODO follow-up producer
        // names the kernel, so the message source is the request identity.
        let request_id = message.source.producer.clone();
        let input = TurnInput {
            request_id,
            message,
            attachments: Vec::new(),
            add_dirs: Vec::new(),
            steer_when_busy: false,
        };
        let pending = self.accept(
            session,
            binding,
            &input,
            AcceptParams {
                turn_id,
                scrubber,
                prefetched,
                add_dirs: Vec::new(),
                notifier,
                options,
                fold,
            },
        )?;
        self.launch(pending).await
    }

    /// Accept an attachment manifest only when its message describes it exactly.
    ///
    /// Every listed blob must exist and the turn total must stay under the
    /// budget; every image or file block must name a listed blob and carry a
    /// MIME allowed for its kind; a listed blob no block uses is a mistake, and
    /// a text file must decode as UTF-8. Bytes are never copied into the event.
    fn validate_attachments(&self, input: &TurnInput) -> Result<(), ErrorObject> {
        let mut seen = BTreeSet::new();
        let mut total = 0u64;
        for blob in &input.attachments {
            if !seen.insert(blob.clone()) {
                continue;
            }
            let size = self
                .runtime
                .attachments
                .size(blob)
                .map_err(|error| error.to_error_object())?;
            total = total.saturating_add(size);
        }
        if total > MAX_TURN_ATTACHMENT_BYTES {
            return Err(validation_details(serde_json::json!({
                "limit": MAX_TURN_ATTACHMENT_BYTES,
                "found": total,
            })));
        }

        let mut referenced = BTreeSet::new();
        for block in &input.message.content {
            match block {
                ContentBlock::Image { mime, blob } => {
                    if !is_image_mime(mime) {
                        return Err(validation_details(serde_json::json!({ "mime": mime })));
                    }
                    if !seen.contains(blob) {
                        return Err(validation_details(
                            serde_json::json!({ "blob": blob.as_str() }),
                        ));
                    }
                    referenced.insert(blob.clone());
                }
                ContentBlock::File { mime, blob, .. } => {
                    if !is_allowed_mime(mime) || !is_text_mime(mime) {
                        return Err(validation_details(serde_json::json!({ "mime": mime })));
                    }
                    if !seen.contains(blob) {
                        return Err(validation_details(
                            serde_json::json!({ "blob": blob.as_str() }),
                        ));
                    }
                    referenced.insert(blob.clone());
                }
                _ => {}
            }
        }
        for blob in &seen {
            if !referenced.contains(blob) {
                return Err(validation_details(
                    serde_json::json!({ "blob": blob.as_str() }),
                ));
            }
        }

        for block in &input.message.content {
            let ContentBlock::File { blob, .. } = block else {
                continue;
            };
            let bytes = self
                .runtime
                .attachments
                .resolve(blob)
                .map_err(|error| error.to_error_object())?;
            if std::str::from_utf8(&bytes).is_err() {
                return Err(validation_details(
                    serde_json::json!({ "blob": blob.as_str(), "reason": "not_utf8" }),
                ));
            }
        }
        Ok(())
    }

    /// The canonical workspace roots the accepted turn's binding pinned.
    ///
    /// The caller already fetched `binding` for the session gates, so this
    /// resolves only the generation and reuses that lookup.
    fn workspace_roots(
        &self,
        binding: &SessionBinding,
        scrubber: &SecretScrubber,
    ) -> Result<FsRoots, ErrorObject> {
        self.runtime
            .registry
            .resolve_workspace_generation(
                binding.workspace_id.clone(),
                binding.workspace_generation,
            )
            .map(|generation| FsRoots::new(generation.roots))
            .map_err(|error| {
                self.runtime.log.line_scrubbed(
                    scrubber,
                    &format!("turn.start workspace generation failed: {error}"),
                );
                TurnContextError::Registry(error).to_error_object()
            })
    }

    /// Commits the `Turn`-scope grants for the validated `--add-dir` roots
    /// (spec 316.2 §3.4). The bundle is built first and committed once, so a
    /// refused root grants nothing at all; the frozen `add_dirs` slice the
    /// gate reads stays the one authority on what this turn may reach.
    fn commit_turn_grants(
        &self,
        session: SessionId,
        binding: &SessionBinding,
        build: &TurnBuild,
        add_dirs: &[OneShotRoot],
        scrubber: &SecretScrubber,
    ) -> Result<(), DomainError> {
        let turn_id = build.context.turn_id();
        let now = self.runtime.clock.now();
        let subject = rsia_protocol::security::SecuritySubject {
            agent_id: binding.agent_id.clone(),
            session_id: session,
            turn_id: Some(turn_id),
        };
        let invalid = || {
            domain(ErrorObject::from_code(
                ErrorCode::InvalidParams,
                "invalid params",
            ))
        };
        let grants = crate::approval_grants::turn_grants_for_add_dirs(
            turn_id,
            &subject,
            &binding.workspace_id,
            build.context.cwd(),
            rsia_protocol::security::Principal::User,
            add_dirs,
            now,
        )
        .map_err(|_| invalid())?;
        self.runtime
            .permissions
            .ledger()
            .commit_grants(&grants, now)
            .map_err(|error| {
                self.runtime.log.scrubbed(
                    LogLevel::Warn,
                    scrubber,
                    &format!("turn.grant_rejected turn={turn_id} error={error}"),
                );
                invalid()
            })?;
        Ok(())
    }

    /// Validate every `--add-dir` root against the creation-time path rules.
    ///
    /// A relative or missing path is `InvalidParams`; a protected target
    /// (system root, data root, home, credential directory, or protected
    /// workspace file) is `Forbidden`. No rule file is touched either way.
    ///
    /// A read-only root already covered by a workspace root is dropped before
    /// validation: mounting a narrower `Ro` subtree would win the most-specific
    /// root rule and make that workspace subtree read-only for this turn.
    /// `workspace_roots` is `None` when every root writes, so a write-only
    /// request pays no generation or root canonicalization.
    fn resolve_add_dirs(
        &self,
        add_dirs: &[rsia_protocol::AddDirParams],
        workspace_roots: Option<&FsRoots>,
        scrubber: &SecretScrubber,
    ) -> Result<Vec<OneShotRoot>, ErrorObject> {
        let mut resolved = Vec::with_capacity(add_dirs.len());
        for (index, dir) in add_dirs.iter().enumerate() {
            // Drop before validation: an absolute read-only root covered by a
            // workspace root is redundant, and dropping it keeps the workspace
            // mode authoritative.
            let covered = !dir.write
                && workspace_roots
                    .is_some_and(|roots| Self::covered_by_workspace(&dir.path, roots));
            if covered {
                continue;
            }
            let root = self
                .runtime
                .permissions
                .add_dir_root(std::path::Path::new(&dir.path), dir.write)
                .map_err(|error| Self::add_dir_error(index, error))?;
            if !dir.write {
                // The wire carries no client entry point, so this line covers
                // every read-only add_dir (TUI `@path`/Finder and CLI
                // `--add-dir` alike); all of them are explicit user paths.
                self.runtime.log.line_scrubbed(
                    scrubber,
                    &format!(
                        "explicit path read grant: {} -> {} (turn)",
                        dir.path,
                        root.path.display()
                    ),
                );
            }
            resolved.push(root);
        }
        Ok(resolved)
    }

    /// Whether one absolute read root is inside any workspace root.
    fn covered_by_workspace(path: &str, roots: &FsRoots) -> bool {
        std::path::Path::new(path).is_absolute()
            && std::fs::canonicalize(path)
                .ok()
                .is_some_and(|path| roots.contains(&path))
    }

    /// The one error shape `turn.start` returns for an invalid add dir.
    fn add_dir_error(index: usize, error: RuleValidationError) -> ErrorObject {
        let detail = error.to_string();
        let (code, message) = match error {
            RuleValidationError::Forbidden { .. } => {
                (ErrorCode::Forbidden, "the --add-dir path is forbidden")
            }
            RuleValidationError::Invalid { .. } => (ErrorCode::InvalidParams, "invalid params"),
        };
        ErrorObject::from_code(code, message).with_details(serde_json::json!({
            "path": format!("params.add_dirs[{index}].path"),
            "detail": detail,
        }))
    }

    /// Reject an archived or missing Session.
    ///
    /// Shared by the wire entry point and the kernel follow-up entry so the
    /// two cannot drift on the status rule or its logging.
    fn require_active_session(
        &self,
        session: SessionId,
        scrubber: &SecretScrubber,
    ) -> Result<(), ErrorObject> {
        match session_status(&self.runtime.index, session) {
            Ok(Some(SessionStatus::Active)) => Ok(()),
            Ok(Some(SessionStatus::Archived)) => Err(ErrorObject::from_code(
                ErrorCode::Conflict_,
                "the session is archived",
            )
            .with_details(serde_json::json!({ "session_id": session.to_string() }))),
            Ok(None) => Err(
                ErrorObject::from_code(ErrorCode::NotFound_, "session not found")
                    .with_details(serde_json::json!({ "session_id": session.to_string() })),
            ),
            Err(error) => {
                self.runtime.log.line_scrubbed(
                    scrubber,
                    &format!("turn.start session status failed: {error}"),
                );
                Err(super::internal())
            }
        }
    }

    /// Whether the emergency stop covers `target`, aborting grants when it does.
    ///
    /// `target` is the session and agent the turn will run as; the pre-session
    /// gate passes `None` because it knows neither, so it only sees a global
    /// stop. A row that cannot be read or decoded counts as a global stop.
    fn estop_blocks(
        &self,
        target: Option<(SessionId, AgentId)>,
        scrubber: &SecretScrubber,
    ) -> bool {
        let snapshot = estop::snapshot(&self.runtime.index);
        if let Some(detail) = &snapshot.degraded {
            self.runtime.log.scrubbed(
                LogLevel::Warn,
                scrubber,
                &format!("estop.state_unreadable fail_closed=engaged detail={detail}"),
            );
        }
        if !estop::blocks(&snapshot.state, target.clone()) {
            return false;
        }
        // An engaged emergency stop revokes the grants it covers; a later
        // disengage must not resurrect a grant the user stopped (spec 142
        // §3.5). A scoped stop clears only the session this gate knows about,
        // because it cannot enumerate the others; `security.estop` revokes
        // every grant, since that is the path that stops the whole daemon.
        match snapshot.state.scope() {
            EstopScope::Global => self.runtime.permissions.clear_session_grants(None),
            EstopScope::Session(session) => {
                self.runtime.permissions.clear_session_grants(Some(session));
            }
            EstopScope::Agent(_) => {
                if let Some((session, _)) = &target {
                    self.runtime
                        .permissions
                        .clear_session_grants(Some(*session));
                }
            }
        }
        true
    }

    /// The durable half of `turn.start`, run at most once per idempotency key.
    ///
    /// Credential resolution needs `.await`, so the accepted turn escapes the
    /// synchronous idempotency closure in a [`PendingTurn`] and [`Self::launch`]
    /// finishes it while the receipt still waits.
    fn accept(
        &self,
        session: SessionId,
        binding: SessionBinding,
        input: &TurnInput,
        params: AcceptParams,
    ) -> Result<PendingTurn<'_>, DomainError> {
        let AcceptParams {
            turn_id,
            scrubber,
            prefetched,
            add_dirs,
            notifier: draft_notifier,
            options,
            fold,
        } = params;
        let input_is_user = !is_kernel_producer(&input.message.source.producer);
        let goal_turn = GoalToolFacts {
            input_is_user,
            goal_round: input.message.source.producer == GOAL_ROUND_PRODUCER,
        };
        let cron_origin = options.cron_origin;
        let excluded_tool_ids = options.excluded_tool_ids.clone();
        let excluded_tool_prefixes = options.excluded_tool_prefixes.clone();
        let PrefetchedTurn { limits, credential } = prefetched;
        let started = self
            .runtime
            .context
            .start_with_options(
                session,
                turn_id.unwrap_or_else(TurnId::new),
                TurnStartOptions {
                    model_limits: limits.clone(),
                    ..options
                },
            )
            .map_err(|error| domain(error.to_error_object()))?;
        // The prefetched credential belongs to the configuration generation
        // the start actually froze. A publication that landed in between makes
        // it stale, so the launcher resolves a fresh one instead.
        let credential = match limits {
            Some(resolution)
                if resolution.config_generation
                    == Some(started.build.context.config_generation())
                    && resolution.provider_id == started.build.context.provider() =>
            {
                credential
            }
            _ => None,
        };
        if started.cwd_missing() {
            self.runtime.log.scrubbed(
                LogLevel::Warn,
                &scrubber,
                &format!("session.cwd_missing session={session}"),
            );
        }
        let crate::turn_context::TurnParts {
            build,
            stale,
            session_budget,
            max_tool_rounds,
            mcp_specs,
            group_scope,
            group_audit,
            approval_key,
            lease,
        } = started.into_parts();
        let turn_id = build.context.turn_id();
        // `--add-dir` is Turn scope (spec 316.2 §3.4): one grant per validated
        // root, committed as one bundle before the turn becomes durable. A
        // refused bundle fails the whole turn start, so no root is granted
        // half-way; the frozen `add_dirs` slice the gate reads is untouched.
        if !add_dirs.is_empty() {
            self.commit_turn_grants(session, &binding, &build, &add_dirs, &scrubber)?;
        }
        for field in &stale {
            self.runtime.log.scrubbed(
                LogLevel::Warn,
                &scrubber,
                &format!("turn context stale field={}", field.as_str()),
            );
        }

        // One abort cell per turn: the loop watches it, and `turn.cancel` and
        // `session.cancel` reach it through the registry. Register before the
        // first journal append so the turn is cancelable as soon as it exists.
        let cell = Arc::new(AbortCell::new());
        let registration = self.runtime.active.register(
            session,
            binding.agent_id.clone(),
            turn_id,
            Arc::clone(&cell),
        );
        // A stop that landed after the gate read but before this registration
        // is invisible to `raise_scope`, which only sees registered turns; the
        // re-read closes that window.
        estop::abort_if_blocked(&self.runtime.index, session, &binding.agent_id, &cell);

        let mut journal = TurnJournal::load_after(
            self.runtime.writer.as_ref(),
            session,
            Some(build.context.id()),
        )
        .map_err(storage)?;
        // The parked input was submitted before the trigger message (or, for a
        // continuation, is the continuation's own queue rest), so it joins the
        // opening round in submission order. `TurnStart` stays last: the loop
        // accepts the turn only when the log tail opens it (spec 145 §4.4).
        let mut folded: VecDeque<QueuedInput> = match fold {
            FoldMode::None => VecDeque::new(),
            FoldMode::BeforeTrigger | FoldMode::AfterTrigger => {
                self.runtime.inputs.drain_all(session).into_iter().collect()
            }
        };
        let folded_inputs = u32::try_from(folded.len()).unwrap_or(u32::MAX);
        let inputs = Arc::clone(&self.runtime.inputs);
        // Append folded messages by value, and park the failing message plus
        // everything after it when the log refuses (spec 145 §5). The whole
        // batch never disappears with the accepted turn.
        let append_folded = |journal: &mut TurnJournal<'_>,
                             folded: &mut VecDeque<QueuedInput>|
         -> Result<(), DomainError> {
            while let Some(item) = folded.pop_front() {
                let retry = item.message.clone();
                if let Err(error) = journal.append(SessionEvent::Message(item.message)) {
                    folded.push_front(QueuedInput {
                        message: retry,
                        turn_id: item.turn_id,
                        local_operator: item.local_operator,
                    });
                    inputs.requeue(session, folded.drain(..).collect());
                    return Err(storage(error));
                }
            }
            Ok(())
        };
        if fold == FoldMode::BeforeTrigger {
            append_folded(&mut journal, &mut folded)?;
        }
        if let Err(error) = journal.append(SessionEvent::Message(input.message.clone())) {
            // The trigger is not durable, so any folded message that was not
            // appended yet stays parked for the next attempt.
            inputs.requeue(session, folded.into_iter().collect());
            return Err(storage(error));
        }
        if fold == FoldMode::AfterTrigger {
            append_folded(&mut journal, &mut folded)?;
        }
        journal
            .append(SessionEvent::TurnStart {
                turn_id,
                input_message_id: input.message.id,
            })
            .map_err(storage)?;

        let notifier = ConnectionNotifier::new(
            self.runtime.protocol_version,
            Arc::clone(&self.runtime.attachment_hub),
            session,
        );
        Ok(PendingTurn {
            session,
            input_is_user,
            goal_turn,
            binding,
            turn_id,
            input_message_id: input.message.id,
            build,
            session_budget,
            max_tool_rounds,
            mcp_specs,
            group_scope,
            group_audit,
            approval_key,
            cron_origin,
            excluded_tool_ids,
            excluded_tool_prefixes,
            journal,
            notifier,
            draft_notifier,
            scrubber,
            credential,
            cell,
            registration,
            lease,
            add_dirs,
            folded_inputs,
        })
    }

    /// Resolve the credential, build the frozen tooling, and start the loop,
    /// or close the accepted turn.
    ///
    /// Ruling 4: `turn.start` is already durable, so a provider or credential
    /// failure closes the turn here instead of returning an error with no
    /// terminal notice.
    async fn launch(&self, pending: PendingTurn<'_>) -> Result<TurnReceipt, DomainError> {
        let PendingTurn {
            session,
            input_is_user,
            goal_turn,
            binding,
            turn_id,
            input_message_id,
            build,
            session_budget,
            max_tool_rounds,
            mcp_specs,
            group_scope,
            group_audit,
            approval_key,
            cron_origin,
            excluded_tool_ids,
            excluded_tool_prefixes,
            mut journal,
            notifier,
            draft_notifier,
            scrubber,
            credential,
            cell,
            registration,
            lease,
            add_dirs,
            folded_inputs,
        } = pending;
        // The receipt names the preferred candidate even before the loop runs.
        let receipt_provider = build.context.provider().to_owned();
        let receipt_model = build.context.model().to_owned();
        // A spent Session can close through checkpoint a without resolving
        // credentials or setting up tools that cannot be called.
        let spent = session_limit_active(&session_budget)
            && self
                .runtime
                .session_meter
                .usage(session)
                .exceeded(&session_budget)
                .is_some();
        let (resolved, retry, tooling) = if spent {
            (None, RetryPolicy::default(), None)
        } else {
            let (resolved, retry) = match self.resolve_provider(&build, &scrubber, credential).await
            {
                Ok(resolved) => resolved,
                Err(error_code) => {
                    return self.failed_receipt(
                        &mut journal,
                        session,
                        turn_id,
                        input_message_id,
                        &scrubber,
                        (&receipt_provider, &receipt_model),
                        error_code,
                    );
                }
            };

            // Capabilities are recomputed for this exact preset revision (spec 44.1
            // §3.2 rule 4), and the workspace roots come from the frozen generation,
            // never the live workspace row.
            let generation = match self.runtime.registry.resolve_workspace_generation(
                binding.workspace_id.clone(),
                binding.workspace_generation,
            ) {
                Ok(generation) => generation,
                Err(error) => {
                    self.runtime.log.line_scrubbed(
                        &scrubber,
                        &format!("turn.start workspace generation failed turn={turn_id}: {error}"),
                    );
                    return self.failed_receipt(
                        &mut journal,
                        session,
                        turn_id,
                        input_message_id,
                        &scrubber,
                        (&receipt_provider, &receipt_model),
                        ErrorCode::InternalError,
                    );
                }
            };
            let capabilities = match self.runtime.registry.tool_capabilities(PresetRef {
                preset_id: binding.preset_id,
                generation: binding.preset_generation,
            }) {
                Ok(capabilities) => capabilities,
                Err(error) => {
                    self.runtime.log.line_scrubbed(
                        &scrubber,
                        &format!("turn.start tool capabilities failed turn={turn_id}: {error}"),
                    );
                    return self.failed_receipt(
                        &mut journal,
                        session,
                        turn_id,
                        input_message_id,
                        &scrubber,
                        (&receipt_provider, &receipt_model),
                        ErrorCode::InternalError,
                    );
                }
            };

            // The child sees the parent's frozen set minus `task.delegate`; the
            // role filter adds its own `task.complete`.
            let child_tool_allowlist = subagent_child_tools(&build);
            let task = Arc::new(TaskToolContext {
                session_id: session,
                turn_id,
                turn_context_id: build.context.id(),
                provider_id: build.context.provider().to_owned(),
                model: build.context.model().to_owned(),
                binding: binding.clone(),
                cwd: std::path::PathBuf::from(build.context.cwd()),
                child_tool_allowlist,
                parent_tool_policy_hash: build.context.tool_policy_hash().clone(),
                group_scope: group_scope.clone(),
                group_audit: group_audit.clone(),
                security_profile: SecurityProfile::parse(build.context.permission_preset()),
                approval_key: approval_key.clone(),
                local_operator: build.context.local_operator(),
                completion: None,
                delegate: Some(self.runtime.subagent() as Arc<dyn TaskDelegate>),
            });

            // Construction, including the sandbox preparation, finishes before the
            // loop is spawned: a turn that cannot build its frozen tooling closes
            // here instead of running with a different set.
            // The turn is already durable, so a failure here must close it like
            // every other failure after `finalize`: returning early would leave no
            // `TurnEnd` and no terminal notice, and a retry could open a second
            // durable turn.
            // The turn-start frozen snapshot producer is not wired yet (spec
            // 309 §1.6 P-4), so the read scope fails closed to `scoped` (AC-7).
            let read_scope = turn_read_scope(None);
            let sandbox_service = match self.runtime.sandbox_for_scope(session, read_scope) {
                Ok(service) => service,
                Err(error) => {
                    self.runtime.log.line_scrubbed(
                        &scrubber,
                        &format!("turn.sandbox_config_failed turn={turn_id} error={error}"),
                    );
                    return self.failed_receipt(
                        &mut journal,
                        session,
                        turn_id,
                        input_message_id,
                        &scrubber,
                        (&receipt_provider, &receipt_model),
                        ErrorCode::InternalError,
                    );
                }
            };
            let snapshot = self.runtime.config.snapshot().0;
            let tooling = match build_turn_tooling(
                &build,
                &binding,
                &generation,
                ToolingDeps {
                    index: &self.runtime.index,
                    writer: &self.runtime.writer,
                    todo_store: &self.runtime.todo,
                    goal_store: &self.runtime.goal,
                    shell_sessions: &self.runtime.shell_sessions,
                    goal_turn,
                    memory: self.runtime.context.memory(),
                    sandbox: &sandbox_service,
                    sandbox_proxy: &self.runtime.sandbox_proxy,
                    deployment: &snapshot.deployment,
                    leases: &self.runtime.leases,
                    lease_holder: session,
                    approval_root: session,
                    host_processes: Some(&self.runtime.host_processes),
                    approval_anchor: None,
                    parent_tool_policy_hash: build.context.tool_policy_hash().clone(),
                    write_locks: &self.runtime.write_locks,
                    allowed_tool_ids: None,
                    cron_origin,
                    excluded_tool_ids: &excluded_tool_ids,
                    excluded_tool_prefixes: &excluded_tool_prefixes,
                    approvals: &self.runtime.approvals,
                    meter: Arc::clone(&self.runtime.meter) as Arc<dyn rsia_core::turn::Meter>,
                    clock: Arc::clone(&self.runtime.clock),
                    log: &self.runtime.log,
                    capabilities: &capabilities,
                    task: Some(task),
                    mcp: &self.runtime.mcp,
                    cron: self.runtime.cron.get().and_then(std::sync::Weak::upgrade),
                    mcp_specs: &mcp_specs,
                    add_dirs: &add_dirs,
                    permissions: &self.runtime.permissions,
                    approval_denied: self.runtime.approval_denied.get().cloned(),
                    approval_timeout_ms: self.runtime.context.approval_timeout_ms(session),
                    group_scope: group_scope.as_ref(),
                    group_audit: group_audit.as_ref(),
                    approval_key: approval_key.as_ref(),
                    client_env: self.runtime.client_env_for(session),
                },
            )
            .await
            {
                Ok(tooling) => {
                    tooling.with_session_budget(session_budget, self.runtime.session_meter.clone())
                }
                Err(error) => {
                    if matches!(error, ToolingError::SpecMismatch) {
                        self.runtime.log.line_scrubbed(
                            &scrubber,
                            &format!("turn.tool_spec_mismatch turn={turn_id}"),
                        );
                    } else {
                        self.runtime.log.line_scrubbed(
                            &scrubber,
                            &format!("turn.tool_build_failed turn={turn_id} error={error}"),
                        );
                    }
                    return self.failed_receipt(
                        &mut journal,
                        session,
                        turn_id,
                        input_message_id,
                        &scrubber,
                        (&receipt_provider, &receipt_model),
                        error.to_error_object().code_enum(),
                    );
                }
            };
            (Some(resolved), retry, Some(tooling))
        };

        let runtime = Arc::clone(&self.runtime);
        tokio::spawn(async move {
            // The per-turn adapter spends this turn's injection budget: the
            // inputs it already folded count against the cap (spec 145 §3.4).
            let inputs =
                TurnInputQueue::new(Arc::clone(&runtime.inputs), session, turn_id, folded_inputs);
            // The explicit drops below release the open-turn gate and the
            // registration before the follow-up decision runs.
            let events = DaemonEventSink::new(runtime.writer.as_ref());
            let session_store = DaemonSessionStore::new(
                runtime.events.as_ref(),
                runtime.index.as_ref(),
                runtime.log.as_ref(),
            );
            // The draft mirror listens beside the connection without changing
            // the loop's single-notifier port; the tee lives for the whole
            // `run_turn` block below.
            let tee = TeeNotifier::new(&notifier, draft_notifier.as_deref());
            let notices =
                DaemonNoticeSink::new(&tee, scrubber.as_ref(), runtime.session_warnings.as_ref());
            let log = DaemonLogSink::new(runtime.log.as_ref(), scrubber.as_ref());
            // The frozen plan decides the provider shape once: a routed turn
            // walks its candidates, a context without one keeps the adapter.
            let state = resolved
                .as_ref()
                .and(build.context.route())
                .map(|plan| Arc::new(RouteState::from_plan(plan)));
            let mut resolved = resolved;
            let provider = match (resolved.as_mut(), state.clone()) {
                (Some(resolved), Some(state)) => TurnProvider::Routed(
                    RoutingProvider::new(
                        std::mem::take(&mut resolved.slots),
                        runtime.route_cooldowns.as_ref(),
                        &events,
                        runtime.meter.as_ref(),
                        runtime.clock.as_ref(),
                        build.context.budget_limits(),
                        turn_id,
                        &log,
                        state,
                    )
                    .with_session_budget(
                        session,
                        session_budget,
                        runtime.session_meter.as_ref(),
                        cell.as_ref(),
                    ),
                ),
                (Some(resolved), None) => TurnProvider::Single(DaemonProvider::new(
                    resolved.primary.as_ref(),
                    resolved.primary_credential.clone(),
                )),
                (None, _) => TurnProvider::Stopped,
            };
            let compaction = DaemonCompaction::new(
                runtime.compaction.as_ref(),
                &session_store,
                runtime.meter.as_ref(),
                &provider,
                cell.as_ref(),
                runtime.clock.as_ref(),
                runtime.ids.as_ref(),
                &log,
                runtime.blob_reader.as_ref(),
            )
            .with_session_budget(session_budget, runtime.session_meter.as_ref());
            let input = RuntimeTurnInput {
                build: &build,
                input_message_id,
                abort: cell.as_ref(),
                session_budget,
                max_tool_rounds,
                retry,
            };
            // The ports borrow the built tooling and the sinks, so the block
            // ends those borrows before the follow-up decision runs.
            let outcome = {
                let ports = TurnPorts {
                    provider: &provider,
                    tooling: tooling
                        .as_ref()
                        .map(|tooling| tooling as &dyn rsia_runtime::TurnToolExecutor),
                    events: &events,
                    notices: &notices,
                    session: &session_store,
                    meter: runtime.meter.as_ref(),
                    session_meter: runtime.session_meter.as_ref(),
                    clock: runtime.clock.as_ref(),
                    ids: runtime.ids.as_ref(),
                    log: &log,
                    compaction: &compaction,
                    blobs: runtime.blob_reader.as_ref(),
                    inputs: &inputs,
                };
                run_turn(input, &ports).await
            };
            match &outcome {
                Ok(_) => {}
                Err(rsia_runtime::TurnError::Precondition(reason)) => runtime.log.line_scrubbed(
                    &scrubber,
                    &format!("turn.precondition_failed turn={turn_id} reason={reason}"),
                ),
                Err(error) => runtime.log.line_scrubbed(
                    &scrubber,
                    &format!("turn run failed turn={turn_id} detail={error}"),
                ),
            }
            // The decision is written once per turn, after the loop stops
            // switching and before any follow-up starts a new one.
            if let Some(state) = state
                && let Some(event) = state.take_decision(turn_id)
                && let Err(error) = events.append(event)
            {
                runtime.log.line_scrubbed(
                    &scrubber,
                    &format!("route.decision append failed turn={turn_id}: {error}"),
                );
            }
            if let Some(cause) = cell.cause() {
                runtime.log.line_scrubbed(
                    &scrubber,
                    &format!("turn.abort turn={turn_id} cause={cause:?}"),
                );
            }
            // The turn is the hard boundary for process sessions (spec 52.1
            // §3 rules 4 and 13): every session this turn started is
            // terminated, whether the turn finished, was cancelled, or was
            // stopped.
            if let Some(tooling) = tooling.as_ref() {
                tooling
                    .shutdown_sessions(rsia_core::tools::shell::TerminationReason::for_turn_end(
                        cell.cause().is_some(),
                    ))
                    .await;
            }
            // The turn's spill directory is owned by the tooling guard:
            // dropping it here removes the turn's spill files before any
            // follow-up decision starts another turn.
            drop(tooling);
            // Every child of this turn must finish and archive before the
            // parent reveals the delegation root to another session.
            runtime.subagent().wait_idle(session).await;
            // The session lease is released before the open-turn slot, so no
            // window exists where the gate is free but the workspace is still
            // held by this turn.
            if let Err(error) = runtime.leases.release_session(session) {
                runtime.log.line_scrubbed(
                    &scrubber,
                    &format!("turn.lease_release_failed session={session} error={error:?}"),
                );
            }
            drop(lease);
            drop(registration);
            // The turn's `Turn`-scope grants die with the turn: a normal
            // finish, a cancel, an error and an estop all reach this line.
            end_turn_grants(&runtime, turn_id, &scrubber);
            // A resident session that ended during this turn notifies now that
            // the turn is settled and its gate is free (spec 52.7 §3 rule 6).
            if let Some(notices) = runtime.shell_sessions.notices() {
                notices.flush_after_turn(session);
            }
            match outcome {
                Ok(outcome) => {
                    // Only a normal finish hands the next turn the queue: a
                    // cancel or a budget stop must not start work the user
                    // just stopped (spec 145 §4.3). The goal driver runs
                    // after, and its admission sees the continuation's open
                    // turn, so it cannot start a round on the same queue.
                    if outcome.reason == TurnEndReason::Completed {
                        continue_from_queue(&runtime, session).await;
                    }
                    crate::goal::maybe_drive(&runtime, session, turn_id, &outcome, input_is_user)
                        .await;
                }
                // A turn that ended in an error still has to close its goal
                // reservation: settlement blocks the goal without a retry, and
                // an open ticket would otherwise refuse every later round.
                Err(error) => {
                    runtime.log.warn(&format!(
                        "turn.failed session={session} turn={turn_id} error={error:?}"
                    ));
                    if let Err(error) =
                        runtime
                            .goal
                            .settle(session, turn_id, TurnEndReason::Failed, 0)
                    {
                        runtime.log.warn(&format!(
                            "goal.settle_failed session={session} turn={turn_id} error={error}"
                        ));
                    }
                }
            }
        });

        Ok(TurnReceipt {
            turn_id,
            disposition: Disposition::Started,
            provider: Some(receipt_provider),
            model: Some(receipt_model),
            message_id: Some(input_message_id),
            queue_depth: 0,
        })
    }

    /// The provider instances and credentials the frozen context names.
    ///
    /// A context without a route keeps the single-provider path: one provider
    /// and one credential, with the old `Unauthorized` failure when the secret
    /// cannot be read. A routed context resolves one slot per frozen entry;
    /// only the preferred candidate's absence is fatal, because every other
    /// slot has a runtime skip reason.
    async fn resolve_provider(
        &self,
        build: &rsia_core::context::turn_context::TurnBuild,
        scrubber: &Arc<SecretScrubber>,
        prefetched: Option<CredentialHandle>,
    ) -> Result<(ResolvedProvider, RetryPolicy), ErrorCode> {
        // One lock yields the generation and the provider set built from it,
        // so a publication landing between the frozen context and this call
        // cannot pair an old context with a new provider.
        let (_, generation, providers) = self.runtime.config.publication();
        if generation != build.context.config_generation() {
            self.runtime.log.line_scrubbed(
                scrubber,
                &format!(
                    "turn.start config generation mismatch published={generation} context={}",
                    build.context.config_generation()
                ),
            );
            return Err(ErrorCode::InternalError);
        }
        if let Some(plan) = build.context.route() {
            // The handler needs a primary candidate for the receipt, so an
            // empty plan is rejected before any router exists.
            plan_primary(plan)?;
            let mut slots = Vec::with_capacity(plan.entries.len());
            for entry in &plan.entries {
                let candidate = &entry.candidate;
                let (provider, credential) = match providers.get(&candidate.provider_id) {
                    // A candidate the plan already skipped is never attempted, so
                    // its secret is not read: a keychain round trip per skipped
                    // candidate would delay the turn for nothing. The router
                    // reports the plan's own skip reason before it looks here.
                    Some(snapshot) if entry.skip.is_some() => (
                        Some(Arc::clone(&snapshot.provider)),
                        CredentialState::Missing,
                    ),
                    Some(snapshot) => {
                        // The prefetched credential belongs to the context's
                        // own candidate; every other slot reads its secret.
                        let reuse = prefetched.as_ref().filter(|_| {
                            candidate.provider_id == build.context.provider()
                                && candidate.model == build.context.model()
                        });
                        (
                            Some(Arc::clone(&snapshot.provider)),
                            self.slot_credential(snapshot, reuse, scrubber).await,
                        )
                    }
                    // An unpublished provider is outside the grant; the
                    // router records that skip and moves on.
                    None => (None, CredentialState::Missing),
                };
                slots.push(RouteSlot {
                    candidate: candidate.clone(),
                    provider,
                    credential,
                });
            }
            let Some(first) = slots.first() else {
                return Err(ErrorCode::InternalError);
            };
            let Some(primary) = first.provider.as_ref().map(Arc::clone) else {
                self.runtime.log.line_scrubbed(
                    scrubber,
                    &format!(
                        "turn.start preferred provider unavailable: {} is not in the published set",
                        first.candidate.provider_id
                    ),
                );
                return Err(ErrorCode::InternalError);
            };
            let primary_credential = match &first.credential {
                CredentialState::Present(handle) => Some(handle.clone()),
                CredentialState::NotRequired | CredentialState::Missing => None,
            };
            let primary_retry = providers
                .get(&first.candidate.provider_id)
                .map(|snapshot| snapshot.config.retry.clone())
                .unwrap_or_default();
            return Ok((
                ResolvedProvider {
                    primary,
                    primary_credential,
                    slots,
                },
                primary_retry,
            ));
        }
        let Some(snapshot) = providers.get(build.context.provider()) else {
            self.runtime.log.line_scrubbed(
                scrubber,
                &format!(
                    "turn.start provider unavailable: {} is not in the published set",
                    build.context.provider()
                ),
            );
            return Err(ErrorCode::InternalError);
        };
        // The prefetched credential belongs to the publication the frozen
        // context was built from, so this turn reuses it instead of reading
        // the secret store again.
        if let Some(credential) = prefetched {
            return Ok((
                ResolvedProvider {
                    primary: Arc::clone(&snapshot.provider),
                    primary_credential: Some(credential),
                    slots: Vec::new(),
                },
                snapshot.config.retry.clone(),
            ));
        }
        // A store read runs on the blocking pool inside `resolve_credential`;
        // an OAuth bundle is refreshed there with single-flight per provider.
        let resolved = resolve_credential(
            &snapshot.config,
            Arc::clone(&self.runtime.secrets),
            scrubber,
            Some(self.runtime.oauth.as_ref()),
        )
        .await;
        match resolved {
            Ok(credential) => Ok((
                ResolvedProvider {
                    primary: Arc::clone(&snapshot.provider),
                    primary_credential: credential,
                    slots: Vec::new(),
                },
                snapshot.config.retry.clone(),
            )),
            Err(error) => {
                // Only the fixed variant name or the config field reaches the
                // log; a backend message could name the entry.
                let reason = match &error {
                    ResolveError::Config(_) => "invalid secret_ref",
                    ResolveError::Secret(secret) => secret.as_str(),
                    ResolveError::OAuth(oauth) => oauth.as_str(),
                };
                self.runtime.log.scrubbed(
                    LogLevel::Warn,
                    scrubber,
                    &format!("turn.start credential failed: {reason}"),
                );
                Err(ErrorCode::Unauthorized)
            }
        }
    }

    /// Resolve one routed candidate's credential without failing the turn.
    ///
    /// A missing or unreadable secret marks only this candidate as
    /// [`CredentialState::Missing`]; the router records the skip and tries the
    /// next candidate. The log names the provider and the fixed failure class,
    /// never the secret or the backend's message.
    async fn slot_credential(
        &self,
        snapshot: &ProviderSnapshot,
        reuse: Option<&CredentialHandle>,
        scrubber: &Arc<SecretScrubber>,
    ) -> CredentialState {
        if snapshot.config.secret_ref.is_none() {
            return CredentialState::NotRequired;
        }
        if let Some(handle) = reuse {
            return CredentialState::Present(handle.clone());
        }
        let resolved = resolve_credential(
            &snapshot.config,
            Arc::clone(&self.runtime.secrets),
            scrubber,
            Some(self.runtime.oauth.as_ref()),
        )
        .await;
        match resolved {
            Ok(Some(handle)) => CredentialState::Present(handle),
            Ok(None) => CredentialState::Missing,
            Err(error) => {
                let reason = match &error {
                    ResolveError::Config(_) => "invalid secret_ref",
                    ResolveError::Secret(secret) => secret.as_str(),
                    ResolveError::OAuth(oauth) => oauth.as_str(),
                };
                // A rejected refresh never succeeds for the same bundle, and
                // a bundle with no refresh token cannot be renewed at all, so
                // the line names the one command that replaces it.
                let hint = match &error {
                    ResolveError::OAuth(error) if error.needs_login() => {
                        format!(" hint=rsia provider login {}", snapshot.config.provider_id)
                    }
                    _ => String::new(),
                };
                self.runtime.log.scrubbed(
                    LogLevel::Warn,
                    scrubber,
                    &format!(
                        "turn.start credential failed provider={} reason={reason}{hint}",
                        snapshot.config.provider_id
                    ),
                );
                CredentialState::Missing
            }
        }
    }

    /// Close the accepted turn and return the receipt its caller already owns.
    ///
    /// The receipt still reports `started`: the turn was durable before this
    /// failure, so the caller sees the terminal notice rather than an error.
    /// `identity` is the preferred candidate's `(provider_id, model)`, which
    /// the receipt names even when the turn never reached the loop.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the flat turn identity and receipt fields one-for-one"
    )]
    fn failed_receipt(
        &self,
        journal: &mut TurnJournal<'_>,
        session: SessionId,
        turn_id: TurnId,
        input_message_id: MessageId,
        scrubber: &SecretScrubber,
        identity: (&str, &str),
        error_code: ErrorCode,
    ) -> Result<TurnReceipt, DomainError> {
        let (provider, model) = identity;
        self.close_failed(journal, session, turn_id, scrubber, error_code)?;
        Ok(TurnReceipt {
            turn_id,
            disposition: Disposition::Started,
            provider: Some(provider.to_owned()),
            model: Some(model.to_owned()),
            message_id: Some(input_message_id),
            queue_depth: 0,
        })
    }

    /// Close a turn that was accepted but cannot run, before returning.
    fn close_failed(
        &self,
        journal: &mut TurnJournal<'_>,
        session: SessionId,
        turn_id: TurnId,
        scrubber: &SecretScrubber,
        error_code: ErrorCode,
    ) -> Result<(), DomainError> {
        end_turn_grants(&self.runtime, turn_id, scrubber);
        let stamp = match journal.append(SessionEvent::TurnEnd {
            turn_id,
            reason: TurnEndReason::Failed,
            output_message_id: None,
            finish_reason: None,
            usage: None,
            error_code: Some(error_code),
            abort_cause: None,
        }) {
            Ok(stamp) => stamp,
            Err(error) => {
                self.runtime.log.line_scrubbed(
                    scrubber,
                    &format!("turn.end append failed turn={turn_id} error={error}"),
                );
                return Err(storage(error));
            }
        };
        let _ = super::record_session_row(
            &self.runtime.index,
            &self.runtime.log,
            session,
            turn_id,
            stamp.seq,
            stamp.created_at,
        );
        Ok(())
    }
}

/// Open the next Turn from the session's parked input after a completed turn
/// (spec 145 §4.3).
///
/// The first parked message becomes the trigger and the rest fold after it, so
/// submission order is preserved and the opened turn's budget starts at the
/// remainder. A start that fails puts the popped input back where it was: the
/// queue is the only owner until a turn is durable.
///
/// The future is type-erased because the continuation re-enters the turn start
/// path; without erasure the compiler cannot prove the spawned task's future is
/// `Send` across that cycle.
pub(crate) fn continue_from_queue<'a>(
    runtime: &'a Arc<TurnRuntime>,
    session: SessionId,
) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        let Some(first) = runtime.inputs.pop_front(session) else {
            return;
        };
        runtime.log.line(&format!(
            "turn.queued_continue session={session} trigger={} from_turn={}",
            first.message.id, first.turn_id
        ));
        let handler = TurnStartHandler::new(Arc::clone(runtime));
        if let Err(error) = handler
            .start_kernel_turn(
                session,
                first.message.clone(),
                None,
                None,
                continuation_options(&first),
                FoldMode::AfterTrigger,
            )
            .await
        {
            runtime.inputs.push_front(session, first);
            runtime.log.warn(&format!(
                "turn.queued_start_failed session={session} error={error}"
            ));
        }
    })
}

/// The start options a parked input re-opens its session with.
///
/// The queued entry, not the default, carries the origin: a steer submitted by
/// the local operator must keep `local_operator` to retain its local execution
/// posture. A cron, channel, or group steer is
/// queued with `false`, so this cannot promote a non-local turn.
fn continuation_options(input: &QueuedInput) -> TurnStartOptions {
    TurnStartOptions {
        local_operator: input.local_operator,
        ..TurnStartOptions::default()
    }
}

impl Handler for TurnStartHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(self.start(params, meta, conn))
    }
}

/// The wire error a gate returns when the emergency stop covers the request.
fn estop_active() -> ErrorObject {
    ErrorObject::from_code(
        ErrorCode::EstopActive,
        ErrorCode::EstopActive.default_message(),
    )
}

/// Project a wire error back into a domain error without losing its details.
///
/// `rsia_storage::execute` speaks [`DomainError`]; the handler speaks
/// [`ErrorObject`]. The `data.details` value is the only part that would
/// otherwise be dropped.
fn domain(error: ErrorObject) -> DomainError {
    let details = error
        .data
        .as_ref()
        .and_then(|data| data.get("details").cloned());
    let base = DomainError::new(error.code_enum(), error.message);
    match details {
        Some(details) => base.with_details(details),
        None => base,
    }
}

/// Drops every `Turn`-scope grant of one finished turn (spec 316.2 §3.4).
///
/// The grants live exactly as long as the turn. A failure only warns: the turn
/// is already over, and a leaked grant is bounded by its own turn id, which
/// never runs again.
fn end_turn_grants(runtime: &TurnRuntime, turn_id: TurnId, scrubber: &SecretScrubber) {
    if let Err(error) = runtime
        .permissions
        .ledger()
        .end_turn(turn_id, runtime.clock.now())
    {
        runtime.log.scrubbed(
            LogLevel::Warn,
            scrubber,
            &format!("turn.grant_end_failed turn={turn_id} error={error}"),
        );
    }
}

/// Map a storage or journal failure onto the opaque internal error.
///
/// The caller has already logged the detail; the wire carries only the
/// catalog message, because a storage error can name paths and store internals.
fn storage(_error: impl std::fmt::Display) -> DomainError {
    DomainError::new(
        ErrorCode::InternalError,
        ErrorCode::InternalError.default_message(),
    )
}

/// The preferred candidate of a frozen plan.
///
/// The handler needs one candidate for the receipt and the fallback adapter,
/// so an empty plan is a configuration error: it has no provider a router
/// could name.
fn plan_primary(plan: &RoutePlan) -> Result<rsia_protocol::CandidateRef, ErrorCode> {
    plan.entries
        .first()
        .map(|entry| entry.candidate.clone())
        .ok_or(ErrorCode::InternalError)
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{
        CandidateRef, ContentBlock, MessageId, MessageRole, MessageSource, RouteEntry, RoutePlan,
        SessionId, SessionMessage, Timestamp, TurnId,
    };

    use crate::turn::SessionInputQueue;

    use super::{continuation_options, plan_primary};

    fn user_message(text: &str) -> SessionMessage {
        SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            vec![ContentBlock::Text {
                text: text.to_string(),
            }],
            MessageSource {
                producer: "test".to_string(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(0),
        )
        .expect("a user message is valid")
    }

    /// An empty plan cannot name a primary candidate, so the handler must
    /// reject it before it builds a router whose id would have no value.
    #[test]
    fn an_empty_route_plan_is_an_internal_error() {
        let plan = RoutePlan {
            max_attempts: 1,
            entries: Vec::new(),
        };
        assert_eq!(
            plan_primary(&plan),
            Err(rsia_protocol::ErrorCode::InternalError)
        );
    }

    /// The preferred candidate is the first frozen entry.
    #[test]
    fn the_first_entry_is_the_primary_candidate() {
        let candidate = CandidateRef {
            provider_id: "a".into(),
            model: "m".into(),
        };
        let plan = RoutePlan {
            max_attempts: 1,
            entries: vec![RouteEntry {
                candidate: candidate.clone(),
                skip: None,
            }],
        };
        assert_eq!(plan_primary(&plan), Ok(candidate));
    }

    /// A steer typed by the local operator re-opens the session as its own
    /// turn. That turn has no wire request, so the queued entry is the only
    /// source of `local_operator`; defaulting it to `false` would lose the
    /// operator's local execution posture for that turn.
    #[test]
    fn a_queued_local_steer_reopens_with_the_local_operator_fact() {
        let queue = SessionInputQueue::new();
        let session = SessionId::new();
        let turn = TurnId::new();
        queue
            .enqueue(session, user_message("local"), turn, true)
            .expect("fits");
        queue
            .enqueue(session, user_message("channel"), turn, false)
            .expect("fits");

        let local = queue.pop_front(session).expect("the local steer is queued");
        assert!(continuation_options(&local).local_operator);

        let non_local = queue
            .pop_front(session)
            .expect("the channel steer is queued");
        assert!(!continuation_options(&non_local).local_operator);
    }
}
