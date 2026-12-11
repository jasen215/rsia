//! Wire protocol: JSON-RPC 2.0 envelope and version negotiation.

pub mod attachment;
pub mod catalog;
pub mod channel;
pub mod codes;
pub mod context;
pub mod cron;
pub mod envelope;
pub mod error;
pub mod event;
pub mod frame;
pub mod goal;
pub mod id;
pub mod idempotency;
pub mod ids;
pub mod log;
pub mod message;
pub mod methods;
pub mod notification;
pub mod provider_retry;
pub mod reject;
pub mod route;
pub mod search;
pub mod skill;
pub mod time;
pub mod ui_page;
pub mod version;
pub mod workspace_list;
pub mod workspace_write_authorization;

pub use catalog::ErrorCode;
pub use channel::{
    BindingStatus, BotId, ChannelDomain, ChannelHealth, ChannelId, ChannelPhase, ConversationKey,
    FEISHU_API_BASE, GroupToolProfile, LARK_API_BASE, MemberRole, MemberState, MemoryInjection,
    PeerId, TargetKind, ThreadId,
};
pub use context::{PromptMode, PromptRole, SandboxMode};
pub use cron::{
    CronDelivery, CronDeliveryState, CronExecution, CronJobStatus, CronPayload, CronPayloadKind,
    CronRule, CronRunMode, CronShellOutputFormat,
};
pub use envelope::{ErrorObject, Incoming, Notification, Request, Response, parse_frame};
pub use error::{DomainError, ErrorClass, ErrorData, REDACTED, redact};
pub use event::{
    AbortCauseView, AgentMessageKind, ApprovalStatus, CUSTOM_KIND_WHITELIST, DedupMeta, Event,
    EventKind, HookEvent, MAX_CUSTOM_PAYLOAD_BYTES, ParsedEvent, PlanStatus, SESSION_EFFORT_KIND,
    SESSION_MODEL_KIND, SegmentMeta, SeqRange, SessionEvent, SessionHeader, SkillSkipMeta,
    TASK_DELEGATED_KIND, TASK_RESULT_KIND, TODO_UPDATED_KIND, TruncationRecord, TurnEndReason,
    TurnUsage, UnknownEvent, check_seq_continuity, validate_turn_context_order,
};
pub use frame::{
    FrameError, MAX_FRAME_BYTES, Outgoing, decode_frame, encode_frame, read_frame, write_frame,
};
pub use goal::{GOAL_UPDATED_KIND, Goal, GoalStatus};
pub use id::RequestId;
pub use idempotency::{
    IDEMPOTENCY_WINDOW_MS, IdempotencyDecision, IdempotencyEntry, IdempotencyKey,
    IdempotencyRecord, MAX_IDEMPOTENCY_KEY_BYTES, MAX_RESULT_BYTES, decide, encoded_len,
    request_hash, result_hash,
};
pub use ids::{
    AgentId, AgentMessageId, ApprovalId, AttachmentId, AuditId, BindingId, ClientId, CorrelationId,
    CronJobId, EventId, FileChangeId, GoalId, HookId, LogId, MINIMAL_PRESET_ID,
    MINIMAL_PRESET_NAME, MemoryId, MessageId, PairingId, PartId, PermissionRuleId, PlanId,
    PresetId, ProfileId, ReceiptId, STANDARD_PRESET_ID, STANDARD_PRESET_NAME, SessionId, SpanId,
    TaskId, TodoId, ToolCallId, TraceId, TurnContextId, TurnId, UlidId, UserShellRunId,
    WorkspaceId,
};
pub use log::{
    Level, LogRecordInput, LogSource, MAX_LOG_CATEGORY_BYTES, MAX_LOG_FIELDS_BYTES,
    MAX_LOG_MESSAGE_BYTES, MAX_LOG_RECORDS_PER_CALL,
};
pub use message::{BlobRef, ContentBlock, ContextForm, MessageRole, MessageSource, SessionMessage};
pub use methods::*;
pub use notification::{
    Accept, MAX_STREAM_MESSAGES_PER_SESSION, NotificationEnvelope, NotificationInbox,
    NotificationScope,
};
pub use provider_retry::{PROVIDER_RETRY_KIND, ProviderRetryPayload};
pub use reject::ProtocolRejection;
pub use route::{
    CandidateRef, DEFAULT_ROUTE_ATTEMPTS, ROUTE_ATTEMPT_KIND, ROUTE_DECISION_KIND,
    RouteAttemptOutcome, RouteAttemptPayload, RouteCapability, RouteDecisionPayload, RouteEntry,
    RouteFailure, RoutePlan, RouteSkip,
};
pub use search::{
    DEFAULT_PAGE_LIMIT, DEFAULT_READ_HEAD_TAIL, DEFAULT_SCROLL_WINDOW, HitSurface, MAX_PAGE_LIMIT,
    MAX_READ_HEAD_TAIL, MAX_SCROLL_WINDOW, MAX_SNIPPET_BYTES, SearchHit, SearchMode, SearchPage,
    SearchRequest, ShadowReason,
};
pub use skill::{SkillName, SkillNameError, SkillsList};
pub use time::Timestamp;
pub use version::{ProtocolVersion, V1, VersionRange};
pub use workspace_list::{
    WORKSPACE_LIST_VERSION, WorkspaceEntry, WorkspaceListError, WorkspaceListFile,
    WorkspaceRootRecord,
};
pub use workspace_write_authorization::{
    AUTHORIZATION_FILE_VERSION, DEFAULT_WORKSPACE_AUTHORIZATION_SECONDS,
    MAX_WORKSPACE_AUTHORIZATION_SECONDS, WORKSPACE_WRITE_SCOPE, WriteAuthorizationAction,
    WriteAuthorizationFile, WriteAuthorizationFileError, WriteAuthorizationLifetime,
    WriteAuthorizationOutcome, WriteAuthorizationRecord, WriteAuthorizationState,
};
