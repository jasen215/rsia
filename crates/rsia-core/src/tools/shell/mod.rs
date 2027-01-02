//! The `shell.exec` tool (spec 52): argv-first execution, deterministic risk
//! classification, path and environment policy, bounded capture, and p45
//! approval seams.

pub mod admission;
pub(crate) mod args;
pub mod audit;
pub mod capture;
mod cargo_args;
mod command;
pub mod containment;
pub mod env;
pub mod env_scan;
pub mod error;
pub mod exec;
mod git_args;
pub mod gitignore;
pub mod hardline_scan;
pub mod hook;
pub mod host;
pub mod misuse;
pub mod parse;
pub mod paths;
pub mod policy;
pub mod policy_paths;
pub mod posture;
pub mod precondition;
pub mod provider;
pub mod render;
pub mod rules;
pub mod safe_set;
pub mod session;
pub mod shell_path;
pub mod spill;
pub mod ssh_deny;
pub mod sticky;
pub mod tool;
pub mod types;
pub mod unwrap;
pub mod user;

pub use admission::may_overlap;
pub use audit::{
    ApprovalDisclosure, NoopAudit, SessionEvictionCause, SessionLifecycleAction,
    SessionLifecycleAudit, ShellAuditEvent, ShellAuditKind, ShellAuditSink, SpillAudit,
    SpillFailure, fingerprint, session_lifecycle_fingerprint,
};
pub use capture::{
    CapturedStream, MergedCapture, STDERR_HEADER, STDOUT_HEADER, StreamCapture, merge_captures,
    sha256_hex,
};
pub use containment::{
    bounded, containable, containable_single_axis, files_enforced, leading_kind,
};
pub use env::build_env;
pub use env_scan::{ENV_ASSIGNMENT_RULE_ID, first_assignment, scan_assignments};
pub use error::ShellError;
pub use exec::{
    CommandCapture, CommandExecutor, DenialReason, ExecRequest, ExecutorAudit, PersistFiles,
    PersistProcess, SIGTERM_GRACE_MS, SandboxExecutor, SandboxRebinder, SessionDenialFacts,
    TokioExecutor, UnavailableRebinder, read_bounded,
};
pub use git_args::{bare_remote_name, command_mentions_env_override, remote_word};
pub use gitignore::gitignored;
pub use hardline_scan::{scan_text, scan_words};
pub use hook::{ShellPolicyHook, approval_meta, approval_summary};
pub use host::HostExecutor;
pub use misuse::{IN_PLACE_EDIT_GUIDANCE, detects_in_place_file_edit};
pub use parse::{
    Operator, ParseError, ParsedScript, Redirect, RedirectKind, Segment, literal_argv,
    parse_command, split_pipeline, split_pipeline_ranges,
};
pub use paths::{PathChecker, normalize_lexical, resolve_candidate};
pub use policy::{ClassifyContext, classify_request, classify_unwrapped, evaluate};
pub use policy_paths::{
    BASELINE_VOLATILE_EXCLUDES, GIT_DIR_PROTECTED_ENTRIES, PROJECT_PROTECTED_DIRS,
    PROJECT_PROTECTED_FILES, PolicyFingerprint, PolicyIntegrity, PolicyIntegrityState,
    PolicyPathKind, PolicyPathSet, changed_fingerprints, evaluable_writable_roots,
    legacy_changed_fingerprints,
};
pub use posture::WorkspaceBoundExecution;
pub use precondition::ShellPreExecution;
pub use provider::{
    SHELL_EXEC_ID, SHELL_EXEC_NAME, SHELL_MAX_OUTPUT_BYTES, ShellToolProvider, shell_exec_spec,
    shell_exec_spec_with_default_handoff,
};
pub use render::{
    DENIED_HOSTS_PREFIX, EXIT_CODE_PREFIX, NO_OUTPUT_PLACEHOLDER, TIMED_OUT_STATUS_LINE,
    render_model_visible,
};
pub use rules::{
    CommandClass, OPAQUE_SCRIPT_RULE_ID, PathArg, class_of, classify_program, classify_program_at,
    classify_program_in, classify_redirect, hardline_script, path_args, payload_flag_risk,
    pipeline_findings,
};
pub use safe_set::{BoundedScope, SafeScope, exempts, exempts_bounded};
pub use session::{
    BufferedWindow, HeadTailBuffer, OutputSlice, ProcessSessionId, SessionHandle, SessionOutcome,
    SessionStatus, SessionSummary, TerminationReason, WaitStop, new_session_id,
};
pub use shell_path::{default_shell, is_supported_shell, resident_shell_args, shell_args};
pub use spill::{SPILL_STATUS_PREFIX, SPILL_STATUS_SUFFIX, status_line};
pub use sticky::StickyShells;
pub use tool::{
    ESCALATE_GUIDANCE, PolicyBaselineChange, RiskSummary, SANDBOX_DENIAL_NOTICE, ShellOutcome,
    ShellToolConfig, execute_shell, session_window,
};
pub use types::{
    Access, CommandPolicy, DEFAULT_MAX_COMMAND_BYTES, DEFAULT_TIMEOUT_MS, EnvModel,
    ExecutionBackend, Launch, MAX_CAPTURE_BYTES_PER_STREAM, MAX_MERGED_CAPTURE_BYTES,
    MAX_PARSE_SEGMENTS, MAX_PAYLOAD_DEPTH, MAX_WRAPPER_DEPTH, NetworkBoundary, OutputSpill, Plan,
    ProtectedTarget, RULESET_CURRENT, RULESET_V1, RULESET_V2, RULESET_V3, RULESET_V4, RULESET_V5,
    RULESET_V6, RULESET_V7, RiskFinding, RiskLevel, RiskVerdict, SAFE_SINKS, SandboxCapabilities,
    SandboxPromise, ShellEscalation, ShellOrigin, ShellRequest, WriteApproval,
    default_env_passthrough,
};
pub use unwrap::{
    ProcessUnwrapEnv, UnwrapEnv, Unwrapped, UnwrappedKind, unwrap_segment, unwrap_segment_in,
};
pub use user::{
    BINARY_OUTPUT_PLACEHOLDER, SANDBOX_DENIED_NOTICE, UserShellOutcome, execute_user_shell,
};
