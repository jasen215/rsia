//! The `ssh.exec` provider: one local OpenSSH process, bounded capture, marker
//! verification, redaction, and audit (spec 263 §3).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rsia_extension::tool::output::{
    CaptureEdge, CaptureFacts, DEFAULT_MAX_LINES, DigestScope, OutputLimits, RedactionPolicy,
    Retention, SourceKind,
};
use rsia_extension::{
    CallCtx, SeamFuture, ToolCall, ToolError, ToolProvider, ToolQuery, ToolResult, ToolSpec,
};
use rsia_protocol::SessionId;
use tokio::process::Command;

use crate::config::{ConfigError, ResolvedSshHost};
use crate::host_ssh::result::{
    ExecutionTarget, HostErrorCategory, HostExecutionResult, HostExecutionStatus, Transport,
};
use crate::host_ssh::ssh_exec_argv;
use crate::process::capture::CapturedStream;
use crate::process::exec::{ProcessCapture, ProcessError, SIGTERM_GRACE_MS, run};
use crate::tools::output::{effective_max_bytes, process};
use crate::tools::shell::types::MAX_CAPTURE_BYTES_PER_STREAM;

use super::audit::{AuditFacts, SshAuditSink, audit_record};
use super::outcome::{ExitFacts, SshExecOutcome, map_exit};
use super::remote::{build_remote_command, marker_nonce, parse_remote_status};
use super::request::{config_category, credential_detail, resolve_request};
use super::spec::{
    SSH_EXEC_ID, SSH_EXEC_MAX_OUTPUT_BYTES, SSH_EXEC_NAME, SshExecArgs, ssh_exec_spec,
};

/// Everything one turn's `ssh.exec` provider needs.
#[derive(Clone)]
pub struct SshExecToolConfig {
    /// The resolved operator profiles, frozen for the turn.
    pub profiles: Arc<BTreeMap<String, ResolvedSshHost>>,
    /// The absolute host OpenSSH client, or `None` when unavailable.
    pub ssh: Option<PathBuf>,
    /// Whether this platform supports host process groups and OpenSSH.
    pub platform_supported: bool,
    /// The workspace write roots credentials must stay outside.
    pub write_roots: Vec<PathBuf>,
    /// The session the calls belong to.
    pub session_id: SessionId,
    /// The daemon audit sink.
    pub audit: Arc<dyn SshAuditSink>,
    /// The redaction policy applied to both streams.
    pub redaction: RedactionPolicy,
}

/// Owns one turn's `ssh.exec` configuration.
pub struct SshExecToolProvider {
    config: Arc<SshExecToolConfig>,
}

impl SshExecToolProvider {
    /// Wrap a frozen configuration.
    #[must_use]
    pub fn new(config: Arc<SshExecToolConfig>) -> Self {
        Self { config }
    }

    /// The frozen configuration, for the policy and precondition adapters.
    #[must_use]
    pub fn config(&self) -> Arc<SshExecToolConfig> {
        Arc::clone(&self.config)
    }
}

impl ToolProvider for SshExecToolProvider {
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        vec![ssh_exec_spec()]
    }

    fn invoke(
        &self,
        call: ToolCall,
        ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        let limits = *ctx.limits;
        let cancel = ctx.cancel.clone();
        let turn_id = ctx.turn_id;
        let tool_call_id = ctx.tool_call_id;
        Box::pin(async move {
            let ctx = CallCtx::new(turn_id, tool_call_id, &limits, &cancel);
            execute_ssh(&self.config, call, &ctx).await
        })
    }
}

/// Execute one `ssh.exec` call.
///
/// # Errors
///
/// Returns [`ToolError::ToolNotFound`] for a different tool and
/// [`ToolError::InvalidParams`] when the argument document cannot be decoded.
/// Every policy, transport, and remote failure is a successful tool result with
/// `is_error = true`, so the model receives the stable host error category.
pub async fn execute_ssh(
    config: &SshExecToolConfig,
    call: ToolCall,
    ctx: &CallCtx<'_>,
) -> Result<ToolResult, ToolError> {
    if call.tool_id.as_str() != SSH_EXEC_ID {
        return Err(ToolError::ToolNotFound);
    }
    let started_at = now_ms();
    let args: SshExecArgs = crate::tools::parse_args(call.args.clone())?;
    let outcome = run_request(config, &call, ctx, &args, started_at).await?;
    let is_error = outcome.result.status != HostExecutionStatus::Succeeded;
    let output = serde_json::to_string(&outcome).map_err(|_error| ToolError::InternalError)?;
    Ok(ToolResult::new(call.id, output, is_error))
}

async fn run_request(
    config: &SshExecToolConfig,
    call: &ToolCall,
    ctx: &CallCtx<'_>,
    args: &SshExecArgs,
    started_at: u64,
) -> Result<SshExecOutcome, ToolError> {
    if !config.platform_supported {
        return Ok(fail(
            config,
            call,
            ctx,
            started_at,
            Some(HostErrorCategory::Unsupported),
            "ssh_unavailable".to_owned(),
            false,
        ));
    }
    let Some(ssh) = config.ssh.as_deref() else {
        return Ok(fail(
            config,
            call,
            ctx,
            started_at,
            Some(HostErrorCategory::Unsupported),
            "ssh_unavailable".to_owned(),
            false,
        ));
    };
    let request = match resolve_request(&config.profiles, args) {
        Ok(request) => request,
        Err(error) => {
            return Ok(fail(
                config,
                call,
                ctx,
                started_at,
                Some(error.category()),
                format!("{}: {}", error.field, error.detail),
                false,
            ));
        }
    };
    if let Err(error) = request.profile.validate_outside(&config.write_roots) {
        return Ok(fail_config(
            config,
            call,
            ctx,
            started_at,
            HostErrorCategory::PolicyDenied,
            &error,
        ));
    }
    if let Err(error) = request.profile.validate_files() {
        return Ok(fail_config(
            config,
            call,
            ctx,
            started_at,
            config_category(&error),
            &error,
        ));
    }

    let nonce = marker_nonce(ctx.tool_call_id.as_ref());
    let remote = match build_remote_command(request.argv, request.cwd, &nonce) {
        Ok(remote) => remote,
        Err(error) => {
            return Ok(fail(
                config,
                call,
                ctx,
                started_at,
                Some(error.category()),
                format!("{}: {}", error.field, error.detail),
                false,
            ));
        }
    };
    let argv = ssh_exec_argv(ssh, request.profile, Some(OsStr::new(remote.text.as_str())));
    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let timeout_ms = request.timeout_ms.min(ctx.limits.timeout_ms);
    let capture = match run(
        &mut command,
        timeout_ms,
        ctx.cancel.clone(),
        MAX_CAPTURE_BYTES_PER_STREAM,
        SIGTERM_GRACE_MS,
    )
    .await
    {
        Ok(capture) => capture,
        Err(ProcessError::Cancelled { .. }) => {
            return finish(
                config,
                call,
                ctx,
                started_at,
                CaptureFactsOutcome::cancelled(),
                &remote.marker,
                true,
            );
        }
        Err(ProcessError::Spawn { .. }) => {
            return Ok(fail(
                config,
                call,
                ctx,
                started_at,
                Some(HostErrorCategory::Unsupported),
                "ssh_spawn_failed".to_owned(),
                false,
            ));
        }
        Err(ProcessError::Io { .. }) => {
            return Ok(fail(
                config,
                call,
                ctx,
                started_at,
                Some(HostErrorCategory::RemoteCommandFailed),
                "ssh_io_failed".to_owned(),
                true,
            ));
        }
    };
    finish(
        config,
        call,
        ctx,
        started_at,
        CaptureFactsOutcome::capture(&capture),
        &remote.marker,
        false,
    )
}

/// A compact input to [`finish`] so timeout/cancel share one path.
struct CaptureFactsOutcome<'a> {
    stdout: Option<&'a CapturedStream>,
    stderr: Option<&'a CapturedStream>,
    local_exit: i32,
    timed_out: bool,
    cancelled: bool,
}

impl<'a> CaptureFactsOutcome<'a> {
    fn capture(capture: &'a ProcessCapture) -> Self {
        Self {
            stdout: Some(&capture.stdout),
            stderr: Some(&capture.stderr),
            local_exit: capture.status,
            timed_out: capture.timed_out,
            cancelled: false,
        }
    }

    fn cancelled() -> Self {
        Self {
            stdout: None,
            stderr: None,
            local_exit: 1,
            timed_out: false,
            cancelled: true,
        }
    }
}

fn finish(
    config: &SshExecToolConfig,
    call: &ToolCall,
    ctx: &CallCtx<'_>,
    started_at: u64,
    capture: CaptureFactsOutcome<'_>,
    marker: &str,
    force_unknown: bool,
) -> Result<SshExecOutcome, ToolError> {
    let stderr_raw = capture
        .stderr
        .map_or(&[][..], |stream| stream.tail.as_slice());
    let parsed = parse_remote_status(stderr_raw, marker);
    let stderr_for_classification = String::from_utf8_lossy(&parsed.stderr).into_owned();
    let decision = map_exit(ExitFacts {
        local_exit: capture.local_exit,
        timed_out: capture.timed_out,
        cancelled: capture.cancelled,
        remote: parsed.status,
        stderr: &stderr_for_classification,
    });
    let remote_outcome_unknown = decision.remote_outcome_unknown || force_unknown;

    let limits = OutputLimits {
        max_bytes: effective_max_bytes(SSH_EXEC_MAX_OUTPUT_BYTES, ctx.limits.max_output_bytes),
        max_capture_bytes: MAX_CAPTURE_BYTES_PER_STREAM,
        max_lines: Some(DEFAULT_MAX_LINES),
        retention: Retention::Tail,
        lines: None,
    };
    let mut redaction = config.redaction.clone();
    redaction.source = SourceKind::Terminal;

    let (stdout, mut redactions) = match capture.stdout {
        Some(stream) => process_stream(&stream.tail, facts_for(stream), &limits, &redaction)?,
        None => (String::new(), Vec::new()),
    };
    let (stderr_text, stderr_redactions) = {
        let mut stderr_bytes = parsed.stderr;
        if decision.status != HostExecutionStatus::Succeeded
            && matches!(
                parsed.status,
                super::remote::RemoteStatus::Missing | super::remote::RemoteStatus::Invalid
            )
            && capture.local_exit != 255
        {
            let mut prefix = b"rsia: remote status unavailable\n".to_vec();
            prefix.extend_from_slice(&stderr_bytes);
            stderr_bytes = prefix;
        }
        process_stream(
            &stderr_bytes,
            facts_from_bytes(&stderr_bytes),
            &limits,
            &redaction,
        )?
    };
    redactions.extend(stderr_redactions);
    let redactions = redactions
        .into_iter()
        .map(|hit| hit.rule_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let duration_ms = now_ms().saturating_sub(started_at);
    let result = HostExecutionResult {
        status: decision.status,
        tool: SSH_EXEC_NAME.to_owned(),
        operation: "exec".to_owned(),
        execution_target: ExecutionTarget::Host,
        transport: Transport::Ssh,
        exit_code: capture.stdout.map(|_| capture.local_exit),
        stdout,
        stderr: stderr_text,
        duration_ms,
        redactions,
        remote_outcome_unknown,
    };
    let request_id = call.id.to_string();
    let session_id = config.session_id.to_string();
    let turn_id = ctx.turn_id.map(|turn| turn.to_string());
    let host = call
        .args
        .get("host")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("-");
    config.audit.record(&audit_record(AuditFacts {
        request_id: &request_id,
        session_id: &session_id,
        turn_id: turn_id.as_deref(),
        host,
        started_at,
        ended_at: started_at.saturating_add(duration_ms),
        duration_ms,
        status: decision.status,
        error: decision.error,
        remote_outcome_unknown,
    }));
    Ok(SshExecOutcome {
        result,
        error: decision.error,
    })
}

fn fail(
    config: &SshExecToolConfig,
    call: &ToolCall,
    ctx: &CallCtx<'_>,
    started_at: u64,
    error: Option<HostErrorCategory>,
    stderr: String,
    remote_outcome_unknown: bool,
) -> SshExecOutcome {
    let duration_ms = now_ms().saturating_sub(started_at);
    let result = HostExecutionResult {
        status: HostExecutionStatus::Failed,
        tool: SSH_EXEC_NAME.to_owned(),
        operation: "exec".to_owned(),
        execution_target: ExecutionTarget::Host,
        transport: Transport::Ssh,
        exit_code: None,
        stdout: String::new(),
        stderr,
        duration_ms,
        redactions: Vec::new(),
        remote_outcome_unknown,
    };
    let request_id = call.id.to_string();
    let session_id = config.session_id.to_string();
    let turn_id = ctx.turn_id.map(|turn| turn.to_string());
    let host = call
        .args
        .get("host")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("-");
    config.audit.record(&audit_record(AuditFacts {
        request_id: &request_id,
        session_id: &session_id,
        turn_id: turn_id.as_deref(),
        host,
        started_at,
        ended_at: started_at.saturating_add(duration_ms),
        duration_ms,
        status: HostExecutionStatus::Failed,
        error,
        remote_outcome_unknown,
    }));
    SshExecOutcome { result, error }
}

fn fail_config(
    config: &SshExecToolConfig,
    call: &ToolCall,
    ctx: &CallCtx<'_>,
    started_at: u64,
    error: HostErrorCategory,
    config_error: &ConfigError,
) -> SshExecOutcome {
    fail(
        config,
        call,
        ctx,
        started_at,
        Some(error),
        credential_detail(config_error, error),
        false,
    )
}

fn process_stream(
    raw: &[u8],
    facts: CaptureFacts,
    limits: &OutputLimits,
    redaction: &RedactionPolicy,
) -> Result<(String, Vec<rsia_extension::tool::output::RedactionHit>), ToolError> {
    let processed =
        process(raw, &facts, limits, redaction).map_err(|_error| ToolError::InternalError)?;
    let hits = processed.meta.redactions.clone();
    Ok((processed.text, hits))
}

fn facts_for(stream: &CapturedStream) -> CaptureFacts {
    CaptureFacts {
        bytes_seen: usize::try_from(stream.total).unwrap_or(usize::MAX),
        bytes_seen_exact: stream.bytes_seen_exact,
        capture_truncated: stream.truncated,
        edge: CaptureEdge::Tail,
        digest: stream.sha256.clone(),
        digest_partial: stream.digest_partial,
        digest_scope: DigestScope::CapturedStream,
        selection: None,
    }
}

fn facts_from_bytes(bytes: &[u8]) -> CaptureFacts {
    let bytes_seen = bytes.len();
    CaptureFacts {
        bytes_seen,
        bytes_seen_exact: true,
        capture_truncated: bytes_seen >= MAX_CAPTURE_BYTES_PER_STREAM,
        edge: CaptureEdge::Tail,
        digest: crate::surface::sha256_hex_parts(&[bytes]),
        digest_partial: false,
        digest_scope: DigestScope::CapturedStream,
        selection: None,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::{SshExecToolConfig, execute_ssh};
    use crate::config::ResolvedSshHost;
    use crate::host_ssh::audit::HostAuditRecord;
    use crate::tools::ssh::audit::SshAuditSink;
    use rsia_extension::tool::output::{OutputLimits, RedactionMode, Retention, SourceKind};
    use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolId};
    use rsia_protocol::SessionId;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct RecordingSink(Mutex<Vec<String>>);

    impl SshAuditSink for RecordingSink {
        fn record(&self, record: &HostAuditRecord) {
            self.0.lock().expect("the sink lock").push(record.line());
        }
    }

    fn config(
        ssh: Option<std::path::PathBuf>,
        profiles: BTreeMap<String, ResolvedSshHost>,
    ) -> SshExecToolConfig {
        SshExecToolConfig {
            profiles: Arc::new(profiles),
            ssh,
            platform_supported: true,
            write_roots: Vec::new(),
            session_id: SessionId::new(),
            audit: Arc::new(RecordingSink::default()),
            redaction: crate::tools::output::default_policy(
                SourceKind::Terminal,
                RedactionMode::Sentinel,
            ),
        }
    }

    fn call(host: &str) -> ToolCall {
        ToolCall::new(
            rsia_protocol::ToolCallId::new(),
            ToolId::new("ssh.exec").expect("the id"),
            serde_json::json!({
                "host": host,
                "command": ["uname"],
                "timeout_ms": 1000
            }),
        )
    }

    async fn invoke(config: &SshExecToolConfig, call: ToolCall) -> serde_json::Value {
        let limits = Limits::new(10_000, 64 * 1024);
        let cancel = CancelToken::new();
        let ctx = CallCtx::new(None, None, &limits, &cancel);
        let result = execute_ssh(config, call, &ctx)
            .await
            .expect("the tool result");
        serde_json::from_str(&result.output).expect("the result is JSON")
    }

    #[tokio::test]
    async fn an_unregistered_host_is_an_invalid_request_without_a_process() {
        let value = invoke(
            &config(Some("/bin/false".into()), BTreeMap::new()),
            call("build"),
        )
        .await;
        assert_eq!(value["status"], "failed");
        assert_eq!(value["error"], "invalid_request");
    }

    #[tokio::test]
    async fn a_missing_ssh_is_unsupported() {
        let profiles = BTreeMap::new();
        let value = invoke(&config(None, profiles), call("build")).await;
        assert_eq!(value["status"], "failed");
        assert_eq!(value["error"], "unsupported");
    }

    #[test]
    fn the_output_limits_are_tail_bounded() {
        let limits = OutputLimits {
            max_bytes: 10,
            max_capture_bytes: 20,
            max_lines: None,
            retention: Retention::Tail,
            lines: None,
        };
        assert_eq!(limits.retention, Retention::Tail);
    }

    #[tokio::test]
    async fn an_unavailable_platform_is_unsupported() {
        let mut config = config(Some("/bin/false".into()), BTreeMap::new());
        config.platform_supported = false;
        let value = invoke(&config, call("build")).await;
        assert_eq!(value["error"], "unsupported");
    }
}
