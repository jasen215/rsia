//! Sandbox payloads and `Sandbox`: enforcement visibility through a trait
//! object, execution, and the wire names of the enforcement levels.

use crate::support;

use std::path::PathBuf;

use rsia_extension::{
    CallCtx, CancelToken, GitAuthor, Limits, MAX_GIT_AUTHOR_VALUE_BYTES, Sandbox,
    SandboxCaptureTotals, SandboxEnforcement, SandboxError, SandboxOutput, SandboxRequest,
    SeamFuture, git_author_value_is_valid,
};
use support::block_on;

/// A sandbox that reports partial enforcement and echoes its argv on stdout.
struct FakeSandbox;

impl Sandbox for FakeSandbox {
    fn execute(
        &self,
        req: SandboxRequest,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<SandboxOutput, SandboxError>> {
        Box::pin(async move {
            let stdout = req.argv.join(" ").into_bytes();
            Ok(SandboxOutput::new(0, stdout, Vec::new()))
        })
    }

    fn enforcement(&self) -> SandboxEnforcement {
        SandboxEnforcement::Partial
    }
}

/// Pins the trait's supertraits: the kernel stores sandboxes behind a trait
/// object and shares it across tasks.
fn assert_send_sync<T: Send + Sync + ?Sized>(_value: &T) {}

#[test]
fn boxed_sandbox_reports_partial_enforcement() {
    let sandbox: Box<dyn Sandbox> = Box::new(FakeSandbox);
    assert_send_sync(&*sandbox);

    let enforcement: SandboxEnforcement = sandbox.enforcement();
    assert_eq!(enforcement, SandboxEnforcement::Partial);
}

#[test]
fn execute_returns_expected_stdout_bytes() {
    let sandbox: Box<dyn Sandbox> = Box::new(FakeSandbox);

    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);

    let req = SandboxRequest::new(vec!["echo".to_owned(), "hi".to_owned()], "/tmp");
    assert!(req.env.is_empty());

    let output = block_on(sandbox.execute(req, &ctx)).unwrap();
    assert_eq!(output.status, 0);
    assert_eq!(output.stdout, b"echo hi");
    assert!(output.stderr.is_empty());
}

#[test]
fn enforcement_wire_names_are_snake_case() {
    let cases = [
        (SandboxEnforcement::Full, "full"),
        (SandboxEnforcement::Partial, "partial"),
        (SandboxEnforcement::Unavailable, "unavailable"),
    ];

    for (value, wire) in cases {
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            format!("\"{wire}\"")
        );
        assert_eq!(
            serde_json::from_str::<SandboxEnforcement>(&format!("\"{wire}\"")).unwrap(),
            value
        );
        assert_eq!(value.as_str(), wire);
    }
}

#[test]
fn a_request_defaults_to_no_proxy_endpoint() {
    let request = SandboxRequest::new(vec!["/bin/echo".to_owned()], "/");
    assert_eq!(request.proxy, None);
}

#[test]
fn a_request_defaults_to_no_git_author() {
    let request = SandboxRequest::new(vec!["/bin/echo".to_owned()], "/");
    assert_eq!(request.git_author, None);
}

#[test]
fn a_sandbox_request_carries_the_session_client_env() {
    let mut request = SandboxRequest::new(vec!["true".into()], "/tmp");
    assert!(request.client_env.is_none());
    request = request.with_client_env(rsia_extension::ClientEnv {
        path: Some("/client/bin:/usr/bin".into()),
        ssh_auth_sock: Some(PathBuf::from("/var/run/agent.sock")),
    });
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(value["client_env"]["path"], "/client/bin:/usr/bin");
    assert_eq!(value["client_env"]["ssh_auth_sock"], "/var/run/agent.sock");
    let back: SandboxRequest = serde_json::from_value(value).unwrap();
    assert_eq!(back.client_env, request.client_env);
}

#[test]
fn an_absent_client_env_stays_out_of_the_wire_shape() {
    let value = serde_json::to_value(SandboxRequest::new(vec!["true".into()], "/tmp")).unwrap();
    assert!(value.get("client_env").is_none());
}

#[test]
fn a_git_author_round_trips_through_json() {
    let author = GitAuthor {
        name: "Scout".to_owned(),
        email: "scout@rsia.invalid".to_owned(),
    };
    let request =
        SandboxRequest::new(vec!["/bin/echo".to_owned()], "/").with_git_author(author.clone());
    let json = serde_json::to_value(&request).unwrap();
    assert_eq!(json["git_author"]["name"], "Scout");
    let decoded: SandboxRequest = serde_json::from_value(json).unwrap();
    assert_eq!(decoded.git_author, Some(author));
}

#[test]
fn a_git_author_value_must_be_non_blank_short_and_control_free() {
    assert!(git_author_value_is_valid(" Scout "));
    assert!(!git_author_value_is_valid(""));
    assert!(!git_author_value_is_valid("   "));
    assert!(!git_author_value_is_valid("a\nb"));
    assert!(!git_author_value_is_valid("a\0b"));
    assert!(git_author_value_is_valid(
        &"a".repeat(MAX_GIT_AUTHOR_VALUE_BYTES)
    ));
    assert!(!git_author_value_is_valid(
        &"a".repeat(MAX_GIT_AUTHOR_VALUE_BYTES + 1)
    ));
}

#[test]
fn a_proxy_endpoint_round_trips_through_json() {
    let endpoint = rsia_extension::ProxyEndpoint::new("127.0.0.1".parse().unwrap(), 41000);
    let request = SandboxRequest::new(vec!["/bin/echo".to_owned()], "/").with_proxy(endpoint);
    let json = serde_json::to_value(&request).unwrap();
    assert_eq!(json["proxy"]["port"], 41000);
    let decoded: SandboxRequest = serde_json::from_value(json).unwrap();
    assert_eq!(decoded.proxy, Some(endpoint));
}

#[test]
fn an_absent_proxy_field_decodes_as_none() {
    let request: SandboxRequest = serde_json::from_value(serde_json::json!({
        "argv": ["/bin/echo"], "cwd": "/", "env": []
    }))
    .unwrap();
    assert_eq!(request.proxy, None);
}

#[test]
fn new_reports_no_capture_totals() {
    let output = SandboxOutput::new(0, b"out".to_vec(), b"err".to_vec());
    assert_eq!(output.capture, None);
}

#[test]
fn an_output_without_capture_serializes_exactly_as_before() {
    let output = SandboxOutput::new(0, b"o".to_vec(), Vec::new());
    assert_eq!(
        serde_json::to_string(&output).unwrap(),
        r#"{"status":0,"stdout":[111],"stderr":[]}"#
    );
}

#[test]
fn an_absent_capture_field_decodes_as_none() {
    let output: SandboxOutput = serde_json::from_value(serde_json::json!({
        "status": 0, "stdout": [], "stderr": []
    }))
    .unwrap();
    assert_eq!(output.capture, None);
}

#[test]
fn with_capture_keeps_the_status_and_streams() {
    let totals = SandboxCaptureTotals::new(10, 20);
    let output =
        SandboxOutput::new(3, b"abc".to_vec(), b"de".to_vec()).with_capture(totals.clone());
    assert_eq!(output.status, 3);
    assert_eq!(output.stdout, b"abc");
    assert_eq!(output.stderr, b"de");
    assert_eq!(output.capture, Some(totals));
}

#[test]
fn capture_totals_serialize_as_two_counts() {
    let output =
        SandboxOutput::new(0, Vec::new(), Vec::new()).with_capture(SandboxCaptureTotals::new(1, 2));
    assert_eq!(
        serde_json::to_string(&output).unwrap(),
        r#"{"status":0,"stdout":[],"stderr":[],"capture":{"stdout_bytes":1,"stderr_bytes":2}}"#
    );
    let decoded: SandboxOutput =
        serde_json::from_value(serde_json::to_value(&output).unwrap()).unwrap();
    assert_eq!(decoded, output);
}
