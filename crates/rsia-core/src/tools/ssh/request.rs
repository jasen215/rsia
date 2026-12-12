//! Request validation for `ssh.exec` (spec 263 §2).
//!
//! The shared `host_ssh` validators own argv, cwd, and timeout shape. This
//! module only binds a request to one operator-registered profile and keeps
//! the order of failures deterministic: host, argv, cwd, timeout.

use std::collections::BTreeMap;

use crate::config::{ConfigError, ResolvedSshHost};
use crate::host_ssh::result::{HostErrorCategory, HostRequestError};

use super::spec::SshExecArgs;

/// One request after host resolution and shared shape validation.
#[derive(Debug)]
pub struct ValidatedRequest<'a> {
    /// The resolved operator profile.
    pub profile: &'a ResolvedSshHost,
    /// The structured remote argv.
    pub argv: &'a [String],
    /// The optional remote cwd.
    pub cwd: Option<&'a str>,
    /// The validated request timeout.
    pub timeout_ms: u64,
}

/// Resolve one host profile id.
///
/// # Errors
///
/// Returns `invalid_request` naming `host` when the id is not registered.
pub fn resolve_host<'a>(
    profiles: &'a BTreeMap<String, ResolvedSshHost>,
    host: &str,
) -> Result<&'a ResolvedSshHost, HostRequestError> {
    profiles
        .get(host)
        .ok_or_else(|| HostRequestError::new("host", "is not registered"))
}

/// Resolve and validate one request.
///
/// # Errors
///
/// Returns the shared `invalid_request` error for an unregistered host, an
/// empty or control-containing argv/cwd, or a timeout outside the profile
/// bound.
pub fn resolve_request<'a>(
    profiles: &'a BTreeMap<String, ResolvedSshHost>,
    args: &'a SshExecArgs,
) -> Result<ValidatedRequest<'a>, HostRequestError> {
    let profile = resolve_host(profiles, &args.host)?;
    crate::host_ssh::validate_remote_argv(&args.command)?;
    crate::host_ssh::validate_remote_cwd(args.cwd.as_deref())?;
    let timeout_ms = crate::host_ssh::validate_timeout(args.timeout_ms, profile)?;
    Ok(ValidatedRequest {
        profile,
        argv: &args.command,
        cwd: args.cwd.as_deref(),
        timeout_ms,
    })
}

/// The model-visible category for a credential path failure.
#[must_use]
pub fn config_category(error: &ConfigError) -> HostErrorCategory {
    match error.field() {
        Some(field) if field.ends_with("known_hosts") => HostErrorCategory::HostKeyRejected,
        _ => HostErrorCategory::AuthenticationRequired,
    }
}

/// A credential failure the model may read: the field and the rule, never the
/// resolved identity or known_hosts path.
#[must_use]
pub fn credential_detail(error: &ConfigError, category: HostErrorCategory) -> String {
    let field = error.field().unwrap_or("ssh.hosts");
    let detail = match category {
        HostErrorCategory::PolicyDenied => "must live outside the workspace write roots",
        HostErrorCategory::HostKeyRejected => "known_hosts is not readable",
        _ => "identity_file is not readable",
    };
    format!("{field}: {detail}")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use super::{resolve_host, resolve_request};
    use crate::config::ResolvedSshHost;
    use crate::tools::ssh::spec::SshExecArgs;

    fn profiles() -> BTreeMap<String, ResolvedSshHost> {
        let profile = ResolvedSshHost {
            id: "build".into(),
            address: "127.0.0.1".into(),
            user: "git".into(),
            port: 22,
            identity_file: PathBuf::from("/tmp/id"),
            known_hosts: PathBuf::from("/tmp/known"),
            timeout_ms: 30_000,
        };
        [("build".to_owned(), profile)].into()
    }

    fn args() -> SshExecArgs {
        SshExecArgs {
            host: "build".into(),
            command: vec!["uname".into(), "-a".into()],
            cwd: None,
            timeout_ms: 1_000,
        }
    }

    #[test]
    fn a_registered_host_resolves() {
        let profiles = profiles();
        let profile = resolve_host(&profiles, "build").expect("the host is registered");
        assert_eq!(profile.id, "build");
    }

    #[test]
    fn an_unregistered_host_is_an_invalid_request() {
        let error = resolve_host(&profiles(), "other").expect_err("the host is absent");
        assert_eq!(error.field, "host");
        assert_eq!(error.detail, "is not registered");
    }

    #[test]
    fn a_valid_request_carries_the_profile_argv_and_timeout() {
        let profiles = profiles();
        let args = args();
        let request = resolve_request(&profiles, &args).expect("the request is valid");
        assert_eq!(request.profile.id, "build");
        assert_eq!(request.argv, ["uname", "-a"]);
        assert_eq!(request.cwd, None);
        assert_eq!(request.timeout_ms, 1_000);
    }

    #[test]
    fn an_empty_argv_is_refused() {
        let profiles = profiles();
        let mut args = args();
        args.command.clear();
        assert_eq!(
            resolve_request(&profiles, &args)
                .expect_err("empty argv is invalid")
                .field,
            "command"
        );
    }

    #[test]
    fn a_timeout_above_the_profile_is_refused() {
        let profiles = profiles();
        let mut args = args();
        args.timeout_ms = 30_001;
        assert_eq!(
            resolve_request(&profiles, &args)
                .expect_err("the profile bound wins")
                .field,
            "timeout_ms"
        );
    }

    #[test]
    fn a_control_character_in_cwd_is_refused() {
        let profiles = profiles();
        let mut args = args();
        args.cwd = Some("a\nb".into());
        assert_eq!(
            resolve_request(&profiles, &args)
                .expect_err("control characters are invalid")
                .field,
            "cwd"
        );
    }
}
