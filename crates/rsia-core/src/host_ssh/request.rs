//! Shared request-shape validation for host tools (spec 259 §4).

use super::result::HostRequestError;

/// The largest remote command string one request may carry.
pub const MAX_REMOTE_COMMAND_BYTES: usize = 64 * 1024;
/// The largest remote cwd one request may carry.
pub const MAX_REMOTE_CWD_BYTES: usize = 4096;

/// Reject an empty argv, empty arguments, NUL, control characters, or an
/// oversized command.
///
/// # Errors
///
/// Returns `invalid_request` naming `command`.
pub fn validate_remote_argv(argv: &[String]) -> Result<(), HostRequestError> {
    if argv.is_empty() {
        return Err(HostRequestError::new("command", "must not be empty"));
    }
    let mut bytes = argv.len().saturating_sub(1);
    for arg in argv {
        if arg.is_empty() {
            return Err(HostRequestError::new(
                "command",
                "arguments must not be empty",
            ));
        }
        if arg.chars().any(|ch| ch == '\0' || ch.is_control()) {
            return Err(HostRequestError::new(
                "command",
                "arguments must not contain control characters",
            ));
        }
        bytes = bytes.saturating_add(arg.len());
    }
    if bytes > MAX_REMOTE_COMMAND_BYTES {
        return Err(HostRequestError::new(
            "command",
            format!("must not exceed {MAX_REMOTE_COMMAND_BYTES} bytes"),
        ));
    }
    Ok(())
}

/// Reject an empty, oversized, or control-containing remote cwd.
///
/// # Errors
///
/// Returns `invalid_request` naming `cwd`.
pub fn validate_remote_cwd(cwd: Option<&str>) -> Result<(), HostRequestError> {
    let Some(cwd) = cwd else {
        return Ok(());
    };
    if cwd.is_empty() {
        return Err(HostRequestError::new("cwd", "must not be empty"));
    }
    if cwd.len() > MAX_REMOTE_CWD_BYTES {
        return Err(HostRequestError::new(
            "cwd",
            format!("must not exceed {MAX_REMOTE_CWD_BYTES} bytes"),
        ));
    }
    if cwd.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return Err(HostRequestError::new(
            "cwd",
            "must not contain control characters",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{MAX_REMOTE_COMMAND_BYTES, validate_remote_argv, validate_remote_cwd};
    use crate::config::ResolvedSshHost;
    use crate::host_ssh::command::validate_timeout;

    fn profile() -> ResolvedSshHost {
        ResolvedSshHost {
            id: "host".into(),
            address: "127.0.0.1".into(),
            user: "git".into(),
            port: 22,
            identity_file: "/tmp/id".into(),
            known_hosts: "/tmp/known".into(),
            timeout_ms: 30_000,
        }
    }

    #[test]
    fn a_zero_timeout_is_rejected() {
        assert!(validate_timeout(0, &profile()).is_err());
    }

    #[test]
    fn a_timeout_above_the_profile_is_rejected() {
        assert!(validate_timeout(30_001, &profile()).is_err());
        assert_eq!(validate_timeout(30_000, &profile()).unwrap(), 30_000);
    }

    #[test]
    fn an_empty_or_control_containing_argv_is_rejected() {
        assert!(validate_remote_argv(&[]).is_err());
        assert!(validate_remote_argv(&[String::new()]).is_err());
        for arg in ["a\nb", "a\tb", "a\0b"] {
            assert!(validate_remote_argv(&[arg.to_owned()]).is_err(), "{arg:?}");
        }
        let long = "a".repeat(MAX_REMOTE_COMMAND_BYTES + 1);
        assert!(validate_remote_argv(&[long]).is_err());
    }

    #[test]
    fn a_cwd_with_nul_or_a_control_character_is_rejected() {
        assert!(validate_remote_cwd(None).is_ok());
        assert!(validate_remote_cwd(Some("")).is_err());
        for cwd in ["a\nb", "a\tb", "a\0b"] {
            assert!(validate_remote_cwd(Some(cwd)).is_err(), "{cwd:?}");
        }
        let long = "a".repeat(4097);
        assert!(validate_remote_cwd(Some(&long)).is_err());
    }
}
