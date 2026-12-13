//! OpenSSH effective destination parsing (spec 264 §4).
//!
//! `ssh -G` prints the configuration OpenSSH would use. RSIA reads only the
//! hostname, user, and port, and hashes the full output so any effective
//! configuration change changes the approval and audit value.

use std::path::Path;
use std::process::Stdio;

use rsia_extension::CancelToken;
use tokio::process::Command;

use crate::tools::git::plan::GIT_UNSUPPORTED;
use crate::tools::git::remote::{RemoteRefusal, SshDestination};

use super::DiscoveryOptions;

/// Resolve one alias through the host OpenSSH client.
///
/// # Errors
///
/// Returns `git_not_configured` for an invalid alias, and `unsupported` when
/// HOME is absent, the client fails, times out, prints too much, or omits a
/// required field.
pub(super) async fn resolve_alias(
    ssh: &Path,
    alias: &str,
    neutral: &Path,
    options: &DiscoveryOptions,
) -> Result<SshDestination, RemoteRefusal> {
    if !super::git::valid_remote_name(alias) {
        return Err(RemoteRefusal {
            code: crate::tools::git::plan::GIT_NOT_CONFIGURED,
            message: "the SSH alias is not a safe destination".into(),
        });
    }
    if !cfg!(unix) {
        return Err(unsupported("this platform has no supported host SSH path"));
    }
    let Some(home) = options.home() else {
        return Err(unsupported("HOME is not set for the discovery process"));
    };
    let mut command = Command::new(ssh);
    command
        .arg("-G")
        .arg("--")
        .arg(alias)
        .current_dir(neutral)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for (key, value) in options.env() {
        command.env(key, value);
    }
    let capture = crate::process::exec::run(
        &mut command,
        options.command_timeout_ms(),
        CancelToken::new(),
        options.stdout_limit(),
        2_000,
    )
    .await
    .map_err(|_| unsupported("ssh -G could not be started"))?;
    if capture.timed_out
        || capture.status != 0
        || capture.stdout.truncated
        || capture.stdout.total > options.stdout_limit() as u64
    {
        return Err(unsupported(
            "ssh -G failed, timed out, or produced too much output",
        ));
    }
    let (hostname, user, port) = parse_ssh_g(&capture.stdout.tail)
        .ok_or_else(|| unsupported("ssh -G did not name a hostname, user, and port"))?;
    Ok(SshDestination {
        alias: alias.to_owned(),
        hostname,
        user,
        port,
        config_hash: ssh_config_hash(&capture.stdout.tail),
        home: home.to_path_buf(),
    })
}

fn unsupported(message: impl Into<String>) -> RemoteRefusal {
    RemoteRefusal {
        code: GIT_UNSUPPORTED,
        message: message.into(),
    }
}

/// Parse the effective hostname, user, and port from `ssh -G` stdout.
///
/// Later duplicate keys win, matching OpenSSH's last-value configuration
/// semantics. A missing field, a non-numeric port, or port zero yields `None`.
#[must_use]
pub(super) fn parse_ssh_g(stdout: &[u8]) -> Option<(String, String, u16)> {
    let text = std::str::from_utf8(stdout).ok()?;
    let mut hostname = None;
    let mut user = None;
    let mut port = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        let value = value.trim();
        match key {
            "hostname" => hostname = Some(value.to_owned()),
            "user" => user = Some(value.to_owned()),
            "port" => {
                let parsed: u16 = value.parse().ok()?;
                if parsed == 0 {
                    return None;
                }
                port = Some(parsed);
            }
            _ => {}
        }
    }
    let hostname = hostname?;
    let user = user?;
    let port = port?;
    if hostname.is_empty() || user.is_empty() {
        return None;
    }
    Some((hostname, user, port))
}

/// Hash one `ssh -G` output.
///
/// The domain separator keeps this digest distinct from every other SHA-256
/// value RSIA stores.
#[must_use]
pub(super) fn ssh_config_hash(stdout: &[u8]) -> String {
    crate::surface::sha256_hex_parts(&[b"ssh-g-v1\0", stdout])
}

#[cfg(test)]
mod tests {
    use super::{parse_ssh_g, ssh_config_hash};

    #[test]
    fn ssh_g_output_is_parsed_into_the_last_hostname_user_and_port() {
        let stdout =
            b"host first.example\nhostname github.com\nuser git\nport 22\nhostname final.example\n";
        assert_eq!(
            parse_ssh_g(stdout),
            Some(("final.example".into(), "git".into(), 22))
        );
    }

    #[test]
    fn a_missing_ssh_g_field_is_not_a_destination() {
        assert_eq!(parse_ssh_g(b"hostname github.com\nuser git\n"), None);
        assert_eq!(
            parse_ssh_g(b"hostname github.com\nuser git\nport nope\n"),
            None
        );
        assert_eq!(
            parse_ssh_g(b"hostname github.com\nuser git\nport 0\n"),
            None
        );
        assert_eq!(parse_ssh_g(b"hostname github.com\nuser \nport 22\n"), None);
    }

    #[test]
    fn the_ssh_config_hash_covers_the_version_prefix_and_stdout() {
        let stdout = b"hostname github.com\nuser git\nport 22\n";
        assert_eq!(
            ssh_config_hash(stdout),
            "03ada86a40fb6f5fa5257b397069bc3c11e049defa239c196389d5133550c064"
        );
    }
}
