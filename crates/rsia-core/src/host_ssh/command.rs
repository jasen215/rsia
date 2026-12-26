//! Fixed OpenSSH argument construction (spec 259 §5.2).

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use super::result::HostRequestError;
use crate::config::ResolvedSshHost;

/// Resolve the host OpenSSH client once.
#[must_use]
pub fn resolve_ssh() -> Option<PathBuf> {
    crate::sandbox::ssh_agent::resolve_ssh(None, None)
}

/// The complete argv for a bare host `ssh.exec`.
///
/// The destination and remote command follow `--`, so neither can be parsed as
/// an option.
#[must_use]
pub fn ssh_exec_argv(
    ssh: &Path,
    profile: &ResolvedSshHost,
    remote_command: Option<&OsStr>,
) -> Vec<OsString> {
    let mut argv = vec![
        ssh.as_os_str().to_owned(),
        OsString::from("-F"),
        OsString::from("/dev/null"),
        OsString::from("-T"),
    ];
    push_option(&mut argv, "BatchMode=yes");
    push_option(&mut argv, "PreferredAuthentications=publickey");
    push_option(&mut argv, "IdentitiesOnly=yes");
    push_option(&mut argv, "IdentityAgent=none");
    argv.push(OsString::from("-i"));
    argv.push(profile.identity_file.as_os_str().to_owned());
    push_option(&mut argv, "StrictHostKeyChecking=yes");
    push_option(&mut argv, "UpdateHostKeys=no");
    push_option(
        &mut argv,
        &format!(
            "UserKnownHostsFile={}",
            profile.known_hosts.to_string_lossy()
        ),
    );
    push_option(&mut argv, "GlobalKnownHostsFile=/dev/null");
    push_option(&mut argv, "ForwardAgent=no");
    push_option(&mut argv, "ForwardX11=no");
    push_option(&mut argv, "ClearAllForwardings=yes");
    push_option(&mut argv, "PermitLocalCommand=no");
    push_option(&mut argv, "ControlMaster=no");
    push_option(&mut argv, "ControlPath=none");
    push_option(
        &mut argv,
        &format!(
            "ConnectTimeout={}",
            connect_timeout_secs(profile.timeout_ms)
        ),
    );
    argv.push(OsString::from("-p"));
    argv.push(OsString::from(profile.port.to_string()));
    argv.push(OsString::from("-l"));
    argv.push(OsString::from(&profile.user));
    argv.push(OsString::from("--"));
    argv.push(OsString::from(&profile.address));
    if let Some(command) = remote_command {
        argv.push(command.to_owned());
    }
    argv
}

/// The fixed string Git receives through `GIT_SSH_COMMAND`.
///
/// Git appends `-p`, `-l`, the destination, and the remote command itself, so
/// this string deliberately omits all four. A path that cannot be quoted for a
/// POSIX shell yields `None`.
#[must_use]
pub fn git_ssh_command(ssh: &Path, profile: &ResolvedSshHost) -> Option<String> {
    let ssh = quoted_path(ssh)?;
    let identity = quoted_path(&profile.identity_file)?;
    let known_hosts = quoted_path(&profile.known_hosts)?;
    Some(format!(
        "{ssh} -F /dev/null -T -o BatchMode=yes -o PreferredAuthentications=publickey -o IdentitiesOnly=yes -o IdentityAgent=none -i {identity} -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o UserKnownHostsFile={known_hosts} -o GlobalKnownHostsFile=/dev/null -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o PermitLocalCommand=no -o ControlMaster=no -o ControlPath=none -o ConnectTimeout={}",
        connect_timeout_secs(profile.timeout_ms)
    ))
}

/// The non-interactive floor shared by the discovered and shell Git SSH
/// commands (spec 313.3 §3.1, §8 D5).
///
/// The profile command keeps its own strict construction and does not use
/// this table.
pub const SAFE_SSH_OPTIONS: &str = "-T -o BatchMode=yes -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o PermitLocalCommand=no -o ControlMaster=no -o ControlPath=none";

/// The fixed `core.sshCommand` Host shell children receive (spec 313.3 §3.1).
///
/// Bare `ssh` resolves through the inherited host `PATH`. The string adds the
/// safety floor and `ConnectTimeout=30`, and deliberately omits `-F`, `-i`,
/// and every host-key or identity option so OpenSSH reads the user's own
/// configuration and defaults.
pub const SHELL_GIT_SSH_COMMAND: &str = "ssh -T -o BatchMode=yes -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o PermitLocalCommand=no -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=30";

/// The fixed string Git receives for a discovered alias.
///
/// OpenSSH reads the operator's normal system/user configuration. This string
/// only adds the non-interactive safety floor; it deliberately omits `-F`,
/// identity options, known-hosts options, and the destination, user, and port
/// that Git appends from the effective URL.
#[must_use]
pub fn discovered_git_ssh_command(ssh: &Path) -> Option<String> {
    let ssh = quoted_path(ssh)?;
    Some(format!("{ssh} {SAFE_SSH_OPTIONS}"))
}

/// Quote one shell word with POSIX single quotes.
///
/// Control characters make a value unrepresentable in the fixed command and
/// yield `None`.
#[must_use]
pub fn posix_quote(value: &str) -> Option<String> {
    if value.chars().any(char::is_control) {
        return None;
    }
    if value.is_empty() {
        return Some("''".to_owned());
    }
    if value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&byte))
    {
        return Some(value.to_owned());
    }
    Some(format!("'{}'", value.replace('\'', "'\\''")))
}

fn quoted_path(path: &Path) -> Option<String> {
    let text = path.to_string_lossy();
    if text.contains('\'') {
        return None;
    }
    posix_quote(&text)
}

fn connect_timeout_secs(timeout_ms: u64) -> u64 {
    timeout_ms.div_ceil(1_000).clamp(1, 600)
}

fn push_option(argv: &mut Vec<OsString>, value: &str) {
    argv.push(OsString::from("-o"));
    argv.push(OsString::from(value));
}

/// Validate one request timeout against the profile upper bound.
///
/// # Errors
///
/// Returns `invalid_request` for zero or a value above the profile bound.
pub fn validate_timeout(
    timeout_ms: u64,
    profile: &ResolvedSshHost,
) -> Result<u64, HostRequestError> {
    if timeout_ms == 0 {
        return Err(HostRequestError::new(
            "timeout_ms",
            "must be greater than zero",
        ));
    }
    if timeout_ms > profile.timeout_ms {
        return Err(HostRequestError::new(
            "timeout_ms",
            format!("must not exceed the profile limit {}", profile.timeout_ms),
        ));
    }
    Ok(timeout_ms)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::{
        SAFE_SSH_OPTIONS, SHELL_GIT_SSH_COMMAND, discovered_git_ssh_command, git_ssh_command,
        posix_quote, ssh_exec_argv,
    };
    use crate::config::ResolvedSshHost;

    fn profile(identity: &str, known: &str) -> ResolvedSshHost {
        ResolvedSshHost {
            id: "github".into(),
            address: "github.com".into(),
            user: "git".into(),
            port: 22,
            identity_file: identity.into(),
            known_hosts: known.into(),
            timeout_ms: 30_000,
        }
    }

    fn expected(profile: &ResolvedSshHost) -> Vec<OsString> {
        let mut argv = vec![OsString::from("/usr/bin/ssh")];
        for (flag, value) in [("-F", "/dev/null"), ("-T", "")] {
            argv.push(OsString::from(flag));
            if !value.is_empty() {
                argv.push(OsString::from(value));
            }
        }
        for option in [
            "BatchMode=yes",
            "PreferredAuthentications=publickey",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
        ] {
            argv.push(OsString::from("-o"));
            argv.push(OsString::from(option));
        }
        argv.push(OsString::from("-i"));
        argv.push(profile.identity_file.as_os_str().to_owned());
        for option in ["StrictHostKeyChecking=yes", "UpdateHostKeys=no"] {
            argv.push(OsString::from("-o"));
            argv.push(OsString::from(option));
        }
        argv.push(OsString::from("-o"));
        argv.push(OsString::from(format!(
            "UserKnownHostsFile={}",
            profile.known_hosts.display()
        )));
        for option in [
            "GlobalKnownHostsFile=/dev/null",
            "ForwardAgent=no",
            "ForwardX11=no",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "ControlMaster=no",
            "ControlPath=none",
            "ConnectTimeout=30",
        ] {
            argv.push(OsString::from("-o"));
            argv.push(OsString::from(option));
        }
        argv.extend([
            OsString::from("-p"),
            OsString::from("22"),
            OsString::from("-l"),
            OsString::from("git"),
            OsString::from("--"),
            OsString::from("github.com"),
        ]);
        argv
    }

    #[test]
    fn ssh_exec_argv_has_every_fixed_option_in_order() {
        let profile = profile("/home/dev/.ssh/id_ed25519", "/home/dev/.ssh/known_hosts");
        let argv = ssh_exec_argv(
            Path::new("/usr/bin/ssh"),
            &profile,
            Some("uname -s".as_ref()),
        );
        let mut expected = expected(&profile);
        expected.push(OsString::from("uname -s"));
        assert_eq!(argv, expected);
    }

    #[test]
    fn git_ssh_command_omits_destination_user_and_port() {
        let profile = profile("/home/dev/.ssh/id_ed25519", "/home/dev/.ssh/known_hosts");
        let command = git_ssh_command(Path::new("/usr/bin/ssh"), &profile).unwrap();
        assert!(!command.contains(" -p "), "{command}");
        assert!(!command.contains(" -l "), "{command}");
        assert!(!command.contains(" -- "), "{command}");
        assert!(!command.contains("github.com"), "{command}");
        assert!(!command.contains(" git "), "{command}");
        assert!(
            command.contains("-i /home/dev/.ssh/id_ed25519"),
            "{command}"
        );
        assert!(
            command.contains("UserKnownHostsFile=/home/dev/.ssh/known_hosts"),
            "{command}"
        );
        assert!(command.contains("StrictHostKeyChecking=yes"), "{command}");
    }

    #[test]
    fn a_path_with_a_single_quote_is_refused_by_git_ssh_command() {
        let profile = profile("/home/dev/it's/key", "/home/dev/known_hosts");
        assert!(git_ssh_command(Path::new("/usr/bin/ssh"), &profile).is_none());
    }

    #[test]
    fn a_path_with_a_space_remains_one_argument() {
        assert_eq!(posix_quote("/tmp/my key").as_deref(), Some("'/tmp/my key'"));
        let profile = profile("/tmp/my key", "/tmp/my known_hosts");
        let argv = ssh_exec_argv(Path::new("/usr/bin/ssh"), &profile, None);
        let index = argv.iter().position(|arg| arg == "-i").unwrap();
        assert_eq!(argv[index + 1], OsString::from("/tmp/my key"));
    }

    #[test]
    fn a_control_character_is_refused_by_posix_quote() {
        assert!(posix_quote("a\nb").is_none());
        assert!(posix_quote("a\0b").is_none());
    }

    #[test]
    fn an_argument_after_the_destination_cannot_become_an_option() {
        let profile = profile("/home/dev/.ssh/id_ed25519", "/home/dev/.ssh/known_hosts");
        let argv = ssh_exec_argv(
            Path::new("/usr/bin/ssh"),
            &profile,
            Some("-L 1:2:3".as_ref()),
        );
        let dash = argv.iter().position(|arg| arg == "--").unwrap();
        assert_eq!(argv[dash + 1], OsString::from("github.com"));
        assert_eq!(argv[dash + 2], OsString::from("-L 1:2:3"));
        assert_eq!(argv.iter().filter(|arg| *arg == "-L 1:2:3").count(), 1);
    }

    #[test]
    fn the_discovered_git_ssh_command_has_the_safety_floor_and_no_profile_options() {
        let command = discovered_git_ssh_command(Path::new("/usr/bin/ssh")).unwrap();
        for required in [
            "BatchMode=yes",
            "ForwardAgent=no",
            "ForwardX11=no",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "ControlMaster=no",
            "ControlPath=none",
        ] {
            assert!(command.contains(required), "{required}: {command}");
        }
        for absent in [
            "-F /dev/null",
            " -i ",
            "UserKnownHostsFile",
            "IdentityAgent",
            " -p ",
            " -l ",
            "github.com",
        ] {
            assert!(!command.contains(absent), "{absent}: {command}");
        }
        assert_eq!(command, format!("/usr/bin/ssh {SAFE_SSH_OPTIONS}"));
    }

    #[test]
    fn the_shell_git_ssh_command_is_the_safety_floor_with_a_connect_timeout() {
        assert_eq!(
            SHELL_GIT_SSH_COMMAND,
            format!("ssh {SAFE_SSH_OPTIONS} -o ConnectTimeout=30")
        );
        assert!(SHELL_GIT_SSH_COMMAND.starts_with("ssh "));
        for absent in [
            "-F",
            " -i ",
            "StrictHostKeyChecking",
            "UpdateHostKeys",
            "PreferredAuthentications",
            "UserKnownHostsFile",
            "GlobalKnownHostsFile",
            "IdentityFile",
            "IdentitiesOnly",
            "IdentityAgent",
            "ProxyJump",
            "ProxyCommand",
        ] {
            assert!(!SHELL_GIT_SSH_COMMAND.contains(absent), "{absent}");
        }
    }

    #[test]
    fn the_discovered_git_ssh_command_is_the_safety_floor() {
        assert_eq!(
            discovered_git_ssh_command(Path::new("/usr/bin/ssh")).unwrap(),
            format!("/usr/bin/ssh {SAFE_SSH_OPTIONS}")
        );
    }
}
