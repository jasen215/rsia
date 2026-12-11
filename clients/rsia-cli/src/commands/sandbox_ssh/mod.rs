//! The hidden sandbox SSH helper (spec 247).
//!
//! The execution-local `ssh` wrapper execs this helper. It extends the
//! isolation options the daemon pins for git: the same proxy, host-key, and
//! agent settings, plus the forwarding and configuration refusals. It then
//! hands the process to the real `ssh`.

use std::path::Path;
use std::process::Command;

use self::policy::{KNOWN_HOSTS_NAME, SOCKET_NAME, WRAPPER_DIR, path_is_embeddable, resolve_ssh};
use crate::commands::sandbox_connect::{SUBCOMMAND as HELPER_SUBCOMMAND, parse_port};

mod policy;

/// The hidden subcommand the execution-local `ssh` wrapper invokes.
pub const SUBCOMMAND: &str = "__sandbox-ssh";

/// The fixed stderr prefix for every helper failure.
const STDERR_PREFIX: &str = "rsia-ssh:";

/// The only option flags a caller may pass through.
const FLAGS: &[&str] = &["-4", "-6", "-C", "-T", "-n", "-q", "-v", "-vv", "-vvv"];

/// One accepted command line.
#[derive(Debug, PartialEq, Eq)]
struct Parsed {
    /// The user-supplied options, in their original order.
    options: Vec<String>,
    /// The `[user@]host` the connection targets.
    destination: String,
    /// The remote command, verbatim.
    remote: Vec<String>,
}

/// Run the helper; `args` starts at the first user argument.
#[must_use]
pub fn run_blocking(args: &[String]) -> u8 {
    super::run_hidden(STDERR_PREFIX, run(args))
}

fn run(args: &[String]) -> Result<(), String> {
    if !cfg!(unix) {
        return Err("unsupported".to_string());
    }
    let parsed = parse_args(args)?;
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .filter(|home| home.is_absolute())
        .ok_or_else(|| "home".to_string())?;
    if home.to_str().is_none() {
        return Err("home".to_string());
    }
    let helper = std::env::current_exe().map_err(|_| "helper".to_string())?;
    if !path_is_embeddable(&helper) {
        return Err("helper".to_string());
    }
    let ssh = resolve_ssh(
        std::env::var_os("PATH").as_deref(),
        Some(&home.join(WRAPPER_DIR)),
    )
    .ok_or_else(|| "ssh_missing".to_string())?;
    let command =
        ssh_command(&parsed, &ssh, &helper, &home).ok_or_else(|| "arguments".to_string())?;
    exec(command)
}

/// Split one argument list into the options, destination, and remote command.
fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let mut options = Vec::new();
    let mut destination = None;
    let mut remote = Vec::new();
    let mut index = 0;
    while let Some(argument) = args.get(index) {
        if destination.is_some() {
            remote.push(argument.clone());
            index += 1;
            continue;
        }
        if argument == "--" {
            let value = args
                .get(index + 1)
                .ok_or_else(|| "destination".to_string())?;
            destination = Some(valid_destination(value)?);
            index += 2;
            continue;
        }
        if FLAGS.contains(&argument.as_str()) {
            options.push(argument.clone());
            index += 1;
            continue;
        }
        if argument == "-p" || argument == "-l" {
            let value = args.get(index + 1).ok_or_else(|| value_error(argument))?;
            options.push(argument.clone());
            options.push(option_value(argument, value)?);
            index += 2;
            continue;
        }
        if let Some(value) = argument
            .strip_prefix("-p")
            .filter(|value| !value.is_empty())
        {
            options.push("-p".to_string());
            options.push(valid_port(value)?);
            index += 1;
            continue;
        }
        if let Some(value) = argument
            .strip_prefix("-l")
            .filter(|value| !value.is_empty())
        {
            options.push("-l".to_string());
            options.push(valid_user(value)?);
            index += 1;
            continue;
        }
        if argument.starts_with('-') {
            return Err(format!("rejected option={}", option_name(argument)));
        }
        destination = Some(valid_destination(argument)?);
        index += 1;
    }
    let destination = destination.ok_or_else(|| "destination".to_string())?;
    Ok(Parsed {
        options,
        destination,
        remote,
    })
}

/// The name of one rejected option, for the fixed message.
fn option_name(argument: &str) -> String {
    if argument.len() > 3
        && argument.starts_with("-v")
        && argument[1..].bytes().all(|byte| byte == b'v')
    {
        return argument.to_owned();
    }
    argument.chars().take(2).collect()
}

fn value_error(option: &str) -> String {
    if option == "-p" {
        "port".to_string()
    } else {
        "user".to_string()
    }
}

fn option_value(option: &str, value: &str) -> Result<String, String> {
    if option == "-p" {
        valid_port(value)
    } else {
        valid_user(value)
    }
}

/// The destination is one non-empty `[user@]host` token that is not an option.
fn valid_destination(value: &str) -> Result<String, String> {
    if value.is_empty() || value.starts_with('-') || value.chars().any(char::is_control) {
        return Err("destination".to_string());
    }
    Ok(value.to_string())
}

/// The port is a decimal `1..=65535`, normalized without leading zeros.
fn valid_port(value: &str) -> Result<String, String> {
    parse_port(value)
        .map(|port| port.to_string())
        .ok_or_else(|| "port".to_string())
}

/// The user is one non-empty token without control characters.
fn valid_user(value: &str) -> Result<String, String> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err("user".to_string());
    }
    Ok(value.to_string())
}

/// The full `ssh` argv: locked options, user options, `--`, destination, remote.
///
/// Keep the proxy, host-key, and agent options in lockstep with
/// `rsia_core::sandbox::ssh_agent::command`.
fn ssh_arguments(parsed: &Parsed, helper: &Path, home: &Path) -> Option<Vec<String>> {
    // Rechecked here so the argv builder stays safe if a future caller skips
    // `run`'s validation.
    if !path_is_embeddable(helper) {
        return None;
    }
    let helper_text = helper.to_str()?;
    let known_hosts = quote_config_path(&home.join(KNOWN_HOSTS_NAME))?;
    let mut arguments = vec![
        "-F".to_string(),
        "/dev/null".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "PreferredAuthentications=publickey".to_string(),
        "-o".to_string(),
        "IdentityFile=none".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "-o".to_string(),
        "UpdateHostKeys=no".to_string(),
        "-o".to_string(),
        "GlobalKnownHostsFile=/dev/null".to_string(),
        "-o".to_string(),
        format!("UserKnownHostsFile={known_hosts}"),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "-o".to_string(),
        "ForwardX11=no".to_string(),
        "-o".to_string(),
        "ForwardX11Trusted=no".to_string(),
        "-o".to_string(),
        "ClearAllForwardings=yes".to_string(),
        "-o".to_string(),
        "PermitLocalCommand=no".to_string(),
        "-o".to_string(),
        "ControlMaster=no".to_string(),
        "-o".to_string(),
        "ControlPath=none".to_string(),
        "-o".to_string(),
        "RemoteCommand=none".to_string(),
        "-o".to_string(),
        "AddKeysToAgent=no".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
        "-o".to_string(),
        // ssh runs this value through the user's shell, but the value is one
        // argv element here and the helper path charset already excludes shell
        // metacharacters. Surrounding quotes would survive into the command
        // and turn the whole line into one path, so embed it bare.
        format!("ProxyCommand={helper_text} {HELPER_SUBCOMMAND} %h %p"),
    ];
    arguments.extend(parsed.options.iter().cloned());
    arguments.push("--".to_string());
    arguments.push(parsed.destination.clone());
    arguments.extend(parsed.remote.iter().cloned());
    // A NUL would truncate the argv at exec; reject it before spawning.
    if arguments.iter().any(|argument| argument.contains('\0')) {
        return None;
    }
    Some(arguments)
}

/// The real `ssh` process, pinned to the private agent relay.
fn ssh_command(parsed: &Parsed, ssh: &Path, helper: &Path, home: &Path) -> Option<Command> {
    let arguments = ssh_arguments(parsed, helper, home)?;
    let mut command = Command::new(ssh);
    command.args(arguments);
    command.env("SSH_AUTH_SOCK", home.join(SOCKET_NAME));
    Some(command)
}

/// A UTF-8 config value, double-quoted only when it contains whitespace.
fn quote_config_path(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    if !text.chars().any(char::is_whitespace) {
        return Some(text.to_owned());
    }
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        if character == '\\' || character == '"' {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    Some(quoted)
}

/// Replace this process with `ssh`; only an error returns.
#[cfg(unix)]
fn exec(mut command: Command) -> Result<(), String> {
    use std::os::unix::process::CommandExt as _;
    let error = command.exec();
    Err(format!("exec: {error}"))
}

#[cfg(not(unix))]
fn exec(_command: Command) -> Result<(), String> {
    Err("unsupported".to_string())
}

#[cfg(test)]
mod tests;
