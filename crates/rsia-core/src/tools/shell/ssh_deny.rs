//! The sandbox SSH hardline (spec 259 §8).
//!
//! The sandbox never executes `ssh`, `scp`, `sftp`, `rsync`, or a Git network
//! operation that could open SSH. The check runs on the parsed words before
//! any process starts, so a wrapper or an environment assignment cannot route
//! around it.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::parse::Segment;
use super::types::RiskFinding;
use super::unwrap::{Unwrapped, basename};
use crate::git::checkout_root;

/// The rule id for a direct SSH-family program or hidden helper.
pub const SANDBOX_SSH_RULE: &str = "shell.hardline.sandbox_ssh";

/// The rule id for Git using SSH through a URL, environment, or config.
pub const SANDBOX_GIT_SSH_RULE: &str = "shell.hardline.sandbox_git_ssh";

/// The largest config file one scan reads.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// The largest include depth one scan follows.
const MAX_INCLUDE_DEPTH: usize = 8;

/// The Git subcommands that may open a network transport.
const GIT_NETWORK: &[&str] = &[
    "fetch",
    "pull",
    "push",
    "clone",
    "ls-remote",
    "submodule",
    "archive",
];

/// Whether one segment is a sandbox SSH denial.
#[must_use]
pub(super) fn check(segment: &Segment, unwrapped: &Unwrapped, cwd: &Path) -> Option<RiskFinding> {
    if segment.words.iter().any(|word| is_git_env_assignment(word)) {
        return Some(finding(SANDBOX_GIT_SSH_RULE, "Git SSH environment"));
    }
    if segment
        .words
        .iter()
        .any(|word| word.to_ascii_lowercase().contains("core.sshcommand"))
    {
        return Some(finding(SANDBOX_GIT_SSH_RULE, "Git SSH configuration"));
    }
    if segment.words.iter().any(|word| {
        let lowered = word.to_ascii_lowercase();
        lowered.contains("proxycommand=") || lowered.contains("proxyjump=")
    }) {
        return Some(finding(SANDBOX_SSH_RULE, "SSH proxy option"));
    }
    let program = basename(&unwrapped.program);
    if is_ssh_program(&program) {
        return Some(finding(SANDBOX_SSH_RULE, "sandbox SSH is denied"));
    }
    if program == "rsia"
        && unwrapped
            .args
            .first()
            .is_some_and(|arg| matches!(arg.as_str(), "__sandbox-ssh" | "__sandbox-connect"))
    {
        return Some(finding(SANDBOX_SSH_RULE, "hidden SSH helper"));
    }

    if program != "git" {
        return None;
    }
    if segment
        .words
        .iter()
        .any(|word| is_ssh_url(word) || is_scp_like(word))
    {
        return Some(finding(SANDBOX_GIT_SSH_RULE, "SSH remote"));
    }
    let (subcommand, rest, repo_cwd) = git_network_command(&unwrapped.args, cwd)?;
    if rest.iter().any(|arg| is_https_url(arg)) {
        return None;
    }
    let config = config_path(repo_cwd.as_deref())?;
    if config_refuses_ssh(&config) {
        return Some(finding(
            SANDBOX_GIT_SSH_RULE,
            &format!("Git {subcommand} configuration"),
        ));
    }
    None
}

fn finding(rule_id: &str, reason: &str) -> RiskFinding {
    RiskFinding {
        rule_id: rule_id.to_owned(),
        reason: reason.to_owned(),
        kind: crate::permissions::RiskKind::Operator,
    }
}

fn is_ssh_program(program: &str) -> bool {
    matches!(program, "ssh" | "scp" | "sftp" | "rsync")
}

fn is_git_env_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let name = name.to_ascii_uppercase();
    name == "GIT_SSH" || name == "GIT_SSH_COMMAND" || name.starts_with("GIT_CONFIG_")
}

fn is_https_url(word: &str) -> bool {
    let lowered = word.to_ascii_lowercase();
    lowered.starts_with("https://") || lowered.starts_with("http://")
}

fn is_ssh_url(word: &str) -> bool {
    word.to_ascii_lowercase().contains("ssh://")
}

fn is_scp_like(word: &str) -> bool {
    if word.contains("://") {
        return false;
    }
    let Some((prefix, rest)) = word.split_once(':') else {
        return false;
    };
    if prefix.is_empty() || prefix.contains('/') || rest.is_empty() {
        return false;
    }
    let lowered = prefix.to_ascii_lowercase();
    if matches!(
        lowered.as_str(),
        "http" | "https" | "file" | "git" | "ftp" | "ftps"
    ) {
        return false;
    }
    if prefix.len() == 1 && prefix.as_bytes()[0].is_ascii_alphabetic() {
        return false;
    }
    true
}

/// Return the network subcommand, its arguments, and the last `-C` directory.
fn git_network_command<'a>(
    args: &'a [String],
    cwd: &Path,
) -> Option<(String, &'a [String], Option<PathBuf>)> {
    let mut index = 0;
    let mut directory = cwd.to_path_buf();
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "-C" => {
                index += 1;
                directory = resolve(&directory, args.get(index)?);
            }
            "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path" => {
                index += 2;
                continue;
            }
            _ => {
                if let Some(value) = arg.strip_prefix("-C=") {
                    directory = resolve(&directory, value);
                    index += 1;
                    continue;
                }
                if arg.starts_with("--git-dir=")
                    || arg.starts_with("--work-tree=")
                    || arg.starts_with("--namespace=")
                    || arg.starts_with("--exec-path=")
                {
                    index += 1;
                    continue;
                }
                if matches!(
                    arg,
                    "--no-pager"
                        | "--paginate"
                        | "-p"
                        | "-P"
                        | "--bare"
                        | "--literal-pathspecs"
                        | "--no-replace-objects"
                        | "--version"
                        | "-h"
                        | "--help"
                ) {
                    index += 1;
                    continue;
                }
                break;
            }
        }
        index += 1;
    }
    let subcommand = args.get(index)?.clone();
    if !GIT_NETWORK.contains(&subcommand.as_str()) {
        return None;
    }
    Some((subcommand, &args[index + 1..], Some(directory)))
}

fn resolve(base: &Path, value: &str) -> PathBuf {
    let path = Path::new(value);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn config_path(cwd: Option<&Path>) -> Option<PathBuf> {
    let root = checkout_root(cwd?)?;
    let dot_git = root.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git.join("config"));
    }
    let content = fs::read_to_string(&dot_git).ok()?;
    let target = content
        .lines()
        .find_map(|line| line.trim().strip_prefix("gitdir:"))?
        .trim();
    let gitdir = resolve(&root, target);
    let config = gitdir.join("config");
    let common = fs::read_to_string(gitdir.join("commondir")).ok();
    common.map_or(Some(config), |common| {
        Some(resolve(&gitdir, common.trim()).join("config"))
    })
}

fn config_refuses_ssh(path: &Path) -> bool {
    let mut seen = HashSet::new();
    scan_config(path, 0, &mut seen)
}

fn scan_config(path: &Path, depth: usize, seen: &mut HashSet<PathBuf>) -> bool {
    if depth > MAX_INCLUDE_DEPTH {
        return true;
    }
    let key = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !seen.insert(key) {
        return false;
    }
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if metadata.len() > MAX_CONFIG_BYTES {
        return true;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    let mut in_include = false;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            in_include = line.to_ascii_lowercase().starts_with("[include]")
                || line.to_ascii_lowercase().starts_with("[includeif ");
            continue;
        }
        let lowered = line.to_ascii_lowercase();
        if lowered.contains("core.sshcommand")
            || lowered.contains("proxycommand")
            || lowered.contains("proxyjump")
        {
            return true;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = unquote(value.trim());
        if in_include && name == "path" {
            let include = resolve(path.parent().unwrap_or(Path::new("/")), value);
            if !include.exists() || scan_config(&include, depth + 1, seen) {
                return true;
            }
            continue;
        }
        if (name == "url"
            || name == "pushurl"
            || name == "insteadof"
            || name.ends_with(".insteadof"))
            && (is_ssh_url(value) || is_scp_like(value))
        {
            return true;
        }
        if name.contains("ssh://") || name.contains("git+ssh://") {
            return true;
        }
    }
    false
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{is_git_env_assignment, is_scp_like, is_ssh_url};

    #[test]
    fn ssh_urls_and_scp_like_remotes_are_recognized() {
        assert!(is_ssh_url("ssh://git@github.com/org/repo.git"));
        assert!(is_ssh_url("git+ssh://git@github.com/org/repo.git"));
        assert!(is_scp_like("git@github.com:org/repo.git"));
        assert!(!is_scp_like("https://github.com/org/repo.git"));
        assert!(!is_scp_like("refs/heads/x:refs/heads/y"));
        assert!(!is_scp_like("C:\\repo"));
    }

    #[test]
    fn git_ssh_and_config_assignments_are_recognized() {
        assert!(is_git_env_assignment("GIT_SSH=ssh"));
        assert!(is_git_env_assignment("GIT_SSH_COMMAND=ssh"));
        assert!(is_git_env_assignment("GIT_CONFIG_KEY_0=core.sshCommand"));
        assert!(!is_git_env_assignment("PATH=/usr/bin"));
    }

    #[test]
    fn a_config_path_is_relative_to_the_config_file() {
        assert_eq!(
            super::resolve(Path::new("/repo/.git"), "config"),
            Path::new("/repo/.git/config")
        );
    }
}
