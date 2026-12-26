//! The sandbox SSH hardline (spec 259.1 §2.1).
//!
//! Pure in-memory static checks on parsed command segments before any process
//! starts:
//!
//! 1. Direct SSH-family programs (`ssh`, `scp`, `sftp`, `rsync`).
//! 2. Hidden sandbox SSH helpers (`rsia __sandbox-ssh` / `__sandbox-connect`).
//! 3. Git SSH / config environment assignments (`GIT_SSH`, `GIT_SSH_COMMAND`,
//!    `GIT_CONFIG_*`).
//! 4. `git` global `-c` / `--config-env` overrides of keys that can rewrite
//!    `core.sshCommand` (`core.sshCommand`, `include.path`, `includeIf.*.path`).
//!
//! Text that merely contains `ssh://` or `core.sshCommand` (`grep`,
//! `git commit -m`, `curl`) is graded by the command itself.
//!
//! Repository `.git/config` remotes and scp-like Git remotes are enforced at
//! the execution layer (Process sandbox `232` `core.sshCommand=false` plus
//! `139`/`139.1`/`139.2` egress, and Host `HOST_GIT_CONFIG`).

use super::git_args;
use super::parse::Segment;
use super::types::RiskFinding;
use super::unwrap::{Unwrapped, basename};

/// The rule id for a direct SSH-family program or hidden helper.
pub const SANDBOX_SSH_RULE: &str = "shell.hardline.sandbox_ssh";

/// The rule id for Git using SSH through a URL, environment, or config.
pub const SANDBOX_GIT_SSH_RULE: &str = "shell.hardline.sandbox_git_ssh";

/// Whether one segment is a sandbox SSH denial.
#[must_use]
pub(super) fn check(segment: &Segment, unwrapped: &Unwrapped) -> Option<RiskFinding> {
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
    if segment.words.iter().any(|word| is_git_env_assignment(word)) {
        return Some(finding(SANDBOX_GIT_SSH_RULE, "Git SSH environment"));
    }
    if program == "git" && git_args::overrides_ssh_command(&unwrapped.args) {
        return Some(finding(
            SANDBOX_GIT_SSH_RULE,
            "Git SSH configuration; includes can rewrite core.sshCommand",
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

#[cfg(test)]
mod tests {
    use super::is_git_env_assignment;

    #[test]
    fn git_ssh_and_config_assignments_are_recognized() {
        assert!(is_git_env_assignment("GIT_SSH=ssh"));
        assert!(is_git_env_assignment("GIT_SSH_COMMAND=ssh"));
        assert!(is_git_env_assignment("GIT_CONFIG_KEY_0=core.sshCommand"));
        assert!(is_git_env_assignment("GIT_CONFIG_NOSYSTEM=1"));
        assert!(!is_git_env_assignment("PATH=/usr/bin"));
        assert!(!is_git_env_assignment("GIT_AUTHOR_NAME=a=b"));
    }
}
