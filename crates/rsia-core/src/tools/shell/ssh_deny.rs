//! The sandbox SSH hardline (spec 259.1 §2.1).
//!
//! Pure in-memory static checks on parsed command segments before any process
//! starts:
//!
//! 1. Direct SSH-family programs (`ssh`, `scp`, `sftp`, `rsync`).
//! 2. Hidden sandbox SSH helpers (`rsia __sandbox-ssh` / `__sandbox-connect`).
//! 3. `git` global `-c` / `--config-env` overrides of keys that can rewrite
//!    `core.sshCommand` (`core.sshCommand`, `include.path`, `includeIf.*.path`).
//!
//! Inline `GIT_SSH` / `GIT_SSH_COMMAND` / `GIT_CONFIG_*` assignments are
//! covered by the parse-independent assignment scan (spec 52.2 §3.2 R7).
//!
//! Text that merely contains `ssh://` or `core.sshCommand` (`grep`,
//! `git commit -m`, `curl`) is graded by the command itself. The
//! parse-independent anchored word scan (spec 52.2 §3.3 R16) is stricter: any
//! word whose basename is `ssh`, `scp`, `sftp`, or `rsync` is denied at any
//! argument position, so accepted data-position false positives such as
//! `grep ssh file` are refused.
//!
//! Repository `.git/config` remotes and scp-like Git remotes are enforced at
//! the execution layer (Process sandbox `232` `core.sshCommand=false` plus
//! `139`/`139.1`/`139.2` egress, and Host `HOST_GIT_CONFIG`).

use super::git_args;
use super::types::RiskFinding;
use crate::command_profile::basename;

use super::unwrap::Unwrapped;

/// The rule id for a direct SSH-family program or hidden helper.
pub const SANDBOX_SSH_RULE: &str = "shell.hardline.sandbox_ssh";

/// The rule id for Git using SSH through a URL, environment, or config.
pub const SANDBOX_GIT_SSH_RULE: &str = "shell.hardline.sandbox_git_ssh";

/// Whether one segment is a sandbox SSH denial.
#[must_use]
pub(super) fn check(unwrapped: &Unwrapped) -> Option<RiskFinding> {
    let program = basename(&unwrapped.program);
    if let Some(finding) = program_finding(program) {
        return Some(finding);
    }
    if program == "rsia"
        && unwrapped
            .args
            .first()
            .is_some_and(|arg| matches!(arg.as_str(), "__sandbox-ssh" | "__sandbox-connect"))
    {
        return Some(finding(SANDBOX_SSH_RULE, "hidden SSH helper"));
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

/// The program-name predicate for the anchored word scan (spec 52.2 §3.3
/// R16): any ssh-family word is denied regardless of its position.
pub(super) fn program_finding(program: &str) -> Option<RiskFinding> {
    is_ssh_program(basename(program)).then(|| finding(SANDBOX_SSH_RULE, "sandbox SSH is denied"))
}

fn is_ssh_program(program: &str) -> bool {
    matches!(program, "ssh" | "scp" | "sftp" | "rsync")
}
