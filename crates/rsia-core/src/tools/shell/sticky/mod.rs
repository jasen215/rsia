//! Sticky shell reuse (spec 52.6).
//!
//! With the operator switch on, `shell.exec` `command` calls of one turn reuse
//! one resident pipe shell so `cd`, `export`, and the active environment persist
//! across calls. The sticky shell is not a `shell.session` record (spec 52.6
//! D4): it has no session id, never appears in `list`, is never addressable,
//! and does not count against the session ceiling.

pub(crate) mod binding;
pub(crate) mod run;
pub(crate) mod wrapper;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rsia_extension::CancelToken;
use tokio::sync::Mutex as AsyncMutex;

use crate::process::identity::IdentityRegistry;
use crate::process::lifecycle::{self, GroupKill};
use crate::tools::shell::error::ShellError;
use crate::tools::shell::exec::{CommandExecutor, ExecRequest, SIGTERM_GRACE_MS};
use crate::tools::shell::session::TerminationReason;
use crate::tools::shell::tool::session_window;
use crate::tools::shell::types::{CommandPolicy, ShellRequest};

pub(crate) use binding::BindingView;
use binding::StickyBinding;
pub(crate) use run::StickyOutcome;
use run::StickyShell;

/// Whether one request reuses the sticky shell (spec 52.6 §3 rule 7, §4 rule 1).
///
/// `argv`, an explicit `yield_ms`, `pty`, or `persist`, and `escalate` bypass
/// sticky reuse (spec 52.10 §3 rule 1).
#[must_use]
pub(crate) fn sticky_eligible(request: &ShellRequest) -> bool {
    request.argv.is_none()
        && request.command.is_some()
        && session_window(request.yield_ms, request.pty, request.persist).is_none()
        && request.escalate.is_none()
}

/// Why one resident shell was terminated (spec 52.6 §3 rule 10).
#[derive(Debug, Clone, Copy)]
enum TerminateCause {
    /// The call's binding no longer matches the resident shell.
    BindingChanged,
    /// The resident shell exited on its own.
    ShellExited,
    /// The end marker boundary could not be read.
    BoundaryBroken,
    /// The command deadline expired.
    Timeout,
    /// The caller cancelled.
    Cancelled,
    /// The wrapper line could not be written to the shell.
    WriteFailed,
    /// The per-command nonce could not be drawn.
    NonceFailed,
    /// The turn ended.
    TurnEnd,
}

impl TerminateCause {
    fn as_str(self) -> &'static str {
        match self {
            Self::BindingChanged => "binding_changed",
            Self::ShellExited => "shell_exited",
            Self::BoundaryBroken => "boundary_broken",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::WriteFailed => "write_failed",
            Self::NonceFailed => "nonce_failed",
            Self::TurnEnd => "turn_end",
        }
    }
}

/// Everything one sticky execution needs besides the shell slot itself.
pub(crate) struct StickyExec<'a> {
    /// The executor a new resident shell is spawned through.
    pub(crate) executor: &'a Arc<dyn CommandExecutor>,
    /// The evaluated request of this call; its plan seeds a new shell, and its
    /// plan timeout is this command's deadline.
    pub(crate) request: ExecRequest,
    /// The binding side of this call (spec 52.6 §3 rule 6).
    pub(crate) view: BindingView<'a>,
    /// The command line handed to the resident shell.
    pub(crate) command: &'a str,
    /// The turn-level policy a new shell records as its start snapshot
    /// (spec 52.14 §3 rule 4).
    pub(crate) start_policy: Arc<CommandPolicy>,
    /// The caller's cancel token.
    pub(crate) cancel: &'a CancelToken,
}

/// One turn's sticky shell slot and its serial queue (spec 52.6 §3 rule 5).
///
/// The slot is per turn: one resident shell, rebuilt whenever the binding
/// changes. The queue lets one command be in flight at a time; the admission
/// criterion (52.8 C2) already keeps sticky calls out of concurrent segments,
/// and this queue covers callers that bypass admission.
pub struct StickyShells {
    shell: Mutex<Option<Arc<StickyShell>>>,
    queue: AsyncMutex<()>,
    identity_registry: Option<Arc<IdentityRegistry>>,
}

impl StickyShells {
    /// Builds the per-turn sticky shell state.
    ///
    /// `identity_registry` is the daemon's host-child registry, handed to the
    /// shell spawn exactly as a process session hands it over (spec 52.1 §3
    /// rule 5).
    #[must_use]
    pub fn new(identity_registry: Option<Arc<IdentityRegistry>>) -> Self {
        Self {
            shell: Mutex::new(None),
            queue: AsyncMutex::new(()),
            identity_registry,
        }
    }

    /// The cwd a call classifies relative paths against when its sticky shell
    /// is reusable (spec 52.6 §3 rule 4), or `None` when the call does not
    /// reuse one and the session cwd applies.
    ///
    /// This is the single source of the sticky classification baseline: the
    /// approval hook and the execution path each read it once for the same
    /// request and policy, so the two evaluations cannot disagree.
    #[must_use]
    pub fn default_cwd(&self, policy: &CommandPolicy, request: &ShellRequest) -> Option<PathBuf> {
        if !sticky_eligible(request) || request.cwd.is_some() {
            return None;
        }
        let view = BindingView::new(policy, false);
        let guard = lock(&self.shell);
        let shell = guard.as_ref()?;
        shell.accepts(&view).then(|| shell.current_cwd())
    }

    /// Runs one sticky command, spawning or rebuilding the shell as the
    /// binding requires (spec 52.6 §3 rules 1 to 3, 6, 12).
    ///
    /// Every path that leaves the shell unusable (binding change, shell exit,
    /// timeout, broken boundary, cancellation, write failure) terminates the
    /// old shell and clears the slot, so the next call starts from a clean
    /// shell.
    pub(crate) async fn execute(&self, exec: StickyExec<'_>) -> StickyOutcome {
        let StickyExec {
            executor,
            request,
            view,
            command,
            start_policy,
            cancel,
        } = exec;
        let _permit = self.queue.lock().await;
        let timeout_ms = request.plan.timeout_ms;
        let (existing, replaced) = {
            let mut guard = lock(&self.shell);
            let reusable = guard
                .as_ref()
                .is_some_and(|shell| shell.accepts(&view) && !shell.has_exited());
            if reusable {
                (guard.as_ref().map(Arc::clone), None)
            } else {
                let cause = match guard.as_ref() {
                    Some(shell) if shell.has_exited() => TerminateCause::ShellExited,
                    _ => TerminateCause::BindingChanged,
                };
                (None, guard.take().map(|shell| (shell, cause)))
            }
        };
        if let Some((replaced, cause)) = replaced {
            report_termination(cause, replaced.terminate().await);
        }
        let shell = match existing {
            Some(shell) => shell,
            None => {
                let binding = StickyBinding::new(&view, start_policy);
                let executor = Arc::clone(executor);
                match StickyShell::spawn(
                    executor,
                    request,
                    binding,
                    self.identity_registry.clone(),
                    cancel.clone(),
                )
                .await
                {
                    Ok(shell) => {
                        let shell = Arc::new(shell);
                        *lock(&self.shell) = Some(Arc::clone(&shell));
                        shell
                    }
                    Err(error) => return StickyOutcome::Failed(error),
                }
            }
        };
        match shell.run_command(command, timeout_ms, cancel).await {
            StickyOutcome::Complete {
                exit_code,
                stdout,
                stderr,
                duration_ms,
            } => StickyOutcome::Complete {
                exit_code,
                stdout,
                stderr,
                duration_ms,
            },
            StickyOutcome::Exited {
                exit_code,
                stdout,
                stderr,
                duration_ms,
            } => {
                self.discard(&shell, TerminateCause::ShellExited).await;
                StickyOutcome::Exited {
                    exit_code,
                    stdout,
                    stderr,
                    duration_ms,
                }
            }
            StickyOutcome::Timeout {
                stdout,
                stderr,
                duration_ms,
                ..
            } => {
                let group_kill = self.discard(&shell, TerminateCause::Timeout).await;
                StickyOutcome::Timeout {
                    stdout,
                    stderr,
                    duration_ms,
                    group_kill,
                }
            }
            StickyOutcome::Uncertain => {
                self.discard(&shell, TerminateCause::BoundaryBroken).await;
                StickyOutcome::Uncertain
            }
            StickyOutcome::Cancelled => {
                self.discard(&shell, TerminateCause::Cancelled).await;
                StickyOutcome::Cancelled
            }
            StickyOutcome::Failed(error) => {
                let cause = match error {
                    ShellError::Io { .. } => TerminateCause::WriteFailed,
                    _ => TerminateCause::NonceFailed,
                };
                self.discard(&shell, cause).await;
                StickyOutcome::Failed(error)
            }
        }
    }

    /// Removes `shell` from the slot when it is still the current one and
    /// terminates its process group, reporting what the termination observed.
    async fn discard(&self, shell: &Arc<StickyShell>, cause: TerminateCause) -> GroupKill {
        {
            let mut guard = lock(&self.shell);
            if guard
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, shell))
            {
                *guard = None;
            }
        }
        let group_kill = shell.terminate().await;
        report_termination(cause, group_kill);
        group_kill
    }

    /// Terminates the current sticky shell and clears the slot (spec 52.6 §3
    /// rule 10). Called once when the turn ends, whether it finished, was
    /// cancelled, or was stopped.
    ///
    /// `_reason` mirrors [`TerminationReason`] of the session manager, so the
    /// turn's shutdown reads the same for both; the resident shell is
    /// terminated by the same sequence whatever the reason.
    pub async fn shutdown_all(&self, _reason: TerminationReason) {
        let shell = lock(&self.shell).take();
        if let Some(shell) = shell {
            report_termination(TerminateCause::TurnEnd, shell.terminate().await);
        }
    }
}

impl Drop for StickyShells {
    fn drop(&mut self) {
        let shell = self
            .shell
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(pid) = shell.and_then(|shell| shell.pid()) else {
            return;
        };
        // `Drop` can run on a tokio worker and the termination waits out a
        // grace period, so the group is killed off the worker (the same
        // helper `SessionManager::drop` uses).
        lifecycle::terminate_groups_off_worker("rsia-sticky-reap", SIGTERM_GRACE_MS, vec![pid]);
    }
}

/// Logs a termination the caller could not otherwise see (spec 52.6 §3 rule
/// 10: the three-state `GroupKill` is reported as observed).
fn report_termination(cause: TerminateCause, group_kill: GroupKill) {
    if group_kill != GroupKill::Ok {
        tracing::warn!(
            stage = "sticky_shell",
            cause = cause.as_str(),
            ?group_kill,
            "sticky shell termination was not confirmed"
        );
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::sticky_eligible;
    use crate::tools::shell::types::{Access, ShellEscalation, ShellRequest};

    fn command_request(command: &str) -> ShellRequest {
        ShellRequest {
            argv: None,
            command: Some(command.to_owned()),
            cwd: None,
            timeout_ms: None,
            yield_ms: None,
            pty: None,
            persist: None,
            escalate: None,
            wait_for_previous: false,
        }
    }

    #[test]
    fn e01_only_a_plain_command_call_reuses_the_sticky_shell() {
        assert!(sticky_eligible(&command_request("echo hi")));

        let mut argv = command_request("unused");
        argv.command = None;
        argv.argv = Some(vec!["echo".to_owned(), "hi".to_owned()]);
        assert!(!sticky_eligible(&argv));

        let mut yield_ms = command_request("echo hi");
        yield_ms.yield_ms = Some(0);
        assert!(!sticky_eligible(&yield_ms));

        let mut pty = command_request("echo hi");
        pty.pty = Some(true);
        assert!(!sticky_eligible(&pty));

        let mut no_pty = command_request("echo hi");
        no_pty.pty = Some(false);
        assert!(sticky_eligible(&no_pty));

        let mut persist = command_request("echo hi");
        persist.persist = Some(true);
        assert!(!sticky_eligible(&persist));

        let mut no_persist = command_request("echo hi");
        no_persist.persist = Some(false);
        assert!(sticky_eligible(&no_persist));

        let mut escalate = command_request("echo hi");
        escalate.escalate = Some(ShellEscalation {
            root: "/tmp".to_owned(),
            access: Access::Read,
        });
        assert!(!sticky_eligible(&escalate));

        // An explicit cwd still takes the sticky branch: it rebuilds the shell
        // at that cwd (spec 52.6 §3 rule 6).
        let mut explicit = command_request("echo hi");
        explicit.cwd = Some("sub".to_owned());
        assert!(sticky_eligible(&explicit));
    }
}
