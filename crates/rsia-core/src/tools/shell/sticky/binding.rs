//! The approval binding a sticky shell was started under (spec 52.6 §3 rule 6).
//!
//! A sticky shell is reused only while every fact of the binding still holds:
//! the backend, the effective writable-root snapshot, the turn policy covering
//! the start snapshot (spec 52.14 §3 rule 1), no explicit `cwd` in the request,
//! and the shell's current cwd still usable under `PathChecker::check_cwd`.

use std::path::Path;
use std::sync::Arc;

use crate::tools::shell::paths::PathChecker;
use crate::tools::shell::session::posture;
use crate::tools::shell::types::{CommandPolicy, ExecutionBackend};

/// The immutable facts a sticky shell was started under.
#[derive(Debug, Clone)]
pub(crate) struct StickyBinding {
    /// The backend that started the shell.
    pub(crate) backend: ExecutionBackend,
    /// The effective writable-root snapshot fingerprint (spec 274/289).
    pub(crate) roots_fingerprint: String,
    /// The turn-level policy the shell started under (spec 52.14 §3 rule 4).
    pub(crate) start_policy: Arc<CommandPolicy>,
}

/// The current call's side of the reuse comparison.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BindingView<'a> {
    /// The backend of the current call.
    pub(crate) backend: ExecutionBackend,
    /// The effective writable-root snapshot fingerprint of the current call.
    pub(crate) roots_fingerprint: &'a str,
    /// The policy of the current call.
    pub(crate) policy: &'a CommandPolicy,
    /// Whether the request names a `cwd`; any explicit `cwd` rebuilds the shell
    /// (spec 52.6 §3 rule 6).
    pub(crate) explicit_cwd: bool,
}

impl<'a> BindingView<'a> {
    /// The binding side of one call under `policy`.
    ///
    /// One place derives the backend and the root fingerprint from the policy,
    /// so every caller compares the same facts.
    #[must_use]
    pub(crate) fn new(policy: &'a CommandPolicy, explicit_cwd: bool) -> Self {
        Self {
            backend: policy.execution,
            roots_fingerprint: policy.writable.fingerprint.as_str(),
            policy,
            explicit_cwd,
        }
    }
}

impl StickyBinding {
    /// The binding one spawning call starts the shell under.
    #[must_use]
    pub(crate) fn new(view: &BindingView<'_>, start_policy: Arc<CommandPolicy>) -> Self {
        Self {
            backend: view.backend,
            roots_fingerprint: view.roots_fingerprint.to_owned(),
            start_policy,
        }
    }

    /// Whether a shell started under this binding may serve `view`.
    ///
    /// The shell's current cwd is checked by the caller, because it changes
    /// after every command.
    #[must_use]
    pub(crate) fn covers(&self, view: &BindingView<'_>) -> bool {
        if view.explicit_cwd || self.backend != view.backend {
            return false;
        }
        if self.roots_fingerprint != view.roots_fingerprint {
            return false;
        }
        !posture::refuses(Some(self.start_policy.as_ref()), Some(view.policy))
    }
}

/// Whether `cwd` is still usable as the shell's working directory under
/// `policy` (spec 52.6 §3 rule 6).
///
/// Reuses [`PathChecker::check_cwd`]: unresolvable, not a directory, or under
/// `workspace_only` outside every read root all refuse reuse.
#[must_use]
pub(crate) fn cwd_is_usable(policy: &CommandPolicy, cwd: &Path) -> bool {
    PathChecker::new(policy).check_cwd(cwd).is_ok()
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use super::{BindingView, StickyBinding, cwd_is_usable};
    use crate::tools::shell::types::{CommandPolicy, ExecutionBackend};

    fn policy_at(root: &Path) -> CommandPolicy {
        CommandPolicy::new(
            vec![root.to_path_buf()],
            vec![root.to_path_buf()],
            Vec::new(),
        )
    }

    #[test]
    fn b01_backend_roots_and_policy_changes_break_the_binding() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        let policy = policy_at(&root);
        let view = BindingView::new(&policy, false);
        let binding = StickyBinding::new(&view, Arc::new(policy.clone()));
        assert!(binding.covers(&view));

        let mut other_backend = view;
        other_backend.backend = ExecutionBackend::Host;
        assert!(!binding.covers(&other_backend));

        let mut other_roots = view;
        other_roots.roots_fingerprint = "different";
        assert!(!binding.covers(&other_roots));

        let mut explicit = view;
        explicit.explicit_cwd = true;
        assert!(!binding.covers(&explicit));

        // A current policy narrower than the start snapshot refuses reuse.
        let mut narrower = policy.clone();
        narrower.read_roots.clear();
        let narrowed = BindingView {
            policy: &narrower,
            ..view
        };
        assert!(!binding.covers(&narrowed));
    }

    #[test]
    fn b01_a_policy_that_covers_the_start_snapshot_keeps_the_binding() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        let start = policy_at(&root);
        let binding = StickyBinding::new(&BindingView::new(&start, false), Arc::new(start.clone()));
        // A wider current policy (an extra read root) still covers the start.
        let mut wider = start.clone();
        wider.read_roots.push(root.join("extra"));
        assert!(binding.covers(&BindingView::new(&wider, false)));
    }

    #[test]
    fn b11_an_unusable_cwd_fails_the_usable_check() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        let policy = policy_at(&root);
        assert!(cwd_is_usable(&policy, &root));
        assert!(!cwd_is_usable(&policy, &root.join("missing")));
        let outside = tempfile::tempdir().expect("outside");
        let outside = outside.path().canonicalize().expect("canonical outside");
        assert!(!cwd_is_usable(&policy, &outside));
    }
}
