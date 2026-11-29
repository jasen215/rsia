//! Who owns the data root, for the service-account case (spec 33.1 §4.5).
//!
//! A daemon running as a service account owns its own data root and cannot see
//! the invoking user's keychain. Reporting only `Absent` hides that, so both
//! `doctor` and `service install --system` say who owns the root instead.

use std::path::Path;

/// The uid that owns `root`, when it differs from the caller's effective uid.
///
/// `None` when the root is absent, unreadable, owned by the caller, or the
/// platform has no uid.
#[cfg(unix)]
#[must_use]
pub fn foreign_root_owner(root: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;

    let owner = std::fs::symlink_metadata(root).ok()?.uid();
    foreign_owner(owner, rustix::process::geteuid().as_raw())
}

/// The uid that owns `root`, when it differs from the caller's effective uid.
#[cfg(not(unix))]
#[must_use]
pub fn foreign_root_owner(_root: &Path) -> Option<u32> {
    None
}

/// Whether an owner differs from the caller, and which uid to name.
fn foreign_owner(owner: u32, euid: u32) -> Option<u32> {
    (owner != euid).then_some(owner)
}

#[cfg(test)]
mod tests {
    use super::foreign_owner;

    /// A root owned by another uid needs root to construct, so the comparison
    /// is tested directly rather than through `foreign_root_owner`.
    #[test]
    fn a_foreign_owner_is_reported() {
        assert_eq!(foreign_owner(1000, 0), Some(1000));
        assert_eq!(foreign_owner(0, 0), None);
    }
}
