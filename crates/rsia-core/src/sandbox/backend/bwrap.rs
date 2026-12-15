//! Bubblewrap argv construction (spec 53 §4.6).
//!
//! The order is the contract: baseline flags, a cleared environment rebuilt
//! from the request, a read-only host root, then the private `/proc`, `/dev`,
//! and `/tmp` mounts, the workspace parent masks, the read and write roots in
//! one shallowest-first pass so a nested root always wins, the read-only `.git`
//! overlays, every deny mask, then the working directory, an optional
//! `--argv0`, and the payload. Deny masks come last so they override every
//! allow emitted before them.
//!
//! The `/proc`, `/dev`, and `/tmp` mounts must follow the host root bind. A
//! later `--ro-bind / /` shadows them with the host's trees, which leaves the
//! host pid namespace and host `/dev` visible even though the argv still
//! requested `--unshare-pid`. See spec 53 §9, 2026-11-03.

use std::path::{Path, PathBuf};

use rsia_extension::SandboxRequest;

use crate::sandbox::ruleset::{HOST_ROOT, deepest_first, maskable_parent, shallowest_first};
use crate::sandbox::{
    BackendCapabilities, DenyKind, Launcher, NetworkEgress, NetworkOutbound, RuleSet,
};

/// The sandbox path the caller binds the per-execution directory onto.
pub const SELFTEST_TMP: &str = "/tmp/rsia-exec";

/// The flags every Bubblewrap invocation starts with.
///
/// This is the isolation that holds under either egress policy. The namespace
/// flags stay here, before any mount. `--unshare-net` is not part of the fixed
/// segment: [`arguments`] emits it only for [`NetworkEgress::Deny`]. The
/// `/proc`, `/dev`, and `/tmp` mounts follow the host root bind by
/// [`arguments`].
const BASELINE_FIXED: &[&str] = &[
    "--new-session",
    "--die-with-parent",
    "--unshare-pid",
    "--cap-drop",
    "ALL",
];

/// The device nodes `--dev /dev` installs itself.
///
/// A later `--ro-bind /dev/null /dev/null` would replace the writable sandbox
/// node with the host's (read-only, `nodev`) node, so every write to
/// `/dev/null` fails with `EACCES`. The system baseline lists these nodes as
/// readable, so the bind loops must skip them.
const DEVICE_NODES: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/ptmx",
];

/// The private temp tree the sandbox gets after the host root is bound.
const SANDBOX_TMP: &str = "/tmp";

/// Whether `--dev /dev` already owns `path`.
fn is_device_node(path: &Path) -> bool {
    DEVICE_NODES.iter().any(|node| path == Path::new(node))
}

/// The launcher capabilities the baseline establishes.
///
/// Derived from the same network plan [`arguments`] emits, so the reported
/// dimensions cannot disagree with the argv: `--unshare-net` is present only
/// under [`NetworkEgress::Deny`].
#[must_use]
pub fn capabilities(egress: NetworkEgress) -> BackendCapabilities {
    let unshare_net = egress == NetworkEgress::Deny;
    BackendCapabilities {
        unshare_net,
        unshare_pid: BASELINE_FIXED.contains(&"--unshare-pid"),
        network_outbound: match egress {
            NetworkEgress::Deny => NetworkOutbound::Isolated,
            NetworkEgress::Allow => NetworkOutbound::Open,
            // The outer supervisor owns the network namespace and listens on
            // one loopback endpoint, so bwrap's egress is a single endpoint
            // even though bwrap itself emits no `--unshare-net`.
            NetworkEgress::Proxy => NetworkOutbound::ProxyEndpoint,
        },
    }
}

/// Build the argv that runs `request` under Bubblewrap.
///
/// `_sandbox_tmp` is part of the shared backend signature but is not emitted:
/// the caller owns the per-execution directory bind and places it after the
/// deny masks. The launcher only decides whether `--argv0` is supported.
#[must_use]
pub fn arguments(
    launcher: &Launcher,
    ruleset: &RuleSet,
    request: &SandboxRequest,
    _sandbox_tmp: &str,
    egress: NetworkEgress,
) -> Vec<String> {
    let mut args: Vec<String> = BASELINE_FIXED
        .iter()
        .map(|flag| (*flag).to_owned())
        .collect();
    if egress == NetworkEgress::Deny {
        args.push("--unshare-net".to_owned());
    }

    args.push("--clearenv".to_owned());
    for (key, value) in &request.env {
        args.extend(["--setenv".to_owned(), key.clone(), value.clone()]);
    }

    args.extend([
        "--ro-bind".to_owned(),
        HOST_ROOT.to_owned(),
        HOST_ROOT.to_owned(),
        "--proc".to_owned(),
        "/proc".to_owned(),
        "--dev".to_owned(),
        "/dev".to_owned(),
        "--tmpfs".to_owned(),
        SANDBOX_TMP.to_owned(),
    ]);

    for parent in masked_workspace_parents(ruleset) {
        args.extend(["--tmpfs".to_owned(), parent.to_string_lossy().into_owned()]);
    }

    // One pass over the union, shallowest first: a nested root mounts after its
    // ancestors and wins. Emitting every read root before every write root
    // would let an `Rw` parent shadow a nested `Ro` child, making it writable.
    let roots = mount_roots(ruleset);
    for root in shallowest_first(&roots) {
        if ruleset.is_writable(root, &ruleset.write) {
            let root = root.to_string_lossy().into_owned();
            args.extend(["--bind".to_owned(), root.clone(), root]);
        } else {
            ro_bind(&mut args, root);
        }
    }

    // The p278 protected-write mask ro-binds the same .git paths later; the
    // p276 overlay would sit before the p278 scratch view and force that view
    // read-only, breaking approved reopens.
    let protected_masked: std::collections::HashSet<std::path::PathBuf> = request
        .protected_write
        .as_ref()
        .map(|plan| {
            plan.entries
                .iter()
                .map(|entry| std::path::PathBuf::from(entry.path.as_str()))
                .collect()
        })
        .unwrap_or_default();
    for overlay in git_read_only_overlays(ruleset) {
        if protected_masked.contains(&overlay) {
            tracing::info!(
                stage = "mount",
                overlay = %overlay.display(),
                "git read-only overlay skipped: the protected-write mask covers it"
            );
            continue;
        }
        ro_bind(&mut args, &overlay);
    }

    // The rule set keeps only deny entries that exist, so a mask never targets
    // a missing path.
    for deny in &ruleset.deny {
        match deny.kind {
            DenyKind::Dir => {
                args.extend([
                    "--tmpfs".to_owned(),
                    deny.path.to_string_lossy().into_owned(),
                ]);
            }
            DenyKind::File => {
                args.extend([
                    "--ro-bind".to_owned(),
                    "/dev/null".to_owned(),
                    deny.path.to_string_lossy().into_owned(),
                ]);
            }
        }
    }

    args.extend(["--chdir".to_owned(), request.cwd.clone()]);

    if supports_argv0(launcher)
        && let Some(program) = request.argv.first()
    {
        args.extend(["--argv0".to_owned(), program.clone()]);
    }

    args.push("--".to_owned());
    args.extend(request.argv.iter().cloned());
    args
}

/// Every root one mount pass emits, in declaration order, without duplicates.
///
/// A root named in both sets is kept once and [`RuleSet::is_writable`] alone
/// decides its operation. Device nodes are dropped here because `--dev /dev`
/// already owns them.
fn mount_roots(ruleset: &RuleSet) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for root in ruleset.read.iter().chain(ruleset.write.iter()) {
        if is_device_node(root) || roots.iter().any(|seen| seen == root) {
            continue;
        }
        roots.push(root.clone());
    }
    roots
}

/// Splice `insert` arguments into `args` immediately before `--chdir`.
///
/// Every late mount (deny masks, protected mounts, the per-call exec bind)
/// uses this one position rule so the ordering contract stays in one place.
fn splice_before_chdir(args: &mut Vec<String>, insert: &[String]) {
    let index = args
        .iter()
        .position(|arg| arg == "--chdir")
        .unwrap_or(args.len());
    args.splice(index..index, insert.iter().cloned());
}

/// Splice the protected mounts after every deny mask and before `--chdir`,
/// ahead of the exec bind so the private temp keeps winning (spec 278 §5.3).
pub fn insert_protected_mounts(args: &mut Vec<String>, protected: &[String]) {
    if protected.is_empty() {
        return;
    }
    splice_before_chdir(args, protected);
}

/// Insert the per-execution directory bind after every deny mask and before
/// the working-directory change.
///
/// `arguments` is pure and does not know the host directory; the executor owns
/// it and calls this once with the directory it created. The bind target is the
/// sandbox-visible temp path, so the child sees its private directory where the
/// redirected `TMPDIR` points.
pub fn insert_exec_bind(args: &mut Vec<String>, host_exec: &Path, sandbox_tmp: &str) {
    let bind = [
        "--bind".to_owned(),
        host_exec.to_string_lossy().into_owned(),
        sandbox_tmp.to_owned(),
    ];
    splice_before_chdir(args, &bind);
}

/// Whether a launcher understands `--argv0`, added in Bubblewrap 0.5.0.
fn supports_argv0(launcher: &Launcher) -> bool {
    launcher
        .version
        .as_deref()
        .and_then(parse_version)
        .is_some_and(|version| version >= [0, 5, 0])
}

/// Parse an exact `major.minor.patch` version.
fn parse_version(version: &str) -> Option<[u64; 3]> {
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some([major, minor, patch])
}

/// The workspace parent masks, in emission order.
#[must_use]
pub fn masked_workspace_parents(ruleset: &RuleSet) -> Vec<PathBuf> {
    let mut masked: Vec<PathBuf> = Vec::new();
    for root in deepest_first(&ruleset.write) {
        let Some(parent) = maskable_parent(root, &ruleset.write) else {
            continue;
        };
        if masked.iter().all(|seen| seen != &parent) {
            masked.push(parent);
        }
    }
    masked
}

/// The `.git` trees a write root must see read-only.
///
/// A directory `.git` is the overlay itself. A `.git` file names one or more
/// worktree metadata directories with `gitdir:`; every absolute target is
/// returned so the writable root cannot rewrite repository metadata either.
#[must_use]
pub fn git_read_only_overlays(ruleset: &RuleSet) -> Vec<PathBuf> {
    let mut overlays: Vec<PathBuf> = Vec::new();
    for root in &ruleset.write {
        let git = root.join(".git");
        if !git.exists() {
            continue;
        }
        if overlays.iter().all(|seen| seen != &git) {
            overlays.push(git.clone());
        }
        if !git.is_file() {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&git) else {
            continue;
        };
        for line in text.lines() {
            let Some(target) = line.trim().strip_prefix("gitdir:") else {
                continue;
            };
            let target = PathBuf::from(target.trim());
            if target.is_absolute() && overlays.iter().all(|seen| seen != &target) {
                overlays.push(target);
            }
        }
    }
    overlays
}

/// Append one read-only bind of a path onto itself.
fn ro_bind(args: &mut Vec<String>, path: &Path) {
    let path = path.to_string_lossy().into_owned();
    args.extend(["--ro-bind".to_owned(), path.clone(), path]);
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::insert_exec_bind;

    #[test]
    fn the_exec_bind_lands_after_the_last_deny_and_before_the_chdir() {
        let mut args = vec![
            "--tmpfs".to_owned(),
            "/denied".to_owned(),
            "--chdir".to_owned(),
            "/work".to_owned(),
            "--".to_owned(),
            "/bin/true".to_owned(),
        ];
        insert_exec_bind(&mut args, Path::new("/data/tmp/exec/1"), "/tmp/rsia-exec");
        let chdir = args.iter().position(|arg| arg == "--chdir").unwrap();
        assert_eq!(
            &args[chdir - 3..chdir],
            [
                "--bind".to_owned(),
                "/data/tmp/exec/1".to_owned(),
                "/tmp/rsia-exec".to_owned(),
            ]
        );
        assert_eq!(args[chdir + 1], "/work");
    }
}
