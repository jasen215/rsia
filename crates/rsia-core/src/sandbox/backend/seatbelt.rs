//! Seatbelt profile and argv construction (spec 53 §4.6).
//!
//! Seatbelt matches real paths and lets the last matching rule win. The
//! profile therefore starts from `(deny default)`, grants the non-file
//! permissions a normal toolchain needs, masks each workspace parent before it
//! reopens the writable root, adds every allowed path together with its
//! realpath, and ends with the explicit denies so they override everything
//! above them.

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use rsia_extension::{ProxyEndpoint, SandboxRequest};
use rsia_protocol::SandboxMode;

use crate::sandbox::ruleset::{
    TRUSTED_SCRATCH_ROOTS, deepest_first, maskable_parent, shallowest_first,
};
use crate::sandbox::{
    BackendCapabilities, DenyKind, NetworkEgress, NetworkOutbound, RuleSet, ScratchTmp,
};

/// The non-file permissions every profile grants.
///
/// Without these a common toolchain fails in ways that look like an
/// over-tightened sandbox: `getpwuid` cannot reach opendirectoryd, Python
/// multiprocessing cannot use POSIX semaphores, and JVM-class runtimes cannot
/// write `kern.grade_cputype`.
const FIXED_PERMISSIONS: &[&str] = &[
    "(allow process-exec)",
    "(allow process-fork)",
    "(allow process-info* (target same-sandbox))",
    "(allow signal (target same-sandbox))",
    "(allow sysctl-read)",
    "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))",
    "(allow ipc-posix-sem)",
    "(allow ipc-posix-shm)",
    "(allow iokit-open (iokit-user-client-class \"RootDomainUserClient\"))",
    "(allow sysctl-write (sysctl-name \"kern.grade_cputype\"))",
    "(allow pseudo-tty)",
];

/// The host root directory entry itself.
///
/// Recent macOS releases resolve the dyld shared cache through the root
/// directory before mapping it; without this literal the child aborts before
/// `main`. A literal grants the directory inode only, never its children, so
/// the per-path allows below still bound what the child can read.
const HOST_ROOT_READ: &str = "(allow file-read* (literal \"/\"))";

/// The device files a child may read or write, in fixed order.
const DEVICE_ALLOWS: &[&str] = &[
    "(allow file-read* (literal \"/dev/random\"))",
    "(allow file-read* (literal \"/dev/urandom\"))",
    "(allow file-write* (literal \"/dev/null\"))",
    "(allow file-write* (literal \"/dev/zero\"))",
    "(allow file-write* (literal \"/dev/ptmx\"))",
    "(allow file-read* (literal \"/dev/ptmx\"))",
];

/// The profile file name inside the private execution directory.
pub const PROFILE_FILE: &str = "profile.sb";

/// The filtered egress rules an `allow` profile emits (spec 139 §2.2).
///
/// The five rules are a set, not a menu: TCP needs `network-bind` together
/// with `network-inbound` or `listen`/`accept` still fails, DNS resolves
/// through the `mDNSResponder` unix socket at its real `/private/var/run`
/// path, and `UnixListener::bind` needs the unix-socket bind grant. A bare
/// `(allow network-outbound)` is never emitted because it would also permit
/// every unix socket connect.
///
/// `(local ip "localhost:*")` still allows `bind("0.0.0.0", 0)`: the profile
/// filters egress, it does not claim loopback-only listening.
const NETWORK_ALLOW: &[&str] = &[
    "(allow network-outbound (remote ip \"*:*\"))",
    "(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))",
    "(allow network-bind (local ip \"localhost:*\"))",
    "(allow network-inbound (local ip \"localhost:*\"))",
    "(allow network-bind (local unix-socket))",
];

/// The file access an IP-egress client needs through unresolved aliases.
///
/// Seatbelt matches the path a client writes, and the system baseline names
/// canonical paths only. The resolver opens `/var/run/mDNSResponder` and the
/// TLS trust store lives at `/etc/ssl`, where both `/var` and `/etc` are
/// symlinks; without metadata on those unresolved components `getaddrinfo`
/// returns `EPERM` and curl reports `error setting certificate verify
/// locations`. The resolved `/private/etc` data grant already exists, so
/// `/etc/ssl` only restates it through the alias. Metadata exposes inode
/// attributes, never file data.
const NETWORK_ALIAS_ACCESS: &[&str] = &[
    "(allow file-read-metadata (literal \"/var\"))",
    "(allow file-read-metadata (literal \"/var/run\"))",
    "(allow file-read-metadata (literal \"/etc\"))",
    "(allow file-read* (subpath \"/etc/ssl\"))",
];

/// The launcher capabilities the emitted profile establishes.
///
/// Seatbelt creates no namespaces: process and socket isolation come from the
/// profile's `(deny default)`, so the `unshare_*` flags stay false and only
/// `network_outbound` participates in the Seatbelt dimension row.
#[must_use]
pub fn capabilities(egress: NetworkEgress) -> BackendCapabilities {
    BackendCapabilities {
        unshare_net: false,
        unshare_pid: false,
        network_outbound: match egress {
            NetworkEgress::Deny => NetworkOutbound::Isolated,
            NetworkEgress::Allow => NetworkOutbound::IpOnly,
            NetworkEgress::Proxy => NetworkOutbound::ProxyEndpoint,
        },
    }
}

/// Write the profile for `ruleset` into `exec_dir` with owner-only permissions.
///
/// The temporary file is private: it describes every path the child may reach,
/// so another host user must not be able to read or replace it between writing
/// and execution.
///
/// # Errors
///
/// Returns the underlying I/O error when the profile cannot be written.
pub fn write_profile(
    exec_dir: &Path,
    ruleset: &RuleSet,
    sandbox_tmp: &str,
    egress: NetworkEgress,
    proxy: Option<ProxyEndpoint>,
    allow_local_bind: bool,
    scratch: ScratchTmp,
) -> std::io::Result<PathBuf> {
    let path = exec_dir.join(PROFILE_FILE);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    file.write_all(
        profile(
            ruleset,
            sandbox_tmp,
            egress,
            proxy,
            allow_local_bind,
            scratch,
        )
        .as_bytes(),
    )?;
    file.flush()?;
    Ok(path)
}

/// Render the policy profile for one rule set.
#[must_use]
pub fn profile(
    ruleset: &RuleSet,
    sandbox_tmp: &str,
    egress: NetworkEgress,
    proxy: Option<ProxyEndpoint>,
    allow_local_bind: bool,
    scratch: ScratchTmp,
) -> String {
    let mut out = String::new();
    push_line(&mut out, "(version 1)");
    push_line(&mut out, "(deny default)");
    for permission in FIXED_PERMISSIONS {
        push_line(&mut out, permission);
    }
    if egress == NetworkEgress::Proxy {
        if let Some(endpoint) = proxy {
            // Seatbelt accepts only `*` or `localhost` as the host here; an
            // address literal makes sandbox-exec reject the whole profile.
            // The proxy always binds IPv4 loopback, which `localhost` names.
            push_line(
                &mut out,
                &format!(
                    "(allow network-outbound (remote ip \"localhost:{}\"))",
                    endpoint.port
                ),
            );
        }
        if allow_local_bind {
            push_line(&mut out, "(allow network-bind (local ip \"localhost:*\"))");
            push_line(
                &mut out,
                "(allow network-inbound (local ip \"localhost:*\"))",
            );
        }
        for permission in NETWORK_ALIAS_ACCESS {
            push_line(&mut out, permission);
        }
    } else if egress == NetworkEgress::Allow {
        for permission in NETWORK_ALLOW {
            push_line(&mut out, permission);
        }
        for permission in NETWORK_ALIAS_ACCESS {
            push_line(&mut out, permission);
        }
    }
    push_line(&mut out, HOST_ROOT_READ);

    let mut allowed: Vec<PathBuf> = Vec::new();
    let mut denied_parents: HashSet<PathBuf> = HashSet::new();
    for root in deepest_first(&ruleset.write) {
        let Some(parent) = maskable_parent(root, &ruleset.write) else {
            continue;
        };
        if denied_parents.insert(parent.clone()) {
            push_line(
                &mut out,
                &format!(
                    "(deny file-read* file-write* (subpath \"{}\"))",
                    quoted(&parent)
                ),
            );
        }
    }

    // One pass over the union, shallowest first: Seatbelt lets the last
    // matching rule win, so a nested root must be emitted after its ancestors.
    // Emitting every read root first would let an `Rw` parent shadow a nested
    // `Ro` child, making it writable.
    let roots = mount_roots(ruleset);
    for root in shallowest_first(&roots) {
        if ruleset.is_writable(root, &ruleset.write) {
            allow_pair(&mut out, "allow file-read* file-write*", root, &mut allowed);
        } else {
            allow_pair(&mut out, "allow file-read*", root, &mut allowed);
        }
    }

    // A read root that is itself a symlink gets a literal rule in addition to
    // its subpath rule: `subpath` resolves at profile load, so it covers only
    // the target, while reading the link node (`readlink`) needs the node
    // itself. macOS shims do exactly that when they look for the developer
    // directory.
    for root in &ruleset.read {
        let is_link =
            std::fs::symlink_metadata(root).is_ok_and(|metadata| metadata.file_type().is_symlink());
        if is_link {
            push_line(
                &mut out,
                &format!("(allow file-read* (literal \"{}\"))", quoted(root)),
            );
        }
    }

    // Scratch is granted only in a writable mode: `ReadOnly` keeps every write
    // grant out of the profile, so a config-level `allow` there grants nothing.
    let scratch_allowed = scratch == ScratchTmp::Allow && ruleset.mode != SandboxMode::ReadOnly;
    let mut scratch_nodes: Vec<&str> = Vec::new();
    for root in TRUSTED_SCRATCH_ROOTS {
        let physical = Path::new(root.physical);
        let in_read = ruleset
            .read
            .iter()
            .any(|granted| granted.as_path() == physical);
        let in_write = ruleset
            .write
            .iter()
            .any(|granted| granted.as_path() == physical);
        // The escalate fold may have put the physical root into the ruleset, so
        // `mount_roots` emitted its tree allow above. A read-only entry does
        // not cover the scratch write grant; only `write` makes the emission
        // redundant.
        if scratch_allowed && !in_write {
            // Only the resolved path is emitted: `subpath` resolves at profile
            // load, so an as-spelled `/tmp` rule would match nothing. The
            // physical root is already canonical, so no `realpath` is needed.
            push_allow(&mut out, "allow file-read* file-write*", physical);
            allowed.push(PathBuf::from(root.physical));
        }
        if scratch_allowed || in_read || (ruleset.mode != SandboxMode::ReadOnly && in_write) {
            for alias in root.nodes {
                if !scratch_nodes.contains(alias) {
                    scratch_nodes.push(alias);
                }
            }
        }
    }
    if !scratch_nodes.is_empty() {
        // A client that spells `/tmp/x` or `/var/tmp/x` queries the link node
        // before the resolved target; without this metadata/existence grant the
        // tree allow is unreachable through the alias.
        let literals = scratch_nodes
            .iter()
            .map(|alias| format!("(literal \"{alias}\")"))
            .collect::<Vec<_>>()
            .join(" ");
        push_line(
            &mut out,
            &format!("(allow file-read-metadata file-test-existence {literals})"),
        );
    }

    let sandbox_tmp = PathBuf::from(sandbox_tmp);
    allow_pair(&mut out, "allow file-read*", &sandbox_tmp, &mut allowed);
    allow_pair(&mut out, "allow file-write*", &sandbox_tmp, &mut allowed);

    // Private tmp IPC (spec 179). All three rules are scoped to the
    // per-execution directory, and to its canonical path: `subpath` matches
    // resolved operation paths (spec 178), so an as-spelled symlinked form
    // would be a dead rule.
    //
    // `file-chmod` is not an SBPL operation. `chmod` is `file-write-mode`,
    // which `file-write*` already covers; the explicit line keeps the grant
    // named and survives a future narrowing of the write grant.
    let private = quoted(&realpath(&sandbox_tmp));
    push_line(
        &mut out,
        &format!("(allow network-bind (local unix-socket (subpath \"{private}\")))"),
    );
    push_line(
        &mut out,
        &format!("(allow network-outbound (remote unix-socket (subpath \"{private}\")))"),
    );
    push_line(
        &mut out,
        &format!("(allow file-write-mode (subpath \"{private}\"))"),
    );

    for permission in DEVICE_ALLOWS {
        push_line(&mut out, permission);
    }

    let mut seen: HashSet<PathBuf> = HashSet::new();
    for path in &allowed {
        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() || !seen.insert(ancestor.to_path_buf()) {
                continue;
            }
            push_line(
                &mut out,
                &format!(
                    "(allow file-read-metadata (literal \"{}\"))",
                    quoted(ancestor)
                ),
            );
        }
    }

    for deny in &ruleset.deny {
        let kind = match deny.kind {
            DenyKind::Dir => "subpath",
            DenyKind::File => "literal",
        };
        push_line(
            &mut out,
            &format!(
                "(deny file-read* file-write* ({kind} \"{}\"))",
                quoted(&deny.path)
            ),
        );
    }

    out
}

/// Every root one profile pass emits, in declaration order, without duplicates.
///
/// A root named in both sets is kept once and [`RuleSet::is_writable`] alone
/// decides whether it also grants writes.
fn mount_roots(ruleset: &RuleSet) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for root in ruleset.read.iter().chain(ruleset.write.iter()) {
        if roots.iter().any(|seen| seen == root) {
            continue;
        }
        roots.push(root.clone());
    }
    roots
}

/// Build the argv that runs `request` with a profile file.
#[must_use]
pub fn arguments(profile_path: &str, request: &SandboxRequest) -> Vec<String> {
    let mut args = vec!["-f".to_owned(), profile_path.to_owned(), "--".to_owned()];
    args.extend(request.argv.iter().cloned());
    args
}

/// Emit one read or write allow for a path and its realpath, recording both so
/// their ancestors receive `file-read-metadata`.
fn allow_pair(out: &mut String, permission: &str, path: &Path, allowed: &mut Vec<PathBuf>) {
    push_allow(out, permission, path);
    allowed.push(path.to_path_buf());
    let real = realpath(path);
    if real != path {
        push_allow(out, permission, &real);
        allowed.push(real);
    }
}

/// Append one subpath allow.
fn push_allow(out: &mut String, permission: &str, path: &Path) {
    push_line(
        out,
        &format!("({permission} (subpath \"{}\"))", quoted(path)),
    );
}

/// Canonicalize a path, falling back to the original when it does not exist.
fn realpath(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Escape a path for an SBPL string literal.
fn quoted(path: &Path) -> String {
    let text = path.to_string_lossy();
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if character == '"' || character == '\\' {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

/// Append one profile line.
fn push_line(out: &mut String, line: &str) {
    out.push_str(line);
    out.push('\n');
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use super::{PROFILE_FILE, write_profile};
    use crate::sandbox::{RuleSet, ScratchTmp};
    use rsia_protocol::SandboxMode;

    fn ruleset() -> RuleSet {
        RuleSet {
            read: Vec::new(),
            write: Vec::new(),
            deny: Vec::new(),
            temp_root: std::path::PathBuf::from("/tmp"),
            mode: SandboxMode::WorkspaceWrite,
        }
    }

    fn deny_profile_for(dir: &Path, mode: SandboxMode) -> String {
        let mut set = ruleset();
        set.mode = mode;
        super::profile(
            &set,
            dir.to_str().unwrap(),
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        )
    }

    #[test]
    fn the_profile_is_written_owner_only_with_the_policy() {
        let root = tempfile::tempdir().unwrap();
        let ruleset = RuleSet {
            read: vec![root.path().to_path_buf()],
            write: Vec::new(),
            deny: Vec::new(),
            temp_root: root.path().join("tmp"),
            mode: SandboxMode::ReadOnly,
        };
        let path = write_profile(
            root.path(),
            &ruleset,
            "/tmp/rsia-exec",
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        )
        .unwrap();
        assert_eq!(path.file_name().unwrap(), PROFILE_FILE);
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("(version 1)\n(deny default)\n"));
        assert!(text.contains("(subpath \"/tmp/rsia-exec\")"));
    }

    #[test]
    fn a_granted_physical_scratch_root_gets_the_alias_node_rule() {
        let mut set = ruleset();
        set.write = vec![PathBuf::from("/private/tmp")];
        set.read = vec![PathBuf::from("/private/tmp")];
        let profile = super::profile(
            &set,
            "/tmp/rsia-exec",
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        );
        assert!(profile.contains("(subpath \"/private/tmp\")"), "{profile}");
        assert!(profile.contains("(literal \"/tmp\")"), "{profile}");
    }

    #[test]
    fn a_deny_profile_emits_no_ip_network_allow() {
        let profile = deny_profile_for(Path::new("/tmp/rsia-exec"), SandboxMode::WorkspaceWrite);
        assert!(!profile.contains("remote ip"), "{profile}");
        assert!(!profile.contains("local ip"), "{profile}");
        assert!(!profile.contains("network-inbound"), "{profile}");
    }

    #[test]
    fn a_symlinked_read_root_gets_a_literal_rule_for_the_link_node() {
        use crate::sandbox::NetworkEgress;
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target");
        std::fs::create_dir_all(&target).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut set = ruleset();
        set.read = vec![link.clone()];
        let profile = super::profile(
            &set,
            "/tmp/rsia-exec",
            NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        );
        assert!(
            profile.contains(&format!(
                "(allow file-read* (literal \"{}\"))",
                link.display()
            )),
            "{profile}"
        );
    }

    #[test]
    fn the_deny_profile_has_no_scratch_rule() {
        let profile = super::profile(
            &ruleset(),
            "/tmp/rsia-exec",
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        );
        assert!(!profile.contains("/private/tmp"), "{profile}");
        assert!(!profile.contains("file-test-existence"), "{profile}");
    }

    #[test]
    fn the_scratch_roots_carry_alias_node_metadata() {
        let profile = super::profile(
            &ruleset(),
            "/tmp/rsia-exec",
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Allow,
        );
        assert!(
            profile.contains("(allow file-read* file-write* (subpath \"/private/tmp\"))"),
            "{profile}"
        );
        assert!(
            profile.contains("(allow file-read* file-write* (subpath \"/private/var/tmp\"))"),
            "{profile}"
        );
        assert!(
            profile.contains(
                "(allow file-read-metadata file-test-existence (literal \"/tmp\") \
                 (literal \"/var\") (literal \"/var/tmp\"))"
            ),
            "{profile}"
        );
        assert!(
            !profile.contains("(allow file-read* file-write* (subpath \"/tmp\"))"),
            "an as-spelled tree rule matches nothing: {profile}"
        );
        assert!(
            !profile.contains("(allow file-read* file-write* (subpath \"/var/tmp\"))"),
            "an as-spelled tree rule matches nothing: {profile}"
        );
    }

    #[test]
    fn a_read_only_scratch_allow_grants_nothing() {
        use crate::sandbox::NetworkEgress;

        // A temp root outside `/tmp` keeps the ancestor metadata rules from
        // spelling `(literal "/tmp")`, so the assertion below pins the scratch
        // block alone.
        let root = tempfile::tempdir().unwrap();
        let exec = root.path().join("exec");
        let exec = exec.to_str().unwrap();

        let mut read_only = ruleset();
        read_only.mode = SandboxMode::ReadOnly;
        let profile = super::profile(
            &read_only,
            exec,
            NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Allow,
        );
        assert!(
            !profile.contains("(subpath \"/private/tmp\")"),
            "a read-only mode must not grant scratch writes: {profile}"
        );
        assert!(!profile.contains("file-test-existence"), "{profile}");

        let mut writable = ruleset();
        writable.mode = SandboxMode::WorkspaceWrite;
        let profile = super::profile(
            &writable,
            exec,
            NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Allow,
        );
        assert!(profile.contains("(subpath \"/private/tmp\")"), "{profile}");
        assert!(profile.contains("file-test-existence"), "{profile}");
    }

    #[test]
    fn a_read_only_escalate_fold_still_reaches_the_alias() {
        use crate::sandbox::NetworkEgress;

        let mut set = ruleset();
        set.mode = SandboxMode::ReadOnly;
        set.read = vec![PathBuf::from("/private/tmp")];
        let profile = super::profile(
            &set,
            "/tmp/rsia-exec",
            NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Allow,
        );
        assert!(
            profile.contains("(allow file-read* (subpath \"/private/tmp\"))"),
            "{profile}"
        );
        assert!(
            profile.contains("(allow file-read-metadata file-test-existence (literal \"/tmp\"))"),
            "{profile}"
        );
        assert!(
            !profile.contains("file-write* (subpath \"/private/tmp\")"),
            "read-only must not grant writes even through the fold: {profile}"
        );
    }

    #[test]
    fn an_escalate_fold_does_not_repeat_the_scratch_tree_allow() {
        use crate::sandbox::NetworkEgress;

        let mut set = ruleset();
        set.read = vec![PathBuf::from("/private/tmp")];
        set.write = vec![PathBuf::from("/private/tmp")];
        let profile = super::profile(
            &set,
            "/tmp/rsia-exec",
            NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Allow,
        );
        assert_eq!(
            profile.matches("(subpath \"/private/tmp\")").count(),
            1,
            "the mount pass already emitted the tree allow: {profile}"
        );
    }

    #[test]
    fn a_read_only_fold_does_not_swallow_the_scratch_write() {
        use crate::sandbox::NetworkEgress;

        let mut set = ruleset();
        set.read = vec![PathBuf::from("/private/tmp")];
        let profile = super::profile(
            &set,
            "/tmp/rsia-exec",
            NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Allow,
        );
        assert!(
            profile.contains("(allow file-read* file-write* (subpath \"/private/tmp\"))"),
            "an `ro` fold must not cancel the configured scratch write: {profile}"
        );
    }

    #[test]
    fn an_allow_profile_emits_the_filtered_rules() {
        use crate::sandbox::NetworkEgress;
        let profile = super::profile(
            &ruleset(),
            "/tmp/rsia-exec",
            NetworkEgress::Allow,
            None,
            false,
            ScratchTmp::Deny,
        );
        for rule in [
            "(allow network-outbound (remote ip \"*:*\"))",
            "(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))",
            "(allow network-bind (local ip \"localhost:*\"))",
            "(allow network-inbound (local ip \"localhost:*\"))",
            "(allow network-bind (local unix-socket))",
            "(allow file-read-metadata (literal \"/var\"))",
            "(allow file-read-metadata (literal \"/var/run\"))",
            "(allow file-read-metadata (literal \"/etc\"))",
            "(allow file-read* (subpath \"/etc/ssl\"))",
        ] {
            assert!(profile.contains(rule), "missing {rule}: {profile}");
        }
        assert!(
            !profile.contains("(allow network-outbound)\n"),
            "a bare outbound allow would grant every unix socket connect"
        );
    }

    #[test]
    fn the_private_tmp_ipc_rules_are_scoped_to_the_exec_tmp() {
        let root = tempfile::tempdir().unwrap();
        let exec = root.path().join("exec");
        std::fs::create_dir_all(&exec).unwrap();
        let exec = exec.canonicalize().unwrap();
        let profile = deny_profile_for(&exec, SandboxMode::WorkspaceWrite);
        for rule in [
            format!(
                "(allow network-bind (local unix-socket (subpath \"{}\")))",
                exec.display()
            ),
            format!(
                "(allow network-outbound (remote unix-socket (subpath \"{}\")))",
                exec.display()
            ),
            format!("(allow file-write-mode (subpath \"{}\"))", exec.display()),
        ] {
            assert!(profile.contains(&rule), "missing {rule}:\n{profile}");
        }
        assert!(
            !profile.contains("file-chmod"),
            "file-chmod is not an SBPL operation:\n{profile}"
        );
        assert!(
            !profile.contains("(allow network-bind (local unix-socket))\n"),
            "the private bind must stay scoped:\n{profile}"
        );
        assert!(
            !profile.contains("(allow network-outbound (remote unix-socket))\n"),
            "the private connect must stay scoped:\n{profile}"
        );
        assert!(!profile.contains("remote ip"), "{profile}");
        assert!(!profile.contains("local ip"), "{profile}");
    }

    #[test]
    fn the_private_tmp_rules_use_the_canonical_exec_tmp() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let real = real.canonicalize().unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let profile = deny_profile_for(&link, SandboxMode::WorkspaceWrite);
        assert!(
            profile.contains(&format!(
                "(allow network-bind (local unix-socket (subpath \"{}\")))",
                real.display()
            )),
            "{profile}"
        );
        assert!(
            !profile.contains(&format!(
                "(allow network-bind (local unix-socket (subpath \"{}\")))",
                link.display()
            )),
            "{profile}"
        );
    }

    #[test]
    fn the_private_tmp_rules_escape_the_exec_tmp_path() {
        let root = tempfile::tempdir().unwrap();
        let exec = root.path().join("exec \"q\" space");
        std::fs::create_dir_all(&exec).unwrap();
        let exec = exec.canonicalize().unwrap();
        let profile = deny_profile_for(&exec, SandboxMode::WorkspaceWrite);
        let expected = format!(
            "(allow file-write-mode (subpath \"{}/exec \\\"q\\\" space\"))",
            exec.parent().unwrap().display()
        );
        assert!(profile.contains(&expected), "{profile}");
    }

    #[test]
    fn the_private_tmp_rules_apply_in_read_only_mode() {
        // The private directory stays writable in `ReadOnly` mode (the existing
        // `allow_pair` grants it), so the private IPC rules stay unconditional.
        let root = tempfile::tempdir().unwrap();
        let exec = root.path().join("exec");
        std::fs::create_dir_all(&exec).unwrap();
        let exec = exec.canonicalize().unwrap();
        let profile = deny_profile_for(&exec, SandboxMode::ReadOnly);
        assert!(
            profile.contains(&format!(
                "(allow network-bind (local unix-socket (subpath \"{}\")))",
                exec.display()
            )),
            "{profile}"
        );
        assert!(
            profile.contains(&format!(
                "(allow file-write-mode (subpath \"{}\"))",
                exec.display()
            )),
            "{profile}"
        );
    }
}
