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

use rsia_extension::{
    ProtectedKind, ProtectedWritePlan, ProxyEndpoint, SandboxError, SandboxRequest,
};
use rsia_protocol::SandboxMode;

use crate::sandbox::protected_fs::policy::resolve_target;
use crate::sandbox::ruleset::{
    TRUSTED_SCRATCH_ROOTS, deepest_first, maskable_parent, shallowest_first,
};
use crate::sandbox::{
    BackendCapabilities, DenyKind, NetworkEgress, NetworkOutbound, RuleSet, ScratchTmp,
};
use crate::tools::fs::secret::sensitive_name_patterns;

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

/// The three macOS top-level link nodes every profile exposes as literal
/// metadata only (spec 303 §3.2).
///
/// `/tmp` → `private/tmp`, `/var` → `private/var`, `/etc` → `private/etc`.
/// `/var/tmp` is a real directory, not a link node. `file-read-metadata`
/// allows alias traversal to an authorized physical root, and
/// `file-test-existence` allows the node's own existence checks (`lstat`,
/// `stat` without following, `test -L`). A check that follows the link, such
/// as `test -e` or `os.path.exists`, additionally needs target metadata.
const TOP_LEVEL_LINK_NODES: &[&str] = &["/tmp", "/var", "/etc"];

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
    write_rendered_profile(
        exec_dir,
        &profile(
            ruleset,
            sandbox_tmp,
            egress,
            proxy,
            allow_local_bind,
            scratch,
        ),
    )
}

fn write_rendered_profile(exec_dir: &Path, rendered: &str) -> std::io::Result<PathBuf> {
    let path = exec_dir.join(PROFILE_FILE);
    let mut file = super::open_private_file(&path, false)?;
    file.write_all(rendered.as_bytes())?;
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
    let mut out = profile_body(
        ruleset,
        sandbox_tmp,
        &ProfilePolicy {
            egress,
            proxy: proxy.as_ref(),
            allow_local_bind,
            scratch,
        },
    );
    private_execution_write_rules(&mut out, Path::new(sandbox_tmp));
    emit_sensitive_name_guard(&mut out, ruleset);
    emit_denies(&mut out, ruleset);
    out
}

pub(super) struct ProfilePolicy<'a> {
    /// Configured IP egress boundary.
    pub(super) egress: NetworkEgress,
    /// The loopback proxy endpoint, when egress uses a proxy.
    pub(super) proxy: Option<&'a ProxyEndpoint>,
    /// Whether loopback binding is configured.
    pub(super) allow_local_bind: bool,
    /// Configured host scratch-root access.
    pub(super) scratch: ScratchTmp,
}

fn profile_body(ruleset: &RuleSet, sandbox_tmp: &str, policy: &ProfilePolicy<'_>) -> String {
    let ProfilePolicy {
        egress,
        proxy,
        allow_local_bind,
        scratch,
    } = *policy;
    let mut out = String::new();
    push_line(&mut out, "(version 1)");
    push_line(&mut out, "(deny default)");
    for permission in FIXED_PERMISSIONS {
        push_line(&mut out, permission);
    }
    if ruleset.read_scope.is_full_disk() {
        // Policy-level read authorization (309 §4.1): every read is allowed
        // here; the 306 sensitive-name guard and emit_denies are emitted after
        // and therefore win (Seatbelt is last-match-wins).
        push_line(&mut out, "(allow file-read*)");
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
    // A full-disk read scope must not mask the workspace parent: that deny
    // would refuse reading sibling directories. Writes stay bounded by
    // `(deny default)` and the write-root allows below.
    if !ruleset.read_scope.is_full_disk() {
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
    }

    // One pass over the union, shallowest first: Seatbelt lets the last
    // matching rule win, so a nested root must be emitted after its ancestors.
    // Emitting every read root first would let an `Rw` parent shadow a nested
    // `Ro` child, making it writable.
    let roots = mount_roots(ruleset);
    for root in shallowest_first(&roots) {
        allow_pair(&mut out, root_permission(ruleset, root), root, &mut allowed);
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
    let mut link_nodes: Vec<&str> = TOP_LEVEL_LINK_NODES.to_vec();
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
                if !link_nodes.contains(alias) {
                    link_nodes.push(alias);
                }
            }
        }
    }
    // The three top-level link nodes are emitted unconditionally: a client
    // that spells `/tmp/x`, `/var/...`, or `/etc/...` queries the link node
    // before the resolved target. Both permissions are literal-only; an
    // as-spelled tree rule resolves to the physical path and matches nothing.
    let literals = link_nodes
        .iter()
        .map(|alias| format!("(literal \"{alias}\")"))
        .collect::<Vec<_>>()
        .join(" ");
    push_line(
        &mut out,
        &format!("(allow file-read-metadata file-test-existence {literals})"),
    );

    let sandbox_tmp = PathBuf::from(sandbox_tmp);
    allow_pair(&mut out, "allow file-read*", &sandbox_tmp, &mut allowed);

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

    out
}

fn emit_denies(out: &mut String, ruleset: &RuleSet) {
    for deny in &ruleset.deny {
        let kind = match deny.kind {
            DenyKind::Dir => "subpath",
            DenyKind::File => "literal",
        };
        push_line(
            out,
            &format!(
                "(deny file-read* file-write* ({kind} \"{}\"))",
                quoted(&deny.path)
            ),
        );
    }
}

/// The sensitive-name deny followed by the workspace reopen (spec 306 §3.2.3).
///
/// The order is the contract: the deny overrides every earlier mount allow,
/// then the workspace reopen restores the workspace roots, and the hardline
/// or protected denies emitted after this helper still win.
fn emit_sensitive_name_guard(out: &mut String, ruleset: &RuleSet) {
    emit_sensitive_name_denies(out);
    emit_workspace_reopen(out, ruleset);
}

/// The global sensitive-name deny (spec 306 §3.2.3).
///
/// Both regexes are generated from the same tables as the rule-layer
/// predicates. The example exemption is a `require-not` on the file rule only:
/// a path under a sensitive directory still matches the directory rule.
fn emit_sensitive_name_denies(out: &mut String) {
    let patterns = sensitive_name_patterns();
    push_line(
        out,
        &format!(
            "(deny file-read* file-write* (require-all (regex \"{}\") (require-not (regex \"{}\")) (require-not (regex \"{}\"))))",
            quoted_str(&patterns.file),
            quoted_str(&patterns.example),
            quoted_str(&patterns.public_ca),
        ),
    );
    push_line(
        out,
        &format!(
            "(deny file-read* file-write* (regex \"{}\"))",
            quoted_str(&patterns.dir),
        ),
    );
}

/// Re-open the workspace roots after the sensitive-name deny (spec 306 §3.2.3).
///
/// A read-only root gets reads only; a writable root gets reads and writes, or
/// a workspace `.env` write would be refused by the deny above.
fn emit_workspace_reopen(out: &mut String, ruleset: &RuleSet) {
    for root in shallowest_first(&ruleset.workspace_roots) {
        push_allow(out, root_permission(ruleset, root), root);
    }
}

pub(super) fn write_protected_profile(
    exec_dir: &Path,
    ruleset: &RuleSet,
    scratch: &str,
    policy: &ProfilePolicy<'_>,
    plan: &ProtectedWritePlan,
) -> std::io::Result<PathBuf> {
    let mut out = profile_body(ruleset, scratch, policy);
    emit_sensitive_name_guard(&mut out, ruleset);
    project_protected_write_rules(&mut out, ruleset, plan, None).map_err(std::io::Error::other)?;
    let execution_dir = private_execution_write_rules(&mut out, Path::new(scratch));
    project_protected_write_rules(&mut out, ruleset, plan, Some(&execution_dir))
        .map_err(std::io::Error::other)?;
    emit_denies(&mut out, ruleset);
    write_rendered_profile(exec_dir, &out)
}

struct ProtectedWriteRule {
    path: PathBuf,
    kind: ProtectedKind,
    allow: bool,
}

/// More specific protected/approved targets win over the broad mount allow.
/// Every allow is confined to the supplied writable snapshot; default denies
/// are restored by the caller after this projection.
fn project_protected_write_rules(
    out: &mut String,
    ruleset: &RuleSet,
    plan: &ProtectedWritePlan,
    execution_scope: Option<&Path>,
) -> Result<(), SandboxError> {
    if ruleset
        .write
        .iter()
        .chain(ruleset.deny.iter().map(|deny| &deny.path))
        .any(|path| path.to_str().is_none())
    {
        return Err(SandboxError::SandboxUnavailable);
    }
    let mut rules: Vec<ProtectedWriteRule> = plan
        .entries
        .iter()
        .filter(|entry| {
            execution_scope.is_none_or(|dir| {
                let path = Path::new(&entry.path);
                path != dir && path.starts_with(dir)
            })
        })
        .map(|entry| ProtectedWriteRule {
            path: PathBuf::from(&entry.path),
            kind: entry.kind,
            allow: false,
        })
        .collect();
    for approved in plan.approved.iter().filter(|approved| {
        execution_scope.is_none_or(|dir| Path::new(&approved.path).starts_with(dir))
    }) {
        let Ok(path) = resolve_target(Path::new(&approved.path)) else {
            tracing::warn!("protected approval target became unresolvable; keeping its mask");
            continue;
        };
        if path.as_os_str() != approved.path.as_str()
            || !ruleset.is_writable(&path, &ruleset.write)
            || ruleset.deny.iter().any(|deny| deny.covers(&path))
        {
            continue;
        }
        let exact = plan
            .entries
            .iter()
            .find(|entry| Path::new(&entry.path) == path);
        if !approved.subtree
            && exact.is_some_and(|entry| match entry.kind {
                // A file approval unlocks an exact `File` entry and a `.git`
                // pointer file (a `Node` that is not a directory); a directory
                // node needs a subtree approval (spec 337 C3).
                ProtectedKind::File => false,
                ProtectedKind::Node => path.is_dir(),
                ProtectedKind::Dir | ProtectedKind::Subtree => true,
            })
        {
            continue;
        }
        rules.push(ProtectedWriteRule {
            path,
            kind: if approved.subtree {
                ProtectedKind::Subtree
            } else {
                ProtectedKind::File
            },
            allow: true,
        });
    }
    rules.sort_by_key(|rule| (rule.path.components().count(), rule.allow));
    for rule in rules {
        let permission = if rule.allow {
            "allow file-write*"
        } else {
            "deny file-write*"
        };
        // A `Node` entry pins the path itself without masking its children
        // (spec 337 §4.4): only the literal rule is emitted.
        if !matches!(rule.kind, ProtectedKind::File | ProtectedKind::Node) {
            push_line(
                out,
                &format!("({permission} (subpath \"{}\"))", quoted(&rule.path)),
            );
        }
        push_line(
            out,
            &format!("({permission} (literal \"{}\"))", quoted(&rule.path)),
        );
    }
    Ok(())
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
    let real = push_permission_paths(out, permission, path);
    allowed.push(path.to_path_buf());
    if real != path {
        allowed.push(real);
    }
}

/// Restore owned execution writes after readonly ancestor masks.
/// Return the canonical path for nested protected target matching.
fn private_execution_write_rules(out: &mut String, execution_dir: &Path) -> PathBuf {
    push_permission_paths(out, "allow file-write*", execution_dir)
}

fn push_permission_paths(out: &mut String, permission: &str, path: &Path) -> PathBuf {
    push_allow(out, permission, path);
    let real = realpath(path);
    if real != path {
        push_allow(out, permission, &real);
    }
    real
}

/// Append one subpath allow.
fn push_allow(out: &mut String, permission: &str, path: &Path) {
    push_line(
        out,
        &format!("({permission} (subpath \"{}\"))", quoted(path)),
    );
}

/// The SBPL allow permission for one root: writable roots get both grants,
/// read-only roots get reads only.
fn root_permission(ruleset: &RuleSet, root: &Path) -> &'static str {
    if ruleset.is_writable(root, &ruleset.write) {
        "allow file-read* file-write*"
    } else {
        "allow file-read*"
    }
}

/// Canonicalize a path, falling back to the original when it does not exist.
fn realpath(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Escape a text literal for an SBPL string literal.
fn quoted_str(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if character == '"' || character == '\\' {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

/// Escape a path for an SBPL string literal.
fn quoted(path: &Path) -> String {
    quoted_str(&path.to_string_lossy())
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

    use super::{
        PROFILE_FILE, ProfilePolicy, ProtectedWritePlan, write_profile, write_protected_profile,
    };
    use crate::permissions::resolve::sensitive_name_denied;
    use crate::sandbox::{DenyKind, DenyPath, RuleSet, ScratchTmp};
    use crate::tools::fs::secret::sensitive_name_patterns;
    use rsia_protocol::{SandboxMode, ToolCallId};

    fn ruleset() -> RuleSet {
        RuleSet {
            read: Vec::new(),
            write: Vec::new(),
            deny: Vec::new(),
            workspace_roots: Vec::new(),
            temp_root: std::path::PathBuf::from("/tmp"),
            mode: SandboxMode::WorkspaceWrite,
            read_scope: rsia_protocol::security::ReadScope::Scoped,
            tool: None,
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
            workspace_roots: Vec::new(),
            temp_root: root.path().join("tmp"),
            mode: SandboxMode::ReadOnly,
            read_scope: rsia_protocol::security::ReadScope::Scoped,
            tool: None,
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
    fn protected_profile_write_keeps_the_io_cause() {
        let root = tempfile::tempdir().unwrap();
        let exec_dir = root.path().join("not-a-directory");
        std::fs::write(&exec_dir, b"occupied").unwrap();
        let scratch = root.path().join("scratch");
        let set = ruleset();
        let plan = ProtectedWritePlan::new(
            0,
            "roots",
            "protected",
            "write-failure",
            Vec::new(),
            Vec::new(),
        );
        let policy = ProfilePolicy {
            egress: crate::sandbox::NetworkEgress::Deny,
            proxy: None,
            allow_local_bind: false,
            scratch: ScratchTmp::Deny,
        };

        let error =
            write_protected_profile(&exec_dir, &set, scratch.to_str().unwrap(), &policy, &plan)
                .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotADirectory, "{error}");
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
    fn the_deny_profile_keeps_only_the_top_level_link_nodes() {
        let profile = super::profile(
            &ruleset(),
            "/tmp/rsia-exec",
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        );
        assert!(!profile.contains("/private/tmp"), "{profile}");
        assert!(
            profile.contains(
                "(allow file-read-metadata file-test-existence (literal \"/tmp\") \
                 (literal \"/var\") (literal \"/etc\"))"
            ),
            "{profile}"
        );
        assert!(!profile.contains("(literal \"/var/tmp\")"), "{profile}");
        assert!(
            !profile.contains("(allow file-read* file-write* (subpath \"/tmp\"))"),
            "{profile}"
        );
    }

    #[test]
    fn the_default_profile_emits_no_as_spelled_tree_rule_for_the_link_nodes() {
        let profile = super::profile(
            &ruleset(),
            "/nonexistent/rsia-exec",
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        );
        for tree in [
            "(subpath \"/tmp\"",
            "(subpath \"/var\"",
            "(subpath \"/etc\"",
            "(subpath \"/var/tmp\"",
            "(subpath \"/etc/ssl\"",
        ] {
            assert!(!profile.contains(tree), "{tree}: {profile}");
        }
        let line = "(allow file-read-metadata file-test-existence (literal \"/tmp\") (literal \"/var\") (literal \"/etc\"))";
        assert_eq!(profile.matches(line).count(), 1, "{profile}");
        assert_eq!(
            profile.matches("file-test-existence").count(),
            1,
            "{profile}"
        );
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
                 (literal \"/var\") (literal \"/etc\") (literal \"/var/tmp\"))"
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
        assert!(
            profile.contains(
                "(allow file-read-metadata file-test-existence (literal \"/tmp\") \
                 (literal \"/var\") (literal \"/etc\"))"
            ),
            "the link nodes stay unconditional: {profile}"
        );
        assert!(!profile.contains("(literal \"/var/tmp\")"), "{profile}");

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
        assert!(
            profile.contains(
                "(allow file-read-metadata file-test-existence (literal \"/tmp\") \
                 (literal \"/var\") (literal \"/etc\") (literal \"/var/tmp\"))"
            ),
            "{profile}"
        );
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
            profile.contains(
                "(allow file-read-metadata file-test-existence (literal \"/tmp\") \
                 (literal \"/var\") (literal \"/etc\"))"
            ),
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

    #[test]
    fn protected_projection_preserves_approved_exceptions_and_deny_boundaries() {
        use rsia_extension::{ApprovedPath, ProtectedEntry, ProtectedKind, ProtectedWritePlan};
        let root = tempfile::tempdir().unwrap();
        let ws = std::fs::canonicalize(root.path()).unwrap();
        let git = ws.join(".git");
        std::fs::create_dir_all(git.join("secret")).unwrap();
        let head = git.join("HEAD");
        std::fs::write(&head, "ref: refs/heads/main\n").unwrap();
        let config = git.join("config");
        std::fs::write(&config, "original\n").unwrap();
        let outside = ws.parent().unwrap().join("outside-approved");
        let mut set = ruleset();
        set.read = vec![ws.clone()];
        set.write = vec![ws.clone()];
        set.deny.push(DenyPath {
            path: git.join("secret"),
            kind: DenyKind::Dir,
        });
        let plan = ProtectedWritePlan::new(
            1,
            "roots",
            "protected",
            ToolCallId::new().to_string(),
            vec![
                ProtectedEntry {
                    path: ws.join("AGENTS.md").to_string_lossy().into_owned(),
                    kind: ProtectedKind::File,
                },
                ProtectedEntry {
                    path: git.to_string_lossy().into_owned(),
                    kind: ProtectedKind::Subtree,
                },
                ProtectedEntry {
                    path: config.to_string_lossy().into_owned(),
                    kind: ProtectedKind::File,
                },
            ],
            vec![
                ApprovedPath {
                    path: head.to_string_lossy().into_owned(),
                    subtree: false,
                },
                ApprovedPath {
                    path: git.join("secret/approved").to_string_lossy().into_owned(),
                    subtree: false,
                },
                ApprovedPath {
                    path: outside.to_string_lossy().into_owned(),
                    subtree: true,
                },
            ],
        );
        let policy = super::ProfilePolicy {
            egress: crate::sandbox::NetworkEgress::Deny,
            proxy: None,
            allow_local_bind: false,
            scratch: ScratchTmp::Deny,
        };
        let mut rendered = super::profile_body(&set, "/tmp/rsia-protected-test", &policy);
        super::project_protected_write_rules(&mut rendered, &set, &plan, None).unwrap();
        super::emit_denies(&mut rendered, &set);
        let head_allow = format!("(allow file-write* (literal \"{}\"))", head.display());
        let config_deny = format!("(deny file-write* (literal \"{}\"))", config.display());
        let secret_deny = format!(
            "(deny file-read* file-write* (subpath \"{}\"))",
            git.join("secret").display()
        );
        assert!(rendered.contains(&format!(
            "(deny file-write* (literal \"{}\"))",
            ws.join("AGENTS.md").display()
        )));
        assert!(rendered.contains(&config_deny));
        assert!(!rendered.contains(&format!(
            "(allow file-write* (literal \"{}\"))",
            config.display()
        )));
        assert!(rendered.rfind(&secret_deny).unwrap() > rendered.find(&head_allow).unwrap());
        assert!(!rendered.contains(&format!(
            "(allow file-write* (literal \"{}\"))",
            outside.display()
        )));
        assert!(!rendered.contains(&format!(
            "(deny file-read* file-write* (literal \"{}\"))",
            ws.join("AGENTS.md").display()
        )));
        let mut read_only = set;
        read_only.mode = SandboxMode::ReadOnly;
        read_only.write.clear();
        let mut denied = String::new();
        super::project_protected_write_rules(&mut denied, &read_only, &plan, None).unwrap();
        assert!(
            !denied.contains("allow file-write*"),
            "approval must not reopen a Ro root"
        );
    }

    #[test]
    fn private_tmp_write_grant_survives_readonly_parent_but_not_protected_denies() {
        use rsia_extension::{ProtectedEntry, ProtectedKind, ProtectedWritePlan};

        let root = tempfile::tempdir().unwrap();
        let parent = std::fs::canonicalize(root.path()).unwrap();
        let base = parent.join("tmp/exec");
        let exec = base.join("01MA7AGW6A9FKCHT77X1NBGCTG");
        std::fs::create_dir_all(&exec).unwrap();
        let protected_file = parent.join("AGENTS.md");
        let nested_protected_file = exec.join("AGENTS.md");
        let default_deny = parent.join("sessions");
        let mut set = ruleset();
        set.temp_root = base;
        set.deny.push(DenyPath {
            path: default_deny.clone(),
            kind: DenyKind::Dir,
        });
        let plan = ProtectedWritePlan::new(
            1,
            "roots",
            "protected",
            ToolCallId::new().to_string(),
            vec![
                ProtectedEntry {
                    path: parent.to_string_lossy().into_owned(),
                    kind: ProtectedKind::Subtree,
                },
                ProtectedEntry {
                    path: protected_file.to_string_lossy().into_owned(),
                    kind: ProtectedKind::File,
                },
                ProtectedEntry {
                    path: nested_protected_file.to_string_lossy().into_owned(),
                    kind: ProtectedKind::File,
                },
            ],
            Vec::new(),
        );
        let policy = super::ProfilePolicy {
            egress: crate::sandbox::NetworkEgress::Deny,
            proxy: None,
            allow_local_bind: false,
            scratch: ScratchTmp::Deny,
        };
        let path =
            super::write_protected_profile(&exec, &set, exec.to_str().unwrap(), &policy, &plan)
                .unwrap();
        let profile = std::fs::read_to_string(path).unwrap();
        let parent_deny = profile
            .find(&format!(
                "(deny file-write* (subpath \"{}\"))",
                super::quoted(&parent)
            ))
            .unwrap();
        let private_write = profile
            .rfind(&format!(
                "(allow file-write* (subpath \"{}\"))",
                super::quoted(&exec)
            ))
            .unwrap();
        profile
            .find(&format!(
                "(deny file-write* (literal \"{}\"))",
                super::quoted(&protected_file)
            ))
            .unwrap();
        let default_deny = profile
            .rfind(&format!(
                "(deny file-read* file-write* (subpath \"{}\"))",
                super::quoted(&default_deny)
            ))
            .unwrap();
        assert!(
            private_write > parent_deny,
            "the owned execution write grant must follow the readonly parent mask: {profile}"
        );
        assert!(private_write < default_deny, "{profile}");
        let nested_deny = profile
            .rfind(&format!(
                "(deny file-write* (literal \"{}\"))",
                super::quoted(&nested_protected_file)
            ))
            .unwrap();
        assert!(nested_deny > private_write, "{profile}");
        assert!(
            !profile.contains(&format!(
                "(allow file-write* (subpath \"{}\"))",
                super::quoted(&parent)
            )),
            "private temp must not widen the protected parent"
        );
    }

    fn profile_with_workspaces(ro: &Path, rw: &Path) -> String {
        let mut set = ruleset();
        set.mode = SandboxMode::WorkspaceWrite;
        set.read = vec![ro.to_path_buf(), rw.to_path_buf()];
        set.write = vec![rw.to_path_buf()];
        set.workspace_roots = vec![ro.to_path_buf(), rw.to_path_buf()];
        set.deny.push(DenyPath {
            path: PathBuf::from("/home/u/.ssh"),
            kind: DenyKind::Dir,
        });
        super::profile(
            &set,
            "/tmp/rsia-exec",
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        )
    }

    #[test]
    fn sensitive_denies_precede_the_workspace_carveout_and_the_hardline_denies() {
        let root = tempfile::tempdir().unwrap();
        let ro = std::fs::canonicalize(root.path()).unwrap().join("ro");
        let rw = root.path().join("rw");
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::create_dir_all(&rw).unwrap();
        let rw = std::fs::canonicalize(&rw).unwrap();
        let profile = profile_with_workspaces(&ro, &rw);
        let sensitive = profile
            .find("(deny file-read* file-write* (require-all (regex ")
            .expect("the file-name deny");
        let dir_deny = profile
            .find("(deny file-read* file-write* (regex ")
            .expect("the directory deny");
        // `profile_body` already emits a mount allow for each root, so the
        // carveout emitted after the sensitive deny is the last occurrence.
        let ro_carveout = profile
            .rfind(&format!(
                "(allow file-read* (subpath \"{}\"))",
                super::quoted(&ro)
            ))
            .expect("the read-only carveout");
        let rw_carveout = profile
            .rfind(&format!(
                "(allow file-read* file-write* (subpath \"{}\"))",
                super::quoted(&rw)
            ))
            .expect("the writable carveout");
        let hardline = profile
            .rfind("(deny file-read* file-write* (subpath \"/home/u/.ssh\"))")
            .expect("the hardline credentials deny");
        assert!(sensitive < dir_deny, "{profile}");
        assert!(dir_deny < ro_carveout, "{profile}");
        assert!(dir_deny < rw_carveout, "{profile}");
        assert!(ro_carveout < hardline, "{profile}");
        assert!(rw_carveout < hardline, "{profile}");
        assert!(
            !profile.contains(&format!(
                "(allow file-read* file-write* (subpath \"{}\"))",
                super::quoted(&ro)
            )),
            "a read-only root must not get a write carveout: {profile}"
        );
    }

    #[test]
    fn the_emitted_regexes_match_exactly_the_predicates() {
        let patterns = sensitive_name_patterns();
        let file = regex::Regex::new(&patterns.file).unwrap();
        let dir = regex::Regex::new(&patterns.dir).unwrap();
        let example = regex::Regex::new(&patterns.example).unwrap();
        let public_ca = regex::Regex::new(&patterns.public_ca).unwrap();
        for path in [
            "/repo/org/.env",
            "/repo/org/.env.local",
            "/repo/org/prod.env",
            "/repo/org/tls/server.pem",
            "/repo/org/tls/server.key",
            "/repo/org/store.p12",
            "/repo/org/store.pfx",
            "/repo/org/app.keystore",
            "/repo/org/id_rsa",
            "/repo/org/id_ed25519",
            "/repo/org/credentials",
            "/repo/org/credentials.json",
            "/repo/org/service-account.json",
            "/repo/org/service-account-prod.json",
            "/repo/org/.netrc",
            "/repo/org/.npmrc",
            "/repo/org/.pypirc",
            "/repo/org/.git-credentials",
            "/repo/org/.ssh/authorized_keys",
            "/repo/org/.aws/credentials",
            "/repo/org/.gnupg/secring.gpg",
            "/repo/org/.kube/config",
            "/repo/org/.docker/config.json",
            "/repo/org/.ENV",
            "/repo/org/.SSH/authorized_keys",
            "/repo/org/.env.example",
            "/repo/org/.env.sample",
            "/repo/org/.env.template",
            "/repo/org/.env.dist",
            "/repo/org/.env.local.example",
            "/repo/org/prod.env.example",
            "/repo/org/service.key.example",
            "/repo/org/notes.txt",
            "/repo/org/config.toml",
            "/repo/org/aws/credentials.yaml",
            "/etc/ssl/cert.pem",
            "/private/etc/ssl/cert.pem",
            "/etc/ssl/certs/example.pem",
            "/private/etc/ssl/certs/example.pem",
        ] {
            let hit = (file.is_match(path) && !example.is_match(path) && !public_ca.is_match(path))
                || dir.is_match(path);
            let expected = sensitive_name_denied(Path::new(path)).is_some();
            assert_eq!(hit, expected, "{path}");
        }
    }

    #[test]
    fn a_full_disk_profile_allows_all_reads_and_omits_the_writable_parent_mask() {
        let root = tempfile::tempdir().unwrap();
        let parent = std::fs::canonicalize(root.path()).unwrap();
        let rw = parent.join("ws");
        std::fs::create_dir_all(&rw).unwrap();
        let rw = std::fs::canonicalize(&rw).unwrap();
        let mut set = ruleset();
        set.read = vec![rw.clone()];
        set.write = vec![rw.clone()];
        set.workspace_roots = vec![rw.clone()];
        set.read_scope = rsia_protocol::security::ReadScope::FullDisk;
        let profile = super::profile(
            &set,
            "/tmp/rsia-exec",
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        );
        assert!(profile.contains("(allow file-read*)\n"), "{profile}");
        assert!(
            !profile.contains(&format!(
                "(deny file-read* file-write* (subpath \"{}\"))",
                super::quoted(&parent)
            )),
            "{profile}"
        );
        assert!(profile.contains("(deny default)\n"), "{profile}");
        assert!(
            profile.contains(&format!(
                "(allow file-read* file-write* (subpath \"{}\"))",
                super::quoted(&rw)
            )),
            "{profile}"
        );
    }

    #[test]
    fn a_full_disk_profile_keeps_the_sensitive_guard_and_denies_after_the_allow() {
        let mut set = ruleset();
        set.deny.push(DenyPath {
            path: PathBuf::from("/home/u/.ssh"),
            kind: DenyKind::Dir,
        });
        set.read_scope = rsia_protocol::security::ReadScope::FullDisk;
        let profile = super::profile(
            &set,
            "/tmp/rsia-exec",
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        );
        let allow = profile
            .find("(allow file-read*)\n")
            .expect("full-disk allow");
        let sensitive = profile
            .find("(deny file-read* file-write* (require-all (regex ")
            .expect("file-name deny");
        let hardline = profile
            .find("(deny file-read* file-write* (subpath \"/home/u/.ssh\"))")
            .expect("hardline deny");
        assert!(allow < sensitive, "{profile}");
        assert!(sensitive < hardline, "{profile}");
    }

    #[test]
    fn a_scoped_profile_is_byte_identical_to_the_baseline() {
        let root = tempfile::tempdir().unwrap();
        let parent = std::fs::canonicalize(root.path()).unwrap();
        let rw = parent.join("ws");
        std::fs::create_dir_all(&rw).unwrap();
        let rw = std::fs::canonicalize(&rw).unwrap();
        let mut set = ruleset();
        set.read = vec![rw.clone()];
        set.write = vec![rw.clone()];
        set.workspace_roots = vec![rw.clone()];
        let profile = super::profile(
            &set,
            "/tmp/rsia-exec",
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        );
        assert!(!profile.contains("(allow file-read*)\n"), "{profile}");
        assert!(
            profile.contains(&format!(
                "(deny file-read* file-write* (subpath \"{}\"))",
                super::quoted(&parent)
            )),
            "{profile}"
        );
        let again = super::profile(
            &set,
            "/tmp/rsia-exec",
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        );
        assert_eq!(profile, again);
    }

    #[test]
    fn a_full_disk_protected_profile_keeps_protected_write_rules_last() {
        use rsia_extension::{ProtectedEntry, ProtectedKind, ProtectedWritePlan};

        let root = tempfile::tempdir().unwrap();
        let ws = std::fs::canonicalize(root.path()).unwrap();
        let agents = ws.join("AGENTS.md");
        std::fs::write(&agents, "rules\n").unwrap();
        let mut set = ruleset();
        set.read = vec![ws.clone()];
        set.write = vec![ws.clone()];
        set.workspace_roots = vec![ws.clone()];
        set.read_scope = rsia_protocol::security::ReadScope::FullDisk;
        let plan = ProtectedWritePlan::new(
            1,
            "roots",
            "protected",
            ToolCallId::new().to_string(),
            vec![ProtectedEntry {
                path: agents.to_string_lossy().into_owned(),
                kind: ProtectedKind::File,
            }],
            Vec::new(),
        );
        let policy = ProfilePolicy {
            egress: crate::sandbox::NetworkEgress::Deny,
            proxy: None,
            allow_local_bind: false,
            scratch: ScratchTmp::Deny,
        };
        let path =
            write_protected_profile(&ws, &set, ws.to_str().unwrap(), &policy, &plan).unwrap();
        let profile = std::fs::read_to_string(path).unwrap();
        let allow = profile
            .find("(allow file-read*)\n")
            .expect("full-disk allow");
        let sensitive = profile
            .find("(deny file-read* file-write* (require-all (regex ")
            .expect("sensitive guard");
        let protected = profile
            .find(&format!(
                "(deny file-write* (literal \"{}\"))",
                super::quoted(&agents)
            ))
            .expect("protected write deny");
        assert!(allow < sensitive, "{profile}");
        assert!(sensitive < protected, "{profile}");
    }

    #[test]
    fn a_full_disk_read_only_ruleset_has_no_write_grants() {
        let root = tempfile::tempdir().unwrap();
        let ws = std::fs::canonicalize(root.path()).unwrap();
        let mut set = ruleset();
        set.mode = SandboxMode::ReadOnly;
        set.read = vec![ws.clone()];
        set.workspace_roots = vec![ws.clone()];
        set.read_scope = rsia_protocol::security::ReadScope::FullDisk;
        let profile = super::profile(
            &set,
            "/tmp/rsia-exec",
            crate::sandbox::NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        );
        assert!(profile.contains("(allow file-read*)\n"), "{profile}");
        assert!(
            !profile.contains(&format!(
                "(allow file-read* file-write* (subpath \"{}\"))",
                super::quoted(&ws)
            )),
            "{profile}"
        );
    }

    #[test]
    fn a_protected_write_deny_follows_the_workspace_carveout() {
        use rsia_extension::{ProtectedEntry, ProtectedKind, ProtectedWritePlan};

        let root = tempfile::tempdir().unwrap();
        let ws = std::fs::canonicalize(root.path()).unwrap();
        let agents = ws.join("AGENTS.md");
        std::fs::write(&agents, "rules\n").unwrap();
        let mut set = ruleset();
        set.read = vec![ws.clone()];
        set.write = vec![ws.clone()];
        set.workspace_roots = vec![ws.clone()];
        let plan = ProtectedWritePlan::new(
            1,
            "roots",
            "protected",
            ToolCallId::new().to_string(),
            vec![ProtectedEntry {
                path: agents.to_string_lossy().into_owned(),
                kind: ProtectedKind::File,
            }],
            Vec::new(),
        );
        let policy = ProfilePolicy {
            egress: crate::sandbox::NetworkEgress::Deny,
            proxy: None,
            allow_local_bind: false,
            scratch: ScratchTmp::Deny,
        };
        let path =
            write_protected_profile(&ws, &set, ws.to_str().unwrap(), &policy, &plan).unwrap();
        let profile = std::fs::read_to_string(path).unwrap();
        let carveout = profile
            .find(&format!(
                "(allow file-read* file-write* (subpath \"{}\"))",
                super::quoted(&ws)
            ))
            .expect("the workspace carveout");
        let protected = profile
            .find(&format!(
                "(deny file-write* (literal \"{}\"))",
                super::quoted(&agents)
            ))
            .expect("the protected write deny");
        assert!(carveout < protected, "{profile}");
    }
}
