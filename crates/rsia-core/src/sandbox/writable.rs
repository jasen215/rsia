//! The effective writable roots one turn or invocation may write (spec 274).
//!
//! There is one resolver for the roots a process backend enforces and the
//! shell policy checks: workspace `Rw` roots, the explicit
//! `sandbox.extra_write_paths` operator roots, and the `Rw` invocation roots
//! the gate granted. The backend-owned private temp root is carried beside
//! them and derived per call from one shared component name.
//!
//! `ReadOnly` drops every write root. A root that does not exist still keeps
//! its lexical spelling here; the ruleset builder remains the place that
//! rejects a malformed configured root, while the shell policy can classify
//! against the same lexical view before the backend compiles it.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rsia_protocol::{RootMode, SandboxMode, ToolCallId};

use super::backend::bwrap::SELFTEST_TMP;
use super::ruleset::{canonical_if_present, dedupe, usable_external_root};
use super::types::SandboxBackend;
use crate::domain::WorkspaceRoot;
use crate::permissions::ExternalRoot;

/// The host directory that holds every per-call private directory.
#[must_use]
pub fn exec_base(data_root: &Path) -> PathBuf {
    data_root.join("tmp").join("exec")
}

/// A counter that makes a call without a tool-call id unique.
static EXEC_NONCE: AtomicU64 = AtomicU64::new(0);

/// The directory component for one call, shared by the gate and the backend.
///
/// A `ToolCallId` is a ULID today, but the component must not depend on that:
/// every byte outside `[A-Za-z0-9-]` is encoded as `_XX`, so the result can
/// never be `.`, `..`, or contain a separator. Encoding `_` itself keeps the
/// mapping injective.
#[must_use]
pub fn exec_component(call_id: Option<&ToolCallId>) -> String {
    let Some(id) = call_id else {
        return nonce_component();
    };
    let sanitized = sanitize_component(&id.to_string());
    if sanitized.is_empty() {
        nonce_component()
    } else {
        sanitized
    }
}

fn nonce_component() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        EXEC_NONCE.fetch_add(1, Ordering::Relaxed)
    )
}

pub(crate) fn sanitize_component(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for byte in id.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'-' {
            out.push(char::from(byte));
        } else {
            out.push('_');
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

/// Where the child sees its private temp directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TempChildPath {
    /// The host per-call directory itself (Seatbelt has no mount namespace).
    PerCallHost,
    /// A fixed path inside the backend's mount namespace (Bubblewrap `/tmp`).
    Fixed(&'static str),
}

/// The backend-owned private temp base for one turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateTempRoot {
    /// The host directory whose per-call child is created by the backend.
    pub host_base: PathBuf,
    /// The path the child sees as `TMPDIR`, `TMP`, and `TEMP`.
    pub child: TempChildPath,
}

impl PrivateTempRoot {
    /// The private temp base a backend owns, or `None` when it has none.
    #[must_use]
    pub fn for_backend(backend: SandboxBackend, data_root: &Path) -> Option<Self> {
        let host_base = exec_base(data_root);
        match backend {
            SandboxBackend::Bubblewrap => Some(Self {
                host_base,
                child: TempChildPath::Fixed(SELFTEST_TMP),
            }),
            SandboxBackend::Seatbelt => Some(Self {
                host_base,
                child: TempChildPath::PerCallHost,
            }),
            _ => None,
        }
    }

    /// The host directory one call owns under this base.
    #[must_use]
    pub fn host_for(&self, call_id: Option<&ToolCallId>) -> PathBuf {
        self.host_base.join(exec_component(call_id))
    }
}

/// One turn's effective writable roots and their stable fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveWritableRoots {
    /// Workspace `Rw` roots, canonical when they exist.
    pub workspace: Vec<PathBuf>,
    /// Explicit `sandbox.extra_write_paths` operator roots.
    pub extra: Vec<PathBuf>,
    /// `Rw` invocation roots the gate granted.
    pub external: Vec<PathBuf>,
    /// The backend's private temp base, absent on Host and `ReadOnly`.
    pub private_temp: Option<PrivateTempRoot>,
    /// The mode this snapshot was resolved for.
    pub mode: SandboxMode,
    /// A digest of every writable source, for the audit and policy key.
    pub fingerprint: String,
}

impl EffectiveWritableRoots {
    /// Resolve the one writable-root view for this turn or invocation.
    #[must_use]
    pub fn resolve(
        workspace_roots: &[WorkspaceRoot],
        mode: SandboxMode,
        extra_write_paths: &[PathBuf],
        external: &[ExternalRoot],
        private_temp: Option<PrivateTempRoot>,
    ) -> Self {
        let writable = !matches!(mode, SandboxMode::ReadOnly);
        let workspace = if writable {
            workspace_roots
                .iter()
                .filter(|root| root.mode == RootMode::Rw)
                .map(|root| resolve_root(&root.path))
                .collect()
        } else {
            Vec::new()
        };
        let extra = if writable {
            extra_write_paths
                .iter()
                .map(|path| resolve_root(path))
                .collect()
        } else {
            Vec::new()
        };
        let external = if writable {
            external
                .iter()
                .filter(|root| root.mode == RootMode::Rw)
                .filter_map(|root| usable_external_root(&root.path))
                .collect()
        } else {
            Vec::new()
        };
        // A ReadOnly turn never gains a writable private temp through this
        // snapshot. The backend may still need a scratch directory to run a
        // tool, but it is not part of the writable roots the gate approves.
        let private_temp = if writable { private_temp } else { None };
        let fingerprint = fingerprint(&workspace, &extra, &external, private_temp.as_ref(), mode);
        Self {
            workspace,
            extra,
            external,
            private_temp,
            mode,
            fingerprint,
        }
    }

    /// Attach the selected backend's private temp to a frozen snapshot.
    ///
    /// The workspace, extra, and external roots are copied as-is; no path
    /// resolver runs again. Host and `ReadOnly` snapshots keep no private temp.
    #[must_use]
    pub fn for_backend(self, backend: SandboxBackend, data_root: &Path) -> Self {
        let private_temp = if self.mode == SandboxMode::ReadOnly {
            None
        } else {
            PrivateTempRoot::for_backend(backend, data_root)
        };
        let fingerprint = fingerprint(
            &self.workspace,
            &self.extra,
            &self.external,
            private_temp.as_ref(),
            self.mode,
        );
        Self {
            private_temp,
            fingerprint,
            ..self
        }
    }

    /// Every writable root except the per-call private temp directory.
    #[must_use]
    pub fn write_roots(&self) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        roots.extend(self.workspace.iter().cloned());
        roots.extend(self.extra.iter().cloned());
        roots.extend(self.external.iter().cloned());
        dedupe(&mut roots);
        roots
    }

    /// Whether the snapshot grants any write at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.write_roots().is_empty() && self.private_temp.is_none()
    }
}

/// The write roots without the private temp, for a builder that only needs
/// the static mount set (`RuleSet`).
#[must_use]
pub fn write_roots(
    workspace_roots: &[WorkspaceRoot],
    extra_write_paths: &[PathBuf],
    external: &[ExternalRoot],
    mode: SandboxMode,
) -> Vec<PathBuf> {
    EffectiveWritableRoots::resolve(workspace_roots, mode, extra_write_paths, external, None)
        .write_roots()
}

/// A canonical root when it exists, its lexical spelling otherwise.
fn resolve_root(path: &Path) -> PathBuf {
    canonical_if_present(path).unwrap_or_else(|| path.to_path_buf())
}

pub(crate) fn fingerprint(
    workspace: &[PathBuf],
    extra: &[PathBuf],
    external: &[PathBuf],
    private_temp: Option<&PrivateTempRoot>,
    mode: SandboxMode,
) -> String {
    let temp = private_temp.map(|temp| {
        let child = match temp.child {
            TempChildPath::PerCallHost => "per_call_host".to_owned(),
            TempChildPath::Fixed(path) => path.to_owned(),
        };
        serde_json::json!({
            "host_base": temp.host_base.to_string_lossy(),
            "child": child,
        })
    });
    let material = serde_json::json!({
        "workspace": paths_json(workspace),
        "extra": paths_json(extra),
        "external": paths_json(external),
        "private_temp": temp,
        "mode": mode.as_str(),
    });
    crate::context::blob_of(crate::context::canonical_json(&material).as_bytes())
        .as_str()
        .to_owned()
}

fn paths_json(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect()
}
