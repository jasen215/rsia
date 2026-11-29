//! Reversible registration and the audit trail it produces.
//!
//! The host owns every registered implementation behind one mutex. A
//! [`Registration`] is a handle that names one entry in that table: it exposes
//! the entry's id and is the only semantic way to remove it. [`Drop`] is a
//! fallback so a forgotten handle does not leak the entry; it runs the same
//! removal path and, like every other failure there, can only be recorded in
//! the audit trail.
//!
//! Ordering is fixed here, not by insertion order: [`RegistrationHost::tools`]
//! sorts by `ToolId` and [`RegistrationHost::contributors`] sorts by
//! `ContributorId`. Feature 34 refines the contributor order afterwards with
//! channel, segment order, priority, and source; the seam only guarantees the
//! stable base order.
//!
//! Conflict detection is all-or-nothing. A rejected registration consumes no
//! id, writes no key, and pushes no audit record, so a retry after fixing the
//! spec starts from the same state. A tool provider is checked tool by tool
//! before anything is inserted, which is why `list` is called exactly once at
//! registration time and its result is frozen into the entry.
//!
//! The mutex is never unwrapped. A poisoned lock is reported as
//! `CleanupFailed` by `dispose` and recorded as `DisposeFailed`; reads still
//! recover the inner state, because refusing to read would turn a panic in an
//! unrelated extension into a kernel-wide outage.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use crate::context::ContextContributor;
use crate::enums::RegistrationKind;
use crate::error::{DisposeError, ProviderError, RegistrationError, SandboxError, ToolError};
use crate::ids::{ProviderId, ToolId};
use crate::provider::Provider;
use crate::sandbox::Sandbox;
use crate::tool::{ToolProvider, ToolQuery, ToolSpec};

/// How many panics take a registration out of the visible set.
///
/// The count is per registration and never resets. The constant lives here
/// because the audit record that announces the transition is produced by this
/// module.
pub const DEGRADE_AFTER_PANICS: u32 = 3;

/// Which registration event an audit record describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditKind {
    /// A registration was inserted.
    Registered,
    /// A registration was removed.
    Unregistered,
    /// Removal failed and the entry may still be present.
    DisposeFailed,
    /// The implementation panicked often enough to leave the visible set.
    Degraded,
}

/// One immutable audit record.
///
/// `source` is the caller-supplied source for tool providers and sandboxes and
/// the object's own identifier for providers and contributors, so every record
/// can be traced back to the code that registered the object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationAudit {
    /// What happened.
    pub kind: AuditKind,
    /// The registration the event belongs to.
    pub registration_id: u64,
    /// The source that registered the object, or the object's identifier.
    pub source: String,
    /// Which registry the object belongs to.
    pub object_kind: RegistrationKind,
    /// The host generation in force when the event happened.
    pub generation: u64,
}

impl RegistrationAudit {
    /// The event name used on the wire and in logs.
    #[must_use]
    pub fn event_kind(&self) -> &'static str {
        match self.kind {
            AuditKind::Registered => "extension.registered",
            AuditKind::Unregistered => "extension.unregistered",
            AuditKind::DisposeFailed => "extension.dispose_failed",
            AuditKind::Degraded => "extension.degraded",
        }
    }
}

/// The implementation behind one entry.
///
/// Every variant keeps its `Arc` alive for the entry's lifetime. Dispatch
/// clones the `Arc` out of the entry before it awaits anything.
enum RegisteredObject {
    Provider(Arc<dyn Provider>),
    Contributor(Arc<dyn ContextContributor>),
    ToolProvider(Arc<dyn ToolProvider>),
    Sandbox(Arc<dyn Sandbox>),
}

impl RegisteredObject {
    fn kind(&self) -> RegistrationKind {
        match self {
            Self::Provider(_) => RegistrationKind::Provider,
            Self::Contributor(_) => RegistrationKind::Contributor,
            Self::ToolProvider(_) => RegistrationKind::ToolProvider,
            Self::Sandbox(_) => RegistrationKind::Sandbox,
        }
    }
}

struct Entry {
    source: String,
    kind: RegistrationKind,
    object: RegisteredObject,
    visible: bool,
    /// Panics observed for this registration. Never reset; the third one takes
    /// the entry out of the visible set.
    panics: u32,
    tools: Vec<ToolSpec>,
}

struct State {
    next_id: u64,
    entries: BTreeMap<u64, Entry>,
    keys: BTreeMap<(RegistrationKind, String), u64>,
    tool_names: BTreeMap<String, u64>,
    audit: Vec<RegistrationAudit>,
}

impl State {
    fn new() -> Self {
        Self {
            next_id: 1,
            entries: BTreeMap::new(),
            keys: BTreeMap::new(),
            tool_names: BTreeMap::new(),
            audit: Vec::new(),
        }
    }

    fn push_audit(
        &mut self,
        kind: AuditKind,
        registration_id: u64,
        entry: &Entry,
        generation: u64,
    ) {
        self.audit.push(RegistrationAudit {
            kind,
            registration_id,
            source: entry.source.clone(),
            object_kind: entry.kind,
            generation,
        });
    }
}

struct HostInner {
    generation: u64,
    state: Mutex<State>,
}

impl HostInner {
    /// Locks the state, reporting failure instead of unwrapping.
    fn try_lock(&self) -> Result<MutexGuard<'_, State>, ()> {
        self.state.lock().map_err(|_| ())
    }

    /// Locks the state for a read, recovering a poisoned lock.
    fn lock_recovered(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn poisoned_registration() -> RegistrationError {
        RegistrationError::InvalidSpec {
            message: "registration lock poisoned".to_owned(),
        }
    }

    fn poisoned_dispose(registration_id: u64) -> DisposeError {
        DisposeError {
            registration_id,
            message: "registration lock poisoned".to_owned(),
        }
    }

    /// Removes one entry and every key that points at it.
    ///
    /// Returns the removed entry so the caller can drop it outside the lock.
    /// The audit record is written before the entry leaves the table, so the
    /// record and the removal cannot disagree.
    fn remove(&self, registration_id: u64) -> Result<Option<Entry>, DisposeError> {
        let mut state = match self.try_lock() {
            Ok(state) => state,
            Err(()) => {
                // Recover just enough to describe the failure accurately.
                let mut state = self.lock_recovered();
                let (source, object_kind) = match state.entries.get_mut(&registration_id) {
                    Some(entry) => {
                        // A failed disposal must still hide the entry from the
                        // kernel, even though the cleanup itself failed.
                        entry.visible = false;
                        (entry.source.clone(), entry.kind)
                    }
                    None => (String::new(), RegistrationKind::Provider),
                };
                state.audit.push(RegistrationAudit {
                    kind: AuditKind::DisposeFailed,
                    registration_id,
                    source,
                    object_kind,
                    generation: self.generation,
                });
                return Err(Self::poisoned_dispose(registration_id));
            }
        };

        let Some(entry) = state.entries.get(&registration_id) else {
            return Ok(None);
        };
        let source = entry.source.clone();
        let object_kind = entry.kind;

        state.audit.push(RegistrationAudit {
            kind: AuditKind::Unregistered,
            registration_id,
            source,
            object_kind,
            generation: self.generation,
        });
        // Rebuild the key map without the removed id. Keys are derived from
        // the entry, so this cannot leave a stale key behind.
        state.keys.retain(|_, owner| *owner != registration_id);
        state
            .tool_names
            .retain(|_, owner| *owner != registration_id);
        Ok(state.entries.remove(&registration_id))
    }
}

/// A handle for one registration.
///
/// The handle is not `Clone`: exactly one owner decides when the semantic
/// unregister happens. It holds a weak reference, so it never keeps the host
/// alive, and it records that it has disposed so `Drop` after `dispose` is a
/// silent no-op.
#[must_use = "dropping a Registration immediately unregisters the entry"]
pub struct Registration {
    host: Weak<HostInner>,
    id: u64,
    disposed: AtomicBool,
}

impl Registration {
    /// The id assigned at registration time. Stable for the handle's lifetime.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Removes the registration and releases the implementation.
    ///
    /// # Errors
    ///
    /// Returns [`DisposeError`] when the host lock is poisoned. Disposing
    /// twice, or disposing after the host is gone, returns `Ok(())`.
    pub fn dispose(self) -> Result<(), DisposeError> {
        self.dispose_inner()
    }

    fn dispose_inner(&self) -> Result<(), DisposeError> {
        if self.disposed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let Some(host) = self.host.upgrade() else {
            // The host outlives every registration it hands out in practice;
            // if it is gone, there is no table left to clean.
            return Ok(());
        };
        let removed = host.remove(self.id)?;
        // The implementation is dropped after the lock is released.
        drop(removed);
        Ok(())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        // Failures are recorded in the audit trail by `HostInner::remove`;
        // `Drop` has nowhere else to report them and must not panic.
        let _ = self.dispose_inner();
    }
}

/// Owns the registration table and its audit trail.
///
/// Cloning a host shares the same table. Every method on the host takes
/// `&self`; the mutex serializes access.
#[derive(Clone)]
pub struct RegistrationHost {
    inner: Arc<HostInner>,
}

impl RegistrationHost {
    /// Creates an empty host for one kernel generation.
    #[must_use]
    pub fn new(generation: u64) -> Self {
        Self {
            inner: Arc::new(HostInner {
                generation,
                state: Mutex::new(State::new()),
            }),
        }
    }

    /// The generation this host was created for.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.generation
    }

    /// Registers a provider under its own `ProviderId`.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` when another provider already owns the id.
    pub fn register_provider(
        &self,
        provider: Arc<dyn Provider>,
    ) -> Result<Registration, RegistrationError> {
        let key = provider.id().as_str().to_owned();
        let source = key.clone();
        let mut state = self
            .inner
            .try_lock()
            .map_err(|()| HostInner::poisoned_registration())?;

        if state
            .keys
            .contains_key(&(RegistrationKind::Provider, key.clone()))
        {
            return Err(conflict(RegistrationKind::Provider, key));
        }

        Ok(self.insert(
            &mut state,
            source,
            RegistrationKind::Provider,
            RegisteredObject::Provider(provider),
            Vec::new(),
        ))
    }

    /// Registers a contributor under its own `ContributorId`.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` when another contributor already owns the id.
    pub fn register_contributor(
        &self,
        contributor: Arc<dyn ContextContributor>,
    ) -> Result<Registration, RegistrationError> {
        let key = contributor.id().as_str().to_owned();
        let source = key.clone();
        let mut state = self
            .inner
            .try_lock()
            .map_err(|()| HostInner::poisoned_registration())?;

        if state
            .keys
            .contains_key(&(RegistrationKind::Contributor, key.clone()))
        {
            return Err(conflict(RegistrationKind::Contributor, key));
        }

        Ok(self.insert(
            &mut state,
            source,
            RegistrationKind::Contributor,
            RegisteredObject::Contributor(contributor),
            Vec::new(),
        ))
    }

    /// Registers a tool provider and freezes the specs it lists.
    ///
    /// `list` is called exactly once, with [`ToolQuery::registration`], before
    /// taking the lock. Every tool id is checked before anything is inserted:
    /// a conflict at any position rejects the whole registration.
    ///
    /// # Errors
    ///
    /// Returns `Conflict { kind: ToolProvider, .. }` when any listed tool id is
    /// already registered, or when the provider lists the same id twice.
    pub fn register_tool_provider(
        &self,
        source: &str,
        provider: Arc<dyn ToolProvider>,
    ) -> Result<Registration, RegistrationError> {
        let tools = provider.list(&ToolQuery::registration());
        let mut state = self
            .inner
            .try_lock()
            .map_err(|()| HostInner::poisoned_registration())?;

        let mut seen_ids = BTreeSet::new();
        let mut seen_names = BTreeSet::new();
        for tool in &tools {
            let id_key = tool.id.as_str().to_owned();
            let name_key = tool.name.clone();
            let id_taken = state
                .keys
                .contains_key(&(RegistrationKind::ToolProvider, id_key.clone()));
            if id_taken
                || !seen_ids.insert(id_key.clone())
                || state.tool_names.contains_key(&name_key)
                || !seen_names.insert(name_key.clone())
            {
                return Err(conflict(RegistrationKind::ToolProvider, id_key));
            }
        }

        let registration = self.insert(
            &mut state,
            source.to_owned(),
            RegistrationKind::ToolProvider,
            RegisteredObject::ToolProvider(provider),
            tools.clone(),
        );
        let registration_id = registration.id();
        for tool in tools {
            state.keys.insert(
                (RegistrationKind::ToolProvider, tool.id.as_str().to_owned()),
                registration_id,
            );
            state.tool_names.insert(tool.name.clone(), registration_id);
        }
        Ok(registration)
    }

    /// Registers a sandbox under the caller's `source`.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` when a sandbox is already registered under `source`.
    pub fn register_sandbox(
        &self,
        source: &str,
        sandbox: Arc<dyn Sandbox>,
    ) -> Result<Registration, RegistrationError> {
        let key = source.to_owned();
        let mut state = self
            .inner
            .try_lock()
            .map_err(|()| HostInner::poisoned_registration())?;

        if state
            .keys
            .contains_key(&(RegistrationKind::Sandbox, key.clone()))
        {
            return Err(conflict(RegistrationKind::Sandbox, key));
        }

        Ok(self.insert(
            &mut state,
            key,
            RegistrationKind::Sandbox,
            RegisteredObject::Sandbox(sandbox),
            Vec::new(),
        ))
    }

    /// Inserts a pre-checked entry, consuming one id and one audit record.
    fn insert(
        &self,
        state: &mut MutexGuard<'_, State>,
        source: String,
        kind: RegistrationKind,
        object: RegisteredObject,
        tools: Vec<ToolSpec>,
    ) -> Registration {
        let registration_id = state.next_id;
        state.next_id += 1;

        let key = source.clone();
        debug_assert_eq!(object.kind(), kind);
        let entry = Entry {
            source,
            kind,
            object,
            visible: true,
            panics: 0,
            tools,
        };
        state.push_audit(
            AuditKind::Registered,
            registration_id,
            &entry,
            self.inner.generation,
        );
        state.entries.insert(registration_id, entry);
        // Providers, contributors, and sandboxes key by their own id; a tool
        // provider's per-tool keys are inserted by the caller.
        if kind != RegistrationKind::ToolProvider {
            state.keys.insert((kind, key), registration_id);
        }

        Registration {
            host: Arc::downgrade(&self.inner),
            id: registration_id,
            disposed: AtomicBool::new(false),
        }
    }

    /// Removes a registration by id.
    ///
    /// # Errors
    ///
    /// Returns [`DisposeError`] when the host lock is poisoned. An absent id is
    /// not an error: disposal is idempotent.
    pub fn dispose(&self, registration_id: u64) -> Result<(), DisposeError> {
        let removed = self.inner.remove(registration_id)?;
        drop(removed);
        Ok(())
    }

    /// Reports whether the id is in the table, including degraded entries.
    #[must_use]
    pub fn is_registered(&self, registration_id: u64) -> bool {
        self.inner
            .lock_recovered()
            .entries
            .contains_key(&registration_id)
    }

    /// Reports whether the id may be observed by the kernel.
    ///
    /// A degraded registration stays registered but stops being visible, so
    /// this is false for it while [`Self::is_registered`] stays true.
    #[must_use]
    pub fn is_visible(&self, registration_id: u64) -> bool {
        self.inner
            .lock_recovered()
            .entries
            .get(&registration_id)
            .is_some_and(|entry| entry.visible)
    }

    /// Takes every audit record accumulated so far.
    ///
    /// The host keeps no copy, so the caller owns delivery.
    #[must_use]
    pub fn drain_audit(&self) -> Vec<RegistrationAudit> {
        std::mem::take(&mut self.inner.lock_recovered().audit)
    }

    /// Every visible tool spec, sorted by `ToolId` and truncated to `max`.
    #[must_use]
    pub fn tools(&self, query: &ToolQuery) -> Vec<ToolSpec> {
        let state = self.inner.lock_recovered();
        let mut specs: Vec<&ToolSpec> = state
            .entries
            .values()
            .filter(|entry| entry.visible)
            .flat_map(|entry| entry.tools.iter())
            .collect();

        specs.sort_by(|left, right| left.id.cmp(&right.id));
        specs.truncate(query.max);
        specs.into_iter().cloned().collect()
    }

    /// The frozen specs of one tool-provider registration, sorted by `ToolId`.
    ///
    /// Returns `None` when the id is absent, disposed, degraded, or belongs to
    /// another registration kind.
    #[must_use]
    pub fn tool_specs(&self, registration_id: u64) -> Option<Vec<ToolSpec>> {
        let state = self.inner.lock_recovered();
        let entry = state.entries.get(&registration_id)?;
        if !entry.visible || entry.kind != RegistrationKind::ToolProvider {
            return None;
        }
        let mut specs = entry.tools.clone();
        drop(state);

        specs.sort_by(|left, right| left.id.cmp(&right.id));
        Some(specs)
    }

    /// Resolves a visible tool id from its model-facing wire name.
    ///
    /// A name only resolves when its owning registration is a visible tool
    /// provider, so a disposed or degraded registration never answers.
    #[must_use]
    pub fn tool_id_by_name(&self, name: &str) -> Option<ToolId> {
        let state = self.inner.lock_recovered();
        let registration_id = *state.tool_names.get(name)?;
        let entry = state.entries.get(&registration_id)?;
        if !entry.visible || entry.kind != RegistrationKind::ToolProvider {
            return None;
        }
        entry
            .tools
            .iter()
            .find(|spec| spec.name == name)
            .map(|spec| spec.id.clone())
    }

    /// Reports whether a tool id belongs to a visible tool-provider entry.
    #[must_use]
    pub fn has_tool(&self, id: &ToolId) -> bool {
        let state = self.inner.lock_recovered();
        state
            .keys
            .get(&(RegistrationKind::ToolProvider, id.as_str().to_owned()))
            .and_then(|owner| state.entries.get(owner))
            .is_some_and(|entry| entry.visible)
    }

    /// Every visible contributor, sorted by `ContributorId`.
    #[must_use]
    pub fn contributors(&self) -> Vec<Arc<dyn ContextContributor>> {
        let state = self.inner.lock_recovered();
        let mut contributors: Vec<Arc<dyn ContextContributor>> = state
            .entries
            .values()
            .filter(|entry| entry.visible)
            .filter_map(|entry| match &entry.object {
                RegisteredObject::Contributor(contributor) => Some(Arc::clone(contributor)),
                _ => None,
            })
            .collect();
        drop(state);

        contributors.sort_by_cached_key(|contributor| contributor.id());
        contributors
    }

    /// Resolves a visible provider by id.
    ///
    /// The two failure states are deliberately distinct: an id that was never
    /// registered or was disposed is `ProviderUnavailable`, while a provider
    /// that panicked often enough to degrade is still registered, so it reports
    /// `InternalError`. A caller can therefore tell "no such route" apart from
    /// "the route exists but is broken", which is what dispatch does as well.
    ///
    /// # Errors
    ///
    /// Returns `ProviderUnavailable` when no provider has that id, and
    /// `InternalError` when the provider is degraded.
    pub fn provider(&self, id: &ProviderId) -> Result<Arc<dyn Provider>, ProviderError> {
        self.provider_entry(id)
            .map(|(_registration_id, provider)| provider)
    }

    /// Resolves a provider for dispatch and returns its registration id.
    ///
    /// The id is what a caught panic is reported against, so the caller needs
    /// it alongside the `Arc`.
    ///
    /// # Errors
    ///
    /// Returns `ProviderUnavailable` when the id is absent or was disposed, and
    /// `InternalError` when the entry is present but degraded.
    pub(crate) fn provider_entry(
        &self,
        id: &ProviderId,
    ) -> Result<(u64, Arc<dyn Provider>), ProviderError> {
        let state = self.inner.lock_recovered();
        let Some(registration_id) = state
            .keys
            .get(&(RegistrationKind::Provider, id.as_str().to_owned()))
            .copied()
        else {
            return Err(ProviderError::ProviderUnavailable);
        };
        match state.entries.get(&registration_id) {
            Some(entry) if entry.visible => match &entry.object {
                RegisteredObject::Provider(provider) => Ok((registration_id, Arc::clone(provider))),
                _ => Err(ProviderError::ProviderUnavailable),
            },
            Some(_) => Err(ProviderError::InternalError),
            None => Err(ProviderError::ProviderUnavailable),
        }
    }

    /// Resolves a registered tool's provider and returns its registration id.
    ///
    /// The tool id is looked up in the per-tool key map, so every tool a
    /// provider lists resolves back to the one registration that owns it.
    ///
    /// # Errors
    ///
    /// Returns `ToolNotFound` when no registration owns the tool id, and
    /// `Degraded` when the owning registration left the visible set.
    pub(crate) fn tool_entry(
        &self,
        id: &ToolId,
    ) -> Result<(u64, Arc<dyn ToolProvider>), ToolError> {
        let state = self.inner.lock_recovered();
        let Some(registration_id) = state
            .keys
            .get(&(RegistrationKind::ToolProvider, id.as_str().to_owned()))
            .copied()
        else {
            return Err(ToolError::ToolNotFound);
        };
        match state.entries.get(&registration_id) {
            Some(entry) if entry.visible => match &entry.object {
                RegisteredObject::ToolProvider(provider) => {
                    Ok((registration_id, Arc::clone(provider)))
                }
                _ => Err(ToolError::ToolNotFound),
            },
            Some(_) => Err(ToolError::Degraded),
            None => Err(ToolError::ToolNotFound),
        }
    }

    /// Resolves the registered sandbox, if any is visible.
    ///
    /// Registrations are keyed per source, so several sandboxes may coexist;
    /// resolution returns the visible one with the lowest registration id.
    ///
    /// As with [`Self::provider`], the two failure states are distinct: no
    /// registered sandbox and a disposed sandbox are `SandboxUnavailable`,
    /// while a degraded one is still registered and reports `InternalError`.
    ///
    /// # Errors
    ///
    /// Returns `SandboxUnavailable` when no visible sandbox is registered, and
    /// `InternalError` when the only registered sandbox is degraded.
    pub fn sandbox(&self) -> Result<Arc<dyn Sandbox>, SandboxError> {
        self.sandbox_entry()
            .map(|(_registration_id, sandbox)| sandbox)
    }

    /// Resolves the sandbox for dispatch and returns its registration id.
    ///
    /// # Errors
    ///
    /// Returns `SandboxUnavailable` when no sandbox is registered, and
    /// `InternalError` when the registered sandbox is degraded.
    pub(crate) fn sandbox_entry(&self) -> Result<(u64, Arc<dyn Sandbox>), SandboxError> {
        let state = self.inner.lock_recovered();
        let mut degraded = false;
        for (registration_id, entry) in &state.entries {
            if entry.kind != RegistrationKind::Sandbox {
                continue;
            }
            match (&entry.object, entry.visible) {
                (RegisteredObject::Sandbox(sandbox), true) => {
                    return Ok((*registration_id, Arc::clone(sandbox)));
                }
                (RegisteredObject::Sandbox(_), false) => degraded = true,
                _ => {}
            }
        }
        if degraded {
            Err(SandboxError::InternalError)
        } else {
            Err(SandboxError::SandboxUnavailable)
        }
    }

    /// Counts one caught panic against a registration.
    ///
    /// The count never resets. At [`DEGRADE_AFTER_PANICS`] the entry leaves the
    /// visible set, stays registered, and announces itself exactly once with a
    /// [`AuditKind::Degraded`] record. A panic against an absent id is ignored:
    /// the entry was disposed while the call was in flight.
    pub(crate) fn record_panic(&self, registration_id: u64) {
        let mut state = self.inner.lock_recovered();
        let Some(entry) = state.entries.get_mut(&registration_id) else {
            return;
        };
        entry.panics = entry.panics.saturating_add(1);
        if entry.panics < DEGRADE_AFTER_PANICS || !entry.visible {
            return;
        }
        entry.visible = false;
        let source = entry.source.clone();
        let object_kind = entry.kind;
        state.audit.push(RegistrationAudit {
            kind: AuditKind::Degraded,
            registration_id,
            source,
            object_kind,
            generation: self.inner.generation,
        });
    }
}

fn conflict(kind: RegistrationKind, id: String) -> RegistrationError {
    RegistrationError::Conflict { kind, id }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::CallCtx;
    use crate::future::SeamFuture;
    use crate::sandbox::{SandboxEnforcement, SandboxOutput, SandboxRequest};

    /// A sandbox that runs nothing; used only to populate one entry.
    struct FakeSandbox;

    impl Sandbox for FakeSandbox {
        fn execute(
            &self,
            _req: SandboxRequest,
            _ctx: &CallCtx<'_>,
        ) -> SeamFuture<'_, Result<SandboxOutput, SandboxError>> {
            Box::pin(async move { Ok(SandboxOutput::new(0, Vec::new(), Vec::new())) })
        }

        fn enforcement(&self) -> SandboxEnforcement {
            SandboxEnforcement::Partial
        }
    }

    #[test]
    fn dispose_marks_entry_invisible_when_the_lock_is_poisoned() {
        let host = RegistrationHost::new(0);
        let registration = host
            .register_sandbox("poisoned", Arc::new(FakeSandbox))
            .unwrap();
        let id = registration.id();
        assert!(host.is_visible(id));

        // Poison the state mutex by panicking while it is held, then catch the
        // panic at the join so it does not abort the test.
        let inner = Arc::clone(&host.inner);
        let poisoner = std::thread::spawn(move || {
            let _guard = inner.state.lock().unwrap();
            panic!("poison the registration lock");
        });
        assert!(poisoner.join().is_err(), "the poisoner thread must panic");

        // `dispose` now fails on the poisoned lock, but must still hide the
        // entry and record the failure in the audit trail.
        assert!(matches!(host.dispose(id), Err(DisposeError { .. })));
        assert!(
            !host.is_visible(id),
            "a failed disposal must still mark the entry invisible"
        );
        assert!(
            host.drain_audit()
                .iter()
                .any(|record| record.kind == AuditKind::DisposeFailed),
            "a failed disposal must record `DisposeFailed`"
        );
    }
}
