//! Reversible registration, conflict handling, and audit records.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rsia_extension::{
    AuditKind, CallCtx, Completion, CompletionRequest, ContextContributor, ContextError,
    ContextRequest, ContributorId, DEGRADE_AFTER_PANICS, DeltaSink, Provider, ProviderError,
    ProviderId, RegistrationError, RegistrationHost, RegistrationKind, Sandbox, SandboxEnforcement,
    SandboxError, SandboxOutput, SandboxRequest, SeamFuture, Segment, ToolCall, ToolError, ToolId,
    ToolProvider, ToolQuery, ToolResult, ToolSource, ToolSpec,
};

/// A provider that never completes successfully.
struct FakeProvider {
    id: ProviderId,
}

impl FakeProvider {
    fn new(id: ProviderId) -> Self {
        Self { id }
    }
}

impl Provider for FakeProvider {
    fn id(&self) -> ProviderId {
        self.id.clone()
    }

    fn complete<'a>(
        &'a self,
        _req: CompletionRequest,
        _sink: &'a dyn DeltaSink,
        _ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        Box::pin(async move { Err(ProviderError::InternalError) })
    }
}

/// A contributor that contributes nothing.
struct FakeContributor {
    id: ContributorId,
}

impl FakeContributor {
    fn new(id: ContributorId) -> Self {
        Self { id }
    }
}

impl ContextContributor for FakeContributor {
    fn id(&self) -> ContributorId {
        self.id.clone()
    }

    fn priority(&self) -> u16 {
        0
    }

    fn budget_class(&self) -> rsia_extension::BudgetClass {
        rsia_extension::BudgetClass::Fixed
    }

    fn contribute(&self, _req: &ContextRequest) -> Result<Vec<Segment>, ContextError> {
        Ok(Vec::new())
    }
}

/// A tool provider that lists a fixed set and counts `list` calls.
struct FakeToolProvider {
    tools: Vec<ToolSpec>,
    list_calls: Arc<AtomicUsize>,
}

impl FakeToolProvider {
    fn new(tools: Vec<ToolSpec>) -> Self {
        Self {
            tools,
            list_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn list_calls(&self) -> usize {
        self.list_calls.load(Ordering::SeqCst)
    }
}

impl ToolProvider for FakeToolProvider {
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        self.tools.clone()
    }

    fn invoke(
        &self,
        _call: ToolCall,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        Box::pin(async move { Err(ToolError::InternalError) })
    }
}

/// A sandbox that succeeds without running anything.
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

fn tool_id(value: &str) -> ToolId {
    ToolId::new(value).unwrap()
}

fn provider_id(value: &str) -> ProviderId {
    ProviderId::new(value).unwrap()
}

fn contributor_id(value: &str) -> ContributorId {
    ContributorId::new(value).unwrap()
}

fn spec(id: &str) -> ToolSpec {
    ToolSpec::new(
        tool_id(id),
        format!("tool_{id}"),
        format!("tool {id}"),
        serde_json::json!({"type": "object"}),
        ToolSource::Builtin,
    )
}

fn tool(id: &str, name: &str) -> ToolSpec {
    ToolSpec::new(
        ToolId::new(id).unwrap(),
        name,
        format!("{name} description"),
        serde_json::json!({"type": "object", "properties": {}, "additionalProperties": false}),
        ToolSource::Builtin,
    )
}

#[test]
fn a_duplicate_wire_name_is_a_conflict_and_leaves_the_first_provider_intact() {
    let host = RegistrationHost::new(0);
    let first = host
        .register_tool_provider(
            "first",
            Arc::new(FakeToolProvider::new(vec![tool("a.one", "same")])),
        )
        .expect("first registration");
    let error = host
        .register_tool_provider(
            "second",
            Arc::new(FakeToolProvider::new(vec![tool("b.two", "same")])),
        )
        .err()
        .expect("duplicate wire name");
    assert!(matches!(
        error,
        RegistrationError::Conflict {
            kind: RegistrationKind::ToolProvider,
            ..
        }
    ));
    assert_eq!(host.tool_specs(first.id()).unwrap().len(), 1);
    assert_eq!(host.tool_id_by_name("same").unwrap().as_str(), "a.one");
    assert!(!host.has_tool(&ToolId::new("b.two").unwrap()));
}

#[test]
fn concurrent_registrations_of_one_wire_name_have_exactly_one_winner() {
    let host = RegistrationHost::new(0);
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for index in 0..2 {
        let host = host.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            host.register_tool_provider(
                &format!("provider-{index}"),
                Arc::new(FakeToolProvider::new(vec![tool(
                    &format!("tool.{index}"),
                    "shared_name",
                )])),
            )
        }));
    }
    // Keep each `Registration` alive so the winner is not disposed before the
    // losing thread has observed the wire name.
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    let winners = results.iter().filter(|result| result.is_ok()).count();
    assert_eq!(winners, 1);
    assert_eq!(host.tools(&ToolQuery::registration()).len(), 1);
}

#[test]
fn degrades_after_three_panics() {
    assert_eq!(DEGRADE_AFTER_PANICS, 3);
}

#[test]
fn registration_kind_orders_by_declaration_for_key_map_use() {
    // `RegistrationKind` keys a `BTreeMap` in the host, so its order must be
    // total and deterministic; declaration order is what the host relies on.
    let mut kinds = RegistrationKind::ALL;
    kinds.reverse();
    assert_ne!(kinds, RegistrationKind::ALL);
    kinds.sort();
    assert_eq!(kinds, RegistrationKind::ALL);
    assert!(RegistrationKind::Provider < RegistrationKind::ToolProvider);
    assert!(RegistrationKind::ToolProvider < RegistrationKind::Contributor);
    assert!(RegistrationKind::Contributor < RegistrationKind::Sandbox);
}

#[test]
fn dispose_is_idempotent_and_drop_after_dispose_is_silent() {
    let host = RegistrationHost::new(1);
    let provider = Arc::new(FakeToolProvider::new(vec![spec("t1")]));
    let as_trait: Arc<dyn ToolProvider> = provider.clone();

    let registration = host
        .register_tool_provider("mcp:test", as_trait)
        .expect("first registration succeeds");
    let id = registration.id();
    assert_eq!(provider.list_calls(), 1);
    assert!(host.is_registered(id));
    assert!(host.is_visible(id));
    assert_eq!(host.tools(&ToolQuery::registration()), vec![spec("t1")]);

    registration.dispose().expect("explicit dispose succeeds");
    assert!(!host.is_registered(id));
    assert!(host.tools(&ToolQuery::registration()).is_empty());

    // Disposing again, including through the host, stays a no-op.
    assert!(host.dispose(id).is_ok());
    assert!(host.dispose(id).is_ok());

    let audit = host.drain_audit();
    assert_eq!(
        audit
            .iter()
            .filter(|record| record.kind == AuditKind::Unregistered)
            .count(),
        1
    );
    assert!(host.drain_audit().is_empty());
}

#[test]
fn a_duplicate_provider_id_is_conflict_and_the_first_stays_usable() {
    let host = RegistrationHost::new(1);
    let id = provider_id("dup");
    let first = Arc::new(FakeProvider::new(id.clone()));

    let registration = host
        .register_provider(first.clone())
        .expect("first registration succeeds");

    let second = Arc::new(FakeProvider::new(id.clone()));
    let error = host
        .register_provider(second)
        .err()
        .expect("duplicate provider id is rejected");
    assert_eq!(
        error,
        RegistrationError::Conflict {
            kind: RegistrationKind::Provider,
            id: "dup".to_owned(),
        }
    );

    let Ok(resolved) = host.provider(&id) else {
        panic!("first provider stays usable");
    };
    let first_dyn: Arc<dyn Provider> = first.clone();
    assert!(Arc::ptr_eq(&resolved, &first_dyn));
    assert!(host.is_registered(registration.id()));
}

#[test]
fn a_conflicting_tool_provider_registers_nothing() {
    let host = RegistrationHost::new(1);
    let owned = spec("a");
    let other = spec("b");

    let first = host
        .register_tool_provider(
            "first",
            Arc::new(FakeToolProvider::new(vec![owned.clone()])),
        )
        .expect("first registration succeeds");
    let first_id = first.id();
    assert_eq!(first_id, 1);

    let second = Arc::new(FakeToolProvider::new(vec![other.clone(), owned.clone()]));
    let error = host
        .register_tool_provider("second", second.clone())
        .err()
        .expect("conflicting tool id is rejected");
    assert_eq!(
        error,
        RegistrationError::Conflict {
            kind: RegistrationKind::ToolProvider,
            id: "a".to_owned(),
        }
    );
    assert_eq!(second.list_calls(), 1, "list is called exactly once");

    assert_eq!(host.tools(&ToolQuery::registration()), vec![owned.clone()]);
    assert!(!host.is_registered(2));
    assert!(host.tool_specs(2).is_none());

    // The rejected registration consumed no id, so the next one gets 2.
    let third = host
        .register_contributor(Arc::new(FakeContributor::new(contributor_id("c"))))
        .expect("later registration succeeds");
    assert_eq!(third.id(), first_id + 1);
}

#[test]
fn registration_and_disposal_each_emit_one_audit_record() {
    let host = RegistrationHost::new(7);
    let registration = host
        .register_sandbox("builtin", Arc::new(FakeSandbox))
        .expect("sandbox registration succeeds");
    let id = registration.id();

    registration.dispose().expect("explicit dispose succeeds");

    let audit = host.drain_audit();
    assert_eq!(audit.len(), 2, "one record per event");

    assert_eq!(audit[0].kind, AuditKind::Registered);
    assert_eq!(audit[1].kind, AuditKind::Unregistered);
    assert_eq!(audit[0].registration_id, id);
    assert_eq!(audit[1].registration_id, id);
    assert_eq!(audit[0].source, "builtin");
    assert_eq!(audit[1].source, "builtin");
    assert_eq!(audit[0].object_kind, RegistrationKind::Sandbox);
    assert_eq!(audit[1].object_kind, RegistrationKind::Sandbox);
    assert_eq!(audit[0].generation, 7);
    assert_eq!(audit[1].generation, 7);
    assert_eq!(audit[0].event_kind(), "extension.registered");
    assert_eq!(audit[1].event_kind(), "extension.unregistered");
}

#[test]
fn ids_are_stable_unique_and_rejections_consume_none() {
    let host = RegistrationHost::new(0);

    let first = host
        .register_contributor(Arc::new(FakeContributor::new(contributor_id("one"))))
        .expect("first registration succeeds");
    assert_eq!(first.id(), 1);
    assert_eq!(first.id(), 1, "the id is stable across reads");

    let second = host
        .register_contributor(Arc::new(FakeContributor::new(contributor_id("two"))))
        .expect("second registration succeeds");
    assert_eq!(second.id(), 2);
    assert_ne!(first.id(), second.id());

    let error = host
        .register_contributor(Arc::new(FakeContributor::new(contributor_id("one"))))
        .err()
        .expect("duplicate contributor id is rejected");
    assert_eq!(
        error,
        RegistrationError::Conflict {
            kind: RegistrationKind::Contributor,
            id: "one".to_owned(),
        }
    );

    let third = host
        .register_contributor(Arc::new(FakeContributor::new(contributor_id("three"))))
        .expect("third registration succeeds");
    assert_eq!(third.id(), 3, "the rejection consumed no id");
}

#[test]
fn tools_are_sorted_by_id_and_truncated_independently_of_registration_order() {
    let host = RegistrationHost::new(1);

    let late = host
        .register_tool_provider(
            "late",
            Arc::new(FakeToolProvider::new(vec![spec("c"), spec("a")])),
        )
        .expect("late registration succeeds");
    assert_eq!(late.id(), 1);

    let early = host
        .register_tool_provider("early", Arc::new(FakeToolProvider::new(vec![spec("b")])))
        .expect("early registration succeeds");
    assert_eq!(early.id(), 2);

    assert_eq!(
        host.tools(&ToolQuery::registration()),
        vec![spec("a"), spec("b"), spec("c")]
    );

    let mut limited = ToolQuery::registration();
    limited.max = 2;
    assert_eq!(host.tools(&limited), vec![spec("a"), spec("b")]);

    assert_eq!(host.tool_specs(late.id()), Some(vec![spec("a"), spec("c")]));
    assert_eq!(host.tool_specs(early.id()), Some(vec![spec("b")]));
    assert_eq!(host.tool_specs(99), None);
}

#[test]
fn contributors_are_visible_and_sorted_by_id() {
    let host = RegistrationHost::new(1);

    let zulu = host
        .register_contributor(Arc::new(FakeContributor::new(contributor_id("zulu"))))
        .expect("registration succeeds");
    let alpha = host
        .register_contributor(Arc::new(FakeContributor::new(contributor_id("alpha"))))
        .expect("registration succeeds");

    let visible: Vec<ContributorId> = host
        .contributors()
        .iter()
        .map(|contributor| contributor.id())
        .collect();
    assert_eq!(
        visible,
        vec![contributor_id("alpha"), contributor_id("zulu")]
    );

    zulu.dispose().expect("dispose succeeds");
    let after: Vec<ContributorId> = host
        .contributors()
        .iter()
        .map(|contributor| contributor.id())
        .collect();
    assert_eq!(after, vec![contributor_id("alpha")]);
    assert!(host.is_registered(alpha.id()));
}

#[test]
fn missing_provider_and_sandbox_report_unavailable() {
    let host = RegistrationHost::new(1);

    assert_eq!(
        host.provider(&provider_id("nope")).err(),
        Some(ProviderError::ProviderUnavailable)
    );
    assert_eq!(host.sandbox().err(), Some(SandboxError::SandboxUnavailable));

    let registration = host
        .register_sandbox("builtin", Arc::new(FakeSandbox))
        .expect("sandbox registration succeeds");
    let Ok(sandbox) = host.sandbox() else {
        panic!("registered sandbox resolves");
    };
    assert_eq!(sandbox.enforcement(), SandboxEnforcement::Partial);

    registration.dispose().expect("dispose succeeds");
    assert_eq!(host.sandbox().err(), Some(SandboxError::SandboxUnavailable));
}

#[test]
fn a_bare_drop_unregisters_without_a_second_audit_record() {
    let host = RegistrationHost::new(1);
    {
        let registration = host
            .register_sandbox("builtin", Arc::new(FakeSandbox))
            .expect("sandbox registration succeeds");
        assert!(host.is_registered(registration.id()));
    }

    assert!(!host.is_registered(1));
    let audit = host.drain_audit();
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0].kind, AuditKind::Registered);
    assert_eq!(audit[1].kind, AuditKind::Unregistered);
}
