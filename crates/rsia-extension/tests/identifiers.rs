//! Identifiers and closed enums re-exported from the seam crate root.

use rsia_extension::{
    BudgetClass, Capability, ContributorId, ModuleId, ProviderId, RegistrationKind, ToolId,
};
use serde_json::json;

#[test]
fn newtypes_are_transparent_and_reject_empty() {
    let id = rsia_extension::ProviderId::new("openai").unwrap();
    assert_eq!(serde_json::to_string(&id).unwrap(), r#""openai""#);
    assert!(rsia_extension::ProviderId::new("").is_err());
}

#[test]
fn provider_id_round_trips_and_rejects_empty() {
    let id = ProviderId::new("openai").unwrap();
    assert_eq!(id.as_str(), "openai");
    assert_eq!(id.to_string(), "openai");
    assert_eq!(serde_json::to_string(&id).unwrap(), r#""openai""#);

    let back: ProviderId = serde_json::from_str(r#""openai""#).unwrap();
    assert_eq!(back, id);

    assert!(ProviderId::new("").is_err());
    assert!(serde_json::from_str::<ProviderId>(r#""""#).is_err());
}

#[test]
fn contributor_id_round_trips_and_rejects_empty() {
    let id = ContributorId::new("memory").unwrap();
    assert_eq!(id.as_str(), "memory");
    assert_eq!(id.to_string(), "memory");
    assert_eq!(serde_json::to_string(&id).unwrap(), r#""memory""#);

    let back: ContributorId = serde_json::from_str(r#""memory""#).unwrap();
    assert_eq!(back, id);

    assert!(ContributorId::new("").is_err());
    assert!(serde_json::from_str::<ContributorId>(r#""""#).is_err());

    // ContributorId is ordered; ToolId and ModuleId are not.
    assert!(ContributorId::new("a").unwrap() < ContributorId::new("b").unwrap());
}

#[test]
fn tool_id_round_trips_and_rejects_empty() {
    let id = ToolId::new("fs.read").unwrap();
    assert_eq!(id.as_str(), "fs.read");
    assert_eq!(id.to_string(), "fs.read");
    assert_eq!(serde_json::to_string(&id).unwrap(), r#""fs.read""#);

    let back: ToolId = serde_json::from_str(r#""fs.read""#).unwrap();
    assert_eq!(back, id);

    assert!(ToolId::new("").is_err());
    assert!(serde_json::from_str::<ToolId>(r#""""#).is_err());

    // Lexicographic ordering is what feature 44 promises.
    assert!(ToolId::new("a.b").unwrap() < ToolId::new("a.c").unwrap());
}

#[test]
fn module_id_round_trips_and_rejects_empty() {
    let id = ModuleId::new("wasm-echo").unwrap();
    assert_eq!(id.as_str(), "wasm-echo");
    assert_eq!(id.to_string(), "wasm-echo");
    assert_eq!(serde_json::to_string(&id).unwrap(), r#""wasm-echo""#);

    let back: ModuleId = serde_json::from_str(r#""wasm-echo""#).unwrap();
    assert_eq!(back, id);

    assert!(ModuleId::new("").is_err());
    assert!(serde_json::from_str::<ModuleId>(r#""""#).is_err());
}

#[test]
fn budget_class_wire_names() {
    let names: Vec<&str> = BudgetClass::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(names, ["fixed", "compressible", "elastic"]);

    for class in BudgetClass::ALL {
        assert_eq!(class.to_string(), class.as_str());
        assert_eq!(serde_json::to_value(class).unwrap(), json!(class.as_str()));
        let back: BudgetClass = serde_json::from_value(json!(class.as_str())).unwrap();
        assert_eq!(back, class);
    }
}

#[test]
fn registration_kind_wire_names() {
    let names: Vec<&str> = RegistrationKind::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(
        names,
        ["provider", "tool_provider", "contributor", "sandbox"]
    );

    for kind in RegistrationKind::ALL {
        assert_eq!(kind.to_string(), kind.as_str());
        assert_eq!(serde_json::to_value(kind).unwrap(), json!(kind.as_str()));
        let back: RegistrationKind = serde_json::from_value(json!(kind.as_str())).unwrap();
        assert_eq!(back, kind);
    }
}

#[test]
fn capability_wire_names() {
    let names: Vec<&str> = Capability::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(
        names,
        [
            "fs_read",
            "fs_write",
            "net_egress",
            "tool_invoke",
            "mcp_connect",
            "code_execute",
            "config_write",
            "memory_write",
            "agent_peer",
        ]
    );

    for capability in Capability::ALL {
        assert_eq!(capability.to_string(), capability.as_str());
        assert_eq!(
            serde_json::to_value(capability).unwrap(),
            json!(capability.as_str())
        );
        let back: Capability = serde_json::from_value(json!(capability.as_str())).unwrap();
        assert_eq!(back, capability);
    }
}

#[test]
fn unknown_enum_values_are_errors_not_fallbacks() {
    assert!(serde_json::from_value::<BudgetClass>(json!("elastic-ish")).is_err());
    assert!(serde_json::from_value::<RegistrationKind>(json!("sandboxes")).is_err());
    assert!(serde_json::from_value::<Capability>(json!("fs_read_write")).is_err());
}
