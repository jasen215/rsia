//! Spec 305 acceptance for the `permission.request` tool definition: the wire
//! shape, the schema subset, the catalog ceiling (23), and `KNOWN_TOOL_IDS`.

use rsia_core::sandbox::KNOWN_TOOL_IDS;
use rsia_core::tools::{
    MAX_BUILTIN_TOOLS, MAX_PERMISSION_REQUEST_ENTRIES, PERMISSION_REQUEST_ID,
    PERMISSION_REQUEST_NAME, PermissionRequestAccess, PermissionRequestArgs, builtin_tool_specs,
    parse_args, permission_request_spec, render_output, validate_tool_schema,
};
use rsia_extension::{Capability, ToolSource};

#[test]
fn t_01_the_spec_carries_the_frozen_shape_and_a_valid_schema() {
    let spec = permission_request_spec();
    assert_eq!(spec.id.as_str(), PERMISSION_REQUEST_ID);
    assert_eq!(spec.name, PERMISSION_REQUEST_NAME);
    assert_eq!(spec.capabilities, vec![Capability::FsRead]);
    assert_eq!(spec.source, ToolSource::Builtin);
    assert_eq!(MAX_PERMISSION_REQUEST_ENTRIES, 8);
    validate_tool_schema(&spec).expect("the schema stays inside the spec 44 subset");
    let text = spec.schema.to_string();
    for keyword in ["maxItems", "maxLength", "minItems"] {
        assert!(!text.contains(keyword), "the subset has no {keyword}");
    }
    let access = &spec.schema["properties"]["entries"]["items"]["properties"]["access"];
    assert_eq!(access["enum"], serde_json::json!(["read", "write"]));
}

#[test]
fn t_02_parse_rejects_unknown_fields_and_non_read_write_access() {
    let ok = serde_json::json!({
        "reason": "compare the two repos",
        "entries": [{"path": "/ext/a", "access": "read"}]
    });
    let args: PermissionRequestArgs = parse_args(ok).expect("a valid request parses");
    assert_eq!(args.entries.len(), 1);
    assert_eq!(args.entries[0].access, PermissionRequestAccess::Read);
    assert_eq!(args.reason.as_deref(), Some("compare the two repos"));

    for bad in [
        serde_json::json!({"entries": [{"path": "/a", "access": "both"}]}),
        serde_json::json!({"entries": [{"path": "/a", "access": 1}]}),
        serde_json::json!({"entries": [{"path": "/a", "access": "read", "extra": true}]}),
        serde_json::json!({"entries": [], "extra": true}),
        serde_json::json!({"entries": [{"access": "read"}]}),
        serde_json::json!({"reason": "why"}),
    ] {
        assert!(
            parse_args::<PermissionRequestArgs>(bad.clone()).is_err(),
            "{bad} must be rejected"
        );
    }
}

#[test]
fn t_03_an_empty_entry_list_reaches_the_hook_count_check() {
    let args: PermissionRequestArgs =
        serde_json::from_value(serde_json::json!({"entries": []})).expect("parses");
    assert!(args.entries.is_empty());
}

#[test]
fn t_04_output_status_is_derived_from_the_approval_scope() {
    let rendered = render_output(None, Vec::new());
    let json = serde_json::to_value(&rendered).expect("serializes");
    assert_eq!(json["status"], "already_granted");
    assert!(json.get("scope").is_none());
}

#[test]
fn t_05_the_catalog_has_twenty_three_builtins_ending_with_permission_request() {
    let specs = builtin_tool_specs();
    assert_eq!(specs.len(), 23);
    assert_eq!(
        specs.last().expect("non-empty").id.as_str(),
        "permission.request"
    );
    assert_eq!(MAX_BUILTIN_TOOLS, 23);
}

#[test]
fn t_06_known_tool_ids_stays_at_seven() {
    assert_eq!(KNOWN_TOOL_IDS.len(), 7);
    assert!(!KNOWN_TOOL_IDS.contains(&"permission.request"));
}
