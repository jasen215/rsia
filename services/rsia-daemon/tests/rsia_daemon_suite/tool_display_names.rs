#![allow(dead_code, unused_imports)]
//! Every registered tool normalizes both spellings to one displayed name
//! (spec 239 AC-2).
//!
//! The name table lives in `rsia-ui-model`, the tool catalog in `rsia-core`;
//! this suite is the only place that sees both, so it is the gate that fails
//! when a new builtin is registered without a display row.

use rsia_core::tools::{builtin_tool_specs, meta_tool_specs};
use rsia_ui_model::tool::display_name;

/// The display names spec 239 §3.3 gives a summary row, one per tool.
const KNOWN_DISPLAY_NAMES: [&str; 25] = [
    "read",
    "list",
    "write",
    "edit",
    "bash",
    "shell_session",
    "ssh",
    "todo",
    "skill_manage",
    "memory_write",
    "goal_create",
    "goal_read",
    "goal_update",
    "cron_create",
    "cron_list",
    "cron_get",
    "cron_update",
    "cron_delete",
    "task_delegate",
    "task_complete",
    "fetch",
    "push",
    "permission_request",
    "tool_search",
    "tool_describe",
];

#[test]
fn every_registered_tool_maps_both_spellings_to_one_known_display_name() {
    let specs: Vec<_> = builtin_tool_specs()
        .into_iter()
        .chain(meta_tool_specs())
        .collect();
    assert_eq!(
        specs.len(),
        25,
        "the catalog and the display table must agree on size"
    );

    let mut shown = Vec::new();
    for spec in &specs {
        let by_id = display_name(spec.id.as_str());
        let by_name = display_name(&spec.name);
        assert_eq!(
            by_id,
            by_name,
            "{} and {} disagree",
            spec.id.as_str(),
            spec.name
        );
        // This checks the name table only. Whether a name has a summary branch
        // is not observable from here — the branches live in `args_summary` —
        // so the message says what is actually verified.
        assert!(
            KNOWN_DISPLAY_NAMES.contains(&by_id),
            "{} shows {by_id}, which is not one of the known display names",
            spec.name
        );
        shown.push(by_id);
    }

    let mut expected: Vec<&str> = KNOWN_DISPLAY_NAMES.to_vec();
    expected.sort_unstable();
    shown.sort_unstable();
    assert_eq!(
        shown, expected,
        "every display name must belong to exactly one tool"
    );
}
