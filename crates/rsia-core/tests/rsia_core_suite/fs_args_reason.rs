#![allow(dead_code, unused_imports)]
//! The optional `reason` field on the four fs tool arguments (spec 301.1 §3.1).
//!
//! The field is carried for the approver only; it must round-trip, default to
//! `None` when absent or null, reject a non-string value, and must not weaken
//! `deny_unknown_fields`.

use rsia_core::tools::fs::{FsEditArgs, FsListArgs, FsReadArgs, FsWriteArgs};
use serde_json::{Value, json};

fn assert_round_trip<T>(value: Value, reason: fn(&T) -> Option<&String>)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let parsed: T = serde_json::from_value(value).expect("the reason-bearing JSON parses");
    assert_eq!(reason(&parsed).map(String::as_str), Some("why"));
    let reencoded = serde_json::to_value(&parsed).expect("the value re-encodes");
    let again: T = serde_json::from_value(reencoded).expect("the re-encoded value parses");
    assert_eq!(again, parsed, "the round trip is lossless");
}

/// Asserts the value parses and its `reason` is `None` (absent or null).
fn assert_reason_is_none<T>(value: Value, reason: fn(&T) -> Option<&String>)
where
    T: serde::de::DeserializeOwned,
{
    let parsed: T = serde_json::from_value(value).expect("the reason-free JSON parses");
    assert!(reason(&parsed).is_none());
}

#[test]
fn all_four_fs_args_round_trip_with_and_without_reason() {
    assert_round_trip::<FsReadArgs>(json!({"path": "a.txt", "reason": "why"}), |args| {
        args.reason.as_ref()
    });
    assert_round_trip::<FsListArgs>(json!({"path": ".", "reason": "why"}), |args| {
        args.reason.as_ref()
    });
    assert_round_trip::<FsWriteArgs>(
        json!({"path": "a.txt", "content": "x", "reason": "why"}),
        |args| args.reason.as_ref(),
    );
    assert_round_trip::<FsEditArgs>(
        json!({"path": "a.txt", "old": "a", "new": "b", "reason": "why"}),
        |args| args.reason.as_ref(),
    );

    assert_reason_is_none::<FsReadArgs>(json!({"path": "a.txt"}), |args| args.reason.as_ref());
    assert_reason_is_none::<FsListArgs>(json!({"path": "."}), |args| args.reason.as_ref());
    assert_reason_is_none::<FsWriteArgs>(json!({"path": "a.txt", "content": "x"}), |args| {
        args.reason.as_ref()
    });
    assert_reason_is_none::<FsEditArgs>(json!({"path": "a.txt", "old": "a", "new": "b"}), |args| {
        args.reason.as_ref()
    });
}

#[test]
fn a_null_reason_deserializes_as_none() {
    assert_reason_is_none::<FsReadArgs>(json!({"path": "a.txt", "reason": null}), |args| {
        args.reason.as_ref()
    });
    assert_reason_is_none::<FsListArgs>(json!({"path": ".", "reason": null}), |args| {
        args.reason.as_ref()
    });
    assert_reason_is_none::<FsWriteArgs>(
        json!({"path": "a.txt", "content": "x", "reason": null}),
        |args| args.reason.as_ref(),
    );
    assert_reason_is_none::<FsEditArgs>(
        json!({"path": "a.txt", "old": "a", "new": "b", "reason": null}),
        |args| args.reason.as_ref(),
    );
}

#[test]
fn a_non_string_reason_is_rejected_by_deserialization() {
    assert!(serde_json::from_value::<FsReadArgs>(json!({"path": "a.txt", "reason": 7})).is_err());
    assert!(serde_json::from_value::<FsListArgs>(json!({"path": ".", "reason": 7})).is_err());
    assert!(
        serde_json::from_value::<FsWriteArgs>(
            json!({"path": "a.txt", "content": "x", "reason": 7})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<FsEditArgs>(
            json!({"path": "a.txt", "old": "a", "new": "b", "reason": 7})
        )
        .is_err()
    );

    assert!(
        serde_json::from_value::<FsReadArgs>(json!({"path": "a.txt", "reason": {"x": 1}})).is_err()
    );
    assert!(
        serde_json::from_value::<FsReadArgs>(json!({"path": "a.txt", "reason": true})).is_err()
    );
}

#[test]
fn an_unknown_field_is_still_rejected() {
    assert!(serde_json::from_value::<FsReadArgs>(json!({"path": "a.txt", "extra": 1})).is_err());
}
