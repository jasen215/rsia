#![allow(dead_code, unused_imports)]
//! The one effective-name key the registry and the config validator share
//! (spec 28.2 §3.3).

use rsia_storage::registry::name_key;

#[test]
fn name_keys_fold_case_and_nfc() {
    assert_eq!(name_key("Caf\u{e9}"), name_key("CAFE\u{301}"));
    assert_eq!(name_key("Foo"), name_key("foo"));
}
