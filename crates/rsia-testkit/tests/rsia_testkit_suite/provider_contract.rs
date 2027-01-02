//! Provider contract conformance.

use crate::support;

use rsia_testkit::assert_provider_contract;

#[test]
fn scripted_provider_passes_the_contract() {
    assert_provider_contract(support::scripted_for);
}
