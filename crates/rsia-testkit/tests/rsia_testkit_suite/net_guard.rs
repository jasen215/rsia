//! Network probe under the sandbox.

#[test]
fn sandboxed_run_is_denied() {
    if std::env::var("RSIA_TEST_NET_DENIED").as_deref() != Ok("1") {
        eprintln!("skipped: not under a network sandbox");
        return;
    }
    rsia_testkit::net::assert_denied();
}
