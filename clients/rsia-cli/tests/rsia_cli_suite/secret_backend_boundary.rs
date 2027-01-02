#![allow(dead_code, unused_imports)]
//! AC-4 boundary: the CLI constructs no persistent secret backend.
//!
//! Every credential read and write goes through the daemon, so no CLI source
//! file or integration test may mention the persistent provider-side stores.
//! The transient in-memory store used only for `provider login`'s pre-write
//! verification is exempt (spec 33.6 v0.5). The single permitted exception to
//! the name scan is this file, which has to spell the forbidden names to assert
//! their absence.
//!
//! This test covers only the "constructs no persistent backend" half. The
//! "every write is one daemon request" half is covered by the routing tests
//! `provider_management_cli::set_key_sends_one_credential_put_and_never_prints_the_value`,
//! `mcp_credential_cli::set_key_sends_one_put_and_never_writes_the_value_locally`,
//! `channel_cli::channel_set_key_sends_one_put_and_never_writes_the_value_locally`,
//! and `init_cli::interactive_init_writes_the_keychain_reference_through_the_daemon`.
//! The scan deliberately covers `src/` and `tests/` only, not `build.rs`,
//! `benches/`, or `examples/`, because the CLI crate has no credential code in
//! those roots.

use std::fs;
use std::path::Path;

/// Visit every `.rs` file under `dir`, passing its path and full text.
fn walk(dir: &Path, visit: &mut impl FnMut(&Path, &str)) {
    let entries =
        fs::read_dir(dir).unwrap_or_else(|error| panic!("cannot read {}: {error}", dir.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| panic!("cannot list {}: {error}", dir.display()))
            .path();
        if path.is_dir() {
            walk(&path, visit);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
            visit(&path, &text);
        }
    }
}

#[test]
fn the_cli_never_touches_a_secret_backend() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let self_path = root.join("tests/rsia_cli_suite/secret_backend_boundary.rs");
    for dir in [root.join("src"), root.join("tests")] {
        walk(&dir, &mut |path, text| {
            if path == self_path {
                return;
            }
            for needle in ["SystemSecretStore", "KeychainStore", "StoreSecretStore"] {
                assert!(
                    !text.contains(needle),
                    "{} contains {needle}",
                    path.display()
                );
            }
        });
    }
}
