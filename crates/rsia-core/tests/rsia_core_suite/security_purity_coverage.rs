//! Whole-module purity guard for `crates/rsia-core/src/security` (315.2
//! AC-12, 315.3).
//!
//! The per-spec purity tests keep their own module subsets as recorded
//! acceptance evidence. This test is the self-maintaining guard: every module
//! in the directory is classified, so a new module fails the gate until it is
//! either proven pure or listed as an ambient reader.

use crate::security_purity_support;

use std::path::Path;

use security_purity_support::assert_no_ambient_effects;

/// The only security module allowed to read the file system: the policy store
/// integrity verifier (315.4) reads the anchor and the tracked files.
const AMBIENT_READERS: &[&str] = &["integrity.rs"];

/// Every pure module the guard must cover, so a shrinking directory cannot
/// silently pass.
const PURE_MODULES: &[&str] = &[
    "compile.rs",
    "evaluate.rs",
    "grant.rs",
    "ledger.rs",
    "permit.rs",
    "publish.rs",
    "request.rs",
    "security.rs",
    "surface.rs",
];

#[test]
fn every_pure_security_module_reads_no_clock_fs_env_network() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut covered: Vec<String> = Vec::new();
    // The facade owns the canonical form and the shared predicates, so it is
    // held to the same rule as the modules it declares.
    let facade = src.join("security.rs");
    let facade_source = std::fs::read_to_string(&facade).expect("read src/security.rs");
    assert_no_ambient_effects(&[("security.rs", facade_source.as_str())]);
    covered.push("security.rs".to_owned());
    for entry in std::fs::read_dir(src.join("security")).expect("read src/security") {
        let path = entry.expect("read dir entry").path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("utf-8 module name")
            .to_owned();
        if AMBIENT_READERS.contains(&name.as_str()) {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("read module source");
        assert_no_ambient_effects(&[(name.as_str(), source.as_str())]);
        covered.push(name);
    }
    covered.sort();
    let mut expected: Vec<String> = PURE_MODULES.iter().map(|name| (*name).to_owned()).collect();
    expected.sort();
    assert_eq!(
        covered, expected,
        "src/security module set changed: classify the new module"
    );
}
