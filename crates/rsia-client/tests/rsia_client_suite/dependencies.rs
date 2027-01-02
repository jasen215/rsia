const MANIFEST: &str = include_str!("../../Cargo.toml");

fn normal_dependency_keys(manifest: &str) -> Vec<&str> {
    let mut inside = false;
    let mut keys = Vec::new();
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == "[dependencies]";
            continue;
        }
        if inside && !line.is_empty() && !line.starts_with('#') {
            keys.push(line.split('=').next().unwrap().trim());
        }
    }
    keys
}

#[test]
fn normal_dependencies_are_exactly_the_spec_list() {
    assert_eq!(
        normal_dependency_keys(MANIFEST),
        vec![
            "base64",
            "rsia-protocol",
            "serde_json",
            "sha2",
            "thiserror",
            "tokio",
        ]
    );
}

#[test]
fn no_backend_or_websocket_dependency_appears() {
    for forbidden in [
        "rsia-core",
        "rsia-storage",
        "rsia-daemon",
        "rsia-extension",
        "rsia-testkit",
        "tokio-tungstenite",
        "tracing",
    ] {
        assert!(
            !MANIFEST.contains(forbidden),
            "{forbidden} is out of bounds"
        );
    }
}
