#![allow(dead_code, unused_imports)]
use rsia_core::sandbox::{BackendPreference, SandboxConfig, SandboxTable};
use rsia_protocol::PresetRef;
use rsia_storage::registry::{
    PresetFileSandboxSource, RegistryError, SandboxSnapshotSource, builtin_preset_id,
};

fn base() -> SandboxTable {
    toml::from_str::<toml::Value>("[sandbox]\nbackend = \"seatbelt\"\n")
        .unwrap()
        .get("sandbox")
        .unwrap()
        .clone()
        .try_into()
        .unwrap()
}

fn preset() -> PresetRef {
    PresetRef {
        preset_id: builtin_preset_id(),
        generation: 1,
    }
}

#[test]
fn a_missing_file_means_no_snapshot() {
    let root = tempfile::tempdir().unwrap();
    let source = PresetFileSandboxSource::new(root.path().to_path_buf(), base());
    assert!(source.snapshot(preset()).unwrap().is_none());
}

#[test]
fn an_unknown_top_level_key_is_rejected() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(preset().preset_id.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("preset.toml"), "[other]\nx = 1\n").unwrap();
    let source = PresetFileSandboxSource::new(root.path().to_path_buf(), base());
    let error = source
        .snapshot(preset())
        .expect_err("an unknown top-level key is rejected");
    match error {
        RegistryError::Config(config) => assert_eq!(
            config.field.as_deref(),
            Some(format!("presets.{}", preset().preset_id).as_str())
        ),
        other => panic!("expected a config error, got {other}"),
    }
}

#[test]
fn a_file_without_a_sandbox_section_means_no_snapshot() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(preset().preset_id.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("preset.toml"), "").unwrap();
    let source = PresetFileSandboxSource::new(root.path().to_path_buf(), base());
    assert!(source.snapshot(preset()).unwrap().is_none());
}

#[test]
fn a_preset_file_lays_over_the_deployment_table() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(preset().preset_id.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("preset.toml"),
        "[sandbox]\nbackend = \"none\"\nprobe_timeout_ms = 250\n",
    )
    .unwrap();
    let source = PresetFileSandboxSource::new(root.path().to_path_buf(), base());
    let config: SandboxConfig = source.snapshot(preset()).unwrap().expect("snapshot");
    assert_eq!(config.backend, BackendPreference::None);
    assert_eq!(config.probe_timeout_ms, 250);
}

#[test]
fn a_preset_file_must_stay_inside_the_presets_root() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("preset.toml"), "").unwrap();
    let dir = root.path().join(preset().preset_id.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::os::unix::fs::symlink(outside.path().join("preset.toml"), dir.join("preset.toml"))
        .unwrap();
    let source = PresetFileSandboxSource::new(root.path().to_path_buf(), base());
    let error = source.snapshot(preset()).unwrap_err();
    assert!(format!("{error}").contains("escapes"), "{error}");
}
