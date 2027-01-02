#![allow(dead_code, unused_imports)]
use std::path::{Path, PathBuf};

use rsia_core::sandbox::MapEnv;
use rsia_core::sandbox::env::sanitize;
use rsia_core::sandbox::roots::{TOOLCHAIN_HOME_VARS, toolchain_env_roots, version_manager_roots};

fn all_relative() -> Vec<&'static str> {
    TOOLCHAIN_HOME_VARS.iter().map(|(_, dir)| *dir).collect()
}

fn home_with(relative: &[&str]) -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    for dir in relative {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    (root, home)
}

fn resolved(home: &Path) -> Vec<(String, PathBuf)> {
    toolchain_env_roots(&MapEnv::from_pairs(home.to_path_buf(), Vec::new()))
}

#[test]
fn every_paired_variable_is_named() {
    let (_root, home) = home_with(&all_relative());
    let roots = resolved(&home);
    assert_eq!(roots.len(), TOOLCHAIN_HOME_VARS.len());
    for (name, relative) in TOOLCHAIN_HOME_VARS {
        assert!(
            roots.contains(&((*name).to_owned(), home.join(relative))),
            "{name} must name $HOME/{relative}"
        );
    }
}

#[test]
fn every_derived_toolchain_root_is_absolute() {
    let (_root, home) = home_with(&all_relative());
    assert!(resolved(&home).iter().all(|(_, path)| path.is_absolute()));

    let (_pyenv_root, pyenv_home) = home_with(&[".pyenv"]);
    let env = MapEnv::from_pairs(
        pyenv_home.clone(),
        vec![("PYENV_ROOT".to_owned(), PathBuf::from("relative/pyenv"))],
    );
    let roots = toolchain_env_roots(&env);
    assert_eq!(
        roots,
        vec![("PYENV_ROOT".to_owned(), pyenv_home.join(".pyenv"))],
        "a relative explicit value is treated as absent"
    );
    assert!(roots.iter().all(|(_, path)| path.is_absolute()));
}

#[test]
fn an_explicit_variable_outside_home_is_honoured() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir_all(home.join(".pyenv")).unwrap();
    let outside = root.path().join("opt/pyenv");
    std::fs::create_dir_all(&outside).unwrap();
    let env = MapEnv::from_pairs(
        home.clone(),
        vec![("PYENV_ROOT".to_owned(), outside.clone())],
    );

    assert_eq!(
        toolchain_env_roots(&env),
        vec![("PYENV_ROOT".to_owned(), outside.clone())]
    );
    let roots = version_manager_roots(&env);
    assert!(roots.contains(&outside));
    assert!(
        !roots.contains(&home.join(".pyenv")),
        "the explicit root wins; the home default is not also granted"
    );
}

#[test]
fn a_stale_explicit_variable_falls_back_to_home() {
    let (_root, home) = home_with(&[".pyenv"]);
    let env = MapEnv::from_pairs(
        home.clone(),
        vec![("PYENV_ROOT".to_owned(), home.join("gone"))],
    );

    assert_eq!(
        toolchain_env_roots(&env),
        vec![("PYENV_ROOT".to_owned(), home.join(".pyenv"))]
    );
}

#[test]
fn a_home_without_toolchains_names_no_toolchain_root() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let env = MapEnv::from_pairs(home.clone(), Vec::new());

    assert!(toolchain_env_roots(&env).is_empty());
    let roots = version_manager_roots(&env);
    for (_, relative) in TOOLCHAIN_HOME_VARS {
        assert!(
            !roots.contains(&home.join(relative)),
            "{relative} is not installed and must not be granted"
        );
    }
}

#[test]
fn the_language_version_managers_keep_their_roots() {
    let installed = [".mise", ".asdf", ".pyenv", ".nvm", ".rbenv", ".goenv"];
    let (_root, home) = home_with(&installed);
    let env = MapEnv::from_pairs(home.clone(), Vec::new());

    let roots = version_manager_roots(&env);
    for relative in installed {
        assert!(
            roots.contains(&home.join(relative)),
            "{relative} must stay readable"
        );
    }
    let named: Vec<String> = toolchain_env_roots(&env)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    for name in [
        "MISE_DATA_DIR",
        "ASDF_DATA_DIR",
        "PYENV_ROOT",
        "NVM_DIR",
        "RBENV_ROOT",
        "GOENV_ROOT",
    ] {
        assert!(
            named.iter().any(|named| named.as_str() == name),
            "{name} must name its root"
        );
    }
}

fn sanitize_with(home: &Path) -> Vec<(String, String)> {
    let input = vec![
        ("HOME".to_owned(), home.to_string_lossy().into_owned()),
        ("PATH".to_owned(), "/usr/bin".to_owned()),
    ];
    sanitize(&input, Path::new("/sandbox/tmp"), None)
}

fn value<'a>(output: &'a [(String, String)], key: &str) -> Option<&'a str> {
    output
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

#[test]
fn rustup_and_cargo_roots_survive_the_home_redirect() {
    let (_root, home) = home_with(&[".rustup", ".cargo"]);
    let output = sanitize_with(&home);
    let rustup = home.join(".rustup").to_string_lossy().into_owned();
    let cargo = home.join(".cargo").to_string_lossy().into_owned();

    assert_eq!(value(&output, "HOME"), Some("/sandbox/tmp"));
    assert_eq!(value(&output, "TMPDIR"), Some("/sandbox/tmp"));
    assert_eq!(value(&output, "TMP"), Some("/sandbox/tmp"));
    assert_eq!(value(&output, "TEMP"), Some("/sandbox/tmp"));
    assert_eq!(value(&output, "RUSTUP_HOME"), Some(rustup.as_str()));
    assert_eq!(value(&output, "CARGO_HOME"), Some(cargo.as_str()));
}

#[test]
fn an_inherited_toolchain_root_cannot_survive_sanitize() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir_all(home.join(".rustup")).unwrap();
    let hostile = root
        .path()
        .join("hostile-rustup")
        .to_string_lossy()
        .into_owned();
    let input = vec![
        ("HOME".to_owned(), home.to_string_lossy().into_owned()),
        ("RUSTUP_HOME".to_owned(), hostile.clone()),
        ("PYENV_ROOT".to_owned(), hostile.clone()),
    ];
    let output = sanitize(&input, Path::new("/sandbox/tmp"), None);
    let rustup = home.join(".rustup").to_string_lossy().into_owned();

    assert_eq!(value(&output, "RUSTUP_HOME"), Some(rustup.as_str()));
    assert_eq!(value(&output, "PYENV_ROOT"), None);
    assert!(
        output.iter().all(|(_, value)| value != &hostile),
        "a stale inherited path must not reach the child"
    );
}

#[test]
fn the_resolved_roots_match_the_named_variables() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    for (_, relative) in TOOLCHAIN_HOME_VARS {
        std::fs::create_dir_all(home.join(relative)).unwrap();
    }
    let outside = root.path().join("opt/pyenv");
    std::fs::create_dir_all(&outside).unwrap();
    let env = MapEnv::from_pairs(
        home.clone(),
        vec![("PYENV_ROOT".to_owned(), outside.clone())],
    );
    let resolved = toolchain_env_roots(&env);
    let input = vec![
        ("HOME".to_owned(), home.to_string_lossy().into_owned()),
        ("PATH".to_owned(), "/usr/bin".to_owned()),
        (
            "PYENV_ROOT".to_owned(),
            outside.to_string_lossy().into_owned(),
        ),
    ];
    let output = sanitize(&input, Path::new("/sandbox/tmp"), None);

    for (name, path) in &resolved {
        let expected = path.to_string_lossy();
        assert!(
            output
                .iter()
                .any(|(key, value)| key == name && value.as_str() == expected.as_ref()),
            "{name} must name {expected}"
        );
    }
    let outside_text = outside.to_string_lossy().into_owned();
    assert_eq!(
        value(&output, "PYENV_ROOT"),
        Some(outside_text.as_str()),
        "a valid explicit root outside home is named, not hidden"
    );

    let redirects = output.iter().position(|(key, _)| key == "HOME").unwrap();
    let head: Vec<&str> = output[..redirects]
        .iter()
        .map(|(key, _)| key.as_str())
        .collect();
    let mut sorted = head.clone();
    sorted.sort_unstable();
    assert_eq!(head, sorted, "the keys before the redirects are sorted");

    let readable = version_manager_roots(&env);
    for (_, path) in &resolved {
        assert!(
            readable.contains(path),
            "{} must also be a read root",
            path.display()
        );
    }
}
