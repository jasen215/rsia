#![allow(dead_code, unused_imports)]
//! Built-in wrapper profiles (spec 138 §3.2, §3.4).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use rsia_core::command_profile::{
    RTK_PROFILE, WrapperKind, profile_for_basename, resolve_executable, strip_assignment_prefix,
};
use rsia_core::tools::shell::{
    CommandPolicy, UnwrapEnv, Unwrapped, UnwrappedKind, parse_command, unwrap_segment_in,
};
use tempfile::TempDir;

#[test]
fn exec_vehicle_subcommands_are_exactly_the_payload_runners() {
    let rtk = profile_for_basename("rtk").expect("rtk is a built-in profile");
    for name in ["run", "bypass", "proxy", "err", "test", "summary"] {
        assert_eq!(
            rtk.builtin_kind(name),
            Some(WrapperKind::ExecVehicle),
            "{name}"
        );
    }
}

#[test]
fn proxy_stays_an_exec_vehicle_even_though_help_hides_it() {
    let rtk = profile_for_basename("rtk").expect("rtk is a built-in profile");
    assert_eq!(rtk.builtin_kind("proxy"), Some(WrapperKind::ExecVehicle));
}

#[test]
fn renamers_and_self_side_effects_are_opaque() {
    let rtk = profile_for_basename("rtk").expect("rtk is a built-in profile");
    for name in ["read", "config", "rewrite", "hook", "learn", "pipe"] {
        assert_eq!(rtk.builtin_kind(name), Some(WrapperKind::Opaque), "{name}");
    }
}

#[test]
fn a_program_path_outside_the_table_does_not_match() {
    let rtk = profile_for_basename("rtk").expect("rtk is a built-in profile");
    let home = Path::new("/Users/nobody");
    assert!(!rtk.path_matches(Path::new("/tmp/rtk"), Some(home)));
    assert!(!rtk.path_matches(
        Path::new("/opt/homebrew/Cellar/rtk/1.1.0/bin/rtk"),
        Some(home)
    ));
}

#[test]
fn assignments_are_stripped_only_from_the_front() {
    let words = vec![
        "FOO=1".to_owned(),
        "BAR=baz".to_owned(),
        "rm".to_owned(),
        "A=2".to_owned(),
    ];
    assert_eq!(strip_assignment_prefix(&words), &words[2..]);
}

#[test]
fn a_bare_program_is_found_on_the_supplied_path() {
    let temp = tempfile::tempdir().expect("temp dir");
    let bin = temp.path().join("bin");
    std::fs::create_dir(&bin).expect("create bin");
    let program = bin.join("demo");
    std::fs::write(&program, b"#!/bin/sh\n").expect("write program");
    let mut perms = std::fs::metadata(&program).expect("metadata").permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o755);
        std::fs::set_permissions(&program, perms).expect("chmod");
    }
    let path_var = std::env::join_paths([&bin]).expect("join path");
    let found =
        resolve_executable("demo", Some(path_var.as_os_str()), temp.path()).expect("demo resolves");
    assert_eq!(found, program);
    assert!(resolve_executable("missing-demo", Some(path_var.as_os_str()), temp.path()).is_none());
}

#[test]
fn every_frozen_upstream_builtin_is_registered() {
    let rtk = profile_for_basename("rtk").expect("rtk is a built-in profile");
    assert_eq!(rtk.version, "1.1.0");
    let fixture: Vec<&str> = include_str!("fixtures/rtk-1.1.0-builtins.txt")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    for name in &fixture {
        assert!(
            rtk.builtin_kind(name).is_some(),
            "{name} is in the frozen rtk 1.1.0 set but not in RTK_PROFILE"
        );
    }
    for (name, _) in rtk.builtins {
        assert!(
            fixture.contains(name),
            "{name} is in RTK_PROFILE but not in the frozen rtk 1.1.0 fixture"
        );
    }
}

/// A synthetic rtk installation: `bin/rtk` symlinked into a Cellar-like tree.
struct RtkFixture {
    temp: TempDir,
    bin: PathBuf,
    cellar: PathBuf,
    path_var: OsString,
    profile: &'static rsia_core::command_profile::WrapperProfile,
}

impl RtkFixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("temp dir");
        let version_bin = temp.path().join("Cellar/rtk/1.1.0/bin");
        std::fs::create_dir_all(&version_bin).expect("cellar dir");
        let real = version_bin.join("rtk");
        std::fs::write(&real, b"#!/bin/sh\n").expect("write rtk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let bin = temp.path().join("bin");
        std::fs::create_dir(&bin).expect("bin dir");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, bin.join("rtk")).expect("symlink");
        let cellar = temp.path().join("Cellar/rtk");
        let bin_path: &'static str = Box::leak(
            bin.join("rtk")
                .to_str()
                .expect("utf8 bin")
                .to_owned()
                .into_boxed_str(),
        );
        // `path_matches` canonicalizes the resolved binary before comparing
        // against `real_prefixes`, so the fixture prefix must be canonical too
        // (on macOS the tempdir sits behind a /private/var symlink).
        let prefix: &'static str = Box::leak(
            format!(
                "{}/",
                std::fs::canonicalize(&cellar)
                    .expect("cellar exists")
                    .display()
            )
            .into_boxed_str(),
        );
        let profile: &'static rsia_core::command_profile::WrapperProfile =
            Box::leak(Box::new(rsia_core::command_profile::WrapperProfile {
                program: "rtk",
                version: "1.1.0",
                bin_paths: Box::leak(vec![bin_path].into_boxed_slice()),
                real_prefixes: Box::leak(vec![prefix].into_boxed_slice()),
                builtins: RTK_PROFILE.builtins,
            }));
        let path_var = std::env::join_paths([&bin]).expect("join path");
        Self {
            temp,
            bin,
            cellar,
            path_var,
            profile,
        }
    }

    fn env(&self) -> UnwrapEnv<'_> {
        UnwrapEnv {
            cwd: self.temp.path(),
            path_var: Some(self.path_var.as_os_str()),
            home: None,
            profiles: std::slice::from_ref(self.profile),
            strip_assignments: true,
        }
    }

    fn env_without_profile(&self) -> UnwrapEnv<'_> {
        UnwrapEnv {
            cwd: self.temp.path(),
            path_var: Some(self.path_var.as_os_str()),
            home: None,
            profiles: &[],
            strip_assignments: true,
        }
    }

    fn env_with_path(&self, names: &[&str]) -> UnwrapEnv<'_> {
        for name in names {
            let target = self.bin.join(name);
            if !target.exists() {
                std::fs::write(&target, b"#!/bin/sh\n").expect("write dummy");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755))
                        .expect("chmod dummy");
                }
            }
        }
        self.env()
    }

    fn real_binary(&self) -> PathBuf {
        self.cellar.join("1.1.0/bin/rtk")
    }
}

fn unwrap_line(line: &str, env: &UnwrapEnv<'_>) -> Unwrapped {
    let policy = CommandPolicy::new(Vec::new(), Vec::new(), Vec::new());
    let script = parse_command(line, 4096).expect("parses");
    unwrap_segment_in(&script.segments[0], &policy, env)
}

#[test]
fn rtk_ls_projects_rtk_for_the_grant_and_ls_for_risk() {
    let fixture = RtkFixture::new();
    let env = fixture.env_with_path(&["ls"]);
    let unwrapped = unwrap_line("rtk ls -l", &env);
    assert_eq!(unwrapped.program, "ls");
    assert_eq!(unwrapped.args, vec!["-l".to_owned()]);
    assert_eq!(unwrapped.grant, vec!["rtk", "ls", "-l"]);
    assert_eq!(unwrapped.kind, UnwrappedKind::Passthrough);
    assert_eq!(unwrapped.raw_program, "rtk");
}

#[test]
fn timeout_and_env_strip_before_the_profile() {
    let fixture = RtkFixture::new();
    let env = fixture.env_with_path(&["ls"]);
    assert_eq!(
        unwrap_line("timeout 5 rtk ls", &env).grant,
        vec!["rtk", "ls"]
    );
    assert_eq!(unwrap_line("env A=1 rtk ls", &env).grant, vec!["rtk", "ls"]);
}

#[test]
fn an_assignment_prefix_is_transparent() {
    let fixture = RtkFixture::new();
    let env = fixture.env_with_path(&["ls"]);
    let unwrapped = unwrap_line("FOO=1 rtk ls", &env);
    assert_eq!(unwrapped.grant, vec!["rtk", "ls"]);
    let plain = unwrap_line("FOO=1 rm -rf x", &fixture.env_without_profile());
    assert_eq!(plain.program, "rm");
    assert_eq!(plain.grant, vec!["rm", "-rf", "x"]);
}

#[test]
fn a_proxy_payload_is_an_exec_vehicle() {
    let fixture = RtkFixture::new();
    let env = fixture.env();
    for line in [
        "rtk run 'echo hi'",
        "rtk bypass 'echo hi'",
        "rtk proxy 'echo hi'",
    ] {
        assert_eq!(
            unwrap_line(line, &env).kind,
            UnwrappedKind::ExecVehicle,
            "{line}"
        );
    }
}

#[test]
fn an_unlisted_subcommand_is_passthrough_only_when_it_resolves() {
    let fixture = RtkFixture::new();
    let env = fixture.env_with_path(&["ls"]);
    assert_eq!(unwrap_line("rtk ls", &env).kind, UnwrappedKind::Passthrough);
    assert_eq!(
        unwrap_line("rtk nosuch-sub", &env).kind,
        UnwrappedKind::Opaque
    );
    assert_eq!(
        unwrap_line("rtk config recall", &env).kind,
        UnwrappedKind::Opaque
    );
}

#[test]
fn bare_and_help_invocations_are_probes() {
    let fixture = RtkFixture::new();
    let env = fixture.env();
    for line in ["rtk", "rtk --help", "rtk -h", "rtk -V", "rtk --version"] {
        assert_eq!(unwrap_line(line, &env).kind, UnwrappedKind::Probe, "{line}");
    }
}

#[test]
fn a_copy_outside_an_installation_path_gets_no_profile() {
    let fixture = RtkFixture::new();
    let copy = fixture.temp.path().join("elsewhere/rtk");
    std::fs::create_dir_all(copy.parent().expect("parent")).expect("parent dir");
    std::fs::copy(fixture.real_binary(), &copy).expect("copy binary");
    let line = format!("{} ls", copy.display());
    assert_eq!(
        unwrap_line(&line, &fixture.env()).kind,
        UnwrappedKind::Unknown
    );
}

#[test]
fn an_rtk_read_is_opaque_not_safe() {
    let fixture = RtkFixture::new();
    let unwrapped = unwrap_line("rtk read f.txt", &fixture.env());
    assert_eq!(unwrapped.kind, UnwrappedKind::Opaque);
}

#[test]
fn the_installed_rtk_symlink_matches_the_reference_profile() {
    let path = Path::new("/opt/homebrew/bin/rtk");
    if !path.exists() {
        return;
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let rtk = profile_for_basename("rtk").expect("rtk is a built-in profile");
    assert!(
        rtk.path_matches(path, home.as_deref()),
        "the brew bin symlink must match the lexical and real-path checks"
    );

    let path_var = std::env::var_os("PATH");
    let env = UnwrapEnv {
        cwd: Path::new("/"),
        path_var: path_var.as_deref(),
        home: home.as_deref(),
        profiles: rsia_core::command_profile::BUILTIN_PROFILES,
        strip_assignments: true,
    };
    if std::process::Command::new("sh")
        .arg("-c")
        .arg("command -v rtk")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        let unwrapped = unwrap_line("rtk ls -l", &env);
        assert_eq!(unwrapped.kind, UnwrappedKind::Passthrough);
        assert_eq!(unwrapped.grant, vec!["rtk", "ls", "-l"]);
    }
}

#[test]
fn lexical_spellings_of_the_rtk_path_match() {
    let path = Path::new("/opt/homebrew/bin/rtk");
    if !path.exists() {
        return;
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let rtk = profile_for_basename("rtk").expect("rtk is a built-in profile");
    for spelling in [
        "/opt/homebrew/bin/./rtk",
        "/opt/homebrew/bin/../bin/rtk",
        "/opt//homebrew/bin/rtk",
    ] {
        assert!(
            rtk.path_matches(Path::new(spelling), home.as_deref()),
            "{spelling} normalizes to the installation path"
        );
    }
}

#[test]
fn a_symlink_to_the_installed_rtk_outside_the_bin_paths_does_not_match() {
    let path = Path::new("/opt/homebrew/bin/rtk");
    if !path.exists() {
        return;
    }
    let temp = tempfile::tempdir().expect("temp dir");
    let fake = temp.path().join("rtk");
    #[cfg(unix)]
    std::os::unix::fs::symlink(path, &fake).expect("symlink");
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let rtk = profile_for_basename("rtk").expect("rtk is a built-in profile");
    assert!(
        !rtk.path_matches(&fake, home.as_deref()),
        "the lexical path must be an installation path, not only the real path"
    );
}

#[test]
fn the_installed_rtk_surface_contains_every_frozen_builtin() {
    let Ok(output) = std::process::Command::new("rtk").arg("--help").output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let surface = String::from_utf8_lossy(&output.stdout);
    for name in include_str!("fixtures/rtk-1.1.0-builtins.txt")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        if name == "proxy" {
            continue; // Hidden alias; --help omits it by design.
        }
        assert!(
            surface
                .lines()
                .any(|line| line.trim_start().starts_with(name)),
            "{name} is frozen but missing from the installed rtk surface"
        );
    }
}
