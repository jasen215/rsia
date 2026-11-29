//! Host platform detection for the sandbox probe (spec 53 §4.1, 53.1 §4.1).
//!
//! Detection is a pure function of [`PlatformFacts`], so the mapping from
//! marker files to `Platform::Container` and `Platform::ContainerUnresolved`
//! is testable without a container. The production entry point,
//! [`PlatformFacts::system`], delegates the marker reads to
//! [`super::container::ContainerSignals::system`]; nothing else touches the
//! host.

use std::process::Command;

use super::container::{ContainerSignals, ContainerVerdict, SignalMark};

/// The platform the probe runs on.
///
/// `Container` is not an OS: it is a Linux host whose boundary is the container
/// runtime, and the MVP has no backend that can isolate inside one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// A Linux host.
    Linux,
    /// A macOS host.
    MacOs,
    /// A Windows host.
    Windows,
    /// A Linux host inside a container runtime.
    Container,
    /// A Linux host whose container signals are missing or contradict each
    /// other. The probe fails closed rather than guessing a boundary.
    ContainerUnresolved,
}

/// The platform plus the kernel string a report shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformInfo {
    /// The detected platform.
    pub platform: Platform,
    /// The kernel release, when the host exposes one.
    pub kernel: Option<String>,
    /// The operating system name, as reported by the probe.
    pub os: String,
    /// The raw container signals on Linux; absent on every other platform.
    pub container: Option<ContainerSignals>,
}

/// The raw facts platform detection consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformFacts {
    /// `std::env::consts::OS` or a test value.
    pub os: String,
    /// Whether `/.dockerenv` exists.
    pub docker_env: bool,
    /// The contents of `/proc/1/cgroup`, when readable.
    pub cgroup: Option<String>,
    /// The kernel release, when readable.
    pub kernel: Option<String>,
}

impl PlatformFacts {
    /// Read the facts of the running host.
    #[must_use]
    pub fn system() -> PlatformFacts {
        let os = std::env::consts::OS.to_owned();
        let signals = ContainerSignals::system();
        PlatformFacts {
            os,
            docker_env: signals.docker_env == SignalMark::Container,
            cgroup: signals.cgroup_raw,
            kernel: kernel_release(),
        }
    }
}

/// The running kernel release, or `None` when the host cannot report it.
fn kernel_release() -> Option<String> {
    let output = Command::new("uname").arg("-r").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let release = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if release.is_empty() {
        None
    } else {
        Some(release)
    }
}

/// Map host facts onto the platform enum.
///
/// A container signal wins over the plain Linux name; contradicting or missing
/// signals become `ContainerUnresolved`, so the probe never runs a host backend
/// where it might be nesting inside a deployment's container. An unknown OS
/// maps to `Windows` so an unsupported host is treated as deferred rather than
/// silently probed.
#[must_use]
pub fn detect_platform(facts: &PlatformFacts) -> PlatformInfo {
    let signals = ContainerSignals::from_parts(facts.docker_env, facts.cgroup.clone());
    let (platform, container) = match facts.os.as_str() {
        "windows" => (Platform::Windows, None),
        "linux" => {
            let platform = match signals.verdict() {
                ContainerVerdict::Container => Platform::Container,
                ContainerVerdict::Host => Platform::Linux,
                ContainerVerdict::Unresolved => Platform::ContainerUnresolved,
            };
            (platform, Some(signals))
        }
        "macos" => (Platform::MacOs, None),
        _ => (Platform::Windows, None),
    };
    PlatformInfo {
        platform,
        kernel: facts.kernel.clone(),
        os: facts.os.clone(),
        container,
    }
}

#[cfg(test)]
mod tests {
    use super::{Platform, PlatformFacts, detect_platform};
    use crate::sandbox::ContainerVerdict;

    fn facts(os: &str, docker_env: bool, cgroup: Option<&str>) -> PlatformFacts {
        PlatformFacts {
            os: os.to_owned(),
            docker_env,
            cgroup: cgroup.map(str::to_owned),
            kernel: None,
        }
    }

    #[test]
    fn cgroup_markers_mean_container() {
        for cgroup in [
            "0::/docker/abc",
            "0::/kubepods/burst",
            "0::/system.slice/containerd.service",
            "0::/lxc/payload",
            "0::/machine.slice/libpod-podman.scope",
        ] {
            assert_eq!(
                detect_platform(&facts("linux", false, Some(cgroup))).platform,
                Platform::Container
            );
        }
    }

    #[test]
    fn a_plain_linux_host_is_linux_with_host_signals() {
        let info = detect_platform(&facts("linux", false, Some("0::/user.slice")));
        assert_eq!(info.platform, Platform::Linux);
        assert_eq!(
            info.container
                .as_ref()
                .map(super::ContainerSignals::verdict),
            Some(ContainerVerdict::Host)
        );
    }

    #[test]
    fn a_contradiction_is_container_unresolved() {
        let info = detect_platform(&facts("linux", true, Some("0::/user.slice")));
        assert_eq!(info.platform, Platform::ContainerUnresolved);
    }

    #[test]
    fn missing_signals_are_container_unresolved() {
        let info = detect_platform(&facts("linux", false, None));
        assert_eq!(info.platform, Platform::ContainerUnresolved);
    }

    #[test]
    fn macos_and_windows_are_named_directly() {
        for os in ["macos", "windows"] {
            let info = detect_platform(&facts(os, false, None));
            assert_eq!(
                info.platform,
                if os == "macos" {
                    Platform::MacOs
                } else {
                    Platform::Windows
                }
            );
            assert!(info.container.is_none());
        }
    }

    #[test]
    fn an_unknown_os_is_deferred_like_windows() {
        assert_eq!(
            detect_platform(&facts("freebsd", false, None)).platform,
            Platform::Windows
        );
    }
}
