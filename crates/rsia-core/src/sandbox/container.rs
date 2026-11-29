//! Container-runtime detection (spec 53.1 §4.1).
//!
//! Detection is a pure function of [`ContainerSignals`], so the mapping from
//! marker files to a posture is testable without a container. Only
//! [`ContainerSignals::system`] touches the host.
//!
//! The postures are deliberately honest: a container boundary was established
//! by the deployment, not by rsia, so identifying one is not evidence of any
//! enforcement rsia applied.

use std::path::Path;

/// The posture identifier a container deployment reports (spec 53.1 §3).
pub const DOCKER_RUNTIME_POSTURE: &str = "docker-runtime";
/// The posture identifier when the signals disagree or are missing.
pub const CONTAINER_UNRESOLVED: &str = "container_unresolved";
/// The container-runtime markers a cgroup line may name.
pub const CGROUP_MARKERS: &[&str] = &["docker", "containerd", "kubepods", "lxc", "podman"];

/// The longest cgroup excerpt the report keeps, in characters.
const MAX_CGROUP_CHARS: usize = 200;

/// What one signal said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalMark {
    /// The signal names a container runtime.
    Container,
    /// The signal names a plain host: a readable cgroup naming no runtime.
    Host,
    /// The signal carries no information.
    Silent,
}

/// The conclusion two signals agree on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerVerdict {
    /// The host is not in a container.
    Host,
    /// The host is inside a container runtime.
    Container,
    /// The signals are missing or contradict each other; fail closed.
    Unresolved,
}

/// The two signals detection reads, plus the raw cgroup text the report shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerSignals {
    /// Whether `/.dockerenv` exists. Absence is silent: the file only proves
    /// Docker, never a plain host.
    pub docker_env: SignalMark,
    /// What `/proc/1/cgroup` said.
    pub cgroup: SignalMark,
    /// The raw cgroup text, when it was readable and non-empty.
    pub cgroup_raw: Option<String>,
}

impl ContainerSignals {
    /// Read the running host's signals.
    #[must_use]
    pub fn system() -> Self {
        let docker_env = Path::new("/.dockerenv").exists();
        let cgroup = std::fs::read_to_string("/proc/1/cgroup").ok();
        Self::from_parts(docker_env, cgroup)
    }

    /// Map raw host facts onto the two signal marks.
    #[must_use]
    pub fn from_parts(docker_env: bool, cgroup: Option<String>) -> Self {
        let docker_env = if docker_env {
            SignalMark::Container
        } else {
            SignalMark::Silent
        };
        let (cgroup, cgroup_raw) = match cgroup {
            None => (SignalMark::Silent, None),
            Some(raw) if raw.trim().is_empty() => (SignalMark::Silent, None),
            Some(raw) if CGROUP_MARKERS.iter().any(|marker| raw.contains(marker)) => {
                (SignalMark::Container, Some(raw))
            }
            Some(raw) => (SignalMark::Host, Some(raw)),
        };
        Self {
            docker_env,
            cgroup,
            cgroup_raw,
        }
    }

    /// The conclusion the two signals support.
    #[must_use]
    pub fn verdict(&self) -> ContainerVerdict {
        use SignalMark::{Container, Host, Silent};
        match (self.docker_env, self.cgroup) {
            (Container, Host) | (Host, Container) => ContainerVerdict::Unresolved,
            (Container, _) | (_, Container) => ContainerVerdict::Container,
            (Host, _) | (_, Host) => ContainerVerdict::Host,
            (Silent, Silent) => ContainerVerdict::Unresolved,
        }
    }

    /// The one-line report detail: the posture, the raw signals, and (for a
    /// container) the boundary's owner and the deferred proxy bridge.
    #[must_use]
    pub fn detail(&self, proxied: bool) -> String {
        let verdict = self.verdict();
        let identifier = if verdict == ContainerVerdict::Container {
            DOCKER_RUNTIME_POSTURE
        } else {
            CONTAINER_UNRESOLVED
        };
        let dockerenv = if self.docker_env == SignalMark::Container {
            "present"
        } else {
            "absent"
        };
        let cgroup = self.cgroup_raw.as_deref().map_or_else(
            || "missing".to_owned(),
            |raw| {
                let joined = raw.split_whitespace().collect::<Vec<_>>().join(",");
                if joined.is_empty() {
                    "missing".to_owned()
                } else {
                    joined.chars().take(MAX_CGROUP_CHARS).collect()
                }
            },
        );
        let mut detail = format!("{identifier}: dockerenv={dockerenv} cgroup={cgroup}");
        if verdict == ContainerVerdict::Container {
            detail.push_str(" boundary=deployment rsia=no_second_layer");
            if proxied {
                detail.push_str(" proxy_bridge_deferred");
            }
        }
        detail
    }
}

#[cfg(test)]
mod tests {
    use super::{ContainerSignals, ContainerVerdict, SignalMark};

    fn signals(docker_env: bool, cgroup: Option<&str>) -> ContainerSignals {
        ContainerSignals::from_parts(docker_env, cgroup.map(str::to_owned))
    }

    #[test]
    fn docker_markers_agree_on_a_container() {
        let signals = signals(true, Some("0::/docker/abc\n"));
        assert_eq!(signals.verdict(), ContainerVerdict::Container);
        assert!(signals.detail(false).starts_with("docker-runtime: "));
        assert!(signals.detail(false).contains("dockerenv=present"));
        assert!(signals.detail(false).contains("cgroup=0::/docker/abc"));
    }

    #[test]
    fn a_podman_cgroup_without_dockerenv_is_a_container() {
        let signals = signals(false, Some("0::/machine.slice/libpod-podman.scope\n"));
        assert_eq!(signals.cgroup, SignalMark::Container);
        assert_eq!(signals.verdict(), ContainerVerdict::Container);
    }

    #[test]
    fn a_readable_plain_cgroup_is_a_host() {
        assert_eq!(
            signals(false, Some("0::/user.slice\n")).verdict(),
            ContainerVerdict::Host
        );
    }

    #[test]
    fn dockerenv_without_a_container_cgroup_is_unresolved() {
        let contradiction = signals(true, Some("0::/user.slice\n"));
        assert_eq!(contradiction.verdict(), ContainerVerdict::Unresolved);
        assert!(
            contradiction
                .detail(false)
                .starts_with("container_unresolved: ")
        );
    }

    #[test]
    fn missing_signals_are_unresolved() {
        assert_eq!(signals(false, None).verdict(), ContainerVerdict::Unresolved);
    }

    #[test]
    fn proxied_posture_records_the_deferred_bridge() {
        let signals = signals(true, Some("0::/docker/abc\n"));
        let detail = signals.detail(true);
        assert!(detail.contains("proxy_bridge_deferred"), "{detail}");
        assert!(!signals.detail(false).contains("proxy_bridge_deferred"));
    }

    #[test]
    fn the_raw_cgroup_is_one_bounded_line() {
        let multiline = "12:cpu:/docker/abc\n11:memory:/docker/abc\n0::/docker/abc\n";
        let detail = signals(true, Some(multiline)).detail(false);
        assert!(!detail.contains('\n'), "{detail}");
        assert!(detail.len() < 512, "{detail}");
    }
}
