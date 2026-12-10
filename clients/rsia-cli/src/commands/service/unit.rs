//! The service unit: launchd plist and systemd user unit (spec 42 §3).
//!
//! Rendering is pure. Paths come from an explicit [`ServicePaths`] so tests
//! never read or mutate the process environment.

use std::path::PathBuf;

use super::error::ServiceError;

/// The launchd job label.
pub const LAUNCHD_LABEL: &str = "com.rsia.daemon";

/// The systemd unit name.
pub const SYSTEMD_UNIT: &str = "rsia.service";

/// Which service manager owns the unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceManager {
    Launchd,
    Systemd,
}

impl ServiceManager {
    /// The manager for this build target, when one is supported.
    #[must_use]
    pub fn detect() -> Option<Self> {
        if cfg!(target_os = "macos") {
            Some(Self::Launchd)
        } else if cfg!(target_os = "linux") {
            Some(Self::Systemd)
        } else {
            None
        }
    }

    /// The wire name used in output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Launchd => "launchd",
            Self::Systemd => "systemd",
        }
    }

    /// The job label or unit name the manager knows this service by.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Launchd => LAUNCHD_LABEL,
            Self::Systemd => SYSTEMD_UNIT,
        }
    }
}

/// Everything a unit needs: the manager, the `rsia` binary, the data root, and
/// the install process's cleaned `PATH` snapshot.
///
/// `binary` and `root` must be absolute; callers resolve a relative `--root`
/// first. `path` is empty only for a spec built by a verb that never renders a
/// unit, which must not pass it to a renderer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    pub manager: ServiceManager,
    pub binary: PathBuf,
    pub root: PathBuf,
    /// The PATH snapshot the install process cleaned (spec 243); empty when
    /// the spec is built for a verb that does not write a unit.
    pub path: String,
}

impl ServiceSpec {
    /// The user unit path for this manager.
    #[must_use]
    pub fn unit_path(&self, paths: &ServicePaths) -> PathBuf {
        match self.manager {
            ServiceManager::Launchd => paths
                .home
                .join("Library")
                .join("LaunchAgents")
                .join(format!("{LAUNCHD_LABEL}.plist")),
            ServiceManager::Systemd => self
                .systemd_config_dir(paths)
                .join("systemd")
                .join("user")
                .join(SYSTEMD_UNIT),
        }
    }

    /// The business and stderr log directory under the data root.
    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// The launchd stderr sink; systemd uses the journal instead.
    #[must_use]
    pub fn stderr_path(&self) -> PathBuf {
        self.logs_dir().join("daemon.err")
    }

    /// The user-scope unit text for this spec.
    #[must_use]
    pub fn render(&self) -> String {
        match self.manager {
            ServiceManager::Launchd => launchd_plist(self),
            ServiceManager::Systemd => systemd_unit(self, UnitScope::User),
        }
    }

    /// The exact root declaration this build writes into the unit.
    #[must_use]
    pub fn root_declaration(&self) -> String {
        match self.manager {
            ServiceManager::Launchd => launchd_root_declaration(self),
            ServiceManager::Systemd => systemd_root_declaration(self),
        }
    }

    /// Whether `text` declares this spec's data root.
    ///
    /// Deployment-side additions such as `EnvironmentFile`, `LimitNOFILE`, or
    /// a comment do not affect the match.
    #[must_use]
    pub fn declares_root(&self, text: &str) -> bool {
        text.contains(&self.root_declaration())
    }

    fn systemd_config_dir(&self, paths: &ServicePaths) -> PathBuf {
        paths
            .xdg_config_home
            .clone()
            .unwrap_or_else(|| paths.home.join(".config"))
    }
}

/// Where the user service directory lives and, on unix, which uid owns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePaths {
    pub home: PathBuf,
    pub xdg_config_home: Option<PathBuf>,
    pub uid: u32,
}

impl ServicePaths {
    /// Read `HOME`, `XDG_CONFIG_HOME`, and the current uid.
    ///
    /// # Errors
    ///
    /// [`ServiceError::HomeUnavailable`] when `HOME` is missing or empty.
    pub fn from_environment() -> Result<Self, ServiceError> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty())
            .ok_or(ServiceError::HomeUnavailable)?;
        let xdg_config_home = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty());
        Ok(Self {
            home,
            xdg_config_home,
            uid: current_uid()?,
        })
    }
}

/// The current user id where the platform has one.
#[cfg(unix)]
fn current_uid() -> Result<u32, ServiceError> {
    Ok(rustix::process::getuid().as_raw())
}

/// A platform with no user service manager has no uid to record.
#[cfg(not(unix))]
fn current_uid() -> Result<u32, ServiceError> {
    Err(ServiceError::Unsupported)
}

/// Whether a unit is the user or the system one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitScope {
    User,
    System,
}

/// The launchd plist for one spec.
#[must_use]
pub fn launchd_plist(spec: &ServiceSpec) -> String {
    let binary = xml_escape(&spec.binary.to_string_lossy());
    let root = launchd_root_declaration(spec);
    let path = launchd_path_declaration(spec);
    let stderr = xml_escape(&spec.stderr_path().to_string_lossy());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
\t<key>Label</key><string>{LAUNCHD_LABEL}</string>\n\
\t<key>ProgramArguments</key>\n\
\t<array>\n\
\t\t<string>{binary}</string>\n\
\t\t<string>daemon</string>\n\
\t\t<string>run</string>\n\
\t\t<string>--foreground</string>\n\
\t</array>\n\
\t<key>EnvironmentVariables</key>\n\
\t<dict>\n\
\t\t{root}\n\
\t\t{path}\n\
\t</dict>\n\
\t<key>RunAtLoad</key><true/>\n\
\t<key>KeepAlive</key>\n\
\t<dict><key>SuccessfulExit</key><false/></dict>\n\
\t<key>StandardErrorPath</key><string>{stderr}</string>\n\
</dict>\n\
</plist>\n"
    )
}

/// The systemd unit for one spec and scope.
#[must_use]
pub fn systemd_unit(spec: &ServiceSpec, scope: UnitScope) -> String {
    let binary = systemd_quote(&spec.binary.to_string_lossy());
    let root = systemd_root_declaration(spec);
    let path = systemd_path_declaration(spec);
    let wanted_by = match scope {
        UnitScope::User => "default.target",
        UnitScope::System => "multi-user.target",
    };
    format!(
        "[Unit]\n\
Description=rsia agent daemon\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={binary} daemon run --foreground\n\
{root}\n\
{path}\n\
Restart=on-failure\n\
RestartSec=5\n\
StandardOutput=journal\n\
StandardError=journal\n\
\n\
[Install]\n\
WantedBy={wanted_by}\n"
    )
}

/// The launchd `RSIA_HOME` key/value pair.
fn launchd_root_declaration(spec: &ServiceSpec) -> String {
    format!(
        "<key>RSIA_HOME</key><string>{}</string>",
        xml_escape(&spec.root.to_string_lossy())
    )
}

/// The systemd `Environment=` assignment for `RSIA_HOME`.
fn systemd_root_declaration(spec: &ServiceSpec) -> String {
    format!(
        "Environment={}",
        systemd_quote(&format!("RSIA_HOME={}", spec.root.display()))
    )
}

/// The launchd `PATH` key/value pair.
fn launchd_path_declaration(spec: &ServiceSpec) -> String {
    format!("<key>PATH</key><string>{}</string>", xml_escape(&spec.path))
}

/// The systemd `Environment=` assignment for `PATH`.
fn systemd_path_declaration(spec: &ServiceSpec) -> String {
    format!(
        "Environment={}",
        systemd_quote(&format!("PATH={}", spec.path))
    )
}

/// The system-level unit path printed by `service install --system`.
#[must_use]
pub fn system_unit_path(manager: ServiceManager) -> PathBuf {
    match manager {
        ServiceManager::Launchd => {
            PathBuf::from("/Library/LaunchDaemons").join(format!("{LAUNCHD_LABEL}.plist"))
        }
        ServiceManager::Systemd => PathBuf::from("/etc/systemd/system").join(SYSTEMD_UNIT),
    }
}

/// Escape the five XML metacharacters.
fn xml_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Quote one systemd argument or assignment value.
fn systemd_quote(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '%' => quoted.push_str("%%"),
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}
