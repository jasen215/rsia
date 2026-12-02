//! Run configuration: command-line arguments and the resolved daemon settings.
//!
//! The daemon has no configuration file in v1. `--root` and `--socket` feed
//! [`Overrides`] and every other value is a constant here, so a startup
//! problem is a bad argument or a bad data root, never a schema mismatch.

use std::path::PathBuf;
use std::time::Duration;

use rsia_protocol::ProtocolVersion;
use rsia_storage::{DataPaths, LayoutError, Overrides, PlatformEnv, resolve, resolve_with};
use thiserror::Error;

use crate::log::LogLevel;

/// The protocol version this daemon speaks.
pub const DAEMON_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

/// Concurrent connection ceiling before a new connection is refused.
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// Longest wait for in-flight requests during shutdown.
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Idle timeout for a connection with no in-flight request and no attachment.
pub const DEFAULT_CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Everything the daemon needs to start, after the command line and the data
/// root are resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonRunConfig {
    /// Every path under the data root, including the lock and the socket.
    pub paths: DataPaths,
    /// Concurrent connection ceiling.
    pub max_connections: usize,
    /// Longest wait for in-flight requests during shutdown.
    pub shutdown_grace: Duration,
    /// Idle timeout for a connection with no in-flight request and no attachment.
    pub connection_idle_timeout: Duration,
    /// The minimum level the daemon log writes, from `--log-level`.
    pub log_level: Option<LogLevel>,
    /// The raw `RSIA_LOG_LEVEL` value read at process start, if any.
    ///
    /// This is not configuration: it is captured here so `prepare` does not
    /// read the process environment, which keeps in-process tests deterministic.
    pub log_env: Option<String>,
    /// The raw `RSIA_LOG_SOURCE_LEVELS` value read at process start, if any.
    pub log_source_env: Option<String>,
    /// The raw `RSIA_LOG_CATEGORY_LEVELS` value read at process start, if any.
    pub log_category_env: Option<String>,
    /// The raw `RSIA_DISABLE_POWER_INHIBIT` value read at process start, if any.
    ///
    /// A non-empty value disables the idle-sleep inhibitor (spec 168 §4.1). It
    /// is captured here, not read in `prepare`, for the same reason `log_env`
    /// is: in-process tests stay deterministic.
    pub power_env: Option<String>,
    /// Whether the ready line goes to stdout instead of the log directory.
    pub foreground: bool,
}

/// The daemon's command line, parsed but not yet resolved against the
/// environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliArgs {
    /// `--root` and `--socket` values.
    pub overrides: Overrides,
    /// `--log-level` was given and parsed.
    pub log_level: Option<LogLevel>,
    /// `--foreground` was given.
    pub foreground: bool,
}

impl CliArgs {
    /// Build daemon arguments from CLI-resolved root and socket overrides.
    ///
    /// `foreground` makes the ready line go to stdout. The CLI's
    /// `daemon run` passes `true`; `gc` passes `false` because it never prints
    /// a ready line. `log_level` stays `None`: release users set
    /// `RSIA_LOG_LEVEL`.
    #[must_use]
    pub fn with_overrides(
        root: Option<PathBuf>,
        socket: Option<PathBuf>,
        foreground: bool,
    ) -> Self {
        Self {
            overrides: Overrides { root, socket },
            log_level: None,
            foreground,
        }
    }
}

/// What the daemon's command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// `--help` or `-h`: print [`HELP`] and exit 0.
    Help,
    /// First-position `--version`: print the version line and exit 0.
    Version,
    /// Resolve the configuration and run.
    Run(CliArgs),
    /// Offline blob garbage collection.
    Gc(GcArgs),
}

/// The `gc` subcommand's flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcArgs {
    /// The same root and socket overrides the run path accepts.
    pub overrides: Overrides,
    /// Report what would be removed without deleting anything.
    pub dry_run: bool,
}

/// The `--help` text for the daemon binary.
pub const HELP: &str = "\
rsia-daemon - rsia agent daemon

usage: rsia-daemon [options]

options:
  --root <path>          data root (default: $RSIA_HOME, else ~/.rsia)
  --socket <path>        unix socket path (default: <root>/run/rsia.sock)
  --log-level <level>    minimum log level: error, warn, info, debug, or trace
  --foreground           also print the ready line to stdout
  --version              print the version and exit
  -h, --help             print this help and exit

usage: rsia-daemon gc [--root <path>] [--socket <path>] [--dry-run]

  --dry-run              report what would be removed without deleting

environment:
  RSIA_HOME              data root when --root is absent (default: ~/.rsia)
  RSIA_LOG_LEVEL         log level used when --log-level is absent (default: info)
  RSIA_LOG_SOURCE_LEVELS per-source floors, e.g. provider=debug,client=debug
  RSIA_LOG_CATEGORY_LEVELS per-category floors, e.g. turn=debug
";

/// The one line `--version` prints.
pub const VERSION_LINE: &str = concat!("rsia-daemon ", env!("CARGO_PKG_VERSION"), "\n");

/// Why the command line could not be parsed.
///
/// Every variant is a user error, so the exit code is the same: the daemon
/// never starts and the caller can find another process that would.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ArgError {
    /// A flag this daemon does not accept.
    #[error("unknown argument: {0}")]
    UnknownFlag(String),
    /// A flag that needs a value was the last argument.
    #[error("missing value for {0}")]
    MissingValue(&'static str),
    /// `--log-level` did not name a level.
    #[error("invalid log level: {0}")]
    InvalidLogLevel(String),
}

impl ArgError {
    /// The process exit code for this error.
    pub fn exit_code(&self) -> u8 {
        2
    }
}

/// Parse the daemon's arguments.
///
/// The iterator must already have dropped the program name; the binary passes
/// `std::env::args().skip(1)`. `-h` or `--help` anywhere returns
/// [`Invocation::Help`] before any other check, and a first-position
/// `--version` then returns [`Invocation::Version`]. Otherwise no element is
/// skipped or sorted, so the first unknown flag wins and `--root` takes the
/// next element whatever it looks like.
pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Invocation, ArgError> {
    let args: Vec<String> = args.into_iter().collect();
    // Help wins over every other argument, including a malformed one: a caller
    // that asks what the flags are should not have to supply them first.
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        return Ok(Invocation::Help);
    }
    // Version is a root-level probe: only the first position wins, and every
    // later argument is ignored. A subcommand's `--version` stays unknown.
    if args.first().is_some_and(|arg| arg == "--version") {
        return Ok(Invocation::Version);
    }
    let mut overrides = Overrides::default();
    let mut dry_run = false;
    if args.first().is_some_and(|arg| arg == "gc") {
        let mut args = args.into_iter().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--root" => {
                    let value = args.next().ok_or(ArgError::MissingValue("--root"))?;
                    overrides.root = Some(PathBuf::from(value));
                }
                "--socket" => {
                    let value = args.next().ok_or(ArgError::MissingValue("--socket"))?;
                    overrides.socket = Some(PathBuf::from(value));
                }
                "--dry-run" => dry_run = true,
                other => return Err(ArgError::UnknownFlag(other.to_owned())),
            }
        }
        return Ok(Invocation::Gc(GcArgs { overrides, dry_run }));
    }
    let mut log_level = None;
    let mut foreground = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                let value = args.next().ok_or(ArgError::MissingValue("--root"))?;
                overrides.root = Some(PathBuf::from(value));
            }
            "--socket" => {
                let value = args.next().ok_or(ArgError::MissingValue("--socket"))?;
                overrides.socket = Some(PathBuf::from(value));
            }
            "--log-level" => {
                let value = args.next().ok_or(ArgError::MissingValue("--log-level"))?;
                let level =
                    LogLevel::parse(&value).ok_or(ArgError::InvalidLogLevel(value.clone()))?;
                log_level = Some(level);
            }
            "--foreground" => foreground = true,
            other => return Err(ArgError::UnknownFlag(other.to_owned())),
        }
    }
    Ok(Invocation::Run(CliArgs {
        overrides,
        log_level,
        foreground,
    }))
}

/// Resolve the run configuration against the current process environment.
pub fn run_config(cli: CliArgs) -> Result<DaemonRunConfig, LayoutError> {
    let paths = resolve(&cli.overrides)?;
    Ok(DaemonRunConfig::at(
        paths,
        cli.log_level,
        std::env::var("RSIA_LOG_LEVEL").ok(),
        std::env::var("RSIA_LOG_SOURCE_LEVELS").ok(),
        std::env::var("RSIA_LOG_CATEGORY_LEVELS").ok(),
        std::env::var("RSIA_DISABLE_POWER_INHIBIT").ok(),
        cli.foreground,
    ))
}

/// Resolve the run configuration against an injected environment.
///
/// Tests use this to name the platform and the home directory instead of
/// depending on the machine running them.
pub fn run_config_with(cli: CliArgs, env: &PlatformEnv) -> Result<DaemonRunConfig, LayoutError> {
    let paths = resolve_with(&cli.overrides, env)?;
    // The platform is injected here, but the log-level environment variable is
    // still process-global. Leave it unset so an operator's shell cannot change
    // what an in-process test observes; the binary uses `run_config`.
    Ok(DaemonRunConfig::at(
        paths,
        cli.log_level,
        None,
        None,
        None,
        None,
        cli.foreground,
    ))
}

impl DaemonRunConfig {
    /// Fill the fixed settings around an already resolved layout.
    fn at(
        paths: DataPaths,
        log_level: Option<LogLevel>,
        log_env: Option<String>,
        log_source_env: Option<String>,
        log_category_env: Option<String>,
        power_env: Option<String>,
        foreground: bool,
    ) -> Self {
        Self {
            paths,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            connection_idle_timeout: DEFAULT_CONNECTION_IDLE_TIMEOUT,
            log_level,
            log_env,
            log_source_env,
            log_category_env,
            power_env,
            foreground,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use rsia_storage::PlatformEnv;

    use super::*;

    fn run_args(args: &[&str]) -> CliArgs {
        match parse_args(args.iter().map(|arg| (*arg).to_string())).unwrap() {
            Invocation::Run(cli) => cli,
            Invocation::Gc(_) => panic!("expected run arguments, got gc"),
            Invocation::Help => panic!("expected run arguments, got help"),
            Invocation::Version => panic!("expected run arguments, got version"),
        }
    }

    #[test]
    fn defaults_match_the_spec() {
        let cli = run_args(&["--root", "/tmp/r"]);
        let config = run_config_with(cli, &PlatformEnv::default()).unwrap();
        assert_eq!(config.max_connections, 64);
        assert_eq!(config.shutdown_grace, Duration::from_secs(10));
        assert_eq!(config.connection_idle_timeout, Duration::from_secs(300));
        assert!(!config.foreground);
        assert!(config.log_source_env.is_none());
        assert!(config.log_category_env.is_none());
        assert_eq!(config.paths.lock, config.paths.root.join("daemon.lock"));
    }

    #[test]
    fn flags_map_to_overrides_and_foreground() {
        let cli = run_args(&["--socket", "/tmp/s.sock", "--foreground"]);
        assert!(cli.foreground);
        assert_eq!(cli.overrides.socket, Some(PathBuf::from("/tmp/s.sock")));
        assert_eq!(parse_args(["--bogus".into()]).unwrap_err().exit_code(), 2);
        assert_eq!(parse_args(["--root".into()]).unwrap_err().exit_code(), 2);
    }

    #[test]
    fn a_relative_root_is_a_layout_error_with_exit_2() {
        let cli = run_args(&["--root", "relative"]);
        let error = run_config_with(cli, &PlatformEnv::default()).unwrap_err();
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn log_level_flag_parses_and_defaults_to_none() {
        let cli = run_args(&["--log-level", "DeBuG"]);
        assert_eq!(cli.log_level, Some(LogLevel::Debug));
        assert_eq!(run_args(&[]).log_level, None);
    }

    #[test]
    fn help_is_accepted_before_any_other_check() {
        assert_eq!(
            parse_args(["--help".to_string()]).unwrap(),
            Invocation::Help
        );
        assert_eq!(parse_args(["-h".to_string()]).unwrap(), Invocation::Help);
        assert_eq!(
            parse_args(["--bogus".to_string(), "-h".to_string()]).unwrap(),
            Invocation::Help
        );
        assert!(matches!(
            parse_args(Vec::<String>::new()).unwrap(),
            Invocation::Run(_)
        ));
    }

    #[test]
    fn an_invalid_log_level_flag_is_a_usage_error() {
        let error = parse_args(["--log-level".into(), "verbose".into()]).unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("invalid log level"), "{error}");
    }

    #[test]
    fn version_is_recognized_in_the_first_position() {
        assert_eq!(
            parse_args(["--version".into()]).unwrap(),
            Invocation::Version
        );
        assert_eq!(
            parse_args(["--version".into(), "--foreground".into()]).unwrap(),
            Invocation::Version
        );
    }

    #[test]
    fn help_is_checked_before_version() {
        assert_eq!(
            parse_args(["--version".into(), "--help".into()]).unwrap(),
            Invocation::Help
        );
    }

    #[test]
    fn version_after_another_argument_is_unknown() {
        let error = parse_args(["--foreground".into(), "--version".into()]).unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(
            error.to_string().contains("unknown argument: --version"),
            "{error}"
        );
    }

    #[test]
    fn gc_rejects_version() {
        let error = parse_args(["gc".into(), "--version".into()]).unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(
            error.to_string().contains("unknown argument: --version"),
            "{error}"
        );
    }

    #[test]
    fn help_lists_version() {
        assert!(
            HELP.lines().any(|line| {
                line.trim_start().starts_with("--version") && line.contains("print the version")
            }),
            "{HELP}"
        );
    }

    #[test]
    fn version_line_has_the_expected_shape() {
        assert_eq!(
            VERSION_LINE,
            format!("rsia-daemon {}\n", env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(VERSION_LINE.matches('\n').count(), 1, "{VERSION_LINE:?}");
    }

    #[test]
    fn with_overrides_maps_root_socket_and_foreground() {
        let cli = CliArgs::with_overrides(
            Some(PathBuf::from("/tmp/r")),
            Some(PathBuf::from("/tmp/s")),
            true,
        );
        assert_eq!(cli.overrides.root, Some(PathBuf::from("/tmp/r")));
        assert_eq!(cli.overrides.socket, Some(PathBuf::from("/tmp/s")));
        assert!(cli.foreground);
        assert_eq!(cli.log_level, None);
    }
}
