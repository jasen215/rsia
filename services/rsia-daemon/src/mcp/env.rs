//! The environment one spawned MCP server receives, and the exact values that
//! must never leave the daemon.
//!
//! A stdio server inherits nothing implicitly: the parent environment is
//! filtered down to a fixed baseline plus the names the configuration declares
//! explicitly. Every declared value long enough to be a credential is kept for
//! verbatim replacement, and the same value is registered with a
//! [`SecretScrubber`] for lines that pass through the shared ruleset.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsia_core::config::MIN_MCP_REDACT_VALUE_BYTES;
use rsia_provider::secret::{SecretScrubber, SecretValue};

use crate::log::DaemonLog;

/// The variable names every spawned server receives when the daemon has them.
const BASELINE_ENV: &[&str] = &["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ"];

/// Provider and TLS settings copied only when the daemon itself has them.
const OPTIONAL_ENV: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
];

/// What an exact declared-value hit becomes.
const REDACTED: &str = "[redacted]";

/// The resolved spawn environment and its redaction state.
pub(crate) struct ResolvedEnv {
    /// The complete environment for the child process.
    pub vars: BTreeMap<String, String>,
    /// Declared values replaced verbatim in untrusted text.
    pub exact: Arc<ExactValues>,
    /// The same long values, registered for shared scrubbing.
    pub scrubber: Arc<SecretScrubber>,
}

/// Declared values long enough to be secrets, deduplicated and longest first.
#[derive(Default)]
pub(crate) struct ExactValues {
    values: Vec<String>,
}

impl std::fmt::Debug for ExactValues {
    /// Counts the values instead of printing them: a `Debug` line must not
    /// carry a credential.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExactValues")
            .field("count", &self.values.len())
            .finish()
    }
}

impl std::fmt::Debug for ResolvedEnv {
    /// Prints variable names and the exact-value count, never a value.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResolvedEnv")
            .field("names", &self.vars.keys().collect::<Vec<_>>())
            .field("exact", &self.exact)
            .finish_non_exhaustive()
    }
}

impl ExactValues {
    /// Builds the set from candidate values.
    ///
    /// Values shorter than [`MIN_MCP_REDACT_VALUE_BYTES`] are dropped, the rest
    /// are ordered longest first (so a value that contains another is replaced
    /// whole) with a lexicographic tiebreak, and duplicates are removed.
    pub(crate) fn from_values(values: impl IntoIterator<Item = String>) -> Self {
        let mut values: Vec<String> = values
            .into_iter()
            .filter(|value| value.len() >= MIN_MCP_REDACT_VALUE_BYTES)
            .collect();
        values.sort_by(|left, right| right.len().cmp(&left.len()).then_with(|| left.cmp(right)));
        values.dedup();
        Self { values }
    }

    /// Builds the set from one bearer token, without the minimum-length filter.
    ///
    /// A short token is still a credential, so it must be replaced even when
    /// it is shorter than [`MIN_MCP_REDACT_VALUE_BYTES`].
    pub(crate) fn from_bearer_token(value: String) -> Self {
        Self {
            values: vec![value],
        }
    }

    /// Replaces every registered value with `[redacted]`.
    ///
    /// The match is literal and longest-first; this never invokes the
    /// ruleset-based [`SecretScrubber::scrub`], so short declared literals such
    /// as `ERROR` are left alone.
    pub fn redact(&self, text: &str) -> String {
        let mut redacted = text.to_owned();
        for value in &self.values {
            if redacted.contains(value.as_str()) {
                redacted = redacted.replace(value.as_str(), REDACTED);
            }
        }
        redacted
    }

    /// Whether no value was long enough to register.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

/// Builds the environment for `server` from `parent`.
///
/// Baseline and optional names are copied when present. Each declaration is
/// either a bare `NAME`, read from `parent`, or `NAME=literal`. Every missing
/// bare name is collected, and all of them are returned once the whole list has
/// been scanned; the host turns that into a `Failed reason=env` server rather
/// than a configuration error. Only declared values enter redaction.
pub(crate) fn resolve_env(
    entries: &[String],
    parent: &BTreeMap<String, String>,
    server: &str,
    log: &DaemonLog,
) -> Result<ResolvedEnv, Vec<String>> {
    let mut vars = BTreeMap::new();
    for name in BASELINE_ENV.iter().chain(OPTIONAL_ENV.iter()) {
        if let Some(value) = parent.get(*name) {
            vars.insert((*name).to_owned(), value.clone());
        }
    }

    let mut declared: BTreeMap<String, String> = BTreeMap::new();
    let mut missing = Vec::new();
    for entry in entries {
        match entry.split_once('=') {
            Some((name, value)) => {
                declared.insert(name.to_owned(), value.to_owned());
            }
            None => match parent.get(entry) {
                Some(value) => {
                    declared.insert(entry.clone(), value.clone());
                }
                None => missing.push(entry.clone()),
            },
        }
    }
    if !missing.is_empty() {
        return Err(missing);
    }

    let scrubber = Arc::new(SecretScrubber::new());
    let mut exact_values = Vec::new();
    for (name, value) in &declared {
        vars.insert(name.clone(), value.clone());
        if value.len() >= MIN_MCP_REDACT_VALUE_BYTES {
            exact_values.push(value.clone());
            scrubber.register(&SecretValue::new(value));
        } else {
            log.debug(&format!(
                "mcp.env_redaction_skipped server={server} name={name} bytes={}",
                value.len()
            ));
        }
    }

    Ok(ResolvedEnv {
        vars,
        exact: Arc::new(ExactValues::from_values(exact_values)),
        scrubber,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rsia_provider::secret::scrubber::SECRET_PLACEHOLDER;

    use super::resolve_env;
    use crate::log::{DaemonLog, LogLevel};

    fn parent(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn entries(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn daemon_log() -> (tempfile::TempDir, DaemonLog) {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open_with_level(dir.path(), LogLevel::Debug).unwrap();
        (dir, log)
    }

    #[test]
    fn baseline_plus_declared_variables_are_injected() {
        let (_dir, log) = daemon_log();
        let parent = parent(&[
            ("PATH", "/usr/bin"),
            ("HOME", "/home/user"),
            ("HTTPS_PROXY", "http://proxy.invalid"),
            ("RSIA_SECRET", "supersecretvalue"),
            ("RSIA_OTHER", "inherited-but-undeclared"),
        ]);
        let resolved = resolve_env(
            &entries(&["RSIA_SECRET", "FASTMCP_LOG_LEVEL=ERROR"]),
            &parent,
            "fs",
            &log,
        )
        .expect("every declared name is present");

        for name in [
            "PATH",
            "HOME",
            "HTTPS_PROXY",
            "RSIA_SECRET",
            "FASTMCP_LOG_LEVEL",
        ] {
            assert!(resolved.vars.contains_key(name), "missing {name}");
        }
        assert_eq!(resolved.vars["PATH"], "/usr/bin");
        assert_eq!(resolved.vars["RSIA_SECRET"], "supersecretvalue");
        assert_eq!(resolved.vars["FASTMCP_LOG_LEVEL"], "ERROR");
        assert!(!resolved.vars.contains_key("RSIA_OTHER"));
        assert!(!resolved.vars.contains_key("TMPDIR"));
    }

    #[test]
    fn missing_name_reports_every_missing_variable() {
        let (_dir, log) = daemon_log();
        let parent = parent(&[]);
        let missing = resolve_env(&entries(&["A", "B=x"]), &parent, "fs", &log)
            .expect_err("A is not in the parent environment");
        assert_eq!(missing, vec!["A"]);

        let missing = resolve_env(&entries(&["A", "B=x", "Z"]), &parent, "fs", &log)
            .expect_err("both A and Z are absent");
        assert_eq!(missing, vec!["A", "Z"]);
    }

    #[test]
    fn short_values_skip_exact_redaction_and_log() {
        let (dir, log) = daemon_log();
        let parent = parent(&[]);
        let resolved = resolve_env(
            &entries(&["FASTMCP_LOG_LEVEL=ERROR", "SERVICE_TOKEN=supersecretvalue"]),
            &parent,
            "fs",
            &log,
        )
        .expect("declared literals are enough");

        assert_eq!(resolved.exact.redact("ERROR ok"), "ERROR ok");
        assert_eq!(resolved.exact.redact("supersecretvalue"), "[redacted]");
        assert_eq!(resolved.vars["FASTMCP_LOG_LEVEL"], "ERROR");

        log.flush();
        let text = std::fs::read_to_string(dir.path().join("daemon.log")).unwrap();
        assert!(
            text.contains("mcp.env_redaction_skipped server=fs name=FASTMCP_LOG_LEVEL bytes=5"),
            "{text}"
        );
    }

    #[test]
    fn exact_redaction_is_longest_first_and_literal() {
        let (_dir, log) = daemon_log();
        let parent = parent(&[]);
        let resolved = resolve_env(
            &entries(&["ALPHA=abcdefgh", "BETA=abcdefghij"]),
            &parent,
            "fs",
            &log,
        )
        .expect("declared literals are enough");

        assert_eq!(resolved.exact.redact("abcdefghij"), "[redacted]");
        assert_eq!(resolved.exact.redact("abcdefgh x"), "[redacted] x");
        assert_eq!(resolved.exact.redact("nothing here"), "nothing here");
    }

    #[test]
    fn the_scrubber_only_carries_values_at_or_above_the_minimum() {
        let (_dir, log) = daemon_log();
        let parent = parent(&[]);
        let resolved = resolve_env(
            &entries(&["FASTMCP_LOG_LEVEL=ERROR", "SERVICE_TOKEN=supersecretvalue"]),
            &parent,
            "fs",
            &log,
        )
        .expect("declared literals are enough");

        assert_eq!(
            resolved.scrubber.scrub("ERROR supersecretvalue"),
            format!("ERROR {SECRET_PLACEHOLDER}")
        );
    }

    #[test]
    fn exact_values_are_empty_without_long_declared_values() {
        let (_dir, log) = daemon_log();
        let resolved = resolve_env(
            &entries(&["FASTMCP_LOG_LEVEL=ERROR"]),
            &parent(&[("PATH", "/usr/bin")]),
            "fs",
            &log,
        )
        .expect("declared literals are enough");
        assert!(resolved.exact.is_empty());
    }
}
