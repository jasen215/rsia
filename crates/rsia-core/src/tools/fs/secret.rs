//! Which user-repository files are treated as credential carriers (spec 46.1 §5).
//!
//! The test is a pure path predicate: a file name or a two-component suffix,
//! never the content. Private keys, certificate containers, and binary
//! keystores are absent on purpose — the existing rules, `pem.private_key`
//! above all, already mask PEM blocks on a plain `FileRead` because
//! `is_enabled` exempts only `assign.credential`, and a keystore decodes to
//! bytes the assignment rule cannot match.

use std::path::Path;
use std::sync::OnceLock;

/// Trailing dotted segments that mark a repository placeholder, not a secret.
const EXAMPLE_SUFFIXES: &[&str] = &["example", "sample", "template", "dist"];

/// Whole file names refused outside the workspace (spec 306 §3.2.1).
///
/// This table and the four below are the one source for the rule-layer
/// predicates and the Seatbelt regexes; a new name is added once here.
const SENSITIVE_FILE_EXACT: &[&str] = &[
    // `.env` is also matched by the `.env` suffix row; it is named here because
    // spec 306 §3.2.1 lists it as an exact name, and compactness is not worth
    // making the common case depend on the suffix table.
    ".env",
    "credentials",
    "credentials.json",
    "id_rsa",
    "id_ed25519",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
];

/// File-name prefixes (`.env.local`, `.env.production`).
const SENSITIVE_FILE_PREFIXES: &[&str] = &[".env."];

/// File-name suffixes (`.env`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.keystore`).
const SENSITIVE_FILE_SUFFIXES: &[&str] = &[".env", ".pem", ".key", ".p12", ".pfx", ".keystore"];

/// Prefix + suffix pairs (`service-account.json`, `service-account-prod.json`).
const SENSITIVE_FILE_AFFIXES: &[(&str, &str)] = &[("service-account", ".json")];

/// Directory names refused at any depth (spec 306 §3.2.1).
const SENSITIVE_DIR_NAMES: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube", ".docker"];

/// Public CA trust stores that TLS clients must read outside a workspace.
///
/// `*.pem` also covers private keys, so the name deny would otherwise block
/// system certificate verification (`/etc/ssl/cert.pem` on macOS) and break
/// every TLS client in the sandbox. Only public trust stores are exempt; any
/// other `.pem` stays denied.
const PUBLIC_CA_BUNDLE_FILES: &[&str] = &["/etc/ssl/cert.pem", "/private/etc/ssl/cert.pem"];
const PUBLIC_CA_BUNDLE_DIRS: &[&str] = &["/etc/ssl/certs", "/private/etc/ssl/certs"];

/// Whole file names that carry credentials by themselves.
const SECRET_FILE_NAMES: &[&str] = &[
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    "credentials",
    "credentials.json",
];

/// The one tool directory whose `config.json` carries credentials.
const DOCKER_CONFIG: &[&str] = &[".docker", "config.json"];

/// Whether `path` is a credential carrier, judged by its name alone.
///
/// `.env`, `.env.*`, and `*.env` match. A trailing example suffix wins over
/// every other match, so a repository placeholder stays readable.
///
/// # Canonical path
///
/// The caller must pass the resolved path, not the one the model typed: a
/// symlink named `notes.txt` that points at `.env` is a credential carrier
/// (spec 46.1 §9 ruling 3), and only the canonical form shows that.
#[must_use]
pub fn is_secret_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    if has_example_suffix(&name) {
        return false;
    }
    SECRET_FILE_NAMES.contains(&name.as_str())
        || name.ends_with(".env")
        || name.starts_with(".env.")
        || ends_with_components(path, DOCKER_CONFIG)
}

/// Whether `name` is a sensitive file basename refused outside the workspace.
///
/// The example suffix (`example` / `sample` / `template` / `dist`) wins over
/// every other match, exactly as [`is_secret_file`] treats a placeholder.
/// ASCII case-insensitive, like [`is_secret_file`].
#[must_use]
pub fn is_sensitive_file_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if has_example_suffix(&name) {
        return false;
    }
    SENSITIVE_FILE_EXACT.contains(&name.as_str())
        || SENSITIVE_FILE_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
        || SENSITIVE_FILE_SUFFIXES
            .iter()
            .any(|suffix| name.ends_with(suffix))
        || SENSITIVE_FILE_AFFIXES
            .iter()
            .any(|(prefix, suffix)| name.starts_with(prefix) && name.ends_with(suffix))
}

/// Whether `name` is a sensitive directory basename matched at any depth.
#[must_use]
pub fn is_sensitive_dir_name(name: &str) -> bool {
    SENSITIVE_DIR_NAMES
        .iter()
        .any(|dir| name.eq_ignore_ascii_case(dir))
}

/// Whether `path` is a public CA trust store, not a user secret.
///
/// The path is expected to be resolved; both the `/etc` alias and its
/// `/private/etc` canonical target are accepted so the rule layer and Seatbelt
/// agree regardless of which form the OS reports.
#[must_use]
pub(crate) fn is_public_ca_bundle(path: &Path) -> bool {
    PUBLIC_CA_BUNDLE_FILES
        .iter()
        .any(|file| path == Path::new(file))
        || PUBLIC_CA_BUNDLE_DIRS
            .iter()
            .any(|dir| path.starts_with(Path::new(dir)))
}

/// The Seatbelt regexes generated from the same tables as the predicates
/// (spec 306 §3.2.3).
///
/// `sandbox-exec` rejects inline `(?i)` (D-2 measured exit 65), so every ASCII
/// letter is expanded to a character class. The example exemption is applied
/// by the caller with `require-not` on the file rule only: an ancestor
/// directory match must still deny.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SensitiveNamePatterns {
    /// Matches a path whose final component is a sensitive file name.
    pub(crate) file: String,
    /// Matches a path with a sensitive directory component at any depth.
    pub(crate) dir: String,
    /// Matches a path whose final component ends with an example suffix.
    pub(crate) example: String,
    /// Matches a public CA trust store exempt from the file-name deny.
    pub(crate) public_ca: String,
}

/// The file, directory, and example regexes built from the name tables.
///
/// The tables are static, so the patterns are built once per process.
#[must_use]
pub(crate) fn sensitive_name_patterns() -> &'static SensitiveNamePatterns {
    static PATTERNS: OnceLock<SensitiveNamePatterns> = OnceLock::new();
    PATTERNS.get_or_init(build_sensitive_name_patterns)
}

fn build_sensitive_name_patterns() -> SensitiveNamePatterns {
    let mut files: Vec<String> = Vec::new();
    for name in SENSITIVE_FILE_EXACT {
        files.push(ere_case_insensitive_literal(name));
    }
    for prefix in SENSITIVE_FILE_PREFIXES {
        files.push(format!("{}[^/]*", ere_case_insensitive_literal(prefix)));
    }
    for suffix in SENSITIVE_FILE_SUFFIXES {
        files.push(format!("[^/]*{}", ere_case_insensitive_literal(suffix)));
    }
    for (prefix, suffix) in SENSITIVE_FILE_AFFIXES {
        files.push(format!(
            "{}[^/]*{}",
            ere_case_insensitive_literal(prefix),
            ere_case_insensitive_literal(suffix)
        ));
    }
    let dir = SENSITIVE_DIR_NAMES
        .iter()
        .map(|name| ere_case_insensitive_literal(name))
        .collect::<Vec<_>>()
        .join("|");
    let example = EXAMPLE_SUFFIXES
        .iter()
        .map(|name| ere_case_insensitive_literal(name))
        .collect::<Vec<_>>()
        .join("|");
    let public_ca = build_public_ca_bundle_pattern();
    SensitiveNamePatterns {
        file: format!("^/(.*/)?({})$", files.join("|")),
        dir: format!("^/(.*/)?({})(/.*)?$", dir),
        example: format!("^/(.*/)?[^/]*[.]({})$", example),
        public_ca,
    }
}

fn build_public_ca_bundle_pattern() -> String {
    let mut branches: Vec<String> = PUBLIC_CA_BUNDLE_FILES
        .iter()
        .map(|file| ere_case_insensitive_literal(file))
        .collect();
    branches.extend(
        PUBLIC_CA_BUNDLE_DIRS
            .iter()
            .map(|dir| format!("{}(/.*)?", ere_case_insensitive_literal(dir))),
    );
    format!("^({})$", branches.join("|"))
}

/// Escape one literal for the POSIX ERE used by Seatbelt, expanding ASCII
/// letters to character classes for case-insensitive matching.
fn ere_case_insensitive_literal(text: &str) -> String {
    // Each ASCII letter becomes `[aA]`, so the output is at most five times
    // the input length.
    let mut out = String::with_capacity(text.len() * 5);
    for character in text.chars() {
        if character.is_ascii_alphabetic() {
            out.push('[');
            out.push(character.to_ascii_lowercase());
            out.push(character.to_ascii_uppercase());
            out.push(']');
        } else if matches!(
            character,
            '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\'
        ) {
            out.push('\\');
            out.push(character);
        } else {
            out.push(character);
        }
    }
    out
}

/// Whether the last dotted segment of `name` is an example suffix.
///
/// `name` is already lowercased. A name without a dot (`.envrc`, `credentials`)
/// has no example suffix.
fn has_example_suffix(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, last)| EXAMPLE_SUFFIXES.contains(&last))
}

/// Whether the last components of `path` equal `suffix`.
///
/// Each component is compared ASCII-case-insensitively; a non-UTF-8 component
/// never matches.
fn ends_with_components(path: &Path, suffix: &[&str]) -> bool {
    let mut components = path.components().rev();
    for expected in suffix.iter().rev() {
        let matches = components
            .next()
            .and_then(|component| component.as_os_str().to_str())
            .is_some_and(|actual| actual.eq_ignore_ascii_case(expected));
        if !matches {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::permissions::resolve::sensitive_name_denied;

    use super::{is_secret_file, is_sensitive_dir_name, is_sensitive_file_name};

    #[test]
    fn env_files_are_secret() {
        for path in [
            ".env",
            ".env.local",
            ".env.production",
            "prod.env",
            "config/prod.env",
        ] {
            assert!(is_secret_file(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn example_suffixes_stay_a_plain_read() {
        for path in [
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.dist",
            "prod.env.example",
            "prod.env.dist",
        ] {
            assert!(!is_secret_file(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn the_last_dotted_segment_decides_the_example_case() {
        // spec 46.1 §5.1: the judged suffix is the last one, and an example suffix
        // wins over the `.env` match.
        assert!(!is_secret_file(Path::new(".env.local.example")));
        assert!(is_secret_file(Path::new(".env.example.local")));
        // `.envrc` is a shell script, not a credential carrier.
        assert!(!is_secret_file(Path::new(".envrc")));
    }

    #[test]
    fn credential_config_files_are_secret() {
        for path in [
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".git-credentials",
            "credentials",
            "credentials.json",
            "/home/u/.aws/credentials",
            "/home/u/.docker/config.json",
            "deploy/.aws/credentials",
        ] {
            assert!(is_secret_file(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn ordinary_names_keys_and_keystores_are_not_secret_files() {
        for path in [
            "notes.txt",
            "config.toml",
            "src/main.rs",
            "id_rsa",
            "service.pem",
            "service.key",
            "store.p12",
            "app.keystore",
            ".docker/daemon.json",
            "aws/credentials.yaml",
        ] {
            assert!(!is_secret_file(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn names_are_compared_ascii_case_insensitively() {
        assert!(is_secret_file(Path::new(".ENV")));
        assert!(is_secret_file(Path::new("/home/u/.AWS/CREDENTIALS")));
        assert!(is_secret_file(Path::new("Credentials.json")));
    }

    #[test]
    fn sensitive_file_names_cover_the_closed_list() {
        for name in [
            ".env",
            ".env.local",
            ".env.production",
            "prod.env",
            ".pem",
            "tls/server.pem",
            "tls/server.key",
            "store.p12",
            "store.pfx",
            "app.keystore",
            "id_rsa",
            "id_ed25519",
            "credentials",
            "credentials.json",
            "service-account.json",
            "service-account-prod.json",
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".git-credentials",
            ".ENV",
            "Service-Account.json",
        ] {
            assert!(is_sensitive_file_name(name), "{name}");
        }
    }

    #[test]
    fn ordinary_and_example_names_are_not_sensitive_files() {
        for name in [
            "notes.txt",
            "config.toml",
            "main.rs",
            "credentials.yaml",
            "daemon.json",
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.dist",
            ".env.local.example",
            "prod.env.example",
            "service.key.example",
            "service-account.json.example",
            ".envrc",
            ".ssh",
        ] {
            assert!(!is_sensitive_file_name(name), "{name}");
        }
    }

    #[test]
    fn sensitive_directory_names_are_their_own_table() {
        for name in [
            ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".SSH", ".Docker",
        ] {
            assert!(is_sensitive_dir_name(name), "{name}");
            assert!(!is_sensitive_file_name(name), "{name}");
        }
        for name in ["ssh", "aws", ".config", "docker", "config.json"] {
            assert!(!is_sensitive_dir_name(name), "{name}");
        }
    }

    #[test]
    fn every_secret_file_is_covered_by_a_sensitive_name_or_directory() {
        for path in [
            ".env",
            ".env.local",
            ".env.production",
            "prod.env",
            "/home/u/.env",
            "/home/u/.netrc",
            "/home/u/.npmrc",
            "/home/u/.pypirc",
            "/home/u/.git-credentials",
            "/home/u/credentials",
            "/home/u/credentials.json",
            "/home/u/.docker/config.json",
            "/repo/deploy/.docker/config.json",
        ] {
            let path = Path::new(path);
            assert!(is_secret_file(path), "{path:?} is a secret file");
            assert!(
                sensitive_name_denied(path).is_some(),
                "{path:?} is a secret file but no sensitive name or directory matches"
            );
        }
        assert!(!is_secret_file(Path::new("/home/u/.docker")));
        assert!(is_sensitive_dir_name(".docker"));
    }

    #[test]
    fn public_ca_bundles_are_exempt_from_the_file_name_deny() {
        for path in [
            "/etc/ssl/cert.pem",
            "/private/etc/ssl/cert.pem",
            "/etc/ssl/certs/example.pem",
            "/private/etc/ssl/certs/example.pem",
        ] {
            assert!(
                sensitive_name_denied(Path::new(path)).is_none(),
                "{path} is a public CA bundle"
            );
        }
        assert!(
            sensitive_name_denied(Path::new("/repo/org/tls/server.pem")).is_some(),
            "a workspace-outside .pem outside the trust store stays denied"
        );
        assert!(
            sensitive_name_denied(Path::new("/etc/ssl/certs/.ssh/authorized_keys")).is_some(),
            "a sensitive directory under the trust store still denies"
        );
    }
}
