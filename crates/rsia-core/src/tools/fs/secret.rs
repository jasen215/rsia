//! Which user-repository files are treated as credential carriers (spec 46.1 §5).
//!
//! The test is a pure path predicate: a file name or a two-component suffix,
//! never the content. Private keys, certificate containers, and binary
//! keystores are absent on purpose — the existing rules, `pem.private_key`
//! above all, already mask PEM blocks on a plain `FileRead` because
//! `is_enabled` exempts only `assign.credential`, and a keystore decodes to
//! bytes the assignment rule cannot match.

use std::path::Path;

/// Trailing dotted segments that mark a repository placeholder, not a secret.
const EXAMPLE_SUFFIXES: &[&str] = &["example", "sample", "template", "dist"];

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

    use super::is_secret_file;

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
}
