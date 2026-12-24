//! Position-aware `git` global option scanning (spec 313.2 §2.1).
//!
//! Only the options before the `git` subcommand can carry a command-line
//! configuration override (`-c` / `--config-env`). A `-c` after the
//! subcommand belongs to the subcommand (`git diff -c`, `git clone -c`).

/// Global options that take a separate value word.
const VALUE_OPTIONS: &[&str] = &[
    "-C",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--exec-path",
    "--attr-source",
];

/// Global options that take an attached value (`--git-dir=PATH`, `-CPATH`).
const VALUE_PREFIXES: &[&str] = &[
    "--git-dir=",
    "--work-tree=",
    "--namespace=",
    "--super-prefix=",
    "--exec-path=",
    "--attr-source=",
];

/// The `-c` / `--config-env` keys configured before the git subcommand.
///
/// Scanning stops at `--` or the first word that is not an option. Flag-only
/// global options such as `--no-pager` are skipped so they cannot hide a
/// configuration override.
#[must_use]
pub(super) fn global_config_keys(args: &[String]) -> Vec<&str> {
    let mut keys = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--" {
            break;
        }
        if VALUE_OPTIONS.contains(&arg) {
            index += 2;
            continue;
        }
        if VALUE_PREFIXES.iter().any(|prefix| arg.starts_with(*prefix))
            || (arg.starts_with("-C") && arg.len() > 2)
        {
            index += 1;
            continue;
        }
        if arg == "-c" || arg == "--config-env" {
            if let Some(value) = args.get(index + 1) {
                keys.push(config_key(value));
            }
            index += 2;
            continue;
        }
        if let Some(value) = arg
            .strip_prefix("--config-env=")
            .or_else(|| arg.strip_prefix("-c"))
        {
            keys.push(config_key(value));
            index += 1;
            continue;
        }
        if arg.starts_with('-') {
            index += 1;
            continue;
        }
        break;
    }
    keys
}

fn config_key(value: &str) -> &str {
    value.split_once('=').map_or(value, |(key, _)| key)
}

/// Whether a `git` global option overrides `core.sshCommand`.
///
/// Gated to tests until 302.2 lands: the temporary branch in `ssh_deny` uses
/// [`overrides_any_config`], and this function becomes the production call
/// again when 302.2's rule rejection is merged (spec 313.2 §8 D2).
#[cfg(test)]
#[must_use]
pub(super) fn overrides_ssh_command(args: &[String]) -> bool {
    global_config_keys(args)
        .iter()
        .any(|key| key.eq_ignore_ascii_case("core.sshCommand"))
}

/// Any command-line configuration override before the subcommand.
///
/// Temporary (spec 313.2 §8 D2): used only until 302.2's `validate_argv`
/// rejection lands. `git clone` forms stay out of scope because the injected
/// block outranks repository configuration.
#[must_use]
pub(super) fn overrides_any_config(args: &[String]) -> bool {
    !global_config_keys(args).is_empty()
}

#[cfg(test)]
mod tests {
    use super::{overrides_any_config, overrides_ssh_command};

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn command_line_overrides_of_core_ssh_command_are_recognized() {
        for words in [
            &["-c", "core.sshCommand=ssh", "fetch"][..],
            &["-c", "core.sshCommand", "fetch"][..],
            &["-ccore.sshCommand=ssh", "fetch"][..],
            &["--config-env=core.sshCommand=VAR", "fetch"][..],
            &["--config-env", "core.sshCommand=VAR", "fetch"][..],
            &["-C", "/tmp/w", "-c", "core.sshCommand=ssh", "fetch"][..],
            &[
                "-C/tmp/w",
                "--git-dir=/tmp/g",
                "-c",
                "core.sshCommand=ssh",
                "fetch",
            ][..],
            &["--no-pager", "-c", "CORE.SSHCommand=ssh", "status"][..],
            &["--exec-path", "/x", "-c", "core.sshCommand=ssh", "status"][..],
            &["--attr-source=HEAD", "-c", "core.sshcommand=ssh", "status"][..],
            &[
                "--work-tree",
                "/tmp/w",
                "-c",
                "core.sshCommand=ssh",
                "fetch",
            ][..],
            &["--namespace", "ns", "-c", "core.sshCommand=ssh", "fetch"][..],
            &[
                "--super-prefix",
                "pfx/",
                "-c",
                "core.sshCommand=ssh",
                "fetch",
            ][..],
            &[
                "--attr-source",
                "HEAD",
                "-c",
                "core.sshCommand=ssh",
                "fetch",
            ][..],
            &["--config-env=CORE.SSHCommand=VAR", "fetch"][..],
            &["-c", "core.sshCommand=ssh", "--", "fetch"][..],
        ] {
            assert!(overrides_ssh_command(&args(words)), "{words:?}");
        }
    }

    #[test]
    fn other_keys_and_later_dash_c_are_not_recognized() {
        for words in [
            &["status"][..],
            &["-c", "core.pager=cat", "status"][..],
            &["--config-env", "core.pager=VAR", "status"][..],
            &["diff", "-c", "core.sshCommand=ssh"][..],
            &["clone", "-c", "core.sshCommand=ssh", "URL"][..],
            &["clone", "--config", "core.sshCommand=ssh", "URL"][..],
            &["--config-e=core.sshCommand=ssh", "fetch"][..],
            &["--", "core.sshCommand=ssh"][..],
            &["--", "-c", "core.sshCommand=ssh"][..],
            &["-c"][..],
        ] {
            assert!(!overrides_ssh_command(&args(words)), "{words:?}");
        }
    }

    #[test]
    fn any_global_override_is_detected_for_the_temporary_branch() {
        assert!(overrides_any_config(&args(&[
            "-c",
            "core.pager=cat",
            "status"
        ])));
        assert!(overrides_any_config(&args(&[
            "--config-env=core.pager=VAR",
            "status"
        ])));
        assert!(!overrides_any_config(&args(&["status"])));
        assert!(!overrides_any_config(&args(&["diff", "-c"])));
        assert!(!overrides_any_config(&args(&[
            "clone",
            "-c",
            "core.sshCommand=ssh",
            "URL"
        ])));
    }
}
