//! Position-aware `cargo` global option scanning (spec 302.6 §2.1).
//!
//! `cargo` takes global options before the subcommand; `--config` is special
//! because it runs a wrapper wherever it appears before the first `--`. Only
//! `-C` is confined to the pre-subcommand zone. Anything the table does not
//! recognize fails closed: the subcommand cannot be located.

/// Global options that take no value word. Short clusters of `v` and `q`
/// (`-vq`, `-vv`) are the same kind.
const FLAG_OPTIONS: &[&str] = &[
    "-V",
    "--version",
    "--list",
    "-v",
    "--verbose",
    "-q",
    "--quiet",
    "--locked",
    "--offline",
    "--frozen",
    "-h",
    "--help",
];

/// Global options that consume the next token as their value.
const VALUE_OPTIONS: &[&str] = &["--explain", "--color", "-Z", "-C", "--config"];

/// Long global options that take an attached value (`--color=always`).
const LONG_VALUE_PREFIXES: &[&str] = &["--explain=", "--color=", "--config="];

/// Short global options that take an attached value (`-Zflag`, `-Z=flag`,
/// `-Cdir`, `-C=dir`).
const SHORT_VALUE_OPTIONS: &[&str] = &["-Z", "-C"];

/// What one scan of the pre-subcommand region found.
struct Globals {
    subcommand: usize,
    unknown: bool,
    change_directory: Option<String>,
}

/// Index of the first token that is not a global option: the subcommand, an
/// option outside the table, or `--`; equals `args.len()` when every token is
/// a global option or a value option is missing its value.
#[must_use]
pub(super) fn subcommand_index(args: &[String]) -> usize {
    scan(args).subcommand
}

/// Whether the pre-subcommand region holds an option outside the table or an
/// option that is missing its value. A value-less `--config` is also reported
/// here, but `config_override_present` is checked first (spec 302.6 §3.1).
#[must_use]
pub(super) fn unknown_global_option(args: &[String]) -> bool {
    scan(args).unknown
}

/// Whether `--config` (separate value or `--config=`) appears anywhere before
/// the first `--`, before or after the subcommand (spec 302.6 §3.1).
#[must_use]
pub(super) fn config_override_present(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == "--config" || arg.starts_with("--config="))
}

/// The `-C <DIRECTORY>` value before the subcommand, in the forms cargo
/// accepts: `-C <DIRECTORY>`, `-Cdir`, `-C=dir`. Cargo rejects a repeated
/// `-C`, so only the first is kept; an empty attached value counts as missing.
#[must_use]
pub(super) fn change_directory(args: &[String]) -> Option<String> {
    scan(args).change_directory
}

fn scan(args: &[String]) -> Globals {
    let mut index = 0;
    let mut unknown = false;
    let mut change_directory = None;
    while let Some(arg) = args.get(index).map(String::as_str) {
        if arg == "--" || !arg.starts_with('-') {
            break;
        }
        if FLAG_OPTIONS.contains(&arg) || is_short_flag_cluster(arg) {
            index += 1;
            continue;
        }
        if VALUE_OPTIONS.contains(&arg) {
            if let Some(value) = args.get(index + 1) {
                if arg == "-C" && change_directory.is_none() {
                    change_directory = Some(value.clone());
                }
                index += 2;
            } else {
                unknown = true;
                index += 1;
            }
            continue;
        }
        if let Some(value) = attached_value(arg) {
            if arg.starts_with("-C") && change_directory.is_none() {
                if value.is_empty() {
                    unknown = true;
                } else {
                    change_directory = Some(value.to_owned());
                }
            }
            index += 1;
            continue;
        }
        unknown = true;
        break;
    }
    Globals {
        subcommand: index.min(args.len()),
        unknown,
        change_directory,
    }
}

fn is_short_flag_cluster(arg: &str) -> bool {
    arg.starts_with('-')
        && !arg.starts_with("--")
        && arg.len() > 2
        && arg[1..].chars().all(|c| matches!(c, 'v' | 'q'))
}

fn attached_value(arg: &str) -> Option<&str> {
    for prefix in LONG_VALUE_PREFIXES {
        if let Some(value) = arg.strip_prefix(prefix) {
            return Some(value);
        }
    }
    for option in SHORT_VALUE_OPTIONS {
        if let Some(rest) = arg.strip_prefix(option)
            && !rest.is_empty()
        {
            return Some(rest.strip_prefix('=').unwrap_or(rest));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{
        change_directory, config_override_present, subcommand_index, unknown_global_option,
    };

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn flag_options_and_short_clusters_do_not_consume_values() {
        for (words, index) in [
            (&["-v", "build"][..], 1),
            (&["-vv", "check"][..], 1),
            (&["-vq", "build"][..], 1),
            (&["-qv", "test"][..], 1),
            (&["--offline", "build"][..], 1),
            (&["--locked", "--frozen", "test"][..], 2),
            (
                &[
                    "-V",
                    "--version",
                    "-q",
                    "--quiet",
                    "--verbose",
                    "--list",
                    "-h",
                    "--help",
                    "build",
                ][..],
                8,
            ),
            (&["--offline", "--locked"][..], 2),
        ] {
            assert_eq!(subcommand_index(&argv(words)), index, "{words:?}");
            assert!(!unknown_global_option(&argv(words)), "{words:?}");
        }
    }

    #[test]
    fn value_options_consume_the_next_token() {
        for (words, index) in [
            (&["--color", "always", "check"][..], 2),
            (&["--explain", "E0001", "check"][..], 2),
            (&["-Z", "flag", "build"][..], 2),
            (&["-C", "dir", "check"][..], 2),
            (&["--config", "x", "check"][..], 2),
            (&["--color=always", "check"][..], 1),
            (&["--explain=E0001", "check"][..], 1),
            (&["--config=k=v", "check"][..], 1),
            (&["-Zflag", "build"][..], 1),
            (&["-Z=flag", "build"][..], 1),
            (&["-Cdir", "check"][..], 1),
            (&["-C=dir", "check"][..], 1),
        ] {
            assert_eq!(subcommand_index(&argv(words)), index, "{words:?}");
            assert!(!unknown_global_option(&argv(words)), "{words:?}");
        }
    }

    #[test]
    fn off_table_and_value_less_options_fail_closed() {
        for words in [
            &["--frob", "build"][..],
            &["--manifest-path", "x", "test"][..],
            &["-x", "build"][..],
            &["-vZ", "build"][..],
            &["-Z"][..],
            &["--color"][..],
            &["--explain"][..],
            &["-C"][..],
            &["--config"][..],
            &["-C=", "check"][..],
        ] {
            assert!(unknown_global_option(&argv(words)), "{words:?}");
        }
        for words in [
            &["-v", "build"][..],
            &["--color", "always", "check"][..],
            &["-Zflag", "build"][..],
            &["-Cdir", "check"][..],
            &["-v", "--offline"][..],
            &["build"][..],
            &["--", "build"][..],
        ] {
            assert!(!unknown_global_option(&argv(words)), "{words:?}");
        }
    }

    #[test]
    fn a_config_override_is_found_anywhere_before_the_separator() {
        for words in [
            &["--config", "x", "check"][..],
            &["check", "--config", "x"][..],
            &["check", "--config=/path"][..],
            &["--frob", "--config", "x", "build"][..],
            &["frobnicate", "--config", "x"][..],
            &["--config"][..],
            &["run", "--config"][..],
            &["--config=", "run"][..],
        ] {
            assert!(config_override_present(&argv(words)), "{words:?}");
        }
        for words in [
            &["check"][..],
            &["run", "--", "--config", "x"][..],
            &["--", "--config", "x"][..],
            &["build", "--features", "config"][..],
            &["--config-env", "x", "check"][..],
        ] {
            assert!(!config_override_present(&argv(words)), "{words:?}");
        }
    }

    #[test]
    fn change_directory_reads_only_the_pre_subcommand_forms() {
        assert_eq!(
            change_directory(&argv(&["-C", "dir", "check"])),
            Some("dir".to_owned())
        );
        assert_eq!(
            change_directory(&argv(&["-Cdir", "check"])),
            Some("dir".to_owned())
        );
        assert_eq!(
            change_directory(&argv(&["-C=dir", "check"])),
            Some("dir".to_owned())
        );
        assert_eq!(
            change_directory(&argv(&["--offline", "-C", "dir", "build"])),
            Some("dir".to_owned())
        );
        assert_eq!(
            change_directory(&argv(&["-C", "build", "install"])),
            Some("build".to_owned())
        );
        assert_eq!(
            change_directory(&argv(&["-C", "a", "-C", "b", "check"])),
            Some("a".to_owned())
        );
        for words in [
            &["check", "-C", "dir"][..],
            &["--frob", "-C", "dir", "check"][..],
            &["-C"][..],
            &["-C=", "check"][..],
            &["check"][..],
        ] {
            assert_eq!(change_directory(&argv(words)), None, "{words:?}");
        }
    }

    #[test]
    fn the_subcommand_position_after_the_separator_is_kept() {
        let args = argv(&["--", "build"]);
        assert_eq!(subcommand_index(&args), 0);
        assert!(!unknown_global_option(&args));
    }
}
