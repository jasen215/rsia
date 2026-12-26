//! Position-aware `git` global option scanning.
//!
//! Shared by risk classification (spec 302.2, 302.3), path extraction
//! (spec 302.5 §3.1), and sandbox SSH denial (spec 313.2 §2.1, spec 313.4 §2.1). Only the
//! options before the `git` subcommand are global options; a `-c` after the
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

/// What one scan of the pre-subcommand region found.
struct Globals {
    has_override: bool,
    overrides_ssh: bool,
    exec_vehicle: bool,
    subcommand: usize,
    retargets: Vec<Retarget>,
}

/// A global option that changes the directory or repository `git` uses
/// (spec 302.5 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Retarget {
    /// `-C <dir>`: change directory before doing anything else.
    Cwd(String),
    /// `--git-dir <path>` or `--git-dir=<path>`.
    GitDir(String),
    /// `--work-tree <dir>` or `--work-tree=<dir>`.
    WorkTree(String),
}

/// The `-C` / `--git-dir` / `--work-tree` values before the subcommand, in
/// argv order and only in the forms git accepts: `-C<dir>` and `-C=<dir>` are
/// rejected by git, so they yield no entry even though the tolerant subcommand
/// scan still skips `-C<dir>` as one token.
#[must_use]
pub(super) fn retargets(args: &[String]) -> Vec<Retarget> {
    scan(args).retargets
}

/// Whether a `-c` / `--config-env` global option appears before the subcommand,
/// including a value-less `-c` (spec 302.2).
#[must_use]
pub(super) fn config_override_present(args: &[String]) -> bool {
    scan(args).has_override
}

/// Whether a pre-subcommand global option is `-p`, `--paginate`, `--exec-path`
/// (with `=` or a following value), or `--attr-source` (with `=` or a value).
#[must_use]
pub(super) fn exec_vehicle_global(args: &[String]) -> bool {
    scan(args).exec_vehicle
}

/// Index of the first token that is not a global option: the subcommand, or
/// `--`; equals `args.len()` when every token is a global option.
#[must_use]
pub(super) fn subcommand_index(args: &[String]) -> usize {
    scan(args).subcommand
}

/// Whether a `git` global option can override the execution-layer
/// `core.sshCommand` pin (spec 313.2 §2.1, spec 313.4 §2.1).
///
/// Matches `core.sshCommand`, `include.path`, and `includeIf.*.path`
/// case-insensitively across split, attached, and `--config-env` forms. The
/// remaining `-c` / `--config-env` keys are classified as `ExecVehicle` by
/// `payload_flag_risk` (spec 302.3 §3.1).
#[must_use]
pub(super) fn overrides_ssh_command(args: &[String]) -> bool {
    scan(args).overrides_ssh
}

/// Subcommands whose first positional word is a remote or repository URL.
const REMOTE_SUBCOMMANDS: &[&str] = &["fetch", "pull", "push", "clone", "ls-remote"];

/// Subcommand options that consume the next word as their value, so the
/// remote search skips the option and its value together.
const REMOTE_VALUE_OPTIONS: &[&str] = &[
    "-b",
    "--branch",
    "-c",
    "--config",
    "--depth",
    "--filter",
    "-j",
    "--jobs",
    "--negotiation-tip",
    "-o",
    "--origin",
    "--receive-pack",
    "--reference",
    "--reference-if-able",
    "--server-option",
    "--shallow-exclude",
    "--shallow-since",
    "--sort",
    "--template",
    "--upload-pack",
];

/// Whether a remote-taking git subcommand names an SSH remote
/// (spec 313.3 §3.6).
///
/// Only the first positional word after the subcommand is inspected:
/// refspecs (`main:main`, `refs/heads/x:refs/heads/y`) and a clone directory
/// are never treated as remotes. `ssh://` is recognized case-insensitively;
/// a scp-like `[user@]host:path` needs a non-empty host without `/` or `\`
/// and a non-empty path not starting with `\`.
#[must_use]
pub(super) fn ssh_remote_present(args: &[String]) -> bool {
    let rest = args.get(subcommand_index(args)..).unwrap_or(&[]);
    let Some(subcommand) = rest.first().map(String::as_str) else {
        return false;
    };
    if !REMOTE_SUBCOMMANDS.contains(&subcommand) {
        return false;
    }
    let mut words = rest[1..].iter();
    while let Some(word) = words.next() {
        if word == "--" {
            return words.next().is_some_and(|remote| is_ssh_remote(remote));
        }
        if word.starts_with('-') {
            if REMOTE_VALUE_OPTIONS.contains(&word.as_str()) {
                let _ = words.next();
            }
            continue;
        }
        return is_ssh_remote(word);
    }
    false
}

fn is_ssh_remote(remote: &str) -> bool {
    if remote
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ssh://"))
    {
        return true;
    }
    if remote.contains("://") {
        return false;
    }
    let Some((host, path)) = remote.split_once(':') else {
        return false;
    };
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    !host.is_empty()
        && !host.contains('/')
        && !host.contains('\\')
        && !path.is_empty()
        && !path.starts_with('\\')
}

fn scan(args: &[String]) -> Globals {
    let mut has_override = false;
    let mut overrides_ssh = false;
    let mut exec_vehicle = false;
    let mut retargets = Vec::new();
    let mut index = 0;
    while let Some(arg) = args.get(index).map(String::as_str) {
        if arg == "--" || !arg.starts_with('-') {
            break;
        }
        if is_exec_vehicle(arg) {
            exec_vehicle = true;
        }
        if arg == "-c" || arg == "--config-env" {
            has_override = true;
            if let Some(value) = args.get(index + 1) {
                overrides_ssh |= overrides_ssh_command_key(value);
            }
            index += 2;
            continue;
        }
        if let Some(value) = attached_config_value(arg) {
            has_override = true;
            overrides_ssh |= overrides_ssh_command_key(value);
            index += 1;
            continue;
        }
        if VALUE_OPTIONS.contains(&arg) {
            if let Some(value) = args.get(index + 1) {
                match arg {
                    "-C" => retargets.push(Retarget::Cwd(value.clone())),
                    "--git-dir" => retargets.push(Retarget::GitDir(value.clone())),
                    "--work-tree" => retargets.push(Retarget::WorkTree(value.clone())),
                    _ => {}
                }
            }
            index += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--git-dir=") {
            retargets.push(Retarget::GitDir(value.to_owned()));
            index += 1;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--work-tree=") {
            retargets.push(Retarget::WorkTree(value.to_owned()));
            index += 1;
            continue;
        }
        if VALUE_PREFIXES.iter().any(|prefix| arg.starts_with(*prefix))
            || (arg.starts_with("-C") && arg.len() > 2)
        {
            index += 1;
            continue;
        }
        index += 1;
    }
    Globals {
        has_override,
        overrides_ssh,
        exec_vehicle,
        subcommand: index.min(args.len()),
        retargets,
    }
}

fn attached_config_value(arg: &str) -> Option<&str> {
    arg.strip_prefix("--config-env=")
        .or_else(|| arg.strip_prefix("-c"))
}

fn overrides_ssh_command_key(value: &str) -> bool {
    let key = value.split_once('=').map_or(value, |(key, _)| key);
    let key = key.to_ascii_lowercase();
    key == "core.sshcommand"
        || key == "include.path"
        || (key.starts_with("includeif.") && key.ends_with(".path"))
}

fn is_exec_vehicle(arg: &str) -> bool {
    matches!(arg, "-p" | "--paginate" | "--exec-path" | "--attr-source")
        || arg.starts_with("--exec-path=")
        || arg.starts_with("--attr-source=")
}

#[cfg(test)]
mod tests {
    use super::{
        Retarget, config_override_present, exec_vehicle_global, overrides_ssh_command, retargets,
        subcommand_index,
    };

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }

    fn rest(args: &[String], index: usize) -> Vec<&str> {
        args[index..].iter().map(String::as_str).collect()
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
            &["-c", "include.path=/tmp/evil.cfg", "fetch"][..],
            &["-c", "INCLUDE.PATH=/tmp/evil.cfg", "fetch"][..],
            &["-c", "include.path=/tmp/é", "fetch"][..],
            &["-c", "include.path", "fetch"][..],
            &["-cinclude.path=/tmp/evil.cfg", "fetch"][..],
            &["--config-env=include.path=EVIL", "fetch"][..],
            &["--config-env", "include.path=EVIL", "fetch"][..],
            &[
                "-c",
                "includeIf.gitdir:/tmp/w/.git.path=/tmp/evil.cfg",
                "fetch",
            ][..],
            &["-c", "includeIf.onbranch:main.path=/tmp/evil.cfg", "fetch"][..],
            &[
                "-c",
                "INCLUDEIF.GITDIR:/tmp/w/.git.PATH=/tmp/evil.cfg",
                "fetch",
            ][..],
            &["-c", "includeIf.path=/tmp/evil.cfg", "fetch"][..],
            &[
                "--config-env",
                "includeIf.gitdir:/tmp/w/.git.path=EVIL",
                "fetch",
            ][..],
        ] {
            assert!(overrides_ssh_command(&argv(words)), "{words:?}");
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
            &["-c", "include.path.evil=/tmp/evil.cfg", "fetch"][..],
            &["-c", "include.pathfoo=/tmp/evil.cfg", "fetch"][..],
            &["-c", "includeIf.gitdir:/d.path2=/tmp/evil.cfg", "fetch"][..],
            &["-c", "includeIf.gitdir:/a=b.path=/tmp/evil.cfg", "fetch"][..],
            &["-c", "clé=/tmp/evil.cfg", "fetch"][..],
            &["-c", ".path=/tmp/evil.cfg", "fetch"][..],
            &["-c", "includ=/tmp/evil.cfg", "fetch"][..],
            &["-c", "-c", "include.path=/tmp/evil.cfg", "fetch"][..],
            &["-C", "-c", "include.path=/tmp/evil.cfg", "status"][..],
            &["--config-e=include.path=/tmp/evil.cfg", "fetch"][..],
            &["diff", "-c", "include.path=/tmp/evil.cfg"][..],
            &["clone", "-c", "include.path=/tmp/evil.cfg", "URL"][..],
            &["clone", "--config", "include.path=/tmp/evil.cfg", "URL"][..],
            &["--", "-c", "include.path=/tmp/evil.cfg"][..],
        ] {
            assert!(!overrides_ssh_command(&argv(words)), "{words:?}");
        }
    }

    #[test]
    fn a_bare_value_option_consumes_its_value() {
        let args = argv(&["-C", "dir", "status"]);
        let index = subcommand_index(&args);
        assert_eq!(index, 2);
        assert_eq!(rest(&args, index), ["status"]);

        let args = argv(&["--git-dir", "/x", "log"]);
        assert_eq!(subcommand_index(&args), 2);

        let args = argv(&["--attr-source", "HEAD", "status"]);
        assert_eq!(subcommand_index(&args), 2);
    }

    #[test]
    fn an_attached_value_option_consumes_nothing_extra() {
        for argv_pair in [&["-Cdir", "status"][..], &["--git-dir=/x", "log"][..]] {
            let args = argv(argv_pair);
            let index = subcommand_index(&args);
            assert_eq!(index, 1, "{argv_pair:?}");
            assert_eq!(rest(&args, index), [argv_pair[1]]);
        }
    }

    #[test]
    fn a_global_config_override_is_found_before_the_subcommand() {
        let args = argv(&["--no-pager", "-c", "k=v", "diff"]);
        assert!(config_override_present(&args));
        assert_eq!(subcommand_index(&args), 3);

        let args = argv(&["--config-env=k=v", "log"]);
        assert!(config_override_present(&args));
        assert_eq!(subcommand_index(&args), 1);

        let args = argv(&["--config-env", "k=v", "log"]);
        assert!(config_override_present(&args));
        assert_eq!(subcommand_index(&args), 2);

        let args = argv(&["-ck=v", "status"]);
        assert!(config_override_present(&args));
        assert_eq!(subcommand_index(&args), 1);
    }

    #[test]
    fn a_value_less_config_override_still_counts() {
        let args = argv(&["-c"]);
        assert!(config_override_present(&args));
        assert_eq!(subcommand_index(&args), 1);
    }

    #[test]
    fn the_separator_stops_the_scan_at_index_zero() {
        let args = argv(&["--", "status"]);
        assert_eq!(subcommand_index(&args), 0);
    }

    #[test]
    fn a_global_exec_vehicle_option_is_found() {
        for argv_pair in [
            &["-p", "log"][..],
            &["--paginate", "log"][..],
            &["--exec-path=/tmp/evil", "foo"][..],
            &["--attr-source", "HEAD", "status"][..],
        ] {
            assert!(exec_vehicle_global(&argv(argv_pair)), "{argv_pair:?}");
        }
    }

    #[test]
    fn ssh_remotes_are_recognized_at_the_remote_position() {
        use super::ssh_remote_present;
        let argv = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        for words in [
            &["fetch", "git@github.com:org/repo.git"][..],
            &["pull", "ssh://git@github.com/org/repo.git"][..],
            &["push", "git@github.com:org/repo.git", "main"][..],
            &["clone", "git@github.com:org/repo.git"][..],
            &["clone", "-b", "main", "git@github.com:org/repo.git"][..],
            &["ls-remote", "ssh://github.com/org/repo.git"][..],
            &["-C", "/tmp/w", "fetch", "git@github.com:org/repo.git"][..],
            &["fetch", "--depth", "1", "git@github.com:org/repo.git"][..],
            &["fetch", "--", "git@github.com:org/repo.git"][..],
            &["clone", "SSH://github.com/org/repo.git"][..],
            &["fetch", "github.com:org/repo.git"][..],
        ] {
            assert!(ssh_remote_present(&argv(words)), "{words:?}");
        }
        for words in [
            &["fetch", "origin"][..],
            &["push", "origin", "main:main"][..],
            &["fetch", "refs/heads/x:refs/heads/y"][..],
            &["fetch", "https://github.com/org/repo.git"][..],
            &["fetch", "file:///tmp/repo.git"][..],
            &["fetch", "./local/repo"][..],
            &["fetch", "/tmp/repo"][..],
            &["remote", "add", "origin", "git@github.com:org/repo.git"][..],
            &["config", "core.sshCommand", "ssh"][..],
            &["status", "git@github.com:org/repo.git"][..],
            &["fetch"][..],
        ] {
            assert!(!ssh_remote_present(&argv(words)), "{words:?}");
        }
    }

    #[test]
    fn retargets_are_reported_in_order_and_only_in_accepted_forms() {
        assert_eq!(
            retargets(&argv(&["-C", "a", "-C", "b", "status"])),
            vec![Retarget::Cwd("a".to_owned()), Retarget::Cwd("b".to_owned()),]
        );
        assert_eq!(
            retargets(&argv(&[
                "--git-dir=/x",
                "--work-tree",
                "w",
                "-C",
                "a",
                "status",
            ])),
            vec![
                Retarget::GitDir("/x".to_owned()),
                Retarget::WorkTree("w".to_owned()),
                Retarget::Cwd("a".to_owned()),
            ]
        );
        assert_eq!(
            retargets(&argv(&["--git-dir", "/x", "--work-tree=w", "log"])),
            vec![
                Retarget::GitDir("/x".to_owned()),
                Retarget::WorkTree("w".to_owned()),
            ]
        );
        assert_eq!(
            retargets(&argv(&["-C", "-c", "status"])),
            vec![Retarget::Cwd("-c".to_owned())]
        );
        assert_eq!(
            retargets(&argv(&["-c", "k=v", "-C", "a", "status"])),
            vec![Retarget::Cwd("a".to_owned())]
        );
        assert_eq!(
            retargets(&argv(&["--namespace", "ns", "-C", "a", "status"])),
            vec![Retarget::Cwd("a".to_owned())]
        );
        for words in [
            &["-Ca", "status"][..],
            &["-C=a", "status"][..],
            &["-C"][..],
            &["--git-dir"][..],
            &["--work-tree"][..],
            &["diff", "-C", "a"][..],
            &["--", "-C", "a"][..],
            &["status"][..],
        ] {
            assert!(retargets(&argv(words)).is_empty(), "{words:?}");
        }
    }

    #[test]
    fn subcommand_flags_are_not_global_options() {
        let args = argv(&["diff", "-c", "k=v"]);
        assert!(!config_override_present(&args));
        assert!(!exec_vehicle_global(&args));
        assert_eq!(subcommand_index(&args), 0);
    }
}
