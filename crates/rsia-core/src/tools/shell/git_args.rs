//! Position-aware `git` global option scanning.
//!
//! Shared by risk classification (spec 302.2, 302.3), path extraction
//! (spec 302.5 §3.1), and sandbox SSH denial (spec 313.2 §2.1, spec 313.4 §2.1). Only the
//! options before the `git` subcommand are global options; a `-c` after the
//! subcommand belongs to the subcommand (`git diff -c`, `git clone -c`).
//!
//! The pre-subcommand zone is classified by three tables (spec 302.7 §3.1):
//! options git 2.56.1 takes without a value, options it takes a value for, and
//! everything else (forms git rejects, unknown options, trailing value options
//! without a value), which sets `Globals::unrecognized` and fails closed.

use std::path::{Path, PathBuf};

/// Global options that take no value word (spec 302.7 §3.1 table A).
const NO_VALUE_OPTIONS: &[&str] = &[
    "-v",
    "--version",
    "-h",
    "--help",
    "--html-path",
    "--man-path",
    "--info-path",
    "-p",
    "--paginate",
    "-P",
    "--no-pager",
    "--no-replace-objects",
    "--no-lazy-fetch",
    "--no-optional-locks",
    "--no-advice",
    "--bare",
    "--literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
];

/// Global options that take a separate value word (spec 302.7 §3.1 table B);
/// `--exec-path` is accepted bare too.
const VALUE_OPTIONS: &[&str] = &[
    "-C",
    "-c",
    "--config-env",
    "--exec-path",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--attr-source",
];

/// Global options that take an attached `=` value (table B); `--list-cmds` is
/// accepted only in this form.
const ATTACHED_VALUE_PREFIXES: &[&str] = &[
    "--config-env=",
    "--exec-path=",
    "--git-dir=",
    "--work-tree=",
    "--namespace=",
    "--attr-source=",
    "--list-cmds=",
];

/// Forms git 2.56.1 rejects that the tolerant scan still consumes (table C):
/// `--super-prefix` (removed) keeps its 2-token consumption so the subcommand
/// index is unchanged.
const REJECTED_VALUE_OPTIONS: &[&str] = &["--super-prefix"];

/// Attached forms git rejects (table C) that the tolerant scan skips as one
/// token.
const REJECTED_ATTACHED_PREFIXES: &[&str] = &["--super-prefix="];

/// What one scan of the pre-subcommand region found.
struct Globals {
    has_override: bool,
    overrides_ssh: bool,
    exec_vehicle: bool,
    unrecognized: bool,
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

/// The directory and redirection a `git` command ends up using
/// (spec 302.7 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Folded {
    /// The final working directory: `start` after the `-C` chain.
    pub(super) cwd: Option<PathBuf>,
    /// The last `--work-tree` value, raw (unprefixed, unnormalized).
    pub(super) work_tree: Option<String>,
    /// The last `--git-dir` value, raw.
    pub(super) git_dir: Option<String>,
    /// A pre-subcommand form outside tables A / B, or a missing value.
    pub(super) unrecognized: bool,
}

/// Folds the pre-subcommand retargets of one `git` command (spec 302.7 §3.1).
///
/// The `-C` chain applies in order from `start` (relative joins, absolute
/// replaces); `--work-tree` and `--git-dir` keep only their last value, since
/// git overwrites them in argv order. `unrecognized` records any form git
/// rejects; `git_path_args` still walks every `retarget`, unchanged.
#[must_use]
pub(super) fn fold(args: &[String], start: Option<&Path>) -> Folded {
    let globals = scan(args);
    let mut cwd = start.map(Path::to_path_buf);
    let mut work_tree = None;
    let mut git_dir = None;
    for retarget in globals.retargets {
        match retarget {
            Retarget::Cwd(dir) => {
                let dir = Path::new(&dir);
                cwd = Some(match &cwd {
                    Some(base) => base.join(dir),
                    None => dir.to_path_buf(),
                });
            }
            Retarget::WorkTree(value) => work_tree = Some(value),
            Retarget::GitDir(value) => git_dir = Some(value),
        }
    }
    Folded {
        cwd,
        work_tree,
        git_dir,
        unrecognized: globals.unrecognized,
    }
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
    let mut unrecognized = false;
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
            match args.get(index + 1) {
                Some(value) => {
                    overrides_ssh |= overrides_ssh_command_key(value);
                    index += 2;
                }
                None => {
                    // A trailing value option is rejected by git (table C).
                    unrecognized = true;
                    index += 1;
                }
            }
            continue;
        }
        if let Some(value) = attached_config_value(arg) {
            has_override = true;
            overrides_ssh |= overrides_ssh_command_key(value);
            // `--config-env=<name>=<envvar>` is table B; `-c<name>=<value>` is
            // rejected attached syntax (table C).
            unrecognized |= arg.starts_with("-c");
            index += 1;
            continue;
        }
        if VALUE_OPTIONS.contains(&arg) {
            match args.get(index + 1) {
                Some(value) => {
                    match arg {
                        "-C" => retargets.push(Retarget::Cwd(value.clone())),
                        "--git-dir" => retargets.push(Retarget::GitDir(value.clone())),
                        "--work-tree" => retargets.push(Retarget::WorkTree(value.clone())),
                        _ => {}
                    }
                    index += 2;
                }
                None => {
                    // Bare `--exec-path` is accepted (it prints and exits);
                    // every other trailing value option is rejected.
                    unrecognized |= arg != "--exec-path";
                    index += 1;
                }
            }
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
        if ATTACHED_VALUE_PREFIXES
            .iter()
            .any(|prefix| arg.starts_with(*prefix))
        {
            index += 1;
            continue;
        }
        if REJECTED_ATTACHED_PREFIXES
            .iter()
            .any(|prefix| arg.starts_with(*prefix))
            || (arg.starts_with("-C") && arg.len() > 2)
        {
            // `--super-prefix=<prefix>`, `-C<dir>` and `-C=<dir>` are rejected
            // attached forms (table C); `-c<name>=<value>` is handled above.
            unrecognized = true;
            index += 1;
            continue;
        }
        if REJECTED_VALUE_OPTIONS.contains(&arg) {
            unrecognized = true;
            index += if args.get(index + 1).is_some() { 2 } else { 1 };
            continue;
        }
        if NO_VALUE_OPTIONS.contains(&arg) {
            index += 1;
            continue;
        }
        // Unknown pre-subcommand option: skip one token and fail closed.
        unrecognized = true;
        index += 1;
    }
    Globals {
        has_override,
        overrides_ssh,
        exec_vehicle,
        unrecognized,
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
    use std::path::{Path, PathBuf};

    use super::{
        Retarget, config_override_present, exec_vehicle_global, fold, overrides_ssh_command,
        retargets, subcommand_index,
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

    #[test]
    fn fold_joins_the_change_directory_chain_from_the_start_directory() {
        let start = Path::new("/repo/rsia/.worktrees/w1");
        let folded = fold(&argv(&["-C", "a", "-C", "b", "status"]), Some(start));
        assert_eq!(
            folded.cwd,
            Some(PathBuf::from("/repo/rsia/.worktrees/w1/a/b"))
        );
        assert_eq!(folded.work_tree, None);
        assert_eq!(folded.git_dir, None);
        assert!(!folded.unrecognized);

        let folded = fold(&argv(&["-C", "a", "-C", "/abs", "status"]), Some(start));
        assert_eq!(folded.cwd, Some(PathBuf::from("/abs")));

        let folded = fold(&argv(&["status"]), Some(start));
        assert_eq!(folded.cwd, Some(start.to_path_buf()));

        let folded = fold(&argv(&["-C", "a", "status"]), None);
        assert_eq!(folded.cwd, Some(PathBuf::from("a")));

        assert_eq!(fold(&argv(&["status"]), None).cwd, None);
    }

    #[test]
    fn fold_keeps_the_last_work_tree_and_git_dir_unprefixed() {
        let folded = fold(
            &argv(&[
                "--work-tree=a",
                "--git-dir=/first/.git",
                "--work-tree",
                "b",
                "--git-dir",
                "/last/.git",
                "status",
            ]),
            Some(Path::new("/repo/rsia/.worktrees/w1")),
        );
        assert_eq!(folded.work_tree.as_deref(), Some("b"));
        assert_eq!(folded.git_dir.as_deref(), Some("/last/.git"));
        assert!(!folded.unrecognized);
        // `git_path_args` still sees every occurrence through `retargets`.
        assert_eq!(
            retargets(&argv(&["--work-tree=a", "--work-tree", "b", "status"])),
            vec![
                Retarget::WorkTree("a".to_owned()),
                Retarget::WorkTree("b".to_owned()),
            ]
        );
    }

    #[test]
    fn fold_accepts_the_no_value_and_value_option_tables() {
        for words in [
            &["-v"][..],
            &["--version"][..],
            &["-h"][..],
            &["--help"][..],
            &["--html-path"][..],
            &["--man-path"][..],
            &["--info-path"][..],
            &["-p"][..],
            &["--paginate"][..],
            &["-P"][..],
            &["--no-pager"][..],
            &["--no-replace-objects"][..],
            &["--no-lazy-fetch"][..],
            &["--no-optional-locks"][..],
            &["--no-advice"][..],
            &["--bare"][..],
            &["--literal-pathspecs"][..],
            &["--glob-pathspecs"][..],
            &["--noglob-pathspecs"][..],
            &["--icase-pathspecs"][..],
            &["-C", "a"][..],
            &["-c", "k=v"][..],
            &["--config-env", "k=v"][..],
            &["--config-env=k=v"][..],
            &["--exec-path"][..],
            &["--exec-path", "/x"][..],
            &["--exec-path=/x"][..],
            &["--git-dir", "/x"][..],
            &["--git-dir=/x"][..],
            &["--work-tree", "w"][..],
            &["--work-tree=w"][..],
            &["--namespace", "ns"][..],
            &["--namespace=ns"][..],
            &["--attr-source", "HEAD"][..],
            &["--attr-source=HEAD"][..],
            &["--list-cmds=main"][..],
            &["--no-pager", "reset", "--hard"][..],
        ] {
            assert!(!fold(&argv(words), None).unrecognized, "{words:?}");
        }
    }

    #[test]
    fn fold_marks_the_rejected_and_unknown_forms_unrecognized() {
        for words in [
            &["-Ca"][..],
            &["-C=a"][..],
            &["-ck=v"][..],
            &["--super-prefix", "pfx/"][..],
            &["--super-prefix=pfx/"][..],
            &["--list-cmds"][..],
            &["--git-d="][..],
            &["--gi="][..],
            &["--wor="][..],
            &["--no-pag"][..],
            &["--future-flag"][..],
            &["-Z"][..],
            &["--no-pager-x"][..],
            &["-C"][..],
            &["-c"][..],
            &["--config-env"][..],
            &["--git-dir"][..],
            &["--work-tree"][..],
            &["--namespace"][..],
            &["--attr-source"][..],
        ] {
            assert!(fold(&argv(words), None).unrecognized, "{words:?}");
        }
    }

    #[test]
    fn the_option_tables_keep_the_existing_subcommand_index() {
        for (argv_pair, expected) in [
            (&["--no-pager", "reset", "--hard"][..], 1),
            (&["-P", "reset", "--hard"][..], 1),
            (&["--bare", "status"][..], 1),
            (&["--list-cmds=main", "status"][..], 1),
            (&["--namespace", "ns", "-C", "../..", "reset"][..], 4),
            (&["--super-prefix", "pfx/", "status"][..], 2),
            (&["-Cdir", "status"][..], 1),
            (&["--future-flag", "status"][..], 1),
            (&["--exec-path", "/x", "status"][..], 2),
            (&["-C"][..], 1),
            (&["-c"][..], 1),
        ] {
            assert_eq!(
                subcommand_index(&argv(argv_pair)),
                expected,
                "{argv_pair:?}"
            );
        }
    }
}
