//! Fixed shell resolution and startup arguments (spec 52.2 §3.2 R5).

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The fixed non-interactive shell for `command` (spec 52.2 §3.2 R5).
///
/// Unix uses `/bin/bash` when it exists and is executable, otherwise
/// `/bin/sh`. Other platforms use the platform shell. Nothing here is
/// model-selectable.
#[must_use]
pub fn default_shell() -> PathBuf {
    static DEFAULT: OnceLock<PathBuf> = OnceLock::new();
    DEFAULT
        .get_or_init(|| {
            #[cfg(unix)]
            {
                let bash = PathBuf::from("/bin/bash");
                if crate::command_profile::is_executable_file(&bash) {
                    bash
                } else {
                    PathBuf::from("/bin/sh")
                }
            }
            #[cfg(not(unix))]
            {
                std::env::var_os("COMSPEC")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("cmd.exe"))
            }
        })
        .clone()
}

/// Whether `path` is a shell the executors accept (spec 52.2 §3.2 R5, R8).
#[must_use]
pub fn is_supported_shell(path: &Path) -> bool {
    #[cfg(unix)]
    {
        path.is_absolute() && matches!(shell_name(path), Some("bash" | "sh"))
    }
    #[cfg(not(unix))]
    {
        shell_name(path).is_some_and(|name| {
            name.eq_ignore_ascii_case("cmd.exe") || name.eq_ignore_ascii_case("cmd")
        })
    }
}

fn shell_name(path: &Path) -> Option<&str> {
    path.file_name().and_then(|name| name.to_str())
}

/// The startup arguments of a resident sticky shell (spec 52.6 §3 rule 1).
///
/// bash receives `--noprofile --norc` without `-c`; every other POSIX shell
/// receives no arguments, because dash rejects the bash long options
/// (spec 52.2 R5). The caller supplies the shell path as `argv[0]`.
#[must_use]
pub fn resident_shell_args(shell: &Path) -> Vec<String> {
    #[cfg(unix)]
    {
        if shell_name(shell) == Some("bash") {
            vec!["--noprofile".to_owned(), "--norc".to_owned()]
        } else {
            Vec::new()
        }
    }
    #[cfg(not(unix))]
    {
        let _ = shell;
        Vec::new()
    }
}

/// Fixed startup arguments for one `command` (spec 52.2 §3.2 R5).
///
/// bash receives `--noprofile --norc -c <command>`; the long options must come
/// before `-c` (bash 3.2 rejects `-c --noprofile` as `--: invalid option`).
/// Every other POSIX shell receives only `-c <command>`, because dash rejects
/// the bash long options.
#[must_use]
pub fn shell_args(shell: &Path, command: &str) -> Vec<String> {
    #[cfg(unix)]
    {
        if shell_name(shell) == Some("bash") {
            vec![
                "--noprofile".to_owned(),
                "--norc".to_owned(),
                "-c".to_owned(),
                command.to_owned(),
            ]
        } else {
            vec!["-c".to_owned(), command.to_owned()]
        }
    }
    #[cfg(not(unix))]
    {
        let _ = shell;
        vec!["/C".to_owned(), command.to_owned()]
    }
}

#[cfg(test)]
mod tests {
    use super::{default_shell, is_supported_shell, shell_args};
    use std::path::Path;

    #[test]
    fn bash_gets_the_long_options_before_dash_c() {
        let args = shell_args(Path::new("/bin/bash"), "echo hi");
        assert_eq!(
            args,
            vec!["--noprofile", "--norc", "-c", "echo hi"]
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn dash_gets_only_dash_c() {
        let args = shell_args(Path::new("/bin/dash"), "echo hi");
        assert_eq!(
            args,
            vec!["-c", "echo hi"]
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn only_absolute_bash_or_sh_paths_are_supported() {
        assert!(is_supported_shell(Path::new("/bin/bash")));
        assert!(is_supported_shell(Path::new("/bin/sh")));
        assert!(!is_supported_shell(Path::new("/bin/zsh")));
        assert!(!is_supported_shell(Path::new("sh")));
    }

    #[cfg(unix)]
    #[test]
    fn the_default_shell_is_bash_or_sh() {
        let shell = default_shell();
        assert!(shell == Path::new("/bin/bash") || shell == Path::new("/bin/sh"));
    }
}
