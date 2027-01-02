mod boundary;
mod gc;
mod metadata;
mod test_expression;
mod test_selection;
mod test_targets;
mod workflow;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
usage: cargo xtask <command>

commands:
  check-boundaries [--metadata-file <path>]   verify the crate dependency matrix (feature 11)
  check-test-selection --naked <e> --stage1 <e> --stage2 <e>
                                              verify both test phases cover the workspace (feature 189)
  check-workflow [--workflow <path>]          verify the CI workflow's job and step structure (feature 334)
  clean-gc [--dry-run] [--target-dir <path>]  collect orphaned build artifacts

options:
  -h, --help         print this message";

fn main() -> ExitCode {
    run(std::env::args().skip(1).collect())
}

fn run(args: Vec<String>) -> ExitCode {
    match args.as_slice() {
        [] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        [flag] if flag == "-h" || flag == "--help" => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        [command, rest @ ..] if command == "check-boundaries" => match metadata_arg(rest) {
            Some(path) => run_check(path.as_deref()),
            None => {
                eprintln!("{USAGE}");
                ExitCode::from(2)
            }
        },
        [command, rest @ ..] if command == "check-test-selection" => test_selection::run(rest),
        [command, rest @ ..] if command == "check-workflow" => workflow::run(rest),
        [command, rest @ ..] if command == "clean-gc" => gc::run(rest),
        [other, ..] => {
            eprintln!("xtask: unknown command `{other}`");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// `--metadata-file <path>`, or nothing. `None` means the arguments are wrong.
fn metadata_arg(rest: &[String]) -> Option<Option<PathBuf>> {
    match rest {
        [] => Some(None),
        [flag, path] if flag == "--metadata-file" => Some(Some(PathBuf::from(path))),
        _ => None,
    }
}

fn run_check(path: Option<&Path>) -> ExitCode {
    let loaded = match path {
        Some(path) => metadata::load_file(path),
        None => metadata::load(),
    };

    let graph = match loaded {
        Ok(graph) => graph,
        // Pass cargo's own diagnostics through verbatim (spec 11 §4.1).
        Err(metadata::LoadError::CommandFailed { stderr }) => {
            eprint!("{stderr}");
            return ExitCode::from(2);
        }
        Err(metadata::LoadError::Parse(error)) => {
            eprintln!("parse error: {error}");
            return ExitCode::from(2);
        }
        Err(error) => {
            eprintln!("metadata error: {error}");
            return ExitCode::from(2);
        }
    };

    let violations = boundary::check(&graph);
    if violations.is_empty() {
        println!(
            "boundaries ok: {} crates",
            boundary::rsia_members(&graph).len()
        );
        ExitCode::SUCCESS
    } else {
        for violation in &violations {
            println!("{violation}");
        }
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;

    use super::run;

    #[test]
    fn gen_cli_reference_is_not_a_command() {
        assert_eq!(run(vec!["gen-cli-reference".into()]), ExitCode::from(2));
    }
}
