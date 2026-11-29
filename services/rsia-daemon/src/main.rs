//! The rsia daemon binary.
//!
//! Argument and startup errors end the process before a socket is served, so
//! the exit code is the only thing a caller has to inspect. Every other path
//! runs [`rsia_daemon::run`], which owns the ready line and the signal drain.

use std::io::{self, Write};

use rsia_daemon::{CliArgs, HELP, Invocation, VERSION_LINE, parse_args, run, run_config};

/// Write `text` to stdout. A broken pipe is a success; any other error is
/// reported on stderr and exits 1.
fn write_stdout_or_exit(text: &str) {
    if let Err(error) = io::stdout().write_all(text.as_bytes())
        && error.kind() != io::ErrorKind::BrokenPipe
    {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

#[tokio::main]
async fn main() {
    let cli = match parse_args(std::env::args().skip(1)) {
        Ok(Invocation::Run(cli)) => cli,
        Ok(Invocation::Gc(args)) => {
            let config = match run_config(CliArgs {
                overrides: args.overrides,
                ..CliArgs::default()
            }) {
                Ok(config) => config,
                Err(error) => {
                    eprintln!("error: {error}");
                    std::process::exit(error.exit_code().into());
                }
            };
            std::process::exit(match rsia_daemon::gc::run(&config.paths, args.dry_run) {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string(&report).expect("the report serializes")
                    );
                    0
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    error.exit_code()
                }
            });
        }
        Ok(Invocation::Help) => {
            write_stdout_or_exit(HELP);
            return;
        }
        Ok(Invocation::Version) => {
            write_stdout_or_exit(VERSION_LINE);
            return;
        }
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(error.exit_code().into());
        }
    };
    let config = match run_config(cli) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(error.exit_code().into());
        }
    };
    std::process::exit(run(config).await.into());
}
