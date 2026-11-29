//! `rsia skills list`: the daemon's canonical skill names (spec 126 §6).

use std::io::Write;

use rsia_protocol::{SkillName, SkillsList};
use serde_json::json;

use crate::cli::GlobalArgs;

use super::client::request;

/// `rsia skills list`: print one canonical name per line.
pub async fn run(connection: GlobalArgs) -> u8 {
    let list: SkillsList = match request(&connection, "skills.list", json!({})).await {
        Ok(list) => list,
        Err(error) => {
            eprintln!("{error}");
            return error.exit_code();
        }
    };
    print_names(&mut std::io::stdout().lock(), &list.names)
}

/// Write each name as one line. A closed stdout (`rsia skills list | head`)
/// ends the listing quietly instead of panicking on a broken pipe.
fn print_names(out: &mut impl Write, names: &[SkillName]) -> u8 {
    for name in names {
        if let Err(error) = writeln!(out, "{}", name.as_str()) {
            if error.kind() == std::io::ErrorKind::BrokenPipe {
                return 0;
            }
            eprintln!("{error}");
            return 1;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use std::io::{self, ErrorKind};

    use rsia_protocol::SkillName;

    use super::print_names;

    fn names(raw: &[&str]) -> Vec<SkillName> {
        raw.iter()
            .map(|name| SkillName::parse(name).unwrap())
            .collect()
    }

    #[test]
    fn writes_one_name_per_line() {
        let mut out = Vec::new();
        assert_eq!(print_names(&mut out, &names(&["alpha", "beta"])), 0);
        assert_eq!(out, b"alpha\nbeta\n");
    }

    #[test]
    fn a_broken_pipe_is_not_an_error() {
        struct ClosedStdout;

        impl io::Write for ClosedStdout {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(ErrorKind::BrokenPipe))
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        assert_eq!(print_names(&mut ClosedStdout, &names(&["alpha"])), 0);
    }

    #[test]
    fn other_write_failures_exit_one() {
        struct FailingStdout;

        impl io::Write for FailingStdout {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(ErrorKind::Other))
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        assert_eq!(print_names(&mut FailingStdout, &names(&["alpha"])), 1);
    }
}
