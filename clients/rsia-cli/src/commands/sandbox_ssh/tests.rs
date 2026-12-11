use std::path::Path;

use super::{Parsed, parse_args, ssh_arguments, ssh_command};

fn parsed(options: &[&str], destination: &str, remote: &[&str]) -> Parsed {
    Parsed {
        options: options.iter().map(|option| (*option).to_string()).collect(),
        destination: destination.to_string(),
        remote: remote.iter().map(|word| (*word).to_string()).collect(),
    }
}

fn strings(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_string()).collect()
}

#[test]
fn the_locked_arguments_pin_every_isolation_option() {
    let arguments = ssh_arguments(
        &parsed(&[], "host", &[]),
        Path::new("/opt/rsia"),
        Path::new("/tmp/exec"),
    );
    assert_eq!(
        arguments,
        Some(strings(&[
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "IdentityFile=none",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "UserKnownHostsFile=/tmp/exec/known_hosts",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "ForwardX11Trusted=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "ControlMaster=no",
            "-o",
            "ControlPath=none",
            "-o",
            "RemoteCommand=none",
            "-o",
            "AddKeysToAgent=no",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ProxyCommand=/opt/rsia __sandbox-connect %h %p",
            "--",
            "host",
        ]))
    );
}

#[test]
fn the_known_hosts_path_is_quoted_when_it_contains_a_space() {
    let arguments = ssh_arguments(
        &parsed(&[], "host", &[]),
        Path::new("/opt/rsia"),
        Path::new("/tmp/a b"),
    )
    .expect("the arguments are usable");
    assert!(
        arguments.windows(2).any(|pair| {
            pair[0] == "-o" && pair[1] == "UserKnownHostsFile=\"/tmp/a b/known_hosts\""
        }),
        "{arguments:?}"
    );
}

#[test]
fn the_user_options_land_before_the_destination() {
    let args = strings(&[
        "-4",
        "-C",
        "-p",
        "2222",
        "-l",
        "bob",
        "-vv",
        "bob@example.com",
        "printf",
        "ok",
    ]);
    let parsed = parse_args(&args).expect("the arguments parse");
    assert_eq!(
        parsed,
        Parsed {
            options: strings(&["-4", "-C", "-p", "2222", "-l", "bob", "-vv"]),
            destination: "bob@example.com".to_string(),
            remote: strings(&["printf", "ok"]),
        }
    );
    let arguments = ssh_arguments(&parsed, Path::new("/opt/rsia"), Path::new("/tmp/exec"))
        .expect("the arguments are usable");
    let separator = arguments
        .iter()
        .position(|argument| argument == "--")
        .expect("a separator");
    for option in ["-4", "-C", "-p", "2222", "-l", "bob", "-vv"] {
        let position = arguments
            .iter()
            .position(|argument| argument == option)
            .expect("the user option");
        assert!(position < separator, "{option} {arguments:?}");
    }
    assert_eq!(
        arguments.get(separator + 1).map(String::as_str),
        Some("bob@example.com")
    );
}

#[test]
fn a_remote_command_keeps_its_own_dash_options() {
    let args = strings(&["host", "-L", "1:x:2", "-oProxyCommand=x"]);
    let parsed = parse_args(&args).expect("a remote command may carry options");
    assert_eq!(parsed.destination, "host");
    assert_eq!(parsed.remote, args[1..]);
    assert!(parsed.options.is_empty());
}

#[test]
fn a_destination_that_starts_with_a_dash_is_refused() {
    let error = parse_args(&strings(&["--", "-evil"])).expect_err("the host is refused");
    assert_eq!(error, "destination");
}

#[test]
fn every_forwarding_or_configuration_option_is_rejected() {
    for option in [
        "-L", "-R", "-D", "-W", "-J", "-A", "-X", "-Y", "-N", "-f", "-F", "-i", "-o", "-b", "-c",
        "-e", "-m", "-s", "-Q", "-G", "-O", "-S", "-w", "-vvvv",
    ] {
        let error =
            parse_args(&strings(&[option, "host"])).expect_err(&format!("{option} is rejected"));
        assert!(error.contains("rejected option="), "{option}: {error}");
        assert!(
            error.contains(&format!("rejected option={option}")),
            "{option}: {error}"
        );
    }
    for attached in ["-L1:x:2", "-oProxyCommand=x"] {
        let error = parse_args(&strings(&[attached, "host"]))
            .expect_err(&format!("{attached} is rejected"));
        let name = &attached[..2];
        assert!(
            error.contains(&format!("rejected option={name}")),
            "{attached}: {error}"
        );
    }
}

#[test]
fn an_invalid_port_or_user_is_refused() {
    for args in [
        strings(&["-p0", "host"]),
        strings(&["-p65536", "host"]),
        strings(&["-p", "x", "host"]),
        strings(&["-p", "0", "host"]),
        strings(&["-l", "", "host"]),
        strings(&["-l", "a\nb", "host"]),
    ] {
        assert!(parse_args(&args).is_err(), "{args:?}");
    }
}

#[test]
fn the_agent_socket_is_the_private_relay() {
    let command = ssh_command(
        &parsed(&[], "host", &[]),
        Path::new("/usr/bin/ssh"),
        Path::new("/opt/rsia"),
        Path::new("/tmp/exec"),
    )
    .expect("the command is usable");
    let variables: Vec<_> = command
        .get_envs()
        .filter(|(key, _)| key.to_string_lossy().starts_with("SSH"))
        .map(|(key, value)| {
            (
                key.to_string_lossy().into_owned(),
                value.map(|value| value.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert_eq!(
        variables,
        vec![(
            "SSH_AUTH_SOCK".to_string(),
            Some("/tmp/exec/.a".to_string())
        )]
    );
    assert_eq!(command.get_program(), "/usr/bin/ssh");
}
