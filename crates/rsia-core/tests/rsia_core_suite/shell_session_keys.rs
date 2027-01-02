//! Named key encoding, ANSI convergence, and the session write surface
//! (spec 52.5 §3 rules 2–5, §7 AC-1/AC-4/AC-7).

#![allow(dead_code, unused_imports)]

use crate::support;

use std::time::Duration;

use rsia_core::tools::shell::session::ansi::{AnsiState, SessionModes, strip_ansi_bytes};
use rsia_core::tools::shell::session::keys::{
    KEY_NAMES, KeyName, MAX_WRITE_PAYLOAD_BYTES, PayloadRejection, encode_keys, parse_keys,
    write_payload,
};
use rsia_core::tools::shell::session::{FrozenWrite, SessionError, SessionManager, SessionStatus};
use rsia_extension::CancelToken;
use rsia_protocol::ToolCallId;
use support::session::{Call, hex_bytes, manager, read_until, spawn};

#[test]
fn every_allowed_key_name_maps_to_the_spec_byte_table() {
    assert_eq!(KEY_NAMES.len(), 37);
    let mut sorted = KEY_NAMES.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 37, "no duplicate key names");
    let modes = SessionModes::default();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("escape", vec![0x1b]),
        ("tab", vec![0x09]),
        ("backtab", b"\x1b[Z".to_vec()),
        ("backspace", vec![0x7f]),
        ("delete", b"\x1b[3~".to_vec()),
        ("insert", b"\x1b[2~".to_vec()),
        ("pageup", b"\x1b[5~".to_vec()),
        ("pagedown", b"\x1b[6~".to_vec()),
        ("up", b"\x1b[A".to_vec()),
        ("down", b"\x1b[B".to_vec()),
        ("right", b"\x1b[C".to_vec()),
        ("left", b"\x1b[D".to_vec()),
        ("home", b"\x1b[H".to_vec()),
        ("end", b"\x1b[F".to_vec()),
        ("ctrl-a", vec![0x01]),
        ("ctrl-h", vec![0x08]),
        ("ctrl-k", vec![0x0b]),
        ("ctrl-l", vec![0x0c]),
        ("ctrl-n", vec![0x0e]),
        ("ctrl-z", vec![0x1a]),
    ];
    for (name, expected) in cases {
        let key = KeyName::parse(name).unwrap_or_else(|| panic!("{name} parses"));
        let mut out = Vec::new();
        key.push_bytes(&mut out, modes);
        assert_eq!(out, expected, "{name}");
    }
    for name in KEY_NAMES {
        let key = KeyName::parse(name).unwrap_or_else(|| panic!("{name} parses"));
        assert_eq!(key.as_str(), name, "{name} round-trips through as_str");
    }
}

#[test]
fn application_cursor_mode_switches_arrows_and_home_end_to_ss3() {
    let app = SessionModes {
        app_cursor: true,
        bracketed_paste: false,
    };
    let cases: Vec<(&str, &[u8])> = vec![
        ("up", b"\x1bOA"),
        ("down", b"\x1bOB"),
        ("right", b"\x1bOC"),
        ("left", b"\x1bOD"),
        ("home", b"\x1bOH"),
        ("end", b"\x1bOF"),
    ];
    for (name, expected) in cases {
        let key = KeyName::parse(name).expect("whitelisted");
        let mut out = Vec::new();
        key.push_bytes(&mut out, app);
        assert_eq!(out, expected, "{name} under DECCKM");
    }
    // Keys that are mode-independent keep their bytes.
    let key = KeyName::parse("tab").expect("tab");
    let mut out = Vec::new();
    key.push_bytes(&mut out, app);
    assert_eq!(out, vec![0x09]);
    let key = KeyName::parse("ctrl-c").expect("ctrl-c");
    let mut out = Vec::new();
    key.push_bytes(&mut out, app);
    assert_eq!(out, vec![0x03]);
}

#[test]
fn unknown_and_miscased_key_names_are_rejected() {
    for name in [
        "Up",
        "UP",
        "Enter",
        "enter",
        "return",
        "ctrl-i",
        "ctrl-j",
        "ctrl-m",
        "ctrl-I",
        "ctrl-1",
        "ctrl-",
        "space",
        "f1",
        "shift-tab",
        " up",
        "",
        "ctrl-ai",
    ] {
        assert!(KeyName::parse(name).is_none(), "{name:?} must be rejected");
    }
    let error = parse_keys(&["up".to_owned(), "enter".to_owned()]).expect_err("enter is unknown");
    assert_eq!(error.name, "enter");
}

#[test]
fn keys_encode_in_order_and_empty_is_empty() {
    let modes = SessionModes::default();
    assert!(encode_keys(&[], modes).is_empty());
    let keys = parse_keys(&["ctrl-c".to_owned(), "up".to_owned(), "tab".to_owned()]).expect("keys");
    let mut expected = vec![0x03];
    expected.extend_from_slice(b"\x1b[A");
    expected.push(0x09);
    assert_eq!(encode_keys(&keys, modes), expected);
}

#[test]
fn paste_wraps_text_in_twelve_bytes_of_markers() {
    let modes = SessionModes::default();
    let payload = write_payload(Some("hi"), &[], true, false, true, modes).expect("payload");
    assert_eq!(payload, b"\x1b[200~hi\x1b[201~");
    assert_eq!(payload.len(), 14);
}

#[test]
fn payload_order_is_text_then_keys_then_submit() {
    let modes = SessionModes::default();
    let keys = parse_keys(&["tab".to_owned()]).expect("keys");
    let pty = write_payload(Some("ab"), &keys, false, true, true, modes).expect("payload");
    assert_eq!(pty, b"ab\x09\r");
    let pipe = write_payload(Some("ab"), &keys, false, true, false, modes).expect("payload");
    assert_eq!(pipe, b"ab\x09\n");
    let paste = write_payload(Some("ab"), &[], true, true, true, modes).expect("payload");
    assert_eq!(paste, b"\x1b[200~ab\x1b[201~\r");
    let empty = write_payload(Some(""), &[], false, false, true, modes).expect("payload");
    assert!(empty.is_empty());
    let submit_only = write_payload(Some(""), &[], false, true, true, modes).expect("payload");
    assert_eq!(submit_only, b"\r");
}

#[test]
fn payload_limit_counts_text_markers_and_keys_but_not_submit() {
    let modes = SessionModes::default();
    let up = parse_keys(&["up".to_owned()]).expect("keys");
    assert!(write_payload(Some(&"a".repeat(8192)), &[], false, false, true, modes).is_ok());
    let ok = write_payload(Some(&"a".repeat(8180)), &up, false, true, true, modes)
        .expect("8184 counted bytes fit");
    assert_eq!(ok.len(), 8184);
    assert!(
        write_payload(Some(&"a".repeat(8182)), &up, false, false, true, modes).is_ok(),
        "8185 counted bytes still fit"
    );
    assert_eq!(
        write_payload(Some(&"a".repeat(8190)), &up, false, false, true, modes),
        Err(PayloadRejection::TooLarge { bytes: 8193 })
    );
    assert_eq!(
        write_payload(Some(&"a".repeat(8180)), &[], true, false, true, modes)
            .map(|payload| payload.len()),
        Ok(8192)
    );
    assert_eq!(
        write_payload(Some(&"a".repeat(8181)), &[], true, false, true, modes),
        Err(PayloadRejection::TooLarge { bytes: 8193 })
    );
    assert_eq!(MAX_WRITE_PAYLOAD_BYTES, 8192);
}

#[test]
fn text_with_nul_and_empty_paste_are_rejected() {
    let modes = SessionModes::default();
    assert_eq!(
        write_payload(Some("a\0b"), &[], false, false, true, modes),
        Err(PayloadRejection::Nul)
    );
    assert_eq!(
        write_payload(Some(""), &[], true, false, true, modes),
        Err(PayloadRejection::EmptyPaste)
    );
    assert_eq!(
        write_payload(None, &[], true, false, true, modes),
        Err(PayloadRejection::EmptyPaste)
    );
}

#[test]
fn strip_ansi_removes_csi_osc_and_two_byte_escapes() {
    let mut state = AnsiState::default();
    assert_eq!(
        strip_ansi_bytes(b"\x1b[31mred\x1b[0m plain", &mut state),
        b"red plain"
    );
    assert_eq!(strip_ansi_bytes(b"\x1b]0;title\x07ok", &mut state), b"ok");
    assert_eq!(
        strip_ansi_bytes(b"\x1b]8;;http://x\x1b\\link", &mut state),
        b"link"
    );
    let mut state = AnsiState::default();
    assert_eq!(strip_ansi_bytes(b"a\x1bb", &mut state), b"a");
    // An escape split across chunks resumes the sequence.
    let mut state = AnsiState::default();
    assert_eq!(strip_ansi_bytes(b"x\x1b", &mut state), b"x");
    assert_eq!(strip_ansi_bytes(b"[0my", &mut state), b"y");
}

#[test]
fn strip_ansi_is_bounded_and_never_eats_following_text() {
    let mut state = AnsiState::default();
    let mut input = b"\x1b[".to_vec();
    input.extend(std::iter::repeat_n(b'1', 300));
    input.extend_from_slice(b"mtext");
    assert_eq!(strip_ansi_bytes(&input, &mut state), b"text");
    // Untouched text after an oversized OSC resumes after its terminator.
    let mut state = AnsiState::default();
    let mut input = b"\x1b]".to_vec();
    input.extend(std::iter::repeat_n(b'x', 5000));
    input.extend_from_slice(b"\x07done");
    assert_eq!(strip_ansi_bytes(&input, &mut state), b"done");
}

#[test]
fn ansi_state_records_decckm_bracketed_paste_and_esc_c_reset() {
    let mut state = AnsiState::default();
    assert_eq!(state.modes(), SessionModes::default());
    strip_ansi_bytes(b"\x1b[?1h", &mut state);
    assert!(state.modes().app_cursor);
    assert!(!state.modes().bracketed_paste);
    strip_ansi_bytes(b"\x1b[?2004h", &mut state);
    assert!(state.modes().bracketed_paste);
    strip_ansi_bytes(b"\x1b[?1l", &mut state);
    assert!(!state.modes().app_cursor);
    assert!(state.modes().bracketed_paste);
    strip_ansi_bytes(b"\x1b[?1h\x1b[?2004h\x1bc", &mut state);
    assert_eq!(state.modes(), SessionModes::default());
    // A composite sequence sets both bits.
    let mut state = AnsiState::default();
    strip_ansi_bytes(b"\x1b[?1;2004h", &mut state);
    assert_eq!(
        state.modes(),
        SessionModes {
            app_cursor: true,
            bracketed_paste: true
        }
    );
}

#[tokio::test]
async fn write_surface_tracks_a_pty_session_and_a_pipe_session() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();

    let fresh = manager
        .open(spawn("sleep 30", true), &ctx)
        .await
        .expect("pty session opens");
    let surface = manager.write_surface(&fresh.id).expect("surface");
    assert!(surface.pty);
    assert_eq!(surface.modes, SessionModes::default());

    let modes = manager
        .open(
            spawn("printf '\\033[?1;2004h'; printf ready; sleep 30", true),
            &ctx,
        )
        .await
        .expect("pty session opens");
    read_until(&manager, &modes.id, "ready").await;
    let surface = manager.write_surface(&modes.id).expect("surface");
    assert!(surface.pty);
    assert_eq!(
        surface.modes,
        SessionModes {
            app_cursor: true,
            bracketed_paste: true
        }
    );

    let reset = manager
        .open(
            spawn(
                "printf '\\033[?1h\\033[?2004h\\033c'; printf ready; sleep 30",
                true,
            ),
            &ctx,
        )
        .await
        .expect("pty session opens");
    read_until(&manager, &reset.id, "ready").await;
    assert_eq!(
        manager.write_surface(&reset.id).expect("surface").modes,
        SessionModes::default()
    );

    let pipe = manager
        .open(spawn("sleep 30", false), &ctx)
        .await
        .expect("pipe session opens");
    let surface = manager.write_surface(&pipe.id).expect("surface");
    assert!(!surface.pty);
    assert_eq!(surface.modes, SessionModes::default());

    for id in [&fresh.id, &modes.id, &reset.id, &pipe.id] {
        let _ = manager.close(id).await;
    }
    assert!(matches!(
        manager.write_surface("ps-nope"),
        Err(SessionError::NotFound { .. })
    ));
}

#[tokio::test]
async fn freeze_write_hands_the_payload_once_and_write_payload_reports_bytes() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let session = manager
        .open(
            spawn(
                "stty raw -echo; printf ready; dd bs=1 count=3 2>/dev/null | od -An -tx1",
                true,
            ),
            &ctx,
        )
        .await
        .expect("pty session opens");
    read_until(&manager, &session.id, "ready").await;

    let call_id = ToolCallId::new();
    manager.freeze_write(
        &call_id,
        FrozenWrite {
            session_id: session.id.clone(),
            bytes: b"\x1bOA".to_vec(),
        },
    );
    let frozen = manager.take_frozen_write(&call_id).expect("frozen write");
    assert_eq!(frozen.bytes, b"\x1bOA");
    assert!(manager.take_frozen_write(&call_id).is_none());

    let (_, written) = manager
        .write_payload(&session.id, &frozen.bytes)
        .expect("payload reaches stdin");
    assert_eq!(written, 3);
    let output = read_until(&manager, &session.id, "1b").await;
    assert!(
        hex_bytes(&output).ends_with(&[0x1b, 0x4f, 0x41]),
        "{output:?}"
    );

    // A pipe write reports text plus the LF submit byte.
    let pipe = manager
        .open(
            spawn("IFS= read -r line; printf 'got:%s' \"$line\"", false),
            &ctx,
        )
        .await
        .expect("pipe session opens");
    let (_, written) = manager
        .write(&pipe.id, "hello", true)
        .expect("write reaches stdin");
    assert_eq!(written, 6);
    let outcome = manager
        .wait(&pipe.id, 5_000, 0, 512 * 1024, CancelToken::new())
        .await
        .expect("wait");
    assert!(
        outcome.slice.output.contains("got:hello"),
        "{:?}",
        outcome.slice.output
    );

    // Writing to an exited session is an explicit error that keeps the record.
    let exited = manager
        .open(spawn("printf bye; exit 0", false), &ctx)
        .await
        .expect("session opens");
    for _ in 0..100 {
        let summary = manager.list().0;
        let status = summary
            .into_iter()
            .find(|s| s.id == exited.id)
            .map(|s| s.status)
            .expect("listed");
        if !matches!(status, SessionStatus::Running) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let error = manager.write(&exited.id, "x", false).expect_err("exited");
    match error {
        SessionError::InvalidParams { field, message } => {
            assert_eq!(field, "session_id");
            assert_eq!(message, "session has exited");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(manager.list().0.iter().any(|s| s.id == exited.id));

    let _ = manager.close(&session.id).await;
    let _ = manager.close(&pipe.id).await;
    let _ = manager.close(&exited.id).await;
    assert!(matches!(
        manager.write_payload("ps-nope", b"x"),
        Err(SessionError::NotFound { .. })
    ));
}
