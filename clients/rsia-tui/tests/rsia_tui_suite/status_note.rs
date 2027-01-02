#![allow(dead_code, unused_imports)]
//! `TuiState.note`: one typed transient note with one deadline (spec 61.8).

use crate::support;

use std::time::Duration;

use rsia_tui::{NoteKind, TuiState};
use tokio::time::Instant;

fn kinds() -> [NoteKind; 5] {
    [
        NoteKind::Info,
        NoteKind::Paging,
        NoteKind::Submit,
        NoteKind::Action,
        NoteKind::Error,
    ]
}

fn name(kind: NoteKind) -> &'static str {
    // Exhaustive: a sixth variant breaks this build.
    match kind {
        NoteKind::Info => "info",
        NoteKind::Paging => "paging",
        NoteKind::Submit => "submit",
        NoteKind::Action => "action",
        NoteKind::Error => "error",
    }
}

fn note_of(state: &TuiState) -> &rsia_tui::StatusNote {
    state.note.as_ref().expect("a note")
}

#[test]
fn ac1_the_note_has_three_fields_and_five_kinds() {
    let mut state = support::view();
    assert!(state.note.is_none());
    assert!(state.show_note(NoteKind::Info, "hello"));
    let note = note_of(&state);
    let _: NoteKind = note.kind;
    let _: &str = note.text.as_str();
    let _: Instant = note.expires_at;
    assert_eq!(note.kind, NoteKind::Info);
    assert_eq!(note.text, "hello");
    let names: Vec<_> = kinds().into_iter().map(name).collect();
    assert_eq!(names, ["info", "paging", "submit", "action", "error"]);
}

#[test]
fn ac1_a_blank_note_is_rejected_and_writes_nothing() {
    let mut state = support::view();
    assert!(!state.show_note(NoteKind::Info, "   "));
    assert!(!state.show_note(NoteKind::Error, "\n\t "));
    assert!(state.note.is_none());
}

#[tokio::test(start_paused = true)]
async fn ac5_default_ttls_match_the_table() {
    for (kind, seconds) in [
        (NoteKind::Info, 10),
        (NoteKind::Paging, 10),
        (NoteKind::Submit, 10),
        (NoteKind::Action, 3),
        (NoteKind::Error, 10),
    ] {
        let mut state = support::view();
        let now = Instant::now();
        assert!(state.show_note(kind, "x"), "{kind:?}");
        assert_eq!(
            state.note_deadline(),
            Some(now + Duration::from_secs(seconds)),
            "{kind:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn ac5_an_explicit_lifetime_overrides_the_kind() {
    let mut state = support::view();
    let now = Instant::now();
    assert!(state.show_note_for(NoteKind::Action, "copy", Duration::from_secs(2)));
    assert_eq!(state.note_deadline(), Some(now + Duration::from_secs(2)));
}

#[tokio::test(start_paused = true)]
async fn ac4_the_last_writer_wins_without_a_priority() {
    let mut state = support::view();
    assert!(state.show_note(NoteKind::Error, "boom"));
    assert!(state.show_note(NoteKind::Info, "later"));
    assert_eq!(note_of(&state).kind, NoteKind::Info);
    assert_eq!(note_of(&state).text, "later");
    assert!(state.show_note(NoteKind::Info, "again"));
    assert_eq!(note_of(&state).text, "again");
}

#[tokio::test(start_paused = true)]
async fn ac5_expire_is_one_deadline_and_only_clears_an_expired_note() {
    let mut state = support::view();
    state.show_note(NoteKind::Info, "x");
    let deadline = state.note_deadline().expect("a deadline");
    assert!(!state.expire_note(deadline - Duration::from_millis(1)));
    assert!(state.note.is_some());
    assert!(state.expire_note(deadline));
    assert!(state.note.is_none());
    assert!(!state.expire_note(deadline));
}

#[tokio::test(start_paused = true)]
async fn ac7_an_overwritten_deadline_does_not_clear_the_newer_note() {
    let mut state = support::view();
    state.show_note(NoteKind::Action, "old");
    let old = state.note_deadline().expect("a deadline");
    state.show_note(NoteKind::Error, "new");
    assert!(!state.expire_note(old));
    assert_eq!(note_of(&state).text, "new");
}

#[test]
fn ac6_clear_note_only_clears_its_own_kind() {
    let mut state = support::view();
    state.show_note(NoteKind::Paging, "p");
    assert!(!state.clear_note(NoteKind::Submit));
    assert!(state.note.is_some());
    assert!(state.clear_note(NoteKind::Paging));
    assert!(state.note.is_none());
    assert!(!state.clear_note(NoteKind::Paging));
}

#[test]
fn ac6_clear_note_all_clears_any_kind() {
    let mut state = support::view();
    state.show_note(NoteKind::Error, "e");
    assert!(state.clear_note_all());
    assert!(state.note.is_none());
    assert!(!state.clear_note_all());
}
