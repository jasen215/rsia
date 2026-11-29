//! Facts application: per-slot patches onto [`UiFacts`].
//!
//! A patch carries only the slots that changed. `Unchanged` leaves the value,
//! `Set` replaces it, and `Clear` removes it. No comparison of `TodoView.version`
//! or `fingerprint` is made, so a rewind's lower version still wins.

use crate::{UiFacts, UiFactsPatch, UiPatch};

/// Applies one patch to one optional slot.
pub fn apply_patch<T>(slot: &mut Option<T>, patch: UiPatch<T>) {
    match patch {
        UiPatch::Unchanged => {}
        UiPatch::Set(value) => *slot = Some(value),
        UiPatch::Clear => *slot = None,
    }
}

/// Applies every slot of a facts patch in place.
pub fn apply_facts(facts: &mut UiFacts, patch: UiFactsPatch) {
    let UiFactsPatch {
        model,
        active_turn,
        todo,
        usage,
        pending_interaction,
        route,
    } = patch;
    apply_patch(&mut facts.model, model);
    apply_patch(&mut facts.active_turn, active_turn);
    apply_patch(&mut facts.todo, todo);
    apply_patch(&mut facts.usage, usage);
    apply_patch(&mut facts.pending_interaction, pending_interaction);
    apply_patch(&mut facts.route, route);
}
