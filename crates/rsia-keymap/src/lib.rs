//! The v0.1.2 key binding contract (spec 60.2).
//!
//! This crate is pure data and pure functions: it knows action ids, key
//! chords, scopes, the default table, the layered dispatcher, and the help
//! text, but it never touches a terminal or a session. The TUI translates
//! crossterm events into [`KeyChord`] at its boundary and owns the effects.

pub mod action;
pub mod binding;
pub mod chord;
pub mod help;
pub mod resolve;
pub mod table;

pub use action::{ActionId, ParseActionError, REBINDABLE};
pub use binding::{Binding, BindingKey, BindingScope};
pub use chord::{KeyChord, KeyName, ParseKeyError};
pub use help::{help_lines, primary_chord};
pub use resolve::{Action, ApprovalKey, CopyKey, EscapeStep, KeyContext, resolve, resolve_in};
pub use table::{DEFAULT_BINDINGS, Violation, overlay, validate};
