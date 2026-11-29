//! In-memory prompt history (spec 60.2 §3.5 step 5).
//!
//! `Esc` archives a non-empty draft here before clearing the editor, and `Up`
//! recalls it. History lives for the process only; persistence is out of scope
//! for v0.1.2.

/// How many prompts the process keeps.
const MAX_ENTRIES: usize = 100;

/// A bounded, newest-last list of prompts the user can walk with `Up`/`Down`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PromptHistory {
    entries: Vec<String>,
    /// The entry currently shown, if the user is browsing.
    cursor: Option<usize>,
    /// The draft that was in the editor when browsing started.
    stash: String,
}

impl PromptHistory {
    /// Appends one non-empty prompt and stops any active browsing.
    pub fn push(&mut self, text: String) {
        if text.is_empty() {
            return;
        }
        if self.entries.len() == MAX_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push(text);
        self.cursor = None;
        self.stash.clear();
    }

    /// Moves to the previous (older) prompt.
    ///
    /// `current` is the editor's current text, saved once so `newer` can return
    /// to it. Returns `None` when history is empty.
    pub fn older(&mut self, current: &str) -> Option<String> {
        if self.entries.is_empty() {
            return None;
        }
        match self.cursor {
            None => {
                self.stash = current.to_string();
                self.cursor = Some(self.entries.len() - 1);
            }
            Some(0) => {}
            Some(index) => self.cursor = Some(index - 1),
        }
        self.cursor.map(|index| self.entries[index].clone())
    }

    /// Moves to the next (newer) prompt, returning the stashed draft at the
    /// end.
    pub fn newer(&mut self) -> Option<String> {
        match self.cursor {
            None => None,
            Some(index) if index + 1 < self.entries.len() => {
                self.cursor = Some(index + 1);
                self.entries.get(index + 1).cloned()
            }
            Some(_) => {
                self.cursor = None;
                Some(std::mem::take(&mut self.stash))
            }
        }
    }

    /// Ends browsing without changing the stored entries.
    ///
    /// A text edit calls this: the recalled text is no longer the current
    /// draft, so the next Up starts from the live draft instead of walking a
    /// stale history position.
    pub fn stop(&mut self) {
        self.cursor = None;
        self.stash.clear();
    }

    /// How many prompts are stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no prompt has been archived yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn up_walks_older_and_down_restores_the_draft() {
        let mut history = PromptHistory::default();
        history.push("first".to_string());
        history.push("second".to_string());
        assert_eq!(history.older("draft"), Some("second".to_string()));
        assert_eq!(history.older("draft"), Some("first".to_string()));
        assert_eq!(history.older("draft"), Some("first".to_string()));
        assert_eq!(history.newer(), Some("second".to_string()));
        assert_eq!(history.newer(), Some("draft".to_string()));
        assert_eq!(history.newer(), None);
    }

    #[test]
    fn empty_pushes_are_ignored() {
        let mut history = PromptHistory::default();
        history.push(String::new());
        assert!(history.is_empty());
        assert_eq!(history.len(), 0);
    }

    #[test]
    fn the_oldest_prompt_is_dropped_at_the_cap() {
        let mut history = PromptHistory::default();
        for index in 0..=MAX_ENTRIES {
            history.push(format!("prompt {index}"));
        }
        assert_eq!(history.len(), MAX_ENTRIES);
        assert_eq!(
            history.older("draft"),
            Some(format!("prompt {MAX_ENTRIES}"))
        );
    }
}
