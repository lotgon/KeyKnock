//! "Do not disturb": nothing comes up on the screen, and a question gets no answer at once, which means no. It never allows
//! anything. On while a program fills the whole screen (a game, a film, a presentation), or when the owner says so.

use crate::system;
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};

pub struct Quiet {
    /// Chosen in the menu, until it is switched off there or KeyKnock ends.
    pub chosen: bool,
    /// The setting: also while a program fills the screen.
    pub in_full_screen: Arc<AtomicBool>,
    is_full_screen: fn() -> bool,
    /// The questions that were not shown.
    missed: Vec<String>,
    notes: Vec<String>,
}

impl Quiet {
    pub fn new(in_full_screen: bool) -> Quiet {
        Quiet { chosen: false, in_full_screen: Arc::new(in_full_screen.into()), is_full_screen: system::is_full_screen, missed: vec![], notes: vec![] }
    }

    pub fn is_on(&self) -> bool {
        self.chosen || self.in_full_screen.load(Ordering::Relaxed) && (self.is_full_screen)()
    }

    /// A question that got no answer.
    pub fn miss(&mut self, what: String) {
        self.missed.push(what);
    }

    pub fn note(&mut self, text: &str) {
        if !self.notes.iter().any(|n| n == text) {
            self.notes.push(text.into());
        }
    }

    /// There is something to tell when it is over.
    pub fn is_waiting(&self) -> bool {
        !self.missed.is_empty() || !self.notes.is_empty()
    }

    /// What the owner should know now that it is over.
    pub fn over(&mut self) -> Vec<String> {
        let mut texts = std::mem::take(&mut self.notes);
        let missed = std::mem::take(&mut self.missed);
        if let Some(last) = missed.last() {
            let count = if missed.len() == 1 { "1 question was".into() } else { format!("{} questions were", missed.len()) };
            texts.push(format!("Do not disturb: {count} refused, the last one: {last}. The history has all of them."));
        }
        texts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_game_or_the_owner_makes_it_quiet() {
        let mut quiet = Quiet { is_full_screen: || true, ..Quiet::new(true) };
        assert!(quiet.is_on());
        quiet.in_full_screen.store(false, Ordering::Relaxed);
        assert!(!quiet.is_on());
        quiet.chosen = true;
        assert!(quiet.is_on());
    }

    #[test]
    fn afterwards_the_owner_hears_what_was_missed() {
        let mut quiet = Quiet::new(false);
        assert!(!quiet.is_waiting());
        quiet.note("The backup failed");
        quiet.note("The backup failed");
        quiet.miss("a.exe, acme/jira".into());
        quiet.miss("b.exe, acme/gitlab".into());
        assert!(quiet.is_waiting());
        assert_eq!(["The backup failed", "Do not disturb: 2 questions were refused, the last one: b.exe, acme/gitlab. The history has all of them."], *quiet.over());
        assert!(!quiet.is_waiting() && quiet.over().is_empty());
    }
}
