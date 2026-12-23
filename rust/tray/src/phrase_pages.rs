//! Shows a new recovery phrase and lets the owner type it from the note.

use crate::look;
use eframe::egui::{self, Color32, Stroke, TextEdit, TextStyle, Ui};
use keyknock_core::phrase;
use zeroize::{Zeroize, Zeroizing};

pub struct PhrasePages {
    phrase: Zeroizing<String>,
    typed: String,
    is_typing: bool,
}

pub enum Step {
    Stay,
    /// Back to the page before the phrase.
    Back,
    /// The owner has it on the note.
    Done(Zeroizing<String>),
}

impl Default for PhrasePages {
    fn default() -> PhrasePages {
        PhrasePages { phrase: phrase::generate(), typed: String::new(), is_typing: false }
    }
}

impl Drop for PhrasePages {
    fn drop(&mut self) {
        self.typed.zeroize();
    }
}

impl PhrasePages {
    /// `last`: the last button, and what the page says about it.
    pub fn show(&mut self, ui: &mut Ui, line: &mut (String, bool), working: bool, last: (&str, &str)) -> Step {
        if self.is_typing { self.type_it(ui, line, working, last) } else { self.write_down(ui, line) }
    }

    fn write_down(&mut self, ui: &mut Ui, line: &mut (String, bool)) -> Step {
        let pressed = look::bottom(ui, line, false, &["I wrote it down", "Back"]);
        look::page(ui, "Your recovery phrase", false, |ui| {
            ui.label("Keep these five words in two places, on paper and in a password manager that you can open without this computer:");
            let frame = egui::Frame::new().fill(ui.visuals().extreme_bg_color).stroke(Stroke::new(1.0, Color32::GRAY)).inner_margin(16);
            frame.show(ui, |ui| ui.vertical_centered(|ui| ui.monospace(&*self.phrase)));
            ui.label("They bring everything back from a backup when this computer or its system is lost.");
            look::hint(
                ui,
                "For example Google Password Manager: save them there as a normal password, not as a passkey. \
                 Whoever has the words and a backup has your secrets. KeyKnock can not show the words again.",
            );
        });
        match pressed {
            Some(0) => self.is_typing = true,
            Some(_) => return Step::Back,
            None => {}
        }
        Step::Stay
    }

    fn type_it(&mut self, ui: &mut Ui, line: &mut (String, bool), working: bool, (button, about): (&str, &str)) -> Step {
        let pressed = look::bottom(ui, line, working, &[button, "Back"]);
        let entered = look::page(ui, "Type the phrase", working, |ui| {
            let label = ui.label("To be sure that it is written down correctly, type it from your note:");
            let edit = TextEdit::singleline(&mut self.typed).font(TextStyle::Monospace).desired_width(f32::INFINITY).margin(egui::vec2(10.0, 8.0));
            let edit = ui.add(edit).labelled_by(label.id);
            if self.typed.is_empty() && !edit.lost_focus() && ui.memory(|m| m.focused().is_none()) {
                edit.request_focus();
            }
            look::forget(ui, &edit);
            look::hint(ui, about);
            edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
        });
        if pressed == Some(1) {
            (self.is_typing, *line) = (false, Default::default());
            self.typed.zeroize();
        } else if pressed == Some(0) || entered {
            if phrase::normalize(&self.typed) == self.phrase {
                return Step::Done(self.phrase.clone());
            }
            *line = ("These are not the same words. Compare with your note, or go back to see them.".into(), true);
        }
        Step::Stay
    }

    #[cfg(test)]
    pub fn phrase(&self) -> &str {
        &self.phrase
    }
}
