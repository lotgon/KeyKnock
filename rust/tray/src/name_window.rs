//! What the owner calls a server of SSH logins. Opened from the question, from a line of the history and from the list of the keys.

use crate::link::{Link, Msg, ServerToName, Work};
use crate::{look, windows::Window};
use eframe::egui::{Button, Key, Label, RichText, Ui};
use keyknock_core::Host;
use std::sync::Arc;

pub struct NameWindow {
    link: Link,
    host: Arc<Host>,
    server: ServerToName,
    name: String,
    work: Work<NameWindow>,
    has_begun: bool,
    is_done: bool,
    /// Another server has this name, and the owner knows it now.
    taken: Option<String>,
}

impl NameWindow {
    pub fn new(link: Link, host: Arc<Host>, server: ServerToName) -> NameWindow {
        NameWindow { link, host, name: server.name.clone(), server, work: Work::default(), has_begun: false, is_done: false, taken: None }
    }

    fn save(&mut self, ui: &Ui) {
        let (host, ids, name) = (self.host.clone(), self.server.ids.clone(), self.name.trim().to_owned());
        let (named, wanted, also_taken) = (Msg::ServerNamed(ids.clone(), name.clone()), name.clone(), self.taken.as_ref() == Some(&name));
        self.work.start(&self.link, ui, "Saving...", async move { host.name_server(&ids, &name, also_taken).await }, |window, is_written| {
            if is_written {
                window.link.send(named);
                window.is_done = true;
            } else {
                window.work.line = ("Another server is called so, or looks as if. Take another name, or press Save again if it is the same server with a new key.".into(), true);
                window.taken = Some(wanted);
            }
        });
    }
}

impl Window for NameWindow {
    fn is_working(&self) -> bool {
        self.work.is_running()
    }

    fn show(&mut self, ui: &mut Ui) -> bool {
        if let Some(done) = self.work.finished() {
            done(self);
        }
        if self.is_done || ui.input(|i| i.key_pressed(Key::Escape)) && !self.work.is_running() {
            return false;
        }
        ui.heading("What do you call this server?");
        let known_as = if self.server.known_as.is_empty() { self.server.ids.join(", ") } else { self.server.known_as.clone() };
        ui.add(Label::new(RichText::new(known_as).weak()).wrap());
        if self.server.ids.len() > 1 {
            look::problem(ui, format!("It had {} different keys at its logins, and the name is for all of them: {}", self.server.ids.len(), self.server.ids.join(", ")));
        }
        let (field, entered) = ui.add_enabled_ui(!self.work.is_running(), |ui| look::wide_field(ui, "Name", &mut self.name, false)).inner;
        if !std::mem::replace(&mut self.has_begun, true) {
            field.request_focus();
        }
        look::hint(ui, "The questions and the history show it instead of the address. It belongs to the key of this server, so another server at this address does not get it. Only KeyKnock knows it, ssh does not. An empty one removes it.");
        if !self.work.line.0.is_empty() {
            let (text, is_problem) = self.work.line.clone();
            if is_problem { look::problem(ui, text) } else { look::hint(ui, text) }
        }
        ui.add_space(8.0);
        ui.add_enabled_ui(!self.work.is_running(), |ui| {
            ui.horizontal(|ui| {
                if look::main_button(ui, Button::new(look::bold("Save"))).clicked() || entered {
                    self.save(ui);
                }
                !ui.button("Cancel").clicked()
            })
            .inner
        })
        .inner
    }
}
