//! Everything that is known about one line of the history: opened with a click in the corner window or in the history. No value.

use crate::link::{self, Link, Msg, ServerToName};
use crate::{look, texts, windows::Window};
use eframe::egui::{Label, RichText, Ui};
use keyknock_core::{AccessEvent, AccessKind};

pub struct EventWindow {
    link: Link,
    event: AccessEvent,
    /// So often the same came, this is the last one.
    count: u32,
    /// A permission lets it pass without a question, now.
    is_covered: bool,
}

impl EventWindow {
    pub fn new(link: Link, event: AccessEvent, count: u32, is_covered: bool) -> EventWindow {
        EventWindow { link, event, count, is_covered }
    }
}

/// Why the owner was or was not asked, for who does not know the words of the history.
fn explained(e: &AccessEvent) -> Option<&'static str> {
    match e.kind {
        AccessKind::Read if e.asked => Some("KeyKnock asked you about this, and you allowed it."),
        AccessKind::Read if e.always => Some("KeyKnock did not ask: you have allowed this program always."),
        AccessKind::Read if e.until.is_some() => Some("KeyKnock did not ask: you have allowed it for some time."),
        _ => None,
    }
}

impl Window for EventWindow {
    fn server_named(&mut self, ids: &[String], name: &str) {
        link::rename(self.event.signs.as_mut(), ids, name);
    }

    fn show(&mut self, ui: &mut Ui) -> bool {
        let e = &self.event;
        look::let_copy(ui);
        let name = texts::subject(e);
        ui.heading(&name);
        let times = if self.count > 1 { format!(", {} times", self.count) } else { String::new() };
        let color = look::color(ui, texts::tone(e.kind));
        ui.label(RichText::new(format!("{}{times}", texts::kind(e))).color(color));
        if let Some(text) = explained(e) {
            look::hint(ui, text);
        }
        ui.add_space(4.0);
        let time = e.time.format("%Y-%m-%d %H:%M:%S").to_string();
        let (own, known) = (texts::own_server_name(e), texts::server_names(e));
        let (server, known_as) = if own.is_empty() { (known, String::new()) } else { (own.into(), known) };
        let of_ssh = [("Server", server), ("Known as", known_as), ("User", texts::login_as(e).unwrap_or_default().to_owned()), ("SSH key", texts::ssh_key(e).unwrap_or_default().into())];
        let rows = of_ssh.into_iter().chain([(if self.count > 1 { "Last time" } else { "Time" }, time)]).chain(texts::who_asks(e)).chain([("It says: why", e.why.clone())]);
        for (name, text) in rows.filter(|(_, text)| !text.is_empty()) {
            ui.horizontal_top(|ui| {
                let start = ui.cursor().left();
                ui.label(RichText::new(name).weak());
                ui.add_space((start + 100.0 - ui.cursor().left()).max(0.0));
                ui.vertical(|ui| {
                    ui.add(Label::new(text).wrap());
                    if name == "Server"
                        && let Some(server) = ServerToName::of(e.signs.as_ref())
                        && ui.link(if own.is_empty() { "Give it a name..." } else { "Change the name..." }).clicked()
                    {
                        self.link.send(Msg::NameServer(server));
                    }
                });
            });
        }
        if e.go_between {
            look::notable(ui, texts::go_between(&e.app));
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("History").clicked() {
                self.link.send(Msg::before(e));
            }
            if self.is_covered && ui.button("Take back").on_hover_text("KeyKnock asks again before the next read").clicked() {
                self.link.send(Msg::TakeBack(e.clone().into()));
                return false;
            }
            !look::main_button(ui, eframe::egui::Button::new(look::bold("Close"))).clicked()
        })
        .inner
    }
}
