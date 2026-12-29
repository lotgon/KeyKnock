//! Everything that is known about one line of the history: opened with a click in the corner window or in the history. No value.

use crate::link::{Link, Msg};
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
    /// Where the names of the server stand in known_hosts, now.
    lines: Vec<usize>,
}

impl EventWindow {
    pub fn new(link: Link, event: AccessEvent, count: u32, is_covered: bool, lines: Vec<usize>) -> EventWindow {
        EventWindow { link, event, count, is_covered, lines }
    }
}

const ABOUT_NAMES: &str = "The names come from the file known_hosts: ssh writes one there for every name you have used for this server.\n\
    To remove a name, delete it: the whole line, or only the name when the line has more of them. ssh then asks about the server again when you use that name.\n\
    To choose what KeyKnock shows large, write that name before all others in the upper line, with a comma after it.\n\
    It holds for new logins, not for this one.";

fn edit_names(lines: &[usize]) -> String {
    let all: Vec<_> = lines.iter().map(usize::to_string).collect();
    match all.split_last() {
        None => "Open known_hosts".into(),
        Some((one, [])) => format!("Change the name (known_hosts, line {one})"),
        Some((last, others)) => format!("Change the names (known_hosts, lines {} and {last})", others.join(", ")),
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
        let of_ssh = [("Server", texts::server_names(e)), ("User", texts::login_as(e).unwrap_or_default().to_owned()), ("SSH key", texts::ssh_key(e).unwrap_or_default().into())];
        let rows = of_ssh.into_iter().chain([(if self.count > 1 { "Last time" } else { "Time" }, time)]).chain(texts::who_asks(e)).chain([("It says: why", e.why.clone())]);
        for (name, text) in rows.filter(|(_, text)| !text.is_empty()) {
            ui.horizontal_top(|ui| {
                let start = ui.cursor().left();
                ui.label(RichText::new(name).weak());
                ui.add_space((start + 100.0 - ui.cursor().left()).max(0.0));
                ui.vertical(|ui| {
                    ui.add(Label::new(text).wrap());
                    if name == "Server" && ui.link(edit_names(&self.lines)).on_hover_text(ABOUT_NAMES).clicked() {
                        self.link.send(Msg::EditKnownHosts);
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
