//! The SSH keys apart from the secrets: a program never gets one, KeyKnock signs with it. Which servers each is for, and who used it when.

use crate::link::{Link, Msg, ServerToName};
use crate::secrets::{COPY, Latest, day, programs};
use crate::texts::{self, Tone};
use crate::{look, windows::Window};
use chrono::Local;
use eframe::egui::{self, RichText, ScrollArea, TextEdit, Ui};
use egui_extras::{Column, TableBuilder};
use keyknock_core::{AccessEvent, Host, Overview, Permission, Signs, SshKeyView, SshServer};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, atomic::AtomicU64};

const COLUMNS: [(&str, f32); 6] = [("Time", 140.0), ("Used for", 260.0), ("Key", 180.0), ("What", 170.0), ("Program", 130.0), ("Started by", 150.0)];

/// Whose uses the owner wants to see: of a key, or of a key on one server.
struct Chosen {
    record: String,
    /// Its name, and what was signed for it.
    server: Option<(String, Vec<Signs>)>,
}

impl Chosen {
    fn is_about(&self, e: &AccessEvent) -> bool {
        e.secret == self.record && self.server.as_ref().is_none_or(|(_, logins)| e.signs.as_ref().is_some_and(|signs| logins.contains(signs)))
    }
}

pub struct SshWindow {
    link: Link,
    latest: Latest,
    /// The page with the uses, not the one with the keys.
    uses: bool,
    chosen: Option<Chosen>,
    filter: String,
    /// A use chosen somewhere else, for the window that is open or opens now: all uses like it are shown.
    wanted: Arc<Mutex<Option<AccessEvent>>>,
}

impl SshWindow {
    /// `home`: the home folder of this user, its .ssh tells the servers of the keys.
    pub fn new(link: Link, host: Arc<Host>, home: PathBuf, news: Arc<AtomicU64>, wanted: Arc<Mutex<Option<AccessEvent>>>) -> SshWindow {
        SshWindow { latest: Latest::new(link.clone(), host, home, news), link, uses: false, chosen: None, filter: String::new(), wanted }
    }

    fn show_uses(&mut self, chosen: Chosen) {
        (self.uses, self.chosen) = (true, Some(chosen));
        self.filter.clear();
    }

    fn has_all(&self, text: String) -> bool {
        let text = text.to_lowercase();
        self.filter.to_lowercase().split_whitespace().all(|word| text.contains(word))
    }

    /// Gives back whose uses the owner wants to see.
    fn keys(&self, ui: &mut Ui, all: &Overview, permissions: &[Permission]) -> Option<Chosen> {
        if all.ssh_keys.is_empty() {
            ui.label(RichText::new("No SSH keys yet. The first one:  kk ssh add <file> --to acme/web-ssh").weak());
            return None;
        }
        let mut wanted = None;
        ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            let mut is_empty = true;
            for (i, key) in all.ssh_keys.iter().enumerate() {
                let name = format!("{}\n{}\n{}\n{}", self.key_name(key), key.access, key.about, key.fingerprint);
                let servers: Vec<_> = key.servers.iter().filter(|s| self.has_all(format!("{name}\n{}\n{}\n{}", s.name, s.known_as, s.login))).collect();
                if servers.is_empty() && !self.has_all(name) {
                    continue;
                }
                is_empty = false;
                egui::Frame::group(ui.style()).inner_margin(10).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    wanted = wanted.take().or(self.key(ui, key));
                    if servers.is_empty() {
                        look::hint(ui, "No server: ~/.ssh/config names none with this key, and nobody has logged in with it.");
                    } else {
                        wanted = wanted.take().or(ui.push_id(i, |ui| servers_of(ui, &self.link, key, &servers, permissions)).inner);
                    }
                });
                ui.add_space(6.0);
            }
            if is_empty {
                ui.label(RichText::new("None like that.").weak());
            }
            look::hint(ui, "The servers are those in ~/.ssh/config, and those that KeyKnock has signed a login for.");
        });
        wanted
    }

    fn key(&self, ui: &mut Ui, key: &SshKeyView) -> Option<Chosen> {
        let mut wanted = None;
        ui.horizontal(|ui| {
            look::key(ui, "SSH key");
            let name = look::bold(if key.access.is_empty() { self.key_name(key) } else { key.access.clone() });
            let Some(record) = &key.record else {
                ui.label(name).on_hover_text(&key.fingerprint);
                return look::notable(ui, if key.fingerprint.is_empty() { "only a file, and without its .pub file nobody can tell which key it is" } else { "only a file, KeyKnock does not ask about it" });
            };
            if ui.link(name).on_hover_text(format!("Who used it when\n{}", key.fingerprint)).clicked() {
                wanted = Some(Chosen { record: record.clone(), server: None });
            }
            if !key.access.is_empty() {
                look::hint(ui, record);
            }
            if ui.link(COPY).clicked() {
                ui.ctx().copy_text(record.clone());
            }
        });
        if !key.about.is_empty() {
            ui.label(&key.about);
        }
        if key.record.is_some() && !key.files.is_empty() {
            look::notable(ui, format!("Also still a file, which programs can use without KeyKnock: {}", self.files(key)));
        }
        if let Some(time) = key.last_signature {
            look::hint(ui, format!("Signed a commit or a file last: {}", day(time)));
        }
        wanted
    }

    /// The record, or the file of a key that is not stored.
    fn key_name(&self, key: &SshKeyView) -> String {
        key.record.clone().unwrap_or_else(|| self.files(key))
    }

    /// "~/.ssh/id_ed25519".
    fn files(&self, key: &SshKeyView) -> String {
        let short = |file: &PathBuf| match file.strip_prefix(&self.latest.home) {
            Ok(rest) => format!("~/{}", rest.display().to_string().replace('\\', "/")),
            Err(_) => file.display().to_string(),
        };
        key.files.iter().map(short).collect::<Vec<_>>().join(", ")
    }

    fn uses(&mut self, ui: &mut Ui, all: &Overview) {
        if let Some(chosen) = &self.chosen {
            let server = chosen.server.as_ref().map(|(name, _)| format!(" for {name}")).unwrap_or_default();
            let show_all = ui.horizontal(|ui| {
                ui.label(format!("Only{server} with the key {}", chosen.record));
                ui.link("Show all").clicked()
            });
            if show_all.inner {
                self.chosen = None;
            }
        }
        let shown: Vec<_> = all.ssh_uses.iter().filter(|e| self.chosen.as_ref().is_none_or(|chosen| chosen.is_about(e)) && self.has_all(cells(e).join("\n") + "\n" + &e.what())).collect();
        if shown.is_empty() {
            ui.label(RichText::new(if all.ssh_uses.is_empty() { "No key was used yet." } else { "None like that." }).weak());
            return;
        }
        ScrollArea::horizontal().auto_shrink([false, false]).show(ui, |ui| {
            let mut table = TableBuilder::new(ui).id_salt("uses").sense(egui::Sense::click()).striped(true).auto_shrink([false, false]);
            for (_, width) in COLUMNS {
                table = table.column(Column::initial(width).at_least(40.0).clip(true).resizable(true));
            }
            let table = table.header(26.0, |mut header| {
                for (name, _) in COLUMNS {
                    header.col(|ui| _ = ui.label(RichText::new(name).weak()));
                }
            });
            table.body(|body| {
                body.rows(24.0, shown.len(), |mut row| {
                    let e = shown[row.index()];
                    let is_bad = texts::tone(e.kind) == Tone::Bad;
                    for cell in cells(e) {
                        row.col(|ui| {
                            let text = RichText::new(cell);
                            look::one_line(ui, if is_bad { text.color(look::color(ui, Tone::Bad)) } else { text });
                        });
                    }
                    if row.response().clicked() {
                        self.link.send(Msg::Details(e.clone().into(), 1));
                    }
                });
            });
        });
    }
}

fn cells(e: &AccessEvent) -> [String; COLUMNS.len()] {
    let used_for = e.signs.as_ref().map(|signs| signs.what()).unwrap_or_default();
    [e.time.format("%Y-%m-%d %H:%M:%S").to_string(), used_for, e.secret.clone(), texts::kind(e), texts::app_name(&e.app), e.chain.clone()]
}

/// The server, when its key is known from a login.
fn to_name(s: &SshServer) -> Option<ServerToName> {
    let mut all = s.logins.iter().filter_map(|signs| ServerToName::of(Some(signs)));
    let mut server = all.next()?;
    server.ids.extend(all.flat_map(|other| other.ids));
    server.ids.sort();
    server.ids.dedup();
    Some(server)
}

/// Gives back the server that was clicked.
fn servers_of(ui: &mut Ui, link: &Link, key: &SshKeyView, servers: &[&SshServer], permissions: &[Permission]) -> Option<Chosen> {
    let widths = [230.0, 330.0, 100.0, 120.0];
    let mut wanted = None;
    egui::Grid::new("servers").num_columns(5).spacing([12.0, 6.0]).show(ui, |ui| {
        let cell = |ui: &mut Ui, at: usize, text: RichText| {
            ui.scope(|ui| {
                ui.set_width(widths[at]);
                look::one_line(ui, text)
            })
            .inner
        };
        for (at, name) in ["Server", "Login", "Last used", "Without asking"].into_iter().enumerate() {
            cell(ui, at, RichText::new(name).weak());
        }
        ui.end_row();
        for s in servers {
            match key.record.as_ref().filter(|_| !s.logins.is_empty()) {
                Some(record) => {
                    let name = RichText::new(&s.name).color(ui.visuals().hyperlink_color);
                    let name = cell(ui, 0, name).interact(egui::Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand);
                    let name = if s.known_as.is_empty() { name } else { name.on_hover_text(&s.known_as) };
                    if name.clicked() {
                        wanted = Some(Chosen { record: record.clone(), server: Some((s.name.clone(), s.logins.clone())) });
                    }
                }
                None => _ = cell(ui, 0, RichText::new(&s.name)),
            }
            cell(ui, 1, RichText::new(&s.login).weak());
            cell(ui, 2, match s.last_login {
                Some(time) => RichText::new(day(time)),
                None => RichText::new(if key.record.is_some() { "never" } else { "not known" }).weak(),
            });
            let is_about = |p: &&Permission| key.record.as_ref() == Some(&p.record) && p.signs.as_ref().is_some_and(|signs| s.logins.contains(signs)) && p.until.is_none_or(|until| until > Local::now());
            cell(ui, 3, match programs(&permissions.iter().filter(is_about).collect::<Vec<_>>()) {
                _ if key.record.is_none() => RichText::new("not known").weak(),
                0 => RichText::new("nobody").weak(),
                1 => RichText::new("1 program"),
                n => RichText::new(format!("{n} programs")),
            });
            if let Some(server) = to_name(s)
                && ui.link("Name...").clicked()
            {
                link.send(Msg::NameServer(server));
            }
            ui.end_row();
        }
    });
    wanted
}

impl Window for SshWindow {
    fn show(&mut self, ui: &mut Ui) -> bool {
        self.latest.look_again(ui);
        let wanted = self.wanted.lock().unwrap().take();
        if let Some(e) = wanted {
            self.show_uses(Chosen { record: e.secret, server: e.signs.map(|signs| (signs.what(), vec![signs])) });
        }
        let permissions = self.latest.host.permissions();
        let Some(all) = self.latest.all.take() else {
            self.latest.waiting(ui, "SSH keys");
            return true;
        };
        let mut wanted = None;
        egui::CentralPanel::default_margins().frame(egui::Frame::new().inner_margin(10)).show(ui, |ui| {
            ui.horizontal(|ui| {
                let page = self.uses;
                if ui.selectable_value(&mut self.uses, false, "Keys").clicked() {
                    self.latest.forget(); // the settings of ssh may be others now
                }
                ui.selectable_value(&mut self.uses, true, "Who used them");
                if page != self.uses {
                    self.filter.clear(); // it was for the other page
                    self.chosen = None;
                }
                let hint = if self.uses { "Filter: key, server, program..." } else { "Filter: key or server" };
                ui.add(TextEdit::singleline(&mut self.filter).hint_text(hint).desired_width(f32::INFINITY).margin(egui::vec2(8.0, 6.0)));
            });
            self.latest.problem(ui);
            if self.uses { self.uses(ui, &all) } else { wanted = self.keys(ui, &all, &permissions) }
        });
        self.latest.all = Some(all);
        if let Some(chosen) = wanted {
            self.show_uses(chosen);
        }
        true
    }
}
