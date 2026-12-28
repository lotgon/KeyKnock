//! Which secrets there are, what they are for, and who read them when. No values: those are on the OpenBao page.
//! On a page of their own the SSH keys, each with the servers it is for.

use crate::link::{Link, Menu, Msg, Work};
use crate::texts::{self, Tone};
use crate::{look, windows::Window};
use chrono::{DateTime, FixedOffset, Local};
use eframe::egui::{self, RichText, ScrollArea, TextEdit, Ui};
use egui_extras::{Column, TableBuilder};
use keyknock_core::{AccessEvent, Host, Overview, Permission, RecordInfo, RecordView, SshKeyView, SshServer, matches};
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, atomic::{AtomicU64, Ordering}};
use std::time::{Duration, Instant};

/// A program that reads a lot must not keep KeyKnock counting all the time.
const PAUSE: Duration = Duration::from_secs(3);
/// It is tried again by itself, and each time is a line in the log.
const PAUSE_AFTER_PROBLEM: Duration = Duration::from_secs(10);

const COPY: &str = "Copy the name";

pub struct SecretsWindow {
    link: Link,
    host: Arc<Host>,
    /// The home folder of this user: its .ssh tells the servers of the SSH keys.
    home: PathBuf,
    /// Counts the new lines of the history.
    news: Arc<AtomicU64>,
    /// The news that are in `all`.
    seen: Option<u64>,
    looked: Option<Instant>,
    all: Option<Overview>,
    page: Page,
    sort: By,
    /// The order is turned round.
    is_reversed: bool,
    filter: String,
    /// Only those nobody has read in 30 days.
    unused: bool,
    /// The name of the record on the right.
    chosen: Option<String>,
    work: Work<SecretsWindow>,
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    All,
    /// Without the SSH keys.
    Secrets,
    /// With their servers.
    SshKeys,
}

/// The columns of the list. By name the records stand under their companies.
#[derive(Clone, Copy, PartialEq)]
enum By {
    Name,
    About,
    LastRead,
    Programs,
}

impl SecretsWindow {
    pub fn new(link: Link, host: Arc<Host>, home: PathBuf, news: Arc<AtomicU64>) -> SecretsWindow {
        SecretsWindow { link, host, home, news, seen: None, looked: None, all: None, page: Page::All, sort: By::Name, is_reversed: false, filter: String::new(), unused: false, chosen: None, work: Work::default() }
    }

    fn look_again(&mut self, ui: &Ui) {
        let news = self.news.load(Ordering::Relaxed);
        if self.seen == Some(news) || self.work.is_running() {
            return;
        }
        let pause = if self.work.line.1 { PAUSE_AFTER_PROBLEM } else { PAUSE };
        if let Some(wait) = self.looked.and_then(|at| pause.checked_sub(at.elapsed())) {
            return ui.ctx().request_repaint_after(wait);
        }
        self.looked = Some(Instant::now());
        let (host, home) = (self.host.clone(), self.home.clone());
        self.work.start(&self.link, ui, "", async move { host.overview(&home).await }, move |w, all| (w.all, w.seen) = (Some(all), Some(news)));
    }

    fn rows<'a>(&self, all: &'a Overview, permissions: &[Permission]) -> Vec<Row<'a>> {
        let lower = self.filter.to_lowercase();
        let words: Vec<_> = lower.split_whitespace().collect();
        let company = |r: &RecordView| r.info.name.split_once('/').map(|(company, _)| company.to_owned());
        let (in_company, alone): (Vec<_>, Vec<_>) = all.records.iter().partition(|r| company(r).is_some());
        let is_wanted = |r: &&RecordView| {
            let text = format!("{}\n{}", r.info.name, r.info.about).to_lowercase();
            words.iter().all(|word| text.contains(word)) && (!self.unused || r.used.reads_in_month == 0) && (self.page != Page::Secrets || r.info.ssh_key.is_empty())
        };
        let mut records: Vec<_> = in_company.into_iter().chain(alone).filter(is_wanted).collect();
        match self.sort {
            By::Name => {}
            By::About => records.sort_by_cached_key(|r| (r.info.about.is_empty(), r.info.about.to_lowercase())),
            By::LastRead => records.sort_by_key(|r| Reverse(r.used.last_read.as_ref().map(|e| e.time))),
            By::Programs => records.sort_by_cached_key(|r| match programs(&may_read(permissions, &r.info)) {
                0 if r.info.asks => Reverse(None),
                n => Reverse(Some(n)),
            }),
        }
        if self.is_reversed {
            records.reverse();
        }
        if self.sort != By::Name {
            return records.into_iter().map(|r| Row::Record(r, String::new())).collect();
        }
        let mut rows = vec![];
        for r in records {
            let company = company(r).unwrap_or_default();
            if !matches!(rows.last(), Some(Row::Record(_, last)) if *last == company) {
                rows.push(Row::Company(company.clone()));
            }
            rows.push(Row::Record(r, company));
        }
        rows
    }

    fn list(&mut self, ui: &mut Ui, all: &Overview, permissions: &[Permission]) {
        let rows = self.rows(all, permissions);
        if rows.is_empty() {
            ui.label(RichText::new(if all.records.is_empty() { "No secrets yet. The first one:  kk set acme/jira#password" } else { "None like that." }).weak());
            return;
        }
        let names = (ui.available_width() * 0.25).clamp(210.0, 360.0);
        let table = TableBuilder::new(ui).striped(false).auto_shrink([false, false]).sense(egui::Sense::click());
        let table = table.column(Column::exact(names).clip(true)).column(Column::remainder().at_least(80.0).clip(true)).column(Column::exact(100.0).clip(true)).column(Column::exact(160.0).clip(true));
        let table = table.header(26.0, |mut header| {
            for (name, by) in [("Secret", By::Name), ("What it is", By::About), ("Last read", By::LastRead), ("Reads without asking", By::Programs)] {
                header.col(|ui| {
                    let arrow = (self.sort == by).then_some(self.is_reversed);
                    if look::column(ui, name, arrow).clicked() {
                        (self.sort, self.is_reversed) = (by, self.sort == by && !self.is_reversed);
                    }
                });
            }
        });
        let (mut clicked, mut history) = (None, false);
        table.body(|body| {
            body.rows(28.0, rows.len(), |mut row| match &rows[row.index()] {
                Row::Company(name) => {
                    row.col(|ui| _ = look::one_line(ui, look::bold(if name.is_empty() { "Without a company" } else { name })));
                    (0..3).for_each(|_| _ = row.col(|_| {}));
                }
                Row::Record(r, company) => {
                    let name = &r.info.name;
                    row.set_selected(self.chosen.as_ref() == Some(name));
                    let mut click = |r: &egui::Response| {
                        if r.clicked() {
                            clicked = Some(name.clone());
                            history |= r.double_clicked();
                        }
                    };
                    row.col(|ui| _ = ui.horizontal(|ui| {
                        ui.add_space(14.0);
                        if !r.info.ssh_key.is_empty() {
                            look::key(ui, "SSH key");
                        }
                        let short = name.strip_prefix(&format!("{company}/")).unwrap_or(name);
                        let label = look::one_line(ui, short).interact(egui::Sense::click());
                        label.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, name));
                        click(&label);
                        self.menu(&label, name);
                    }));
                    row.col(|ui| _ = look::one_line(ui, RichText::new(&r.info.about).weak()));
                    row.col(|ui| _ = match &r.used.last_read {
                        Some(e) => ui.label(day(e.time)),
                        None => ui.label(RichText::new("never").weak()),
                    });
                    row.col(|ui| _ = match programs(&may_read(permissions, &r.info)) {
                        0 if r.info.asks => ui.label(RichText::new("asks every time").color(look::color(ui, Tone::Notable))),
                        0 => ui.label(RichText::new("nobody").weak()),
                        1 => ui.label("1 program"),
                        n => ui.label(format!("{n} programs")),
                    });
                    click(&row.response());
                    self.menu(&row.response(), name);
                }
            });
        });
        if let Some(name) = clicked {
            if history {
                self.link.send(Msg::History(name.clone()));
            }
            self.chosen = Some(name);
        }
    }

    /// With the right mouse button.
    fn menu(&self, on: &egui::Response, name: &str) {
        on.context_menu(|ui| {
            if ui.button(COPY).clicked() {
                ui.ctx().copy_text(name.into());
                ui.close();
            }
            if ui.button("History").clicked() {
                self.link.send(Msg::History(name.into()));
                ui.close();
            }
        });
    }

    fn ssh_keys(&self, ui: &mut Ui, all: &Overview, permissions: &[Permission]) {
        if all.ssh_keys.is_empty() {
            ui.label(RichText::new("No SSH keys yet. The first one:  kk ssh add <file> --to acme/web-ssh").weak());
            return;
        }
        let lower = self.filter.to_lowercase();
        let has_all = |text: String| lower.split_whitespace().all(|word| text.contains(word));
        ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            let mut is_empty = true;
            for (i, key) in all.ssh_keys.iter().enumerate() {
                let name = format!("{}\n{}\n{}", self.key_name(key), key.about, key.fingerprint).to_lowercase();
                let servers: Vec<_> = key.servers.iter().filter(|s| has_all(format!("{name}\n{}\n{}", s.name, s.login).to_lowercase())).collect();
                if servers.is_empty() && !has_all(name) {
                    continue;
                }
                is_empty = false;
                egui::Frame::group(ui.style()).inner_margin(10).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    self.ssh_key(ui, key);
                    if servers.is_empty() {
                        look::hint(ui, "No server: ~/.ssh/config names none with this key, and nobody has logged in with it.");
                    } else {
                        ui.push_id(i, |ui| self.servers(ui, key, &servers, permissions));
                    }
                });
                ui.add_space(6.0);
            }
            if is_empty {
                ui.label(RichText::new("None like that.").weak());
            }
            look::hint(ui, "The servers are those in ~/.ssh/config, and those that KeyKnock has signed a login for.");
        });
    }

    fn ssh_key(&self, ui: &mut Ui, key: &SshKeyView) {
        ui.horizontal(|ui| {
            let name = look::bold(self.key_name(key));
            match &key.record {
                Some(record) => {
                    let name = ui.link(name).on_hover_text(format!("Its history\n{}", key.fingerprint));
                    self.menu(&name, record);
                    if name.clicked() | ui.link("History").clicked() {
                        self.link.send(Msg::History(record.clone()));
                    }
                    if ui.link(COPY).clicked() {
                        ui.ctx().copy_text(record.clone());
                    }
                    return;
                }
                None => _ = ui.label(name).on_hover_text(&key.fingerprint),
            }
            match key.fingerprint.is_empty() {
                true => look::notable(ui, "only a file, and without its .pub file nobody can tell which key it is"),
                false => look::notable(ui, "only a file, KeyKnock does not ask about it"),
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
    }

    fn servers(&self, ui: &mut Ui, key: &SshKeyView, servers: &[&SshServer], permissions: &[Permission]) {
        let widths = [230.0, 330.0, 100.0, 160.0];
        egui::Grid::new("servers").num_columns(4).spacing([12.0, 6.0]).show(ui, |ui| {
            let mut row = |cells: [RichText; 4]| {
                for (cell, width) in cells.into_iter().zip(widths) {
                    ui.scope(|ui| {
                        ui.set_width(width);
                        look::one_line(ui, cell);
                    });
                }
                ui.end_row();
            };
            row(["Server", "Login", "Last used", "Without asking"].map(|name| RichText::new(name).weak()));
            for s in servers {
                let last = match s.last_login {
                    Some(time) => RichText::new(day(time)),
                    None => RichText::new(if key.record.is_some() { "never" } else { "not known" }).weak(),
                };
                let is_about = |p: &&Permission| key.record.as_ref() == Some(&p.record) && p.signs.as_ref().is_some_and(|signs| s.logins.contains(signs)) && p.until.is_none_or(|until| until > Local::now());
                let allowed = match programs(&permissions.iter().filter(is_about).collect::<Vec<_>>()) {
                    _ if key.record.is_none() => RichText::new("not known").weak(),
                    0 => RichText::new("nobody").weak(),
                    1 => RichText::new("1 program"),
                    n => RichText::new(format!("{n} programs")),
                };
                row([RichText::new(&s.name), RichText::new(&s.login).weak(), last, allowed]);
            }
        });
    }

    /// The record, or the file of a key that is not stored.
    fn key_name(&self, key: &SshKeyView) -> String {
        key.record.clone().unwrap_or_else(|| self.files(key))
    }

    /// "~/.ssh/id_ed25519".
    fn files(&self, key: &SshKeyView) -> String {
        let short = |file: &PathBuf| match file.strip_prefix(&self.home) {
            Ok(rest) => format!("~/{}", rest.display().to_string().replace('\\', "/")),
            Err(_) => file.display().to_string(),
        };
        key.files.iter().map(short).collect::<Vec<_>>().join(", ")
    }

    fn details(&self, ui: &mut Ui, r: &RecordView, since: Option<DateTime<FixedOffset>>, permissions: &[Permission]) {
        let pressed = look::bottom(ui, &Default::default(), false, &["History", "Value..."]);
        look::let_copy(ui);
        look::page(ui, &r.info.name, false, |ui| {
            if ui.link(COPY).clicked() {
                ui.ctx().copy_text(r.info.name.clone());
            }
            if r.info.about.is_empty() {
                look::hint(ui, "No description. An agent or you can add one:  kk describe");
            } else {
                ui.label(&r.info.about);
            }
            title(ui, "Fields");
            ui.label(if r.info.fields.is_empty() { "none that KeyKnock may see".into() } else { r.info.fields.join(", ") });

            title(ui, "Read");
            match &r.used.last_read {
                Some(e) => {
                    ui.label(moment(e.time));
                    look::one_line(ui, by(e)).on_hover_text(&e.app);
                    if !e.folder.is_empty() {
                        look::hint(ui, format!("for {}", texts::folder_name(e)));
                    }
                    ui.label(format!("{} in 7 days, {} in 30 days", times(r.used.reads_in_week), r.used.reads_in_month));
                }
                None => _ = ui.label(since.map_or("never".into(), |since| format!("never since {}, when the history begins", since.with_timezone(&Local).format("%Y-%m-%d")))),
            }
            if let Some(changed) = r.used.last_change {
                title(ui, "Changed");
                ui.label(moment(changed));
            }

            title(ui, "May read it without a question");
            if r.info.asks {
                look::notable(ui, "An ask rule holds: you are asked every time, unless you allowed it for an hour.");
            }
            let allowed = may_read(permissions, &r.info);
            for p in &allowed {
                let until = p.until.map_or("always".into(), |u| format!("until {}", u.with_timezone(&Local).format("%H:%M")));
                look::one_line(ui, format!("{}, {until}", texts::app_name(&p.app))).on_hover_text(&p.app);
            }
            if allowed.is_empty() && !r.info.asks {
                ui.label("nobody");
            }
            if !permissions.is_empty() && ui.link("Permissions...").clicked() {
                self.link.send(Msg::Menu(Menu::Permissions));
            }
            if !r.clients.is_empty() {
                title(ui, "Restricted accounts that may ask for it");
                ui.label(r.clients.join(", "));
            }
        });
        match pressed {
            Some(0) => self.link.send(Msg::History(r.info.name.clone())),
            Some(_) => self.link.send(Msg::Menu(Menu::Page)),
            None => {}
        }
    }
}

enum Row<'a> {
    Company(String),
    /// With the company it stands under, or none.
    Record(&'a RecordView, String),
}

/// The permissions that let a read of this record pass now. An ask rule is stronger than "always", not than "for an hour".
fn may_read<'a>(permissions: &'a [Permission], r: &RecordInfo) -> Vec<&'a Permission> {
    let is_about = |p: &&Permission| p.server.is_empty() && if p.until.is_some() { matches(&p.record, &r.name) } else { !r.asks && p.record == r.name };
    permissions.iter().filter(is_about).collect()
}

/// One program may have several permissions.
fn programs(permissions: &[&Permission]) -> usize {
    permissions.iter().map(|p| &p.app).collect::<BTreeSet<_>>().len()
}

fn title(ui: &mut Ui, text: &str) {
    ui.add_space(6.0);
    ui.label(look::bold(text));
}

fn times(count: usize) -> String {
    if count == 1 { "once".into() } else { format!("{count} times") }
}

fn by(e: &AccessEvent) -> String {
    if e.who == "owner" { "by you on the OpenBao page".into() } else { format!("by {}", texts::app_name(&e.app)) }
}

/// For a narrow column.
fn day(time: DateTime<FixedOffset>) -> String {
    let (time, today) = (time.with_timezone(&Local), Local::now().date_naive());
    match (today - time.date_naive()).num_days() {
        0 => time.format("%H:%M").to_string(),
        1 => "yesterday".into(),
        n @ 2..=30 => format!("{n} days ago"),
        _ => time.format("%Y-%m-%d").to_string(),
    }
}

fn moment(time: DateTime<FixedOffset>) -> String {
    let time = time.with_timezone(&Local);
    if time.date_naive() == Local::now().date_naive() { time.format("today %H:%M").to_string() } else { time.format("%Y-%m-%d %H:%M").to_string() }
}

impl Window for SecretsWindow {
    fn show(&mut self, ui: &mut Ui) -> bool {
        if let Some(done) = self.work.finished() {
            done(self);
        }
        self.look_again(ui);
        let permissions = self.host.permissions();
        let Some(all) = self.all.take() else {
            look::page(ui, "Secrets", false, |ui| match &self.work.line {
                (line, true) => look::problem(ui, line),
                _ => _ = ui.spinner(),
            });
            return true;
        };
        if let Some(r) = all.records.iter().find(|r| self.page != Page::SshKeys && Some(&r.info.name) == self.chosen.as_ref()) {
            let side = egui::Frame::new().fill(ui.visuals().extreme_bg_color);
            egui::Panel::right("details").exact_size(320.0).resizable(false).frame(side).show(ui, |ui| self.details(ui, r, all.since, &permissions));
        }
        egui::CentralPanel::default_margins().frame(egui::Frame::new().inner_margin(10)).show(ui, |ui| {
            ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 32.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.page != Page::SshKeys {
                    ui.checkbox(&mut self.unused, "Not read in 30 days");
                }
                let hint = if self.page == Page::SshKeys { "Filter: key or server" } else { "Filter: name or description" };
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.selectable_value(&mut self.page, Page::All, "All");
                    ui.selectable_value(&mut self.page, Page::Secrets, "Secrets");
                    if ui.selectable_value(&mut self.page, Page::SshKeys, "SSH keys").clicked() {
                        self.seen = None; // the settings of ssh may be others now
                    }
                    ui.add(TextEdit::singleline(&mut self.filter).hint_text(hint).desired_width(f32::INFINITY).margin(egui::vec2(8.0, 6.0)));
                });
            });
            if self.work.line.1 {
                look::problem(ui, &self.work.line.0);
            }
            if self.page == Page::SshKeys {
                self.ssh_keys(ui, &all, &permissions);
            } else {
                self.list(ui, &all, &permissions);
            }
        });
        self.all = Some(all);
        true
    }
}
