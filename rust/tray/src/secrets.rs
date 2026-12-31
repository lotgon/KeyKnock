//! Which secrets there are, what they are for, and who read them when. No values: those are on the OpenBao page.
//! The SSH keys are not here: they have a window of their own.

use crate::link::{Link, Menu, Msg, Work};
use crate::texts::{self, Tone};
use crate::{look, windows::Window};
use chrono::{DateTime, FixedOffset, Local};
use eframe::egui::{self, RichText, TextEdit, Ui};
use egui_extras::{Column, TableBuilder};
use keyknock_core::{AccessEvent, Host, Overview, Permission, RecordInfo, RecordView, matches};
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, atomic::{AtomicU64, Ordering}};
use std::time::{Duration, Instant};

/// A program that reads a lot must not keep KeyKnock counting all the time.
const PAUSE: Duration = Duration::from_secs(3);
/// It is tried again by itself, and each time is a line in the log.
const PAUSE_AFTER_PROBLEM: Duration = Duration::from_secs(10);

pub const COPY: &str = "Copy the name";

/// What there is, looked up again when the history has news.
pub struct Latest {
    link: Link,
    pub host: Arc<Host>,
    /// The home folder of this user: its .ssh tells the servers of the SSH keys.
    pub home: PathBuf,
    /// Counts the new lines of the history.
    news: Arc<AtomicU64>,
    /// The news that are in `all`.
    seen: Option<u64>,
    looked: Option<Instant>,
    pub all: Option<Overview>,
    work: Work<Latest>,
}

pub struct SecretsWindow {
    link: Link,
    latest: Latest,
    sort: By,
    /// The order is turned round.
    is_reversed: bool,
    filter: String,
    /// Only those nobody has read in 30 days.
    unused: bool,
    /// The name of the record on the right.
    chosen: Option<String>,
}

/// The columns of the list. By name the records stand under their companies.
#[derive(Clone, Copy, PartialEq)]
enum By {
    Name,
    Access,
    Site,
    LastRead,
    Programs,
}

impl Latest {
    pub fn new(link: Link, host: Arc<Host>, home: PathBuf, news: Arc<AtomicU64>) -> Latest {
        Latest { link, host, home, news, seen: None, looked: None, all: None, work: Work::default() }
    }

    /// Call it at the start of every frame.
    pub fn look_again(&mut self, ui: &Ui) {
        if let Some(done) = self.work.finished() {
            done(self);
        }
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

    /// To look also without news.
    pub fn forget(&mut self) {
        self.seen = None;
    }

    /// The window before anything is known.
    pub fn waiting(&self, ui: &mut Ui, title: &str) {
        look::page(ui, title, false, |ui| match &self.work.line {
            (line, true) => look::problem(ui, line),
            _ => _ = ui.spinner(),
        });
    }

    pub fn problem(&self, ui: &mut Ui) {
        if self.work.line.1 {
            look::problem(ui, &self.work.line.0);
        }
    }
}

impl SecretsWindow {
    pub fn new(link: Link, host: Arc<Host>, home: PathBuf, news: Arc<AtomicU64>) -> SecretsWindow {
        SecretsWindow { latest: Latest::new(link.clone(), host, home, news), link, sort: By::Name, is_reversed: false, filter: String::new(), unused: false, chosen: None }
    }

    fn rows<'a>(&self, all: &'a Overview, permissions: &[Permission]) -> Vec<Row<'a>> {
        let lower = self.filter.to_lowercase();
        let words: Vec<_> = lower.split_whitespace().collect();
        let company = |r: &RecordView| r.info.name.split_once('/').map(|(company, _)| company.to_owned());
        let (in_company, alone): (Vec<_>, Vec<_>) = all.records.iter().partition(|r| company(r).is_some());
        let is_wanted = |r: &&RecordView| {
            let text = format!("{}\n{}\n{}\n{}", r.info.name, r.info.access, r.info.about, r.info.site).to_lowercase();
            words.iter().all(|word| text.contains(word)) && (!self.unused || r.used.reads_in_month == 0) && r.info.ssh_key.is_empty()
        };
        let mut records: Vec<_> = in_company.into_iter().chain(alone).filter(is_wanted).collect();
        match self.sort {
            By::Name => {}
            By::Access => records.sort_by_cached_key(|r| (r.info.access.is_empty(), r.info.about.is_empty(), format!("{}{}", r.info.access, r.info.about).to_lowercase())),
            By::Site => records.sort_by_cached_key(|r| (r.info.site.is_empty(), texts::site(&r.info.site).to_lowercase())),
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
            ui.label(RichText::new(if all.records.iter().all(|r| !r.info.ssh_key.is_empty()) { "No secrets yet. The first one:  kk set acme/jira#password" } else { "None like that." }).weak());
            return;
        }
        let names = (ui.available_width() * 0.25).clamp(210.0, 360.0);
        let table = TableBuilder::new(ui).striped(false).auto_shrink([false, false]).sense(egui::Sense::click());
        let table = table.column(Column::exact(names).clip(true)).column(Column::remainder().at_least(80.0).clip(true)).column(Column::exact(150.0).clip(true)).column(Column::exact(100.0).clip(true)).column(Column::exact(160.0).clip(true));
        let table = table.header(26.0, |mut header| {
            for (name, by) in [("Secret", By::Name), ("Access", By::Access), ("Site", By::Site), ("Last read", By::LastRead), ("Reads without asking", By::Programs)] {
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
                    (0..4).for_each(|_| _ = row.col(|_| {}));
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
                        let short = name.strip_prefix(&format!("{company}/")).unwrap_or(name);
                        let label = look::one_line(ui, short).interact(egui::Sense::click());
                        label.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, name));
                        click(&label);
                        self.menu(&label, name);
                    }));
                    row.col(|ui| _ = look::one_line(ui, if r.info.access.is_empty() { RichText::new(&r.info.about).weak() } else { look::access(ui, &r.info.access) }));
                    row.col(|ui| _ = look::one_line(ui, RichText::new(texts::site(&r.info.site)).weak()));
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

    fn details(&self, ui: &mut Ui, r: &RecordView, since: Option<DateTime<FixedOffset>>, permissions: &[Permission]) {
        let pressed = look::bottom(ui, &Default::default(), false, &["History", "Value..."]);
        look::let_copy(ui);
        look::page(ui, &r.info.name, false, |ui| {
            if ui.link(COPY).clicked() {
                ui.ctx().copy_text(r.info.name.clone());
            }
            if r.info.access.is_empty() {
                look::hint(ui, "What it gives is not noted. An agent or you can do it:  kk access");
            } else {
                ui.add(egui::Label::new(look::access(ui, &r.info.access).strong()).wrap());
            }
            if r.info.about.is_empty() {
                look::hint(ui, "No description. An agent or you can add one:  kk describe");
            } else {
                ui.label(&r.info.about);
            }
            title(ui, "For the site");
            if r.info.site.is_empty() {
                look::hint(ui, "Not known. An agent or you can note it:  kk site");
            } else {
                ui.hyperlink(&r.info.site);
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
pub fn programs(permissions: &[&Permission]) -> usize {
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
pub fn day(time: DateTime<FixedOffset>) -> String {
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
        self.latest.look_again(ui);
        let permissions = self.latest.host.permissions();
        let Some(all) = self.latest.all.take() else {
            self.latest.waiting(ui, "Secrets");
            return true;
        };
        if let Some(r) = all.records.iter().find(|r| Some(&r.info.name) == self.chosen.as_ref()) {
            let side = egui::Frame::new().fill(ui.visuals().extreme_bg_color);
            egui::Panel::right("details").exact_size(320.0).resizable(false).frame(side).show(ui, |ui| self.details(ui, r, all.since, &permissions));
        }
        egui::CentralPanel::default_margins().frame(egui::Frame::new().inner_margin(10)).show(ui, |ui| {
            ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 32.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.checkbox(&mut self.unused, "Not read in 30 days");
                ui.add(TextEdit::singleline(&mut self.filter).hint_text("Filter: name, access, description or site").desired_width(f32::INFINITY).margin(egui::vec2(8.0, 6.0)));
            });
            self.latest.problem(ui);
            self.list(ui, &all, &permissions);
        });
        self.latest.all = Some(all);
        true
    }
}
