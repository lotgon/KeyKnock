//! Who asked for what and when. No values.

use crate::link::{Link, Msg};
use crate::texts::{self, Tone};
use crate::{look, windows::Window};
use eframe::egui::{self, RichText, ScrollArea, TextEdit, Ui};
use egui_extras::{Column, TableBuilder};
use keyknock_core::{AccessEvent, Host, log};
use std::sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}};

const COLUMNS: [(&str, f32); 9] = [
    ("Time", 140.0),
    ("Account", 80.0),
    ("What", 180.0),
    ("Record or server", 200.0),
    ("Program", 200.0),
    ("Started", 180.0),
    ("It says", 90.0),
    ("Folder it says", 160.0),
    ("Why it says", 240.0),
];

struct Line {
    event: AccessEvent,
    cells: [String; COLUMNS.len()],
    lower: String,
    is_bad: bool,
}

impl From<&AccessEvent> for Line {
    fn from(e: &AccessEvent) -> Line {
        let time = e.time.format("%Y-%m-%d %H:%M:%S").to_string();
        let cells = [time, e.who.clone(), texts::kind(e), e.what(), texts::app_in_list(&e.app), e.chain.clone(), e.program.clone(), e.folder.clone(), e.why.clone()];
        Line { event: e.clone(), lower: cells.join("\n").to_lowercase(), cells, is_bad: texts::tone(e.kind) == Tone::Bad }
    }
}

pub struct HistoryWindow {
    link: Link,
    host: Arc<Host>,
    /// Counts the new lines.
    news: Arc<AtomicU64>,
    seen: Option<u64>,
    /// A filter chosen somewhere else, for the window that is open or opens now.
    wanted: Arc<Mutex<Option<String>>>,
    lines: Vec<Line>,
    filter: String,
}

impl HistoryWindow {
    pub fn new(link: Link, host: Arc<Host>, news: Arc<AtomicU64>, wanted: Arc<Mutex<Option<String>>>) -> HistoryWindow {
        HistoryWindow { link, host, news, seen: None, wanted, lines: vec![], filter: String::new() }
    }
}

impl Window for HistoryWindow {
    fn show(&mut self, ui: &mut Ui) -> bool {
        let news = self.news.load(Ordering::Relaxed);
        if self.seen != Some(news) {
            self.seen = Some(news);
            match self.host.history.last(2000) {
                Ok(events) => self.lines = events.iter().map(Line::from).collect(),
                Err(x) => log::error("The history can not be read", &x),
            }
        }
        if let Some(filter) = self.wanted.lock().unwrap().take() {
            self.filter = filter;
        }
        let lower = self.filter.to_lowercase();
        let words: Vec<_> = lower.split_whitespace().collect();
        let shown: Vec<_> = self.lines.iter().filter(|line| words.iter().all(|word| line.lower.contains(word))).collect();
        egui::Frame::new().inner_margin(10).show(ui, |ui| {
            ui.add(TextEdit::singleline(&mut self.filter).hint_text("Filter: program, record, account, folder...").desired_width(f32::INFINITY).margin(egui::vec2(8.0, 6.0)));
            ScrollArea::horizontal().auto_shrink([false, false]).show(ui, |ui| {
                let mut table = TableBuilder::new(ui).sense(egui::Sense::click()).striped(true).auto_shrink([false, false]);
                for (_, width) in COLUMNS {
                    table = table.column(Column::initial(width).at_least(40.0).clip(true).resizable(true));
                }
                let table = table.header(26.0, |mut header| {
                    for (name, _) in COLUMNS {
                        header.col(|ui| _ = ui.label(look::bold(name)));
                    }
                });
                table.body(|body| {
                    body.rows(22.0, shown.len(), |mut row| {
                        let line = shown[row.index()];
                        for cell in &line.cells {
                            row.col(|ui| {
                                let text = RichText::new(cell);
                                look::one_line(ui, if line.is_bad { text.color(look::color(ui, Tone::Bad)) } else { text });
                            });
                        }
                        if row.response().clicked() {
                            self.link.send(Msg::Details(line.event.clone().into(), 1));
                        }
                    });
                });
            });
        });
        true
    }
}
