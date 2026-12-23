//! The small window in the corner of the screen: who read what just now. It never takes the keyboard focus.

use crate::texts::{self, Tone};
use crate::{look, windows};
use eframe::egui::{self, Align, Color32, FontId, Frame, Label, Layout, RichText, Sense, Ui, Vec2, ViewportId, text::LayoutJob};
use keyknock_core::AccessEvent;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const MOST: usize = 5;
const WIDTH: f32 = 470.0;
const NOTE_LINES: usize = 3;

enum What {
    Event(Box<AccessEvent>, u32),
    /// Something about KeyKnock itself that the owner should know.
    Note(String),
}

struct Row {
    what: What,
    until: Instant,
}

impl Row {
    fn height(&self) -> f32 {
        if matches!(self.what, What::Note(_)) { 24.0 + 18.0 * NOTE_LINES as f32 + 8.0 } else { 54.0 }
    }
}

#[derive(Default)]
struct Rows(Vec<Row>, /** The window does not show them yet. */ bool);

impl Rows {
    /// The same again is counted, not repeated.
    fn event(&mut self, e: AccessEvent) {
        let same = self.0.iter().position(|r| matches!(&r.what, What::Event(o, _) if (o.kind, &o.who, &o.app, &o.secret) == (e.kind, &e.who, &e.app, &e.secret)));
        let before = match same.map(|i| self.0.remove(i).what) {
            Some(What::Event(_, count)) => count,
            _ => 0,
        };
        self.add(What::Event(e.into(), before + 1), 10);
    }

    fn add(&mut self, what: What, seconds: u64) {
        if self.0.len() == MOST {
            // a busy program must not push a note away
            let oldest = self.0.iter().position(|r| matches!(r.what, What::Event(..))).unwrap_or(0);
            self.0.remove(oldest);
        }
        self.1 = true;
        self.0.push(Row { what, until: Instant::now() + Duration::from_secs(seconds) });
    }

    fn height(&self) -> f32 {
        16.0 + self.0.iter().map(Row::height).sum::<f32>()
    }

    fn draw(&self, ui: &mut Ui) {
        for row in &self.0 {
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), row.height()), Layout::top_down(Align::Min), |ui| {
                ui.set_min_height(ui.available_height());
                match &row.what {
                    What::Event(e, count) => event(ui, e, *count),
                    What::Note(text) => {
                        ui.label(look::bold("KeyKnock").size(15.0).color(Color32::WHITE));
                        // all of it is in the log
                        let mut job = LayoutJob::simple(text.clone(), FontId::proportional(13.0), look::color(ui, Tone::Notable), ui.available_width());
                        job.wrap.max_rows = NOTE_LINES;
                        ui.add(Label::new(job));
                    }
                }
            });
        }
    }
}

fn event(ui: &mut Ui, e: &AccessEvent, count: u32) {
    look::one_line(ui, look::bold(if e.secret.is_empty() { &e.who } else { &e.secret }).size(15.0).color(Color32::WHITE));
    // a line of KeyKnock itself, such as a backup, has no program
    let who = if e.app.is_empty() && e.program.is_empty() { e.who.clone() } else { texts::app_name(&e.app) };
    let times = if count > 1 { format!(", {count} times") } else { String::new() };
    let folder = if e.folder.is_empty() { String::new() } else { format!("  ·  {}", texts::folder_name(e)) };
    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
        ui.label(RichText::new(e.time.format("%H:%M:%S").to_string()).size(13.0).color(Color32::from_rgb(165, 170, 178)));
        ui.with_layout(Layout::left_to_right(Align::Min), |ui| {
            let color = look::color(ui, texts::tone(e.kind));
            look::one_line(ui, RichText::new(format!("{who} {}{times}{folder}", texts::kind(e))).size(13.0).color(color));
        });
    });
}

#[derive(Default)]
pub struct Corner(Arc<Mutex<Rows>>);

impl Corner {
    pub fn event(&self, e: AccessEvent) {
        self.rows(|rows| rows.event(e));
    }

    pub fn note(&self, text: &str) {
        self.rows(|rows| rows.add(What::Note(text.into()), 30));
    }

    /// Takes everything off the screen and gives back the notes.
    pub fn clear(&self) -> Vec<String> {
        let rows = self.rows(|rows| std::mem::take(&mut rows.0));
        rows.into_iter().filter_map(|r| if let What::Note(text) = r.what { Some(text) } else { None }).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.rows(|rows| rows.0.is_empty())
    }

    fn rows<T>(&self, act: impl FnOnce(&mut Rows) -> T) -> T {
        act(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Like [`windows::Windows::draw`]. `beside`: there is a question in the corner.
    pub fn draw(&self, ctx: &egui::Context, beside: bool) {
        let now = Instant::now();
        let (height, next, is_new) = self.rows(|rows| {
            let before = rows.0.len();
            rows.0.retain(|r| r.until > now);
            let is_new = std::mem::take(&mut rows.1) || rows.0.len() != before;
            (rows.height(), rows.0.iter().map(|r| r.until).min(), is_new)
        });
        let Some(next) = next else { return };
        ctx.request_repaint_after_for(next - now + Duration::from_millis(20), ViewportId::ROOT);
        let rows = self.0.clone();
        ctx.show_viewport_deferred(windows::corner_id(), windows::corner_builder(Vec2::new(WIDTH, height), beside), move |ui, _| {
            let mut rows = rows.lock().unwrap_or_else(PoisonError::into_inner);
            ui.style_mut().visuals = egui::Visuals::dark(); // whatever the other windows are
            ui.painter().rect_filled(ui.max_rect(), 6.0, windows::CORNER);
            Frame::new().inner_margin(egui::Margin::symmetric(14, 8)).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                rows.draw(ui);
            });
            if ui.interact(ui.max_rect(), ui.scope_id().with("all"), Sense::click()).clicked() {
                rows.0.clear();
                ui.ctx().request_repaint_of(ViewportId::ROOT);
            }
        });
        if is_new {
            ctx.request_repaint_of(windows::corner_id());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyknock_core::AccessKind;

    #[test]
    fn the_same_again_is_counted_and_a_note_stays() {
        let mut rows = Rows::default();
        rows.add(What::Note("Backups are off".into()), 30);
        for i in 0..9 {
            rows.event(AccessEvent::new(AccessKind::Read, "default", &format!("acme/r{}", i / 2)));
        }
        let texts: Vec<_> = rows.0.iter().map(|r| match &r.what { What::Event(e, count) => format!("{} {count}", e.secret), What::Note(text) => text.clone() }).collect();
        assert_eq!(["Backups are off", "acme/r1 2", "acme/r2 2", "acme/r3 2", "acme/r4 1"], *texts);
    }
}
