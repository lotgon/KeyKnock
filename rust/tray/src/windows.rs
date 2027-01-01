//! The windows that are open. egui draws each one for itself, so a window that waits for something never holds up a question.

use crate::{icon, look, question, system};
use eframe::egui::{self, Color32, Frame, IconData, Pos2, Rect, ScrollArea, Ui, Vec2, ViewportBuilder, ViewportCommand, ViewportId};
use std::sync::{Arc, Mutex, PoisonError};

pub trait Window: Send {
    /// `false`: close the window.
    fn show(&mut self, ui: &mut Ui) -> bool;

    /// The result must be seen: the window can not be closed now.
    fn is_working(&self) -> bool {
        false
    }

    /// Of a question: the owner is in the middle of it, so it stays when others are refused.
    fn is_in_use(&self) -> bool {
        false
    }

    /// The owner calls the servers with these keys so now.
    fn server_named(&mut self, _ids: &[String], _name: &str) {}

    /// A question that needs no answer any more: it closes with its next frame.
    fn is_over(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Setup,
    Unlock,
    Settings,
    Secrets,
    SshKeys,
    History,
    Message,
    /// One line of the history.
    Event,
    /// The name of a server.
    Name,
    /// Says why KeyKnock does not run.
    Failed,
    Question(u64),
}

struct Open {
    kind: Kind,
    builder: ViewportBuilder,
    /// Of a question: who asks for what.
    about: String,
    slot: Arc<Mutex<Slot>>,
}

struct Slot {
    window: Box<dyn Window>,
    /// As high as what is in it.
    fits: bool,
    /// The height that was asked for last. The system may not give it, and must not be asked again and again.
    asked: f32,
    /// Of a question: its left side, top and bottom on the screen.
    at: Option<(f32, f32, f32)>,
    closed: bool,
}

#[derive(Default)]
pub struct Windows {
    open: Vec<Open>,
    questions: u64,
}

pub fn id(kind: Kind) -> ViewportId {
    ViewportId::from_hash_of(kind)
}

fn picture() -> IconData {
    IconData { rgba: icon::picture(icon::Look::Usual), width: icon::SIZE, height: icon::SIZE }
}

/// In the middle of the screen, and never larger than it: the buttons are at the bottom, and the text above them scrolls.
fn place(area: Rect, size: Vec2) -> Rect {
    let size = size.min(area.size() - Vec2::new(0.0, TITLE_BAR));
    Rect::from_min_size(Rect::from_center_size(area.center(), size + Vec2::new(0.0, TITLE_BAR)).min, size)
}

const QUESTION: Vec2 = Vec2::new(500.0, 320.0);
/// Between the windows in the corner and the edges of the screen.
const GAP: f32 = 16.0;

/// The question in the corner of the screen, above those that are there already. When there is no room, a little up and left.
fn place_question(area: Rect, others: &[(f32, f32, f32)]) -> (f32, f32, f32) {
    let left = area.right() - GAP - QUESTION.x;
    let height = QUESTION.y + TITLE_BAR;
    let at = |left: f32, bottom: f32| (left, (bottom - height).max(area.top()), bottom);
    let lowest = area.bottom() - GAP;
    let mut bottoms: Vec<_> = others.iter().map(|(_, top, _)| top - GAP / 2.0).chain([lowest]).filter(|b| b - height >= area.top()).collect();
    bottoms.sort_by(|a, b| b.total_cmp(a));
    // most are lower than that: then the place of one that was answered can be used again
    let least = 300.0;
    let is_free = |bottom: &f32| others.iter().all(|(_, top, b)| *bottom <= *top || bottom - least >= *b);
    match bottoms.into_iter().find(is_free) {
        Some(bottom) => at(left, bottom),
        None => {
            // never with the buttons where those of another one are
            let place = |step: usize| ((left - 28.0 * step as f32).max(area.left()), lowest - 28.0 * step as f32);
            let is_taken = |step: &usize| others.iter().any(|(_, _, bottom)| (bottom - place(*step).1).abs() < 14.0);
            let (left, bottom) = place((1..12).find(|step| !is_taken(step)).unwrap_or(12));
            at(left, bottom)
        }
    }
}

impl Windows {
    /// Opens the window, or brings the one of this kind to the front.
    pub fn show(&mut self, ctx: &egui::Context, kind: Kind, title: &str, size: [f32; 2], make: impl FnOnce() -> Box<dyn Window>) {
        if self.is_open(kind) {
            ctx.send_viewport_cmd_to(id(kind), ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd_to(id(kind), ViewportCommand::Focus);
            return;
        }
        let builder = ViewportBuilder::default().with_title(title).with_inner_size(size).with_icon(picture());
        let builder = if matches!(kind, Kind::History | Kind::Secrets | Kind::SshKeys) { builder.with_min_inner_size([500.0, 200.0]) } else { builder.with_resizable(false).with_maximize_button(false) };
        // egui does not run a minimized window, and KeyKnock waits for what these say
        let builder = builder.with_minimize_button(matches!(kind, Kind::History | Kind::Secrets | Kind::SshKeys | Kind::Settings));
        let place = system::work_area().map(|area| place(area, size.into()));
        let builder = if let Some(place) = place { builder.with_inner_size(place.size()).with_position(place.min) } else { builder };
        self.add(kind, builder, make(), matches!(kind, Kind::Message | Kind::Failed | Kind::Event | Kind::Name), String::new());
    }

    /// A question comes up in the corner, on top of everything, but the keys that the owner is typing go on to their program.
    pub fn ask(&mut self, title: &str, about: String, window: Box<dyn Window>) {
        let place_of = |o: &Open| {
            let slot = o.slot.lock().unwrap_or_else(PoisonError::into_inner);
            slot.at.filter(|_| !slot.closed && !slot.window.is_over())
        };
        let others: Vec<_> = self.open.iter().filter_map(place_of).collect();
        self.questions += 1;
        let at = system::work_area().map(|area| place_question(area, &others));
        let builder = ViewportBuilder::default().with_title(title).with_inner_size(QUESTION).with_icon(picture());
        let builder = if let Some((left, top, _)) = at { builder.with_position([left, top]) } else { builder };
        let builder = builder.with_resizable(false).with_maximize_button(false).with_minimize_button(false).with_always_on_top().with_active(false);
        self.add(Kind::Question(self.questions), builder, window, true, about);
        self.open.last_mut().expect("just added").slot.lock().unwrap_or_else(PoisonError::into_inner).at = at;
    }

    fn add(&mut self, kind: Kind, builder: ViewportBuilder, window: Box<dyn Window>, fits: bool, about: String) {
        self.open.push(Open { kind, builder, about, slot: Arc::new(Mutex::new(Slot { window, fits, asked: 0.0, at: None, closed: false })) });
    }

    pub fn is_open(&self, kind: Kind) -> bool {
        self.open.iter().any(|o| o.kind == kind)
    }

    /// To open it again with something else in it.
    pub fn forget(&mut self, kind: Kind) {
        self.open.retain(|o| o.kind != kind);
    }

    pub fn repaint(&self, ctx: &egui::Context, kind: Kind) {
        if self.is_open(kind) {
            ctx.request_repaint_of(id(kind));
        }
    }

    pub fn server_named(&self, ctx: &egui::Context, ids: &[String], name: &str) {
        for o in &self.open {
            o.slot.lock().unwrap_or_else(PoisonError::into_inner).window.server_named(ids, name);
            ctx.request_repaint_of(id(o.kind));
        }
    }

    pub fn has_questions(&self) -> bool {
        self.open.iter().any(|o| matches!(o.kind, Kind::Question(_)))
    }

    /// Closes the questions without an answer. Gives back who asked for what.
    pub fn refuse_questions(&mut self) -> Vec<String> {
        let mut refused = vec![];
        self.open.retain_mut(|o| {
            let mut slot = o.slot.lock().unwrap_or_else(PoisonError::into_inner);
            let is_waiting = matches!(o.kind, Kind::Question(_)) && !slot.closed && !slot.window.is_in_use();
            if is_waiting {
                slot.closed = true;
                refused.push(std::mem::take(&mut o.about));
            }
            !is_waiting
        });
        refused
    }

    /// Something that must not stop halfway, such as making the store.
    pub fn is_working(&self) -> bool {
        self.open.iter().any(|o| o.slot.lock().unwrap_or_else(PoisonError::into_inner).window.is_working())
    }

    pub fn close_all(&mut self) {
        self.open.clear();
    }

    /// Call it whenever egui runs the main window: a window that is not named then is closed. Gives back what was closed.
    pub fn draw(&mut self, ctx: &egui::Context) -> Vec<Kind> {
        let mut closed = vec![];
        self.open.retain(|o| {
            let slot = o.slot.lock().unwrap_or_else(PoisonError::into_inner);
            // egui does not run a minimized window, so its x is looked at here too
            let wants_to = ctx.input(|i| i.raw.viewports.get(&id(o.kind)).is_some_and(|v| v.minimized == Some(true) && v.close_requested()));
            let is_closed = slot.closed || wants_to && !slot.window.is_working();
            if is_closed {
                if matches!(o.kind, Kind::Question(_)) {
                    question::closed(ctx);
                }
                closed.push(o.kind);
            }
            !is_closed
        });
        for o in &self.open {
            let slot = o.slot.clone();
            ctx.show_viewport_deferred(id(o.kind), o.builder.clone(), move |ui, _| {
                let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
                if !slot.closed && !frame(ui, &mut slot) {
                    slot.closed = true;
                    ui.ctx().request_repaint_of(ViewportId::ROOT);
                }
            });
        }
        closed
    }
}

/// What a window has around its content.
const TITLE_BAR: f32 = 48.0;

fn frame(ui: &mut Ui, slot: &mut Slot) -> bool {
    ui.painter().rect_filled(ui.max_rect(), 0.0, ui.visuals().panel_fill);
    let wants_to_stay = if slot.fits {
        let area = system::work_area();
        let around = ui.max_rect().height() - ui.max_rect().shrink(look::MARGIN.into()).height();
        let drawn = Frame::new().inner_margin(look::MARGIN).show(ui, |ui| ScrollArea::vertical().auto_shrink(false).show(ui, |ui| slot.window.show(ui)));
        let most = area.map_or(f32::INFINITY, |a| a.height() - TITLE_BAR);
        let (has, needs) = (ui.max_rect().size(), (drawn.inner.content_size.y + around).ceil().min(most));
        if (has.y - needs).abs() > 1.0 && (slot.asked - needs).abs() > 1.0 {
            slot.asked = needs;
            ui.ctx().send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(has.x, needs)));
            let (outer, inner) = ui.input(|i| (i.viewport().outer_rect, i.viewport().inner_rect));
            let height = needs + outer.zip(inner).map_or(TITLE_BAR, |(outer, inner)| outer.height() - inner.height());
            if let (Some(area), Some((left, top, bottom))) = (area, &mut slot.at) {
                // a question stands on its lower edge, but where the owner has moved it to
                if let Some(now) = outer.filter(|now| (now.top() - *top).abs() > 2.0 || (now.left() - *left).abs() > 2.0) {
                    (*left, *bottom) = (now.left(), now.bottom());
                }
                *top = *bottom - height;
                if *bottom > area.top() {
                    *top = top.max(area.top()); // otherwise the owner has put it on a screen above
                }
                ui.ctx().send_viewport_cmd(ViewportCommand::OuterPosition(Pos2::new(*left, *top)));
            } else if let (Some(area), Some(now)) = (area, outer)
                && now.top() + height > area.bottom()
            {
                // the others grow downwards, and the buttons are at the bottom
                ui.ctx().send_viewport_cmd(ViewportCommand::OuterPosition(Pos2::new(now.left(), (area.bottom() - height).max(area.top()))));
            }
        }
        drawn.inner.inner
    } else {
        slot.window.show(ui)
    };
    wants_to_stay && (slot.window.is_working() || !ui.input(|i| i.viewport().close_requested()))
}

/// The background of the corner window: the desktop shines through, like in the notes of a chat program.
pub const CORNER: Color32 = Color32::from_rgba_premultiplied(24, 26, 29, 191);

pub fn corner_id() -> ViewportId {
    ViewportId::from_hash_of("corner")
}

/// `beside`: left of the questions.
pub fn corner_builder(size: Vec2, beside: bool) -> ViewportBuilder {
    let builder = ViewportBuilder::default().with_title("KeyKnock").with_inner_size(size).with_decorations(false).with_resizable(false).with_transparent(true);
    let builder = builder.with_taskbar(false).with_active(false).with_always_on_top().with_window_type(egui::X11WindowType::Notification);
    match system::work_area() {
        Some(area) => builder.with_position((area.max - size - Vec2::splat(GAP) - Vec2::new(if beside { QUESTION.x + GAP } else { 0.0 }, 0.0)).max(area.min)),
        None => builder,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_fits_on_a_small_screen_with_its_buttons() {
        for (width, height) in [(1920.0, 1040.0), (1093.0, 574.0), (640.0, 480.0)] {
            let area = Rect::from_min_size(Pos2::new(10.0, 20.0), Vec2::new(width, height));
            let window = place(area, Vec2::new(800.0, 620.0));
            assert!(area.contains(window.min) && area.contains(window.max + Vec2::new(0.0, TITLE_BAR)), "{area:?} {window:?}");
        }
        assert_eq!(Vec2::new(800.0, 620.0), place(Rect::from_min_size(Pos2::ZERO, Vec2::new(1920.0, 1040.0)), Vec2::new(800.0, 620.0)).size());
    }

    #[test]
    fn questions_stand_in_the_corner_and_do_not_cover_each_other() {
        let area = Rect::from_min_max(Pos2::ZERO, Pos2::new(1920.0, 1040.0));
        let first = place_question(area, &[]);
        assert_eq!((1920.0 - GAP - QUESTION.x, 1040.0 - GAP), (first.0, first.2));
        let second = place_question(area, &[first]);
        assert!(second.2 <= first.1 && second.1 >= 0.0, "{second:?} {first:?}");
        // no room for a third: it covers, but the others can still be seen
        let third = place_question(area, &[first, second]);
        assert!(third.0 < first.0 && third.2 < first.2, "{third:?}");
        // the lower one was answered: its place is free, also when it was lower than most
        assert_eq!(first, place_question(area, &[second]));
        let low = (first.0, first.2 - 330.0, first.2);
        assert_eq!(first, place_question(area, &[place_question(area, &[low])]));
        // as long as there is no room, every one has a place of its own
        let mut all = vec![second, third];
        all[0].2 += 100.0; // so high that nothing fits below it
        for _ in 0..8 {
            let next = place_question(area, &all);
            assert!(all.iter().all(|other| (other.2 - next.2).abs() > 10.0), "{next:?} {all:?}");
            all.push(next);
        }
    }
}
