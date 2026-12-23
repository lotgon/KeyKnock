//! The windows that are open. egui draws each one for itself, so a window that waits for something never holds up a question.

use crate::{icon, look, system};
use eframe::egui::{self, Color32, Frame, IconData, Pos2, Rect, Ui, Vec2, ViewportBuilder, ViewportCommand, ViewportId};
use std::sync::{Arc, Mutex, PoisonError};

pub trait Window: Send {
    /// `false`: close the window.
    fn show(&mut self, ui: &mut Ui) -> bool;

    /// The result must be seen: the window can not be closed now.
    fn is_working(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Setup,
    Unlock,
    Settings,
    History,
    Message,
    Question(u64),
}

struct Open {
    kind: Kind,
    builder: ViewportBuilder,
    slot: Arc<Mutex<Slot>>,
}

struct Slot {
    window: Box<dyn Window>,
    /// As high as what is in it.
    fits: bool,
    closed: bool,
}

#[derive(Default)]
pub struct Windows {
    open: Vec<Open>,
    questions: u64,
}

fn id(kind: Kind) -> ViewportId {
    ViewportId::from_hash_of(kind)
}

fn picture() -> IconData {
    IconData { rgba: icon::picture(icon::Look::Usual), width: icon::SIZE, height: icon::SIZE }
}

/// In the middle of the screen, a little lower and further right for every question that is there already.
fn place(size: Vec2, others: usize) -> Option<Pos2> {
    let area = system::work_area()?;
    let place = Rect::from_center_size(area.center(), size).min + Vec2::splat(28.0) * (others % 6) as f32;
    Some(place.max(area.min))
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
        let builder = if kind == Kind::History { builder.with_min_inner_size([500.0, 200.0]) } else { builder.with_resizable(false).with_maximize_button(false) };
        self.add(kind, builder, size.into(), 0, make(), kind == Kind::Message);
    }

    /// A question comes up on top of everything, but the keys that the owner is typing go on to their program.
    pub fn ask(&mut self, title: &str, window: Box<dyn Window>) {
        let others = self.open.iter().filter(|o| matches!(o.kind, Kind::Question(_))).count();
        self.questions += 1;
        let size = [640.0, 360.0];
        let builder = ViewportBuilder::default().with_title(title).with_inner_size(size).with_icon(picture());
        let builder = builder.with_resizable(false).with_maximize_button(false).with_minimize_button(false).with_always_on_top().with_active(false);
        self.add(Kind::Question(self.questions), builder, size.into(), others, window, true);
    }

    fn add(&mut self, kind: Kind, builder: ViewportBuilder, size: Vec2, others: usize, window: Box<dyn Window>, fits: bool) {
        let builder = match place(size, others) {
            Some(place) => builder.with_position(place),
            None => builder,
        };
        self.open.push(Open { kind, builder, slot: Arc::new(Mutex::new(Slot { window, fits, closed: false })) });
    }

    pub fn is_open(&self, kind: Kind) -> bool {
        self.open.iter().any(|o| o.kind == kind)
    }

    pub fn repaint(&self, ctx: &egui::Context, kind: Kind) {
        if self.is_open(kind) {
            ctx.request_repaint_of(id(kind));
        }
    }

    pub fn close_all(&mut self) {
        self.open.clear();
    }

    /// Call it whenever egui runs the main window: a window that is not named then is closed. Gives back what was closed.
    pub fn draw(&mut self, ctx: &egui::Context) -> Vec<Kind> {
        let mut closed = vec![];
        self.open.retain(|o| {
            let is_closed = o.slot.lock().unwrap_or_else(PoisonError::into_inner).closed;
            if is_closed {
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

fn frame(ui: &mut Ui, slot: &mut Slot) -> bool {
    ui.painter().rect_filled(ui.max_rect(), 0.0, ui.visuals().panel_fill);
    let wants_to_stay = if slot.fits {
        let drawn = Frame::new().inner_margin(look::MARGIN).show(ui, |ui| slot.window.show(ui));
        let (has, needs) = (ui.max_rect().size(), drawn.response.rect.height().ceil());
        if (has.y - needs).abs() > 1.0 {
            ui.ctx().send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(has.x, needs)));
        }
        drawn.inner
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

pub fn corner_builder(size: Vec2) -> ViewportBuilder {
    let builder = ViewportBuilder::default().with_title("KeyKnock").with_inner_size(size).with_decorations(false).with_resizable(false).with_transparent(true);
    let builder = builder.with_taskbar(false).with_active(false).with_always_on_top().with_window_type(egui::X11WindowType::Notification);
    match system::work_area() {
        Some(area) => builder.with_position(area.max - size - Vec2::splat(16.0)),
        None => builder,
    }
}
