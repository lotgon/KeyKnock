//! How the windows look, and the pieces they are made of.

use crate::texts::Tone;
use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, FontId, Key, Label, Panel, Response, RichText, TextEdit, text_edit::TextEditState, TextStyle, Ui};
use std::sync::Arc;

const BOLD: &str = "bold";
/// The room at the edges of a window.
pub const MARGIN: i8 = 20;

/// On Windows the letters of Windows, elsewhere those of egui.
pub fn set_up(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let usual = fonts.families[&FontFamily::Proportional].clone();
    fonts.families.insert(FontFamily::Name(BOLD.into()), usual);
    if let Some(windows) = std::env::var_os("SystemRoot") {
        let folder = std::path::Path::new(&windows).join("Fonts");
        for (file, family) in [("segoeui.ttf", FontFamily::Proportional), ("seguisb.ttf", FontFamily::Name(BOLD.into()))] {
            if let Ok(bytes) = std::fs::read(folder.join(file)) {
                fonts.font_data.insert(file.into(), Arc::new(FontData::from_owned(bytes)));
                fonts.families.entry(family).or_default().insert(0, file.into());
            }
        }
    }
    ctx.set_fonts(fonts);
    ctx.all_styles_mut(|style| {
        for (text, size) in [(TextStyle::Body, 14.0), (TextStyle::Button, 14.0), (TextStyle::Small, 12.0), (TextStyle::Monospace, 16.0)] {
            style.text_styles.get_mut(&text).expect("a style of egui").size = size;
        }
        style.text_styles.insert(TextStyle::Heading, FontId::new(18.0, FontFamily::Name(BOLD.into())));
        style.spacing.item_spacing = egui::vec2(10.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 7.0);
        style.spacing.scroll = egui::style::ScrollStyle::solid(); // seen without the mouse: there is more in the list
        style.interaction.selectable_labels = false;
        // egui's greys are hard to read, and its fields have no edges
        let (text, small, edge) = if style.visuals.dark_mode { (225, 170, 95) } else { (25, 95, 175) };
        let widgets = &mut style.visuals.widgets;
        widgets.noninteractive.fg_stroke.color = Color32::from_gray(text);
        widgets.inactive.fg_stroke.color = Color32::from_gray(text);
        widgets.inactive.bg_stroke = egui::Stroke::new(1.0, Color32::from_gray(edge));
        style.visuals.weak_text_color = Some(Color32::from_gray(small));
        // a button with the focus is not the main one: only its edge gets darker
        let (usual, under_mouse, focus) = if style.visuals.dark_mode { (45, 60, 200) } else { (255, 238, 90) };
        let widgets = &mut style.visuals.widgets;
        widgets.inactive.weak_bg_fill = Color32::from_gray(usual);
        widgets.hovered.weak_bg_fill = Color32::from_gray(under_mouse);
        widgets.active.weak_bg_fill = Color32::from_gray(under_mouse);
        widgets.active.bg_stroke = egui::Stroke::new(1.0, Color32::from_gray(focus));
        widgets.active.fg_stroke.color = Color32::from_gray(text);
        for state in [&mut widgets.inactive, &mut widgets.hovered, &mut widgets.active] {
            state.corner_radius = 6.into();
        }
    });
}

pub fn bold(text: impl Into<String>) -> RichText {
    RichText::new(text).family(bold_family())
}

pub fn bold_family() -> FontFamily {
    FontFamily::Name(BOLD.into())
}

/// What a secret gives. Everything is in red.
pub fn access(ui: &Ui, text: &str) -> RichText {
    let shown = RichText::new(text);
    if crate::texts::is_full(text) { shown.color(color(ui, Tone::Bad)) } else { shown }
}

/// Colours that can be read on the light and on the dark background.
pub fn color(ui: &Ui, tone: Tone) -> Color32 {
    match (tone, ui.visuals().dark_mode) {
        (Tone::Good, false) => Color32::from_rgb(20, 110, 40),
        (Tone::Notable, false) => Color32::from_rgb(145, 90, 0),
        (Tone::Bad, false) => Color32::from_rgb(178, 34, 34),
        (Tone::Good, true) => Color32::from_rgb(140, 200, 140),
        (Tone::Notable, true) => Color32::from_rgb(240, 190, 90),
        (Tone::Bad, true) => Color32::from_rgb(245, 120, 110),
    }
}

/// The one button of a window that the owner most likely wants. No other thing has this colour.
pub fn main_button(ui: &mut Ui, button: egui::Button) -> Response {
    ui.scope(|ui| {
        let widgets = &mut ui.visuals_mut().widgets;
        for (state, fill) in [(&mut widgets.inactive, (0, 95, 184)), (&mut widgets.hovered, (0, 80, 160)), (&mut widgets.active, (0, 80, 160))] {
            state.weak_bg_fill = Color32::from_rgb(fill.0, fill.1, fill.2);
            state.fg_stroke.color = Color32::WHITE;
            state.bg_stroke = egui::Stroke::NONE;
        }
        ui.add(button)
    })
    .inner
}

/// The owner may want to tell somebody the name of a record: the texts can be selected and copied. A window with the recovery
/// phrase never does this, and a hidden field gives nothing.
pub fn let_copy(ui: &mut Ui) {
    ui.style_mut().interaction.selectable_labels = true;
}

/// Words that are not KeyKnock's, with a bar beside them.
pub fn quote(ui: &mut Ui, text: &str) {
    let text = egui::Frame::new().inner_margin(egui::Margin { left: 12, right: 0, top: 2, bottom: 2 }).show(ui, |ui| ui.add(Label::new(text).wrap()));
    let edge = text.response.rect;
    ui.painter().vline(edge.left() + 1.5, edge.y_range(), egui::Stroke::new(3.0, ui.visuals().widgets.inactive.bg_stroke.color));
}

pub fn problem(ui: &mut Ui, text: impl Into<String>) {
    let color = color(ui, Tone::Bad);
    ui.label(RichText::new(text).color(color));
}

pub fn notable(ui: &mut Ui, text: impl Into<String>) {
    let color = color(ui, Tone::Notable);
    ui.label(RichText::new(text).color(color));
}

pub fn hint(ui: &mut Ui, text: impl Into<String>) {
    ui.label(RichText::new(text).small().weak());
}

/// One line that ends in "..." when it is too long; the mouse over it shows all.
pub fn one_line(ui: &mut Ui, text: impl Into<egui::WidgetText>) -> Response {
    ui.add(Label::new(text).truncate())
}

/// The name of a column that sorts the list, with an arrow when it does now. `Some(true)`: turned round.
pub fn column(ui: &mut Ui, name: &str, arrow: Option<bool>) -> Response {
    let label = ui.add(Label::new(RichText::new(name).weak()).selectable(false).sense(egui::Sense::click())).on_hover_cursor(egui::CursorIcon::PointingHand);
    if let Some(is_reversed) = arrow {
        let (at, tip) = (label.rect.right_center() + egui::vec2(10.0, 0.0), if is_reversed { -3.0 } else { 3.0 });
        let corners = vec![at + egui::vec2(-4.0, -tip), at + egui::vec2(4.0, -tip), at + egui::vec2(0.0, tip)];
        ui.painter().add(egui::Shape::convex_polygon(corners, ui.visuals().weak_text_color(), egui::Stroke::NONE));
    }
    label
}

/// A small picture of a key: the fonts have none.
pub fn key(ui: &mut Ui, meaning: &str) {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
    let line = egui::Stroke::new(1.6, color(ui, Tone::Notable));
    let at = |x, y| rect.min + egui::vec2(x, y);
    ui.painter().circle_stroke(at(4.5, 8.0), 3.3, line);
    for (from, to) in [(at(7.8, 8.0), at(15.5, 8.0)), (at(11.5, 8.0), at(11.5, 11.5)), (at(14.7, 8.0), at(14.7, 11.5))] {
        ui.painter().line_segment([from, to], line);
    }
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Image, true, meaning));
    response.on_hover_text(meaning);
}

/// What a question is about. Drawn, because the fonts have no such letters.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Picture {
    /// An eye.
    Read,
    /// A pencil.
    Change,
    /// An arrow through a door.
    LogIn,
    /// A signature on its line.
    Sign,
    /// A plus.
    New,
}

impl Picture {
    /// In the text of a button, in its colour.
    pub fn in_button(self) -> egui::Atom<'static> {
        egui::Atom::paint(egui::vec2(16.0, 16.0), move |ui, args| self.draw(ui, args.rect, args.fallback_text_color))
    }

    pub fn show(self, ui: &mut Ui) {
        let (rect, response) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
        self.draw(ui, rect, ui.visuals().text_color());
        let meaning = match self {
            Picture::Read => "read",
            Picture::Change => "change",
            Picture::LogIn => "log in",
            Picture::Sign => "sign",
            Picture::New => "new",
        };
        response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Image, true, meaning));
    }

    /// On a field of 16 x 16.
    fn draw(self, ui: &Ui, rect: egui::Rect, color: Color32) {
        use egui::epaint::{CubicBezierShape, QuadraticBezierShape};
        let scale = rect.width() / 16.0;
        let at = |(x, y): (f32, f32)| rect.min + egui::vec2(x, y) * scale;
        let stroke = egui::Stroke::new(1.5 * scale, color);
        let lines = |points: &[(f32, f32)]| _ = ui.painter().line(points.iter().copied().map(at).collect(), stroke);
        match self {
            Picture::Read => {
                for lid in [1.5, 14.5] {
                    ui.painter().add(QuadraticBezierShape::from_points_stroke([(1.0, 8.0), (8.0, lid), (15.0, 8.0)].map(at), false, Color32::TRANSPARENT, stroke));
                }
                ui.painter().circle_filled(at((8.0, 8.0)), 2.2 * scale, color);
            }
            Picture::Change => {
                lines(&[(2.0, 14.0), (3.0, 10.2), (10.9, 2.3), (13.7, 5.1), (5.8, 13.0), (2.0, 14.0)]);
                lines(&[(8.8, 4.4), (11.6, 7.2)]);
            }
            Picture::LogIn => {
                lines(&[(8.5, 2.0), (14.0, 2.0), (14.0, 14.0), (8.5, 14.0)]);
                lines(&[(1.5, 8.0), (10.0, 8.0)]);
                lines(&[(7.0, 5.0), (10.0, 8.0), (7.0, 11.0)]);
            }
            Picture::Sign => {
                for part in [[(1.5, 10.5), (5.0, -1.0), (9.0, 1.0), (6.0, 9.0)], [(6.0, 9.0), (5.0, 12.5), (9.0, 4.5), (9.8, 7.5)], [(9.8, 7.5), (10.4, 10.0), (12.5, 9.0), (14.5, 7.0)]] {
                    ui.painter().add(CubicBezierShape::from_points_stroke(part.map(at), false, Color32::TRANSPARENT, stroke));
                }
                lines(&[(1.5, 14.0), (14.5, 14.0)]);
            }
            Picture::New => {
                lines(&[(8.0, 2.5), (8.0, 13.5)]);
                lines(&[(2.5, 8.0), (13.5, 8.0)]);
            }
        }
    }
}

/// The picture of a program, where one is known. `false`: none.
pub fn app_picture(ui: &mut Ui, app: &str) -> bool {
    let id = egui::Id::unique(("the picture of a program", app));
    let known = ui.data(|d| d.get_temp::<egui::TextureHandle>(id));
    let texture = known.or_else(|| {
        let icon = keyknock_core::app_icon(app)?;
        let image = egui::ColorImage::from_rgba_unmultiplied([icon.side, icon.side], &icon.rgba);
        let texture = ui.ctx().load_texture("program", image, egui::TextureOptions::LINEAR);
        ui.data_mut(|d| d.insert_temp(id, texture.clone()));
        Some(texture)
    });
    let Some(texture) = texture else { return false };
    let picture = ui.add(egui::Image::new((texture.id(), egui::vec2(32.0, 32.0))));
    picture.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Image, true, "the program"));
    true
}

/// A name in front of a text field. `true`: Enter was pressed in it.
pub fn field(ui: &mut Ui, name: &str, text: &mut String, width: f32) -> (Response, bool) {
    any_field(ui, name, TextEdit::singleline(text), width)
}

/// The name above the field, which is as wide as the window. `true`: Enter was pressed in it.
pub fn wide_field(ui: &mut Ui, name: &str, text: &mut String, is_hidden: bool) -> (Response, bool) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        let label = ui.label(RichText::new(name).weak());
        finish(ui, label, TextEdit::singleline(text).password(is_hidden), f32::INFINITY)
    })
    .inner
}

/// The same for a password.
pub fn hidden_field(ui: &mut Ui, name: &str, text: &mut String, width: f32) -> (Response, bool) {
    any_field(ui, name, TextEdit::singleline(text).password(true), width)
}

fn any_field(ui: &mut Ui, name: &str, edit: TextEdit, width: f32) -> (Response, bool) {
    let label = name_of_field(ui, name);
    finish(ui, label, edit, width)
}

/// A name in front of a list to choose from.
pub fn list(ui: &mut Ui, name: &str, chosen: &str, width: f32, entries: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        let label = name_of_field(ui, name);
        let list = egui::ComboBox::from_id_salt(name).width(width).selected_text(chosen).show_ui(ui, entries);
        list.response.labelled_by(label.id);
    });
}

fn name_of_field(ui: &mut Ui, name: &str) -> Response {
    let layout = egui::Layout::left_to_right(egui::Align::Center);
    ui.allocate_ui_with_layout(egui::vec2(110.0, 30.0), layout, |ui| {
        ui.set_min_width(110.0);
        ui.label(name)
    })
    .inner
}

fn finish(ui: &mut Ui, label: Response, edit: TextEdit, width: f32) -> (Response, bool) {
    let edit = ui.add(edit.desired_width(width).margin(egui::vec2(8.0, 6.0))).labelled_by(label.id);
    let entered = edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
    forget(ui, &edit);
    (edit, entered)
}

/// egui remembers what a text field had in it, also after its window is closed, and Ctrl+Z brings it back. Not with a phrase.
pub fn forget(ui: &Ui, edit: &Response) {
    if let Some(mut state) = TextEditState::load(ui.ctx(), edit.id) {
        state.clear_undoer();
        state.store(ui.ctx(), edit.id);
    }
}

/// The bottom of a window: a line about the work, and buttons, the first one, the main one, at the right edge. Gives back which was pressed.
pub fn bottom(ui: &mut Ui, (line, is_problem): &(String, bool), working: bool, buttons: &[&str]) -> Option<usize> {
    let mut pressed = None;
    Panel::bottom("buttons").show_separator_line(false).frame(egui::Frame::new().inner_margin(MARGIN)).show(ui, |ui| {
        if !line.is_empty() {
            ui.horizontal(|ui| {
                if working {
                    ui.spinner();
                }
                let text = RichText::new(line);
                let text = if *is_problem { text.color(color(ui, Tone::Bad)) } else { text };
                ui.add(Label::new(text).wrap());
            });
            ui.add_space(6.0);
        }
        ui.add_enabled_ui(!working, |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                for (i, text) in buttons.iter().enumerate() {
                    let size = egui::vec2(110.0, 34.0);
                    let button = if i == 0 { main_button(ui, egui::Button::new(bold(*text)).min_size(size)) } else { ui.add(egui::Button::new(*text).min_size(size)) };
                    if button.clicked() {
                        pressed = Some(i);
                    }
                }
            });
        });
    });
    pressed
}

/// The page above the buttons.
pub fn page<R>(ui: &mut Ui, title: &str, working: bool, content: impl FnOnce(&mut Ui) -> R) -> R {
    egui::CentralPanel::default_margins().frame(egui::Frame::new().inner_margin(MARGIN)).show(ui, |ui| {
        ui.add_enabled_ui(!working, |ui| {
            ui.heading(title);
            ui.add_space(4.0);
            egui::ScrollArea::vertical().show(ui, content).inner
        })
        .inner
    })
    .inner
}
