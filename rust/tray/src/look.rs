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
    });
}

pub fn bold(text: impl Into<String>) -> RichText {
    RichText::new(text).family(FontFamily::Name(BOLD.into()))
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

pub fn problem(ui: &mut Ui, text: impl Into<String>) {
    let color = color(ui, Tone::Bad);
    ui.label(RichText::new(text).color(color));
}

pub fn hint(ui: &mut Ui, text: impl Into<String>) {
    ui.label(RichText::new(text).small().weak());
}

/// One line that ends in "..." when it is too long; the mouse over it shows all.
pub fn one_line(ui: &mut Ui, text: impl Into<egui::WidgetText>) -> Response {
    ui.add(Label::new(text).truncate())
}

/// A name in front of a text field. `true`: Enter was pressed in it.
pub fn field(ui: &mut Ui, name: &str, text: &mut String, width: f32) -> (Response, bool) {
    any_field(ui, name, TextEdit::singleline(text), width)
}

/// The same with dots in place of the letters.
pub fn hidden_field(ui: &mut Ui, name: &str, text: &mut String, width: f32) -> (Response, bool) {
    any_field(ui, name, TextEdit::singleline(text).password(true), width)
}

fn any_field(ui: &mut Ui, name: &str, edit: TextEdit, width: f32) -> (Response, bool) {
    let label = ui.allocate_ui_with_layout(egui::vec2(110.0, 30.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.set_min_width(110.0);
        ui.label(name)
    });
    let label = label.inner;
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

/// The bottom of a window: a line about the work, and buttons, the first one at the right edge. Gives back which was pressed.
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
                    if ui.add(egui::Button::new(*text).min_size(egui::vec2(110.0, 34.0))).clicked() {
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
