//! The small window in the corner of the screen: who read what just now. It never takes the keyboard focus.

use crate::link::{Link, Msg};
use crate::texts::{self, Tone};
use crate::{look, windows};
use eframe::egui::{self, Align, Button, Color32, CursorIcon, Event, FontId, Frame, Label, Layout, RichText, Sense, Ui, Vec2, ViewportId, text::LayoutJob};
use keyknock_core::AccessEvent;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const MOST: usize = 5;
const WIDTH: f32 = 470.0;
const NOTE_LINES: usize = 3;
/// A new line moves the others. A click counts when nothing has moved for so long before the button went down, nor since.
const NO_CLICK: Duration = Duration::from_millis(500);
/// Lines stay for so long after the mouse moved over them. A mouse that only lies there does not keep them.
const AFTER_MOUSE: Duration = Duration::from_secs(5);

/// How long a line about a read stays.
const SHOWN: Duration = Duration::from_secs(10);
const NOTE_SHOWN: Duration = Duration::from_secs(30);

enum What {
    /// How often, and whether a permission lets it pass without a question.
    Event(Box<AccessEvent>, u32, bool),
    /// Something about KeyKnock itself that the owner should know.
    Note(String),
}

struct Row {
    what: What,
    until: Instant,
}

impl Row {
    fn height(&self) -> f32 {
        match &self.what {
            What::Note(_) => 24.0 + 18.0 * NOTE_LINES as f32 + 8.0,
            What::Event(e, ..) if has_own_line(e) => 76.0,
            What::Event(..) => 54.0,
        }
    }
}

/// What the owner clicked. Every click also closes the window.
#[derive(Debug, PartialEq)]
enum Click {
    Close,
    /// Of the line, and how often it came.
    Details(Box<AccessEvent>, u32),
    History(Box<AccessEvent>),
    TakeBack(Box<AccessEvent>),
}

#[derive(Default)]
struct Rows {
    all: Vec<Row>,
    /// The window does not show them yet.
    is_new: bool,
    moved: Option<Instant>,
    /// See [`NO_CLICK`]: the mouse button that is down now went down on lines that stood still.
    is_sure: bool,
    /// The window stands left of a question.
    beside: bool,
}

impl Rows {
    /// The same again is counted, not repeated.
    fn event(&mut self, e: AccessEvent, is_covered: bool) {
        let what = |e: &AccessEvent| (e.kind, e.who.clone(), e.app.clone(), e.what(), e.always, e.asked, e.until);
        for row in &mut self.all {
            if let What::Event(shown, count, covered) = &mut row.what
                && what(shown) == what(&e)
            {
                // it stays where it is: the owner must be able to click while a program reads on and on
                (**shown, *count, *covered) = (e, *count + 1, is_covered);
                row.until = row.until.max(Instant::now() + SHOWN);
                self.is_new = true;
                return;
            }
        }
        self.add(What::Event(e.into(), 1, is_covered), SHOWN);
    }

    fn add(&mut self, what: What, shown: Duration) {
        if self.all.len() == MOST {
            // a busy program must not push a note away
            let events = self.all.iter().enumerate().filter(|(_, r)| matches!(r.what, What::Event(..)));
            let oldest = events.min_by_key(|(_, r)| r.until).map_or(0, |(i, _)| i);
            self.all.remove(oldest);
        }
        self.all.push(Row { what, until: Instant::now() + shown });
        self.have_moved();
    }

    fn have_moved(&mut self) {
        (self.is_new, self.moved, self.is_sure) = (true, Some(Instant::now()), false);
    }

    fn stand(&mut self, beside: bool) {
        if std::mem::replace(&mut self.beside, beside) != beside {
            self.have_moved();
        }
    }

    fn end_old(&mut self, now: Instant) {
        let before = self.all.len();
        self.all.retain(|r| r.until > now);
        if self.all.len() != before {
            self.have_moved();
        }
    }

    fn height(&self) -> f32 {
        16.0 + self.all.iter().map(Row::height).sum::<f32>()
    }

    fn show(&mut self, ui: &mut Ui) -> Option<Click> {
        if ui.input(|i| i.pointer.any_pressed()) {
            self.is_sure = self.moved.is_none_or(|moved| moved.elapsed() > NO_CLICK);
        }
        ui.style_mut().visuals = egui::Visuals::dark(); // whatever the other windows are
        ui.painter().rect_filled(ui.max_rect(), 6.0, windows::CORNER);
        // first, so that the buttons lie over it
        let all = ui.interact(ui.max_rect(), ui.scope_id().with("all"), Sense::click());
        let mut click = all.clicked().then_some(Click::Close);
        Frame::new().inner_margin(egui::Margin::symmetric(14, 8)).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            let first = self.all.iter().position(|r| matches!(r.what, What::Event(..))); // a note closes with a click
            for (i, row) in self.all.iter().enumerate() {
                ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), row.height()), Layout::top_down(Align::Min), |ui| {
                    ui.set_min_height(ui.available_height());
                    match &row.what {
                        What::Event(e, count, is_covered) => {
                            // under the buttons, as they come later
                            let line = ui.interact(ui.max_rect(), ui.scope_id().with(("line", i)), Sense::click()).on_hover_cursor(CursorIcon::PointingHand);
                            if line.hovered() {
                                ui.painter().rect_filled(line.rect.expand2(Vec2::new(6.0, 0.0)), 4.0, Color32::from_white_alpha(14));
                            }
                            let on_line = line.clicked().then(|| Click::Details(e.clone(), *count));
                            click = event(ui, e, *count, *is_covered, first == Some(i)).or(on_line).or(click.take());
                        }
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
        });
        if ui.input(|i| i.events.iter().any(|e| matches!(e, Event::PointerMoved(_)))) {
            let stay = Instant::now() + AFTER_MOUSE;
            self.all.iter_mut().for_each(|r| r.until = r.until.max(stay));
        }
        click.filter(|_| self.is_sure)
    }
}

/// The name gets the whole first line, and the buttons stand below it: of a login the server must be read, and a long name
/// would be cut off beside the buttons.
fn has_own_line(e: &AccessEvent) -> bool {
    texts::login_as(e).is_some() || texts::subject(e).chars().count() > 26
}

fn event(ui: &mut Ui, e: &AccessEvent, count: u32, is_covered: bool, is_first: bool) -> Option<Click> {
    const WEAK: Color32 = Color32::from_rgb(165, 170, 178);
    let mut click = None;
    // from the right to the left; the text gets what is left
    let mut line = |ui: &mut Ui, close: bool, others: bool, text: RichText| {
        ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), 22.0), Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.spacing_mut().button_padding = Vec2::new(8.0, 1.0);
            let mut button = |text: &str| ui.add(Button::new(RichText::new(text).size(12.0)).min_size(Vec2::new(0.0, 20.0))).clicked();
            if close && button("×") {
                click = Some(Click::Close);
            }
            if others && button("History") {
                click = Some(Click::History(e.clone().into()));
            }
            if others && is_covered && button("Take back") {
                click = Some(Click::TakeBack(e.clone().into()));
            }
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| look::one_line(ui, text));
        });
    };
    let name = look::bold(texts::subject(e)).size(15.0).color(Color32::WHITE);
    let mut folder = texts::folder_name(e).to_owned();
    if has_own_line(e) {
        line(ui, is_first, false, name);
        let second = match texts::login_as(e) {
            Some(user) => RichText::new(format!("user {user}")).size(15.0).color(Color32::WHITE),
            None => RichText::new(std::mem::take(&mut folder)).size(13.0).color(WEAK),
        };
        line(ui, false, true, second);
    } else {
        line(ui, is_first, true, name);
    }
    // a line of KeyKnock itself, such as a backup, has no program
    let who = if e.app.is_empty() && e.program.is_empty() { e.who.clone() } else { texts::app_name(&e.app) };
    let times = if count > 1 { format!(", {count} times") } else { String::new() };
    let folder = if folder.is_empty() { folder } else { format!("  ·  {folder}") };
    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
        ui.label(RichText::new(e.time.format("%H:%M:%S").to_string()).size(13.0).color(WEAK));
        ui.with_layout(Layout::left_to_right(Align::Min), |ui| {
            let color = look::color(ui, texts::tone(e.kind));
            look::one_line(ui, RichText::new(format!("{who} {}{times}{folder}", texts::kind(e))).size(13.0).color(color));
        });
    });
    click
}

pub struct Corner {
    rows: Arc<Mutex<Rows>>,
    link: Link,
}

impl Corner {
    pub fn new(link: Link) -> Corner {
        Corner { rows: Arc::default(), link }
    }

    /// `is_covered`: a permission lets it pass without a question.
    pub fn event(&self, e: AccessEvent, is_covered: bool) {
        self.rows(|rows| rows.event(e, is_covered));
    }

    pub fn note(&self, text: &str) {
        self.rows(|rows| rows.add(What::Note(text.into()), NOTE_SHOWN));
    }

    /// Takes everything off the screen and gives back the notes.
    pub fn clear(&self) -> Vec<String> {
        let rows = self.rows(|rows| std::mem::take(&mut rows.all));
        rows.into_iter().filter_map(|r| if let What::Note(text) = r.what { Some(text) } else { None }).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.rows(|rows| rows.all.is_empty())
    }

    fn rows<T>(&self, act: impl FnOnce(&mut Rows) -> T) -> T {
        act(&mut self.rows.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Like [`windows::Windows::draw`]. `beside`: there is a question in the corner.
    pub fn draw(&self, ctx: &egui::Context, beside: bool) {
        let now = Instant::now();
        let (height, next, is_new) = self.rows(|rows| {
            rows.end_old(now);
            rows.stand(beside);
            (rows.height(), rows.all.iter().map(|r| r.until).min(), std::mem::take(&mut rows.is_new))
        });
        let Some(next) = next else { return };
        ctx.request_repaint_after_for(next - now + Duration::from_millis(20), ViewportId::ROOT);
        let (rows, link) = (self.rows.clone(), self.link.clone());
        ctx.show_viewport_deferred(windows::corner_id(), windows::corner_builder(Vec2::new(WIDTH, height), beside), move |ui, _| {
            let mut rows = rows.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(click) = rows.show(ui) else { return };
            rows.all.clear();
            match click {
                Click::Close => ui.ctx().request_repaint_of(ViewportId::ROOT),
                Click::Details(e, count) => link.send(Msg::Details(e, count)),
                Click::History(e) => link.send(Msg::before(&e)),
                Click::TakeBack(e) => link.send(Msg::TakeBack(e)),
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
    use egui_kittest::{Harness, kittest::Queryable};
    use keyknock_core::AccessKind;

    fn read(record: &str) -> AccessEvent {
        AccessEvent { app: "claude.exe".into(), always: true, ..AccessEvent::new(AccessKind::Read, "default", record) }
    }

    #[test]
    fn the_same_again_is_counted_and_a_note_stays() {
        let mut rows = Rows::default();
        rows.add(What::Note("Backups are off".into()), NOTE_SHOWN);
        for i in 0..9 {
            rows.event(read(&format!("acme/r{}", i / 2)), false);
        }
        let texts: Vec<_> = rows.all.iter().map(|r| match &r.what { What::Event(e, count, _) => format!("{} {count}", e.secret), What::Note(text) => text.clone() }).collect();
        assert_eq!(["Backups are off", "acme/r1 2", "acme/r2 2", "acme/r3 2", "acme/r4 1"], *texts);
        // with another reason it is not the same
        rows.event(AccessEvent { always: false, asked: true, ..read("acme/r4") }, true);
        assert!(matches!(rows.all[4].what, What::Event(_, 1, true)));
    }

    fn screen(rows: Rows) -> Harness<'static, (Rows, Option<Click>)> {
        let mut has_fonts = false; // they hold from the next frame on
        let show = move |ui: &mut Ui, (rows, click): &mut (Rows, Option<Click>)| {
            if std::mem::replace(&mut has_fonts, true) { *click = rows.show(ui).or(click.take()) } else { look::set_up(ui.ctx()) }
        };
        let mut screen = Harness::builder().with_size([WIDTH, rows.height()]).build_ui_state(show, (rows, None));
        screen.run_steps(4);
        screen
    }

    #[test]
    fn a_line_opens_its_history_and_takes_its_permission_back() {
        let mut rows = Rows::default();
        rows.add(What::Note("Backups are off".into()), NOTE_SHOWN);
        rows.event(read("acme/jira"), true);
        rows.event(AccessEvent { always: false, asked: true, ..read("acme/mail") }, false);
        let mut screen = screen(rows);
        assert!(screen.query_by_label_contains("claude.exe read, always allowed").is_some());
        assert!(screen.query_by_label_contains("claude.exe read, you allowed it").is_some());
        // one line has a permission; both have a history
        assert_eq!((1, 2), (screen.query_all_by_label("Take back").count(), screen.query_all_by_label("History").count()));

        // the lines have just moved: the click was meant for another one ("just" lasts here, a slow machine draws longer than NO_CLICK)
        screen.state_mut().0.moved = Some(Instant::now() + Duration::from_secs(600));
        screen.get_by_label("Take back").click();
        screen.run_steps(4);
        assert_eq!(None, screen.state().1);
        screen.state_mut().0.moved = Some(Instant::now());
        std::thread::sleep(NO_CLICK);
        // the same read again moves nothing, a new line between press and release does
        screen.state_mut().0.event(AccessEvent { always: false, asked: true, ..read("acme/mail") }, false);
        let at = screen.get_by_label("Take back").rect().center();
        let mouse = |pressed| Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: Default::default() };
        screen.event(Event::PointerMoved(at));
        screen.event(mouse(true));
        screen.run_steps(2);
        assert!(screen.state().0.is_sure);
        screen.state_mut().0.stand(true); // a question came up
        screen.event(mouse(false));
        screen.run_steps(2);
        assert_eq!(None, screen.state().1);
        std::thread::sleep(NO_CLICK);
        screen.get_by_label("Take back").click();
        screen.run_steps(4);
        assert!(matches!(screen.state_mut().1.take(), Some(Click::TakeBack(e)) if e.secret == "acme/jira"));
        screen.get_all_by_label("History").nth(1).unwrap().click();
        screen.run_steps(4);
        assert!(matches!(screen.state_mut().1.take(), Some(Click::History(e)) if e.secret == "acme/mail"));
        // a line opens what is known about it
        screen.get_by_label("acme/mail").click();
        screen.run_steps(4);
        assert!(matches!(screen.state_mut().1.take(), Some(Click::Details(e, 2)) if e.secret == "acme/mail"));
        // away with it: one button for all lines
        screen.get_by_label("×").click();
        screen.run_steps(4);
        assert_eq!(Some(Click::Close), screen.state_mut().1.take());
        let edge = screen.get_by_label("acme/jira").rect().left_center() - Vec2::new(8.0, 0.0); // beside the lines
        for pressed in [true, false] {
            screen.event(Event::PointerMoved(edge));
            screen.event(Event::PointerButton { pos: edge, button: egui::PointerButton::Primary, pressed, modifiers: Default::default() });
            screen.run_steps(2);
        }
        screen.run_steps(4);
        assert_eq!(Some(Click::Close), screen.state_mut().1.take());
    }

    #[test]
    fn a_login_says_the_server_and_the_user_and_nothing_is_cut_off() {
        let mut rows = Rows::default();
        let login = |user: &str, host: &str| AccessEvent { signs: Some(keyknock_core::Signs::Login { user: user.into(), host_key: format!("SHA256:{host}"), host: host.into(), name: String::new() }), ..read("acme/ssh-key-of-somebody") };
        for _ in 0..3 {
            rows.event(login("git", "git.example.com, git.lan"), true);
        }
        rows.event(login("deploy", "a-server-with-a-long-name.eu.example.com"), true);
        rows.event(AccessEvent { folder: "C:/work/web-shop".into(), ..read("acme/production-database-password") }, true);
        rows.event(read("acme/jira"), true);
        let screen = screen(rows);
        for text in ["git.example.com", "user git", "claude.exe logs in, always allowed, 3 times", "a-server-with-a-long-name.eu.example.com", "user deploy", "acme/production-database-password", "web-shop", "acme/jira"] {
            let found = screen.query_by_label(text).unwrap_or_else(|| panic!("{text}"));
            // as wide as it wants to be
            let size = if text.starts_with("claude") || text == "web-shop" { 13.0 } else { 15.0 };
            let wanted = screen.ctx.fonts_mut(|f| f.layout_no_wrap(text.into(), FontId::proportional(size), Color32::WHITE).size().x);
            assert!(found.rect().width() >= wanted - 1.0, "{text}: {} of {wanted}", found.rect().width());
        }
        // the key is in the details
        assert!(screen.query_by_label_contains("ssh-key").is_none());
    }

    #[test]
    fn lines_stay_while_the_mouse_moves_over_them() {
        let mut rows = Rows::default();
        rows.event(read("acme/jira"), true);
        rows.all[0].until = Instant::now() + Duration::from_millis(100);
        let mut screen = screen(rows);
        screen.hover_at(egui::pos2(50.0, 30.0));
        screen.run_steps(3);
        screen.run_steps(3);
        let rows = &mut screen.state_mut().0;
        rows.end_old(Instant::now() + AFTER_MOUSE / 2);
        assert_eq!(1, rows.all.len());
        rows.end_old(Instant::now() + AFTER_MOUSE * 2);
        assert!(rows.all.is_empty());
    }
}
