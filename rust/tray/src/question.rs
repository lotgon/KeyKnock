//! The questions to the owner. Closing one, or waiting too long, gives nothing and changes nothing.

use crate::texts::{self, Tone};
use crate::{look, windows::Window};
use eframe::egui::{self, Button, Grid, Key, RichText, ScrollArea, Ui, ViewportCommand};
use keyknock_core::{Answer, ChangeQuestion, ReadQuestion, SecretRef, Stage, TokenAnswer, TokenKind, TokenQuestion, Waits, company};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// A window that comes up under the mouse must not take a click that was meant for something else.
const TOO_SOON: Duration = Duration::from_millis(700);

fn last_closed() -> egui::Id {
    egui::Id::unique("a question was closed")
}

/// Another question may lie under one that closes. The second click of a double click must not answer it.
pub fn closed(ctx: &egui::Context) {
    ctx.data_mut(|d| d.insert_temp(last_closed(), Instant::now()));
}

/// The time a question has been on the screen.
struct Clock {
    /// 0: the question waits until it is answered.
    seconds: u64,
    shown: Option<Instant>,
    is_over: bool,
}

impl Clock {
    /// How long nothing has changed for the owner's mouse, and the seconds left. Draws the window again when one of them matters.
    fn tick(&mut self, ui: &Ui, waits: Option<&Waits>) -> (Duration, Option<u64>) {
        if self.shown.is_none() {
            ui.ctx().send_viewport_cmd(ViewportCommand::RequestUserAttention(egui::UserAttentionType::Informational));
        }
        if !self.is_over && waits.is_some_and(Waits::is_over) {
            self.is_over = true;
            closed(ui.ctx()); // the text about it moves the buttons
        }
        let shown = self.shown.get_or_insert_with(Instant::now).elapsed();
        let closed: Option<Instant> = ui.ctx().data(|d| d.get_temp(last_closed()));
        let calm = closed.map_or(shown, |c| shown.min(c.elapsed()));
        ui.ctx().request_repaint_after(if calm < TOO_SOON { TOO_SOON - calm } else { Duration::from_millis(500) });
        let left = || Duration::from_secs(self.seconds).saturating_sub(shown).as_millis().div_ceil(1000) as u64;
        (calm, (self.seconds > 0).then(left))
    }

    fn new(seconds: u64) -> Clock {
        Clock { seconds, shown: None, is_over: false }
    }
}

fn until(left: Option<u64>) -> String {
    match left {
        Some(left) => format!("No answer in {left} s means no."),
        None => "This waits for your answer. Closing it means no.".into(),
    }
}

/// Two buttons in a row. The first one says no: it has the focus, so that a stray Enter or Space allows nothing, and Esc
/// presses it too.
fn choices<T: Copy>(ui: &mut Ui, choices: &[(String, T)], calm: Duration) -> Option<T> {
    let mut chosen = None;
    let width = (ui.available_width() - 10.0) / 2.0;
    Grid::new("choices").num_columns(2).spacing([10.0, 10.0]).show(ui, |ui| {
        for (i, (text, choice)) in choices.iter().enumerate() {
            let may = i == 0 || calm >= TOO_SOON;
            let button = ui.add_enabled(may, Button::new(text).truncate().min_size(egui::vec2(width, 40.0)));
            if i == 0 && ui.memory(|m| m.focused().is_none()) {
                button.request_focus();
            }
            if may && button.clicked() || i == 0 && ui.input(|input| input.key_pressed(Key::Escape)) {
                chosen = chosen.or(Some(*choice));
            }
            if i % 2 == 1 {
                ui.end_row();
            }
        }
    });
    chosen
}

pub struct Ask {
    /// `None`: answered.
    question: Option<ReadQuestion>,
    choices: Vec<(String, Answer)>,
    clock: Clock,
}

fn these(records: &[String]) -> &'static str {
    if records.len() == 1 { "this record" } else { "these records" }
}

impl Ask {
    pub fn new(question: ReadQuestion, seconds: u64) -> Ask {
        let these = these(&question.records);
        let mut choices = vec![("Deny".to_owned(), Answer::Deny), ("Allow once".into(), Answer::Once)];
        // nobody else could be told apart from an unknown program
        if !question.event.app.is_empty() {
            choices.push((format!("Allow {these} for 1 hour"), Answer::SecretForAnHour));
            let mut companies: Vec<_> = question.records.iter().map(|r| company(r)).collect();
            companies.dedup();
            if let ([one], true) = (&companies[..], question.every_time)
                && one.ends_with('*')
            {
                choices.push((format!("Allow all of {one} for 1 hour"), Answer::CompanyForAnHour));
            }
        }
        if !question.every_time && question.may_remember {
            choices.push((format!("Always allow {these}"), Answer::Always));
        }
        Ask { question: Some(question), choices, clock: Clock::new(seconds) }
    }

    pub fn title(question: &ReadQuestion) -> String {
        let what = if question.records.len() == 1 { "a secret".into() } else { format!("{} secrets", question.records.len()) };
        format!("KeyKnock: {} asks for {what}", texts::app_name(&question.event.app))
    }
}

impl Window for Ask {
    fn is_over(&self) -> bool {
        self.question.as_ref().is_none_or(|q| q.reply.is_closed())
    }

    fn show(&mut self, ui: &mut Ui) -> bool {
        let (calm, left) = self.clock.tick(ui, self.question.as_ref().map(|q| &q.waits));
        let Some(question) = &self.question else { return false };
        if left == Some(0) || question.reply.is_closed() {
            return false; // no answer, or it needs none any more
        }
        let (e, records) = (&question.event, &question.records);
        let app = texts::app_name(&e.app);
        if let [record] = &records[..] {
            look::one_line(ui, look::bold(record).heading());
        } else {
            ui.heading(format!("{} records", records.len()));
            // every name can be reached: the list scrolls when it is long
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ScrollArea::vertical().max_height(130.0).auto_shrink([false, true]).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    for record in records {
                        ui.label(record);
                    }
                });
            });
        }
        ui.label(texts::who_asks(e));
        if e.go_between && !e.app.is_empty() {
            look::problem(ui, format!("KeyKnock can not see which program is behind {app}. A permission holds for everything that is started through it."));
        }
        let is_over = self.clock.is_over;
        if is_over {
            look::problem(ui, format!("{app} does not wait any more. Only an answer that is kept helps it, when it asks again."));
        }
        ui.add_space(4.0);
        let chosen = choices(ui, &self.choices, calm);
        ui.add_space(4.0);
        let about = if e.app.is_empty() {
            "KeyKnock does not know which program this is, so it can be allowed only once.".into()
        } else if question.every_time {
            format!("Your rule asks about {} every time. \"For 1 hour\" is for {app} only and ends when KeyKnock is closed.", these(records))
        } else {
            format!(
                "A permission is for {app} only. Take it back in Settings > Permissions; what was read stays known to the program. \
                 A program of your account can pretend to be another one."
            )
        };
        look::hint(ui, format!("{about} {}", until(left)));
        match chosen {
            None => true,
            Some(answer) => {
                closed(ui.ctx());
                self.question.take().expect("not answered yet").reply.send(answer);
                false
            }
        }
    }
}

pub struct AskChange {
    question: Option<ChangeQuestion>,
    clock: Clock,
}

impl AskChange {
    pub fn new(question: ChangeQuestion, seconds: u64) -> AskChange {
        AskChange { question: Some(question), clock: Clock::new(seconds) }
    }

    pub fn title(question: &ChangeQuestion) -> String {
        format!("KeyKnock: {} asks to change something", texts::app_name(&question.event.app))
    }
}

impl Window for AskChange {
    fn is_over(&self) -> bool {
        self.question.as_ref().is_none_or(|q| q.reply.is_closed())
    }

    fn show(&mut self, ui: &mut Ui) -> bool {
        let (calm, left) = self.clock.tick(ui, self.question.as_ref().map(|q| &q.waits));
        let Some(question) = &self.question else { return false };
        if left == Some(0) || question.reply.is_closed() {
            return false;
        }
        let lines = &question.lines;
        ui.heading(if lines.len() == 1 { "Allow this change?".into() } else { format!("Allow these {} changes?", lines.len()) });
        ui.label(texts::who_asks(&question.event));
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ScrollArea::vertical().max_height(230.0).auto_shrink([false, true]).show(ui, |ui| {
                Grid::new("lines").num_columns(2).min_col_width(190.0).show(ui, |ui| {
                    for line in lines {
                        for text in [&line.action, &line.what] {
                            let text = if line.weakens { look::bold(text).color(look::color(ui, Tone::Bad)) } else { RichText::new(text) };
                            // not cut off: the owner has to see all of it
                            ui.add(egui::Label::new(text).wrap());
                        }
                        ui.end_row();
                    }
                });
            });
        });
        if lines.iter().any(|l| l.weakens) {
            look::problem(ui, "The red lines weaken the protection: a program gets more, or you are asked less.");
        }
        if self.clock.is_over {
            look::problem(ui, format!("{} does not wait any more. Allowed, the change is still made.", texts::app_name(&question.event.app)));
        }
        ui.add_space(4.0);
        let allow = if lines.len() == 1 { "Allow" } else { "Allow all of these" };
        let chosen = choices(ui, &[("Deny".into(), false), (allow.into(), true)], calm);
        ui.add_space(4.0);
        look::hint(ui, format!("KeyKnock then does exactly this, once. Values are not shown. {}", until(left)));
        match chosen {
            None => true,
            Some(answer) => {
                closed(ui.ctx());
                self.question.take().expect("not answered yet").reply.send(answer);
                false
            }
        }
    }
}

/// A new token: the question, and then the same window shows how the work goes.
pub struct AskToken {
    question: TokenQuestion,
    /// `None`: the owner said yes.
    reply: Option<keyknock_core::Reply<Option<TokenAnswer>>>,
    record: String,
    /// A token that is pasted.
    value: Zeroizing<String>,
    /// The owner makes one on its page now, or has pasted it.
    is_begun: bool,
    problem: String,
    clock: Clock,
}

fn token_name(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Claude => "Claude token",
        TokenKind::Codex => "Codex token",
        TokenKind::Other => "token",
    }
}

impl AskToken {
    pub fn new(mut question: TokenQuestion, seconds: u64) -> AskToken {
        // the question itself keeps a closed one
        let reply = std::mem::replace(&mut question.reply, keyknock_core::Reply::new().0);
        AskToken { record: question.wanted.record.clone(), question, reply: Some(reply), value: Default::default(), is_begun: false, problem: String::new(), clock: Clock::new(seconds) }
    }

    pub fn title(question: &TokenQuestion) -> String {
        format!("KeyKnock: {} asks for a new token", texts::app_name(&question.event.app))
    }

    fn ask(&mut self, ui: &mut Ui) -> bool {
        let (calm, left) = self.clock.tick(ui, Some(&self.question.waits));
        if left == Some(0) || self.reply.as_ref().is_none_or(|r| r.is_closed()) {
            return false;
        }
        let q = &self.question;
        let (kind, name) = (q.wanted.kind, token_name(q.wanted.kind));
        ui.heading(if kind.is_pasted() { format!("Save a new {name}?") } else { format!("Make a new {name}?") });
        ui.label(texts::who_asks(&q.event));
        ui.add_space(4.0);
        // Enter in a field takes the focus away, and the next one would be for "Deny"
        let stay = |(edit, entered): (egui::Response, bool)| if entered { edit.request_focus() };
        ui.horizontal(|ui| stay(look::field(ui, "Save it as", &mut self.record, 320.0)));
        let record = self.record.trim().parse::<SecretRef>();
        match &record {
            Err(_) => look::problem(ui, "A name is like claude/personal/oauthToken: letters, digits, \"-\", \"_\" and \".\", with \"/\" between."),
            Ok(record) if q.records.contains(&record.name) => look::problem(ui, "There is such a record already. A new token replaces the old one in it."),
            Ok(_) => look::hint(ui, "A new record. You can change the name."),
        }
        if let Some(to) = &q.wanted.github {
            ui.add(egui::Label::new(format!("Then a copy goes to: {to}{}", if q.replaces_copy { ", in place of the one there" } else { "" })).wrap());
            look::hint(ui, format!("Taken there by {}", q.copier));
        }
        if kind.is_pasted() {
            ui.horizontal(|ui| stay(look::hidden_field(ui, "The token", &mut self.value, 320.0)));
            self.is_begun |= !self.value.is_empty();
            if let Some(page) = kind.page()
                && ui.button("Open the page where it is made").clicked()
            {
                self.is_begun = true;
                std::thread::spawn(move || webbrowser::open(page));
            }
        }
        if !self.problem.is_empty() {
            look::problem(ui, &self.problem);
        }
        if self.clock.is_over {
            look::problem(ui, format!("{} does not wait any more. The token is made and saved all the same.", texts::app_name(&q.event.app)));
        }
        ui.add_space(4.0);
        let yes = if kind.is_pasted() { "Save" } else { "Create" };
        let chosen = choices(ui, &[("Deny".into(), false), (yes.into(), true)], calm);
        ui.add_space(4.0);
        let about = if kind.is_pasted() {
            "Copy the token on its page and paste it here with Ctrl+V. The program that asks does not get it.".into()
        } else {
            format!("KeyKnock runs {} and opens Claude's page in your browser, where you authorize. Nobody sees the token, and the program that asks does not get it.", q.maker)
        };
        look::hint(ui, format!("{about} {}", until(left)));
        match chosen {
            None => return true,
            Some(true) if record.is_err() => return true,
            Some(true) if kind.is_pasted() && self.value.trim().is_empty() => {
                self.problem = "Paste the token first.".into();
                return true;
            }
            Some(true) if kind.is_pasted() && self.value.trim().contains(char::is_whitespace) => {
                self.problem = "There are spaces or line breaks in the middle of this, so it is not a token as its page shows it.".into();
                return true;
            }
            Some(_) => {}
        }
        closed(ui.ctx());
        let answer = (chosen == Some(true)).then(|| TokenAnswer { record: self.record.trim().into(), value: Zeroizing::new(self.value.trim().into()) });
        let is_yes = answer.is_some();
        self.value = Default::default();
        self.reply.take().expect("not answered yet").send(answer);
        is_yes
    }

    fn work(&mut self, ui: &mut Ui) -> bool {
        ui.ctx().request_repaint_after(Duration::from_millis(300));
        let is_over = self.question.stage.has_changed().is_err();
        let stage = self.question.stage.borrow().clone();
        let button = |ui: &mut Ui, text: &str| {
            ui.add_space(8.0);
            ui.add_sized([110.0, 34.0], Button::new(text)).clicked()
        };
        let running = |ui: &mut Ui, text: &str| {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(text);
            });
        };
        match stage {
            Stage::Made { record, not_copied } => {
                if std::mem::take(&mut self.is_begun) {
                    ui.ctx().copy_text(String::new()); // it was copied to get here, and is not needed there any more
                }
                ui.heading("The token is saved");
                ui.label(format!("In KeyKnock as {record}."));
                match (&self.question.wanted.github, not_copied) {
                    (_, Some(problem)) => look::problem(ui, format!("It was not copied to GitHub. {problem}")),
                    (Some(to), None) => _ = ui.label(format!("Copied to: {to}.")),
                    (None, None) => {}
                }
                !button(ui, "Close")
            }
            Stage::Failed(problem) => {
                ui.heading("There is no new token");
                look::problem(ui, problem);
                !button(ui, "Close")
            }
            _ if is_over => false, // stopped, or KeyKnock ends
            Stage::Asking | Stage::Saving => {
                running(ui, "Saving the token in KeyKnock...");
                true
            }
            Stage::Copying => {
                running(ui, "Saved. Copying it to GitHub...");
                true
            }
            Stage::Browser => {
                ui.heading("Authorize in your browser");
                running(ui, "Waiting for you on Claude's page...");
                ui.label(format!("Take the account that {} is for. KeyKnock gets the token by itself: there is nothing to copy.", self.record.trim()));
                if button(ui, "Stop") {
                    self.question.stop.cancel();
                    return false;
                }
                true
            }
        }
    }
}

/// Also when the window is closed: nobody would know what the open page in the browser is for.
impl Drop for AskToken {
    fn drop(&mut self) {
        self.question.stop.cancel();
    }
}

impl Window for AskToken {
    fn is_over(&self) -> bool {
        self.reply.as_ref().is_some_and(|r| r.is_closed())
    }

    fn is_in_use(&self) -> bool {
        self.reply.is_none() || self.is_begun
    }

    fn show(&mut self, ui: &mut Ui) -> bool {
        if self.reply.is_some() { self.ask(ui) } else { self.work(ui) }
    }
}
