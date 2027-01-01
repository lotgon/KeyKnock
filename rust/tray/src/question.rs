//! The questions to the owner. Closing one, or waiting too long, gives nothing and changes nothing.

use crate::link::{self, Link, Msg, ServerToName};
use crate::texts::{self, Tone};
use crate::{look::{self, Picture}, windows::Window};
use eframe::egui::{self, Button, Key, RichText, ScrollArea, Ui, ViewportCommand};
use keyknock_core::{AccessEvent, Answer, ChangeQuestion, ReadQuestion, SecretRef, Signs, Stage, TokenAnswer, TokenKind, TokenQuestion, Waits, company};
use std::sync::atomic::Ordering;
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

/// Only when there is a limit: otherwise it waits, and there is nothing to know.
fn until(ui: &mut Ui, left: Option<u64>) {
    if let Some(left) = left {
        look::hint(ui, format!("No answer in {left} s means no."));
    }
}

/// The buttons at the bottom: what goes further at the left, "Deny" and the main button at the right. "Deny" has the focus,
/// so that a stray Enter or Space allows nothing, and Esc presses it too.
fn choices<T>(ui: &mut Ui, no: T, picture: Picture, yes: (&str, T), more: Vec<(String, T)>, calm: Duration) -> Option<T> {
    const HIGH: f32 = 34.0;
    let mut chosen = None;
    ui.add_space(4.0);
    ui.separator();
    ui.add_space(4.0);
    let may = calm >= TOO_SOON;
    let row = |ui: &mut Ui, more: Vec<(String, T)>, chosen: &mut Option<T>| {
        for (text, choice) in more {
            if ui.add_enabled(may, Button::new(text).truncate().min_size(egui::vec2(0.0, HIGH))).clicked() {
                *chosen = Some(choice);
            }
        }
    };
    // long ones do not fit beside the others
    let (above, beside) = if more.iter().map(|(text, _)| text.len()).sum::<usize>() > 28 { (more, vec![]) } else { (vec![], more) };
    if !above.is_empty() {
        ui.horizontal(|ui| row(ui, above, &mut chosen));
    }
    ui.horizontal(|ui| {
        row(ui, beside, &mut chosen);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let main = ui.add_enabled_ui(may, |ui| look::main_button(ui, Button::new((picture.in_button(), look::bold(yes.0))).min_size(egui::vec2(100.0, HIGH))));
            if main.inner.clicked() {
                chosen = Some(yes.1);
            }
            let deny = ui.add(Button::new(("Deny", RichText::new("Esc").small().weak())).min_size(egui::vec2(80.0, HIGH)));
            deny.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, "Deny"));
            if ui.memory(|m| m.focused().is_none()) {
                deny.request_focus();
            }
            if deny.clicked() || ui.input(|input| input.key_pressed(Key::Escape)) {
                chosen = Some(no);
            }
        });
    });
    chosen
}

/// The first line: which program wants what. The fields below tell the rest.
fn head(ui: &mut Ui, picture: Picture, e: &AccessEvent, wants: &str) {
    ui.horizontal(|ui| {
        look::app_picture(ui, &e.app);
        picture.show(ui);
        ui.add(egui::Label::new(RichText::new(format!("{} wants to {wants}", texts::head(&e.app).name)).weak()).wrap());
    });
    ui.add_space(4.0);
}

/// A name at the left, and beside it what belongs to it.
fn field(ui: &mut Ui, name: &str, content: impl FnOnce(&mut Ui)) {
    ui.horizontal_top(|ui| {
        let start = ui.cursor().left();
        ui.label(RichText::new(name).weak());
        ui.add_space((start + 78.0 - ui.cursor().left()).max(0.0));
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            content(ui);
        });
    });
    ui.add_space(4.0);
}

/// What the question is about.
fn big(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).heading()).wrap());
}

/// The program, what KeyKnock knows about where it comes from, and apart from that the folder that it tells.
fn who(ui: &mut Ui, e: &AccessEvent) {
    let who = texts::head(&e.app);
    field(ui, "Who", |ui| {
        ui.label(look::bold(who.name)).on_hover_text(&e.app);
        if !who.origin.is_empty() {
            look::one_line(ui, RichText::new(who.origin).small().weak()).on_hover_text(&e.app);
        }
        if !e.folder.is_empty() {
            look::one_line(ui, RichText::new(format!("says it works in {}", texts::folder_name(e))).small().weak()).on_hover_text(&e.folder);
        }
        if who.pretends {
            look::problem(ui, format!("The file of this program is called \"{}\". That is only its name, not a signature.", texts::app_name(&e.app)));
        }
    });
}

/// The reason, in the words of the program.
fn why(ui: &mut Ui, e: &AccessEvent) {
    field(ui, "Why", |ui| {
        if e.why.is_empty() {
            ui.label(RichText::new("no reason given").weak());
        } else {
            look::quote(ui, &e.why);
            look::hint(ui, "in its own words, KeyKnock can not check it");
        }
    });
}

/// What is not needed for most answers.
#[derive(Default)]
struct Details(bool);

impl Details {
    fn show(&mut self, ui: &mut Ui, e: &AccessEvent, more: &[(&str, &str)], note: &str) {
        ui.add_space(4.0);
        let line = ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let color = ui.visuals().weak_text_color();
            let at = ui.allocate_exact_size(egui::vec2(9.0, 9.0), egui::Sense::hover()).0.translate(egui::vec2(0.0, 1.5));
            let corners = if self.0 { [at.left_top(), at.right_top(), at.center_bottom()] } else { [at.left_top(), at.right_center(), at.left_bottom()] };
            ui.painter().add(egui::Shape::convex_polygon(corners.into(), color, egui::Stroke::NONE));
            ui.add(egui::Label::new(RichText::new("Details").weak()).selectable(false));
        });
        let line = line.response.interact(egui::Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand);
        line.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, self.0, "Details"));
        if line.clicked() {
            self.0 = !self.0;
            closed(ui.ctx()); // the buttons move
        }
        if !self.0 {
            return;
        }
        let rows = texts::who_asks(e);
        ui.scope(|ui| {
            ui.spacing_mut().interact_size.y = 0.0;
            ui.spacing_mut().item_spacing.y = 4.0;
            for (name, text) in rows.iter().map(|(name, text)| (*name, &**text)).chain(more.iter().copied()) {
                ui.horizontal_top(|ui| {
                    let start = ui.cursor().left();
                    look::hint(ui, name);
                    ui.add_space((start + 80.0 - ui.cursor().left()).max(0.0));
                    ui.add(egui::Label::new(RichText::new(text).small()).wrap());
                });
            }
        });
        look::hint(ui, note);
    }
}

pub struct Ask {
    /// `None`: answered.
    question: Option<ReadQuestion>,
    /// Beside "Allow once".
    choices: Vec<(String, Answer)>,
    details: Details,
    clock: Clock,
    /// `None`: the window for the name of a server can not be opened from here.
    link: Option<Link>,
}

fn these(records: &[String]) -> &'static str {
    if records.len() == 1 { "this record" } else { "these records" }
}

/// For whom the answers beside "Allow once" hold: the buttons do not tell, and the owner took "always" for "for every program".
fn kept_for(e: &AccessEvent, records: &[String], choices: &[(String, Answer)]) -> Option<String> {
    let has = |wanted: Answer| choices.iter().any(|(_, answer)| *answer == wanted);
    if !has(Answer::SecretForAnHour) {
        return None;
    }
    let answers = if has(Answer::Always) { "\"Always\" and \"1 hour\" are" } else { "\"1 hour\" is" };
    // what runs behind a shell can not be told apart
    let app = if e.go_between { format!("what runs through {}", texts::head(&e.app).name) } else { texts::head(&e.app).name };
    let what = match &e.signs {
        Some(Signs::Login { user, host, name, .. }) if host.is_empty() && name.is_empty() => format!("for the user {user} on this server with this key"),
        Some(Signs::Login { user, .. }) => format!("for the user {user} on {} with this key", texts::subject(e)),
        Some(signs) => format!("for {} with this key", signs.what()),
        None => format!("for {}", these(records)),
    };
    let company = choices.iter().find(|(_, answer)| *answer == Answer::CompanyForAnHour).and_then(|(text, _)| text.strip_suffix(" for 1 hour"));
    let company = company.map(|all| format!(" \"{all}\" is also only for {app}, but for every record there.")).unwrap_or_default();
    Some(format!("{answers} only for {app}, and only {what}.{company}"))
}

impl Ask {
    pub fn new(question: ReadQuestion, seconds: u64) -> Ask {
        let mut choices = vec![];
        // nobody else could be told apart from an unknown program
        let is_known = question.event.may_be_kept();
        if is_known && !question.every_time && question.may_remember {
            choices.push(("Always allow".to_owned(), Answer::Always));
        }
        if is_known {
            choices.push(("For 1 hour".into(), Answer::SecretForAnHour));
            let mut companies: Vec<_> = question.records.iter().map(|r| company(r)).collect();
            companies.dedup();
            if let ([one], true, false) = (&companies[..], question.every_time, question.on_server || question.event.signs.is_some())
                && one.ends_with('*')
            {
                choices.push((format!("{one} for 1 hour"), Answer::CompanyForAnHour));
            }
        }
        Ask { question: Some(question), choices, details: Details::default(), clock: Clock::new(seconds), link: None }
    }

    pub fn linked(self, link: Link) -> Ask {
        Ask { link: Some(link), ..self }
    }

    pub fn title(question: &ReadQuestion) -> String {
        if question.event.signs.is_some() {
            return format!("KeyKnock: {} asks for a signature", texts::app_name(&question.event.app));
        }
        let what = if question.records.len() == 1 { "a secret".into() } else { format!("{} secrets", question.records.len()) };
        format!("KeyKnock: {} asks for {what}", texts::app_name(&question.event.app))
    }
}

impl Window for Ask {
    fn is_over(&self) -> bool {
        self.question.as_ref().is_none_or(|q| q.reply.is_closed())
    }

    fn server_named(&mut self, ids: &[String], name: &str) {
        link::rename(self.question.as_mut().and_then(|q| q.event.signs.as_mut()), ids, name);
    }

    fn show(&mut self, ui: &mut Ui) -> bool {
        look::let_copy(ui);
        let (calm, left) = self.clock.tick(ui, self.question.as_ref().map(|q| &q.waits));
        let Some(question) = &self.question else { return false };
        if left == Some(0) || question.reply.is_closed() {
            return false; // no answer, or it needs none any more
        }
        let (e, records) = (&question.event, &question.records);
        let app = texts::app_name(&e.app);
        let about = |ui: &mut Ui, record: &str| {
            if let Some(about) = question.about.get(record) {
                look::hint(ui, about);
            }
        };
        let site = |record: &str| question.sites.get(record);
        let picture = match &e.signs {
            None => Picture::Read,
            Some(Signs::Login { .. }) => Picture::LogIn,
            Some(Signs::File { .. }) => Picture::Sign,
        };
        let mut note = None;
        if let Some(signs) = &e.signs {
            let asked = texts::asks_to_sign(signs);
            head(ui, picture, e, asked.wants);
            field(ui, asked.name, |ui| {
                big(ui, &asked.what);
                if !asked.known_as.is_empty() {
                    look::hint(ui, &asked.known_as);
                }
                if let Signs::Login { user, .. } = signs {
                    look::hint(ui, format!("as the user {user}"));
                }
                if let (Some(link), Some(server)) = (&self.link, ServerToName::of(Some(signs)))
                    && server.name.is_empty()
                    && ui.link(RichText::new("Give it a name...").small()).clicked()
                {
                    link.send(Msg::NameServer(server));
                }
            });
            field(ui, "Key", |ui| match question.access.get(&e.secret) {
                Some(access) => {
                    ui.add(egui::Label::new(look::access(ui, access).family(look::bold_family())).wrap());
                    look::hint(ui, &e.secret);
                }
                None => {
                    ui.label(&e.secret);
                    about(ui, &e.secret);
                }
            });
            note = asked.note;
        } else if let [record] = &records[..] {
            head(ui, picture, e, "read a secret");
            // what the secret gives matters more than its name
            let access = question.access.get(record);
            if let Some(access) = access {
                field(ui, "Access", |ui| _ = ui.add(egui::Label::new(look::access(ui, access).heading()).wrap()));
            }
            let secret = |ui: &mut Ui| {
                field(ui, "Secret", |ui| {
                    if access.is_some() {
                        ui.label(record);
                    } else {
                        big(ui, record);
                    }
                    about(ui, record);
                });
            };
            if access.is_none() {
                secret(ui);
            }
            if let Some(site) = site(record) {
                field(ui, "Site", |ui| _ = look::one_line(ui, texts::site(site)).on_hover_text(site));
            }
            if access.is_some() {
                secret(ui);
            }
        } else {
            head(ui, picture, e, &format!("read {} secrets", records.len()));
            field(ui, "Secrets", |ui| {
                // every name can be reached: the list scrolls when it is long
                ScrollArea::vertical().max_height(130.0).auto_shrink([false, true]).show(ui, |ui| {
                    // what gives everything must not hide at the end
                    let mut sorted: Vec<_> = records.iter().collect();
                    sorted.sort_by_key(|record| !question.access.get(*record).is_some_and(|access| texts::is_full(access)));
                    for record in sorted {
                        ui.label(look::bold(record));
                        if let Some(access) = question.access.get(record) {
                            ui.add(egui::Label::new(look::access(ui, access)).wrap());
                        }
                        if let Some(site) = site(record) {
                            look::hint(ui, format!("for {}", texts::site(site)));
                        }
                        about(ui, record);
                        ui.add_space(3.0);
                    }
                });
            });
        }
        who(ui, e);
        if e.signs.is_none() {
            why(ui, e); // ssh can not tell one
        }
        if let Some(note) = note {
            look::notable(ui, note);
        }
        if e.app.is_empty() {
            look::notable(ui, "KeyKnock does not know which program this is, so it can be allowed only once.");
        } else if e.go_between {
            look::notable(ui, texts::go_between(&e.app));
        }
        if self.clock.is_over {
            look::problem(ui, format!("{app} does not wait any more. Only an answer that is kept helps it, when it asks again."));
        }
        let these = if e.signs.is_some() { "this key, this user and this server" } else { these(records) };
        let these = if matches!(e.signs, Some(Signs::File { .. })) { "this key and such signatures" } else { these };
        let note = if !e.may_be_kept() {
            "Closing the window means no.".into()
        } else if question.every_time {
            format!("Your rule asks about {} every time. \"For 1 hour\" is for {app} only and ends when KeyKnock is closed. Closing the window means no.", if e.signs.is_some() { "this key" } else { these })
        } else {
            format!(
                "A permission is for {app} and {these} only. Take it back in Settings > Permissions{}. \
                 A program of your account can pretend to be another one. Closing the window means no.",
                if e.signs.is_some() { ". The program gets the signature, not the key" } else { "; what was read stays known to the program" }
            )
        };
        self.details.show(ui, e, &[], &note);
        until(ui, left);
        if let Some(text) = kept_for(e, records, &self.choices) {
            ui.add_space(2.0);
            look::hint(ui, text);
        }
        let chosen = choices(ui, Answer::Deny, picture, ("Allow once", Answer::Once), self.choices.clone(), calm);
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
    details: Details,
    clock: Clock,
}

impl AskChange {
    pub fn new(question: ChangeQuestion, seconds: u64) -> AskChange {
        AskChange { question: Some(question), details: Details::default(), clock: Clock::new(seconds) }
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
        look::let_copy(ui);
        let (calm, left) = self.clock.tick(ui, self.question.as_ref().map(|q| &q.waits));
        let Some(question) = &self.question else { return false };
        if left == Some(0) || question.reply.is_closed() {
            return false;
        }
        let lines = &question.lines;
        head(ui, Picture::Change, &question.event, &if lines.len() == 1 { "make a change".into() } else { format!("make {} changes", lines.len()) });
        field(ui, if lines.len() == 1 { "Change" } else { "Changes" }, |ui| {
            ScrollArea::vertical().max_height(230.0).auto_shrink([false, true]).show(ui, |ui| {
                for line in lines {
                    let bad = look::color(ui, Tone::Bad);
                    let (action, what) = (RichText::new(&line.action), RichText::new(&line.what));
                    let (action, what) = if line.weakens { (look::bold(&line.action).color(bad), look::bold(&line.what).color(bad)) } else { (action.small().weak(), what) };
                    // not cut off: the owner has to see all of it
                    ui.add(egui::Label::new(action).wrap());
                    ui.add(egui::Label::new(what).wrap());
                    ui.add_space(5.0);
                }
            });
        });
        if lines.iter().any(|l| l.weakens) {
            look::problem(ui, "The red, bold lines weaken the protection.");
        }
        who(ui, &question.event);
        why(ui, &question.event);
        if self.clock.is_over {
            look::problem(ui, format!("{} does not wait any more. Allowed, the change is still made.", texts::app_name(&question.event.app)));
        }
        self.details.show(ui, &question.event, &[], "KeyKnock does exactly this, once. Values are not shown. Closing the window means no.");
        until(ui, left);
        let allow = if lines.len() == 1 { "Allow" } else { "Allow all" };
        let chosen = choices(ui, false, Picture::Change, (allow, true), vec![], calm);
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
    /// The company or the person whose token it is, the first part of the record's name. It may be empty.
    from: String,
    /// The rest of the name.
    name: String,
    /// A token that is pasted.
    value: Zeroizing<String>,
    /// The name of the record, not the token.
    is_copied: bool,
    problem: String,
    details: Details,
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
        let (from, name) = question.wanted.record.split_once('/').unwrap_or(("", &question.wanted.record));
        AskToken { from: from.into(), name: name.into(), question, reply: Some(reply), value: Default::default(), is_copied: false, problem: String::new(), details: Details::default(), clock: Clock::new(seconds) }
    }

    pub fn title(question: &TokenQuestion) -> String {
        format!("KeyKnock: {} asks for a new token", texts::app_name(&question.event.app))
    }

    /// The name of the record, as it is written everywhere else.
    fn record(&self) -> String {
        let (from, name) = (self.from.trim(), self.name.trim());
        if from.is_empty() { name.into() } else { format!("{from}/{name}") }
    }

    fn ask(&mut self, ui: &mut Ui) -> bool {
        let (calm, left) = self.clock.tick(ui, Some(&self.question.waits));
        if left == Some(0) || self.reply.as_ref().is_none_or(|r| r.is_closed()) {
            return false;
        }
        let q = &self.question;
        let (kind, name) = (q.wanted.kind, token_name(q.wanted.kind));
        head(ui, Picture::New, &q.event, &if kind.is_pasted() { format!("save a new {name}") } else { format!("make a new {name}") });
        who(ui, &q.event);
        why(ui, &q.event);
        // Enter in a field takes the focus away, and the next one would be for "Deny"
        let stay = |(edit, entered): (egui::Response, bool)| if entered { edit.request_focus() };
        ui.horizontal_top(|ui| {
            ui.allocate_ui(egui::vec2(180.0, 0.0), |ui| stay(look::wide_field(ui, "From (company or person)", &mut self.from, false)));
            stay(look::wide_field(ui, "Name", &mut self.name, false));
        });
        let written = self.record();
        let record = written.parse::<SecretRef>();
        let record = record.ok().filter(|record| record.place.as_deref().is_none_or(|place| place == SecretRef::HERE));
        match &record {
            None if self.name.trim().is_empty() => look::problem(ui, "The name is missing. \"From\" may stay empty."),
            None => look::problem(ui, "Both are letters, digits, \"-\", \"_\" and \".\", such as acme and jira, or acme and jira/viewer. It is saved on this computer."),
            Some(record) if q.records.contains(&record.name) => look::notable(ui, format!("There is a record {} already. A new token replaces the old one in it.", record.name)),
            Some(_) => look::hint(ui, format!("It is saved as {written}.")),
        }
        if !q.wanted.about.is_empty() {
            let is_there = record.as_ref().is_some_and(|record| q.records.contains(&record.name));
            ui.add_space(4.0);
            field(ui, "About it", |ui| {
                ui.add(egui::Label::new(&q.wanted.about).wrap());
                if is_there {
                    look::hint(ui, "written only if the record has no description");
                }
            });
        }
        if kind.is_pasted() {
            stay(look::wide_field(ui, "The token", &mut self.value, true));
            let begin = || q.is_begun.store(true, Ordering::Relaxed);
            if !self.value.is_empty() {
                begin();
            }
            if let Some(page) = kind.page()
                && ui.button("Open the page where it is made").clicked()
            {
                begin();
                std::thread::spawn(move || webbrowser::open(page));
            }
        }
        if let Some(to) = &q.wanted.github {
            ui.add_space(4.0);
            field(ui, "Copy to", |ui| {
                ui.add(egui::Label::new(to.to_string()).wrap());
                if q.replaces_copy {
                    look::hint(ui, "in place of the one there");
                }
            });
        }
        if !self.problem.is_empty() {
            look::problem(ui, &self.problem);
        }
        if self.clock.is_over {
            look::problem(ui, format!("{} does not wait any more. The token is made and saved all the same.", texts::app_name(&q.event.app)));
        }
        let (note, tools) = if kind.is_pasted() {
            ("Copy the token on its page and paste it here with Ctrl+V. The program that asks does not get it.", [("", ""), ("Copied by", &*q.copier)])
        } else {
            ("Claude's page opens in your browser, and you authorize there. Nobody sees the token, and the program that asks does not get it.", [("Made by", &*q.maker), ("Copied by", &*q.copier)])
        };
        ui.add_space(4.0);
        look::hint(ui, note);
        let tools: Vec<_> = tools.into_iter().filter(|(name, _)| !name.is_empty() && (q.wanted.github.is_some() || *name != "Copied by")).collect();
        for (_, tool) in tools.iter().filter(|(_, tool)| !texts::is_signed(tool)) {
            look::notable(ui, format!("{tool} gets the token, and KeyKnock knows no signature of it."));
        }
        self.details.show(ui, &q.event, &tools, "Closing the window means no.");
        until(ui, left);
        let chosen = choices(ui, false, Picture::New, (if kind.is_pasted() { "Save" } else { "Create" }, true), vec![], calm);
        match chosen {
            None => return true,
            Some(true) if record.is_none() => return true,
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
        let answer = (chosen == Some(true)).then(|| TokenAnswer { record: written, value: Zeroizing::new(self.value.trim().into()) });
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
        if matches!(stage, Stage::Copying | Stage::Made { .. }) && self.question.is_begun.swap(false, Ordering::Relaxed) {
            ui.ctx().copy_text(String::new()); // it was copied to get here, and is not needed there any more
        }
        match stage {
            Stage::Made { record, not_copied, not_described } => {
                ui.heading("The token is saved");
                ui.label(format!("In KeyKnock as {record}."));
                match (&self.question.wanted.github, not_copied) {
                    (_, Some(problem)) => look::problem(ui, format!("It was not copied to GitHub. {problem}")),
                    (Some(to), None) => _ = ui.label(format!("Copied to: {to}.")),
                    (None, None) => {}
                }
                if let Some(problem) = not_described {
                    look::notable(ui, format!("The description was not written: {problem}."));
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let size = egui::vec2(110.0, 34.0);
                    if ui.add(Button::new(if self.is_copied { "Copied" } else { "Copy the name" }).min_size(size)).clicked() {
                        ui.ctx().copy_text(record);
                        self.is_copied = true;
                    }
                    !look::main_button(ui, Button::new(look::bold("Close")).min_size(size)).clicked()
                })
                .inner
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
                ui.label(format!("Take the account that {} is for. KeyKnock gets the token by itself: there is nothing to copy.", self.record()));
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
        self.reply.is_none() || self.question.is_begun.load(Ordering::Relaxed)
    }

    fn show(&mut self, ui: &mut Ui) -> bool {
        look::let_copy(ui);
        if self.reply.is_some() { self.ask(ui) } else { self.work(ui) }
    }
}
