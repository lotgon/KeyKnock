//! The windows without a screen: the tests read and press what a screen reader would. The answers are those of a made-up owner.

#[path = "../../core/tests/common/mod.rs"]
mod common;

use crate::details::EventWindow;
use crate::history::HistoryWindow;
use crate::link::{Link, Menu, Msg, ServerToName};
use crate::name_window::NameWindow;
use crate::phrase_pages::{PhrasePages, Step};
use crate::question::{Ask, AskChange, AskToken};
use crate::secrets::SecretsWindow;
use crate::ssh_window::SshWindow;
use crate::settings::{Page, SettingsWindow, Wanted};
use crate::setup::{SetupWindow, UnlockWindow};
use crate::{look, system, windows::Window};
use common::*;
use eframe::egui::{self, Key};
use egui_kittest::{Harness, kittest::{NodeT, Queryable}};
use keyknock_core::*;
use std::sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU64, Ordering}};
use std::time::{Duration, Instant};
use tokio::sync::oneshot::{Receiver, error::TryRecvError};

struct Screen(Harness<'static, (Box<dyn Window>, bool)>);

impl Screen {
    fn new(window: impl Window + 'static) -> Screen {
        let window: Box<dyn Window> = Box::new(window);
        let show = |ui: &mut egui::Ui, (window, open): &mut (Box<dyn Window>, bool)| {
            if *open {
                *open = window.show(ui);
            }
        };
        let harness = Harness::builder().with_size([820.0, 700.0]).build_ui_state(show, (window, false));
        look::set_up(&harness.ctx); // it holds from the next frame on
        let mut screen = Screen(harness);
        screen.steps();
        screen.0.state_mut().1 = true;
        screen.steps();
        screen
    }

    fn steps(&mut self) {
        self.0.run_steps(4);
    }

    fn is_open(&self) -> bool {
        self.0.state().1
    }

    fn has(&self, text: &str) -> bool {
        self.0.query_all_by_label_contains(text).next().is_some()
    }

    fn draws(&self, picture: &str) -> bool {
        self.0.query_all_by_role_and_label(egui::Role::Image, picture).next().is_some()
    }

    #[track_caller]
    fn press(&mut self, button: &str) {
        self.0.get_by_role_and_label(egui::Role::Button, button).click();
        self.steps();
    }

    /// Opens a list to choose from.
    #[track_caller]
    fn open_list(&mut self) {
        self.0.get_by_role(egui::Role::ComboBox).click();
        self.steps();
    }

    fn key(&mut self, key: Key) {
        self.0.key_press(key);
        self.steps();
    }

    #[track_caller]
    fn fill(&mut self, field: &str, text: &str) {
        self.0.get_by_role_and_label(egui::Role::TextInput, field).focus();
        self.0.key_combination_modifiers(egui::Modifiers::COMMAND, &[Key::A]);
        self.0.run_steps(2);
        self.0.key_press(Key::Delete); // an empty text would not take the old one away
        self.0.get_by_role_and_label(egui::Role::TextInput, field).type_text(text);
        self.steps();
    }

    #[track_caller]
    fn fill_hidden(&mut self, field: &str, text: &str) {
        let field = self.0.get_by_role_and_label(egui::Role::PasswordInput, field);
        field.focus();
        field.type_text(text);
        self.steps();
    }

    /// What the last click puts into the clipboard.
    #[track_caller]
    fn copied(&mut self) -> String {
        for _ in 0..4 {
            self.0.step();
            for command in &self.0.output().platform_output.commands {
                if let egui::OutputCommand::CopyText(text) = command {
                    return text.clone();
                }
            }
        }
        panic!("nothing was copied");
    }

    /// Slow work goes on in the background.
    #[track_caller]
    fn wait_for(&mut self, text: &str) {
        self.wait_until(|screen| screen.has(text));
    }

    #[track_caller]
    fn wait_until(&mut self, done: impl Fn(&Screen) -> bool) {
        // a backup with its check takes 20 seconds, on a busy machine of GitHub more than a minute
        let end = Instant::now() + Duration::from_secs(180);
        while Instant::now() < end {
            self.steps();
            if done(self) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("it never came: {:?}", self.0.root());
    }
}

fn event(app: &str) -> AccessEvent {
    AccessEvent { app: app.into(), chain: "bash < claude".into(), why: "tests".into(), ..AccessEvent::new(AccessKind::Ask, "default", "acme/jira") }
}

fn ask(app: &str, records: &[&str], every_time: bool, seconds: u64) -> (Screen, Receiver<Answer>) {
    let (reply, answer) = Reply::new();
    let question = ReadQuestion { event: event(app), records: records.iter().map(|r| r.to_string()).collect(), about: [("acme/jira".to_owned(), "Jira of Acme, read only".to_owned())].into(), sites: [("acme/jira".to_owned(), "https://jira.example.com".to_owned())].into(), access: Default::default(), on_server: false, every_time, may_remember: !app.is_empty(), waits: Waits::default(), reply };
    (Screen::new(Ask::new(question, seconds)), answer)
}

const A_WHILE: Duration = Duration::from_millis(750);

#[test]
fn finds_its_icon_in_the_list_of_windows() {
    let me = r"C:\Program Files\KeyKnock\KeyKnock.exe";
    assert!(system::is_path_of(r"{6D809377-6AF0-444B-8957-A3773F02200E}\KeyKnock\KeyKnock.exe", me));
    assert!(system::is_path_of(r"c:\program files\KeyKnock\keyknock.exe", me));
    for other in [r"C:\tools\KeyKnock\KeyKnock.exe", r"{6D809377-6AF0-444B-8957-A3773F02200E}\Other\KeyKnock.exe", "{}", r"{x}\", ""] {
        assert!(!system::is_path_of(other, me), "{other}");
    }
}

#[test]
fn a_question_takes_one_answer() {
    let (mut screen, mut answer) = ask("claude.exe", &["acme/jira"], false, 60);
    assert!(screen.has("claude.exe") && screen.has("claude.exe wants to read a secret") && screen.has("acme/jira") && screen.has("tests") && screen.has("in its own words"));
    assert!(screen.has("Jira of Acme, read only") && screen.has("jira.example.com") && screen.draws("read"));
    assert!(!screen.has("acme/* for") && !screen.has("Started by"));
    assert!(!screen.has("only its name"));
    let fake = if cfg!(windows) { r"C:\temp\claude.exe (signed by Example)" } else { "/tmp/claude.exe (signed by Example)" };
    assert!(ask(fake, &["acme/jira"], false, 60).0.has("only its name, not a signature"));
    let (reply, _answer) = Reply::new();
    let silent = AccessEvent { why: String::new(), folder: "C:/work/shop".into(), ..event("claude.exe") };
    let silent = Screen::new(Ask::new(ReadQuestion { event: silent, records: vec!["acme/jira".into()], about: Default::default(), sites: Default::default(), access: Default::default(), on_server: false, every_time: false, may_remember: true, waits: Waits::default(), reply }, 0));
    assert!(silent.has("no reason given") && !silent.has("in its own words") && silent.has("says it works in shop"));
    // it has just come up: the click was meant for what lay under it
    screen.press("Always allow");
    assert_eq!((true, Err(TryRecvError::Empty)), (screen.is_open(), answer.try_recv()));
    std::thread::sleep(A_WHILE);
    screen.steps();
    // the details move the buttons, so a click does not count at once either
    screen.press("Details");
    assert!(screen.has("Started by") && screen.has("bash < claude") && screen.has("Take it back in Settings"));
    screen.press("Always allow");
    assert!(screen.is_open());
    std::thread::sleep(A_WHILE);
    screen.steps();
    screen.press("Always allow");
    assert_eq!((false, Ok(Answer::Always)), (screen.is_open(), answer.try_recv()));
}

#[test]
fn what_a_secret_gives_comes_before_its_name() {
    let asked = |access: &[(&str, &str)], records: &[&str]| {
        let (reply, answer) = Reply::new();
        std::mem::forget(answer);
        let access = access.iter().map(|(record, text)| (record.to_string(), text.to_string())).collect();
        let question = ReadQuestion { event: event("claude.exe"), records: records.iter().map(|r| r.to_string()).collect(), about: Default::default(), sites: Default::default(), access, on_server: false, every_time: false, may_remember: true, waits: Waits::default(), reply };
        let mut screen = Screen::new(Ask::new(question, 0));
        screen.steps();
        screen
    };
    let top = |screen: &Screen, text: &str| screen.0.get_by_label(text).rect().top();
    let screen = asked(&[("acme/jira", "Full control: all projects")], &["acme/jira"]);
    assert!(top(&screen, "Full control: all projects") < top(&screen, "acme/jira"));
    assert!(!asked(&[], &["acme/jira"]).has("Access"));
    let screen = asked(&[("acme/jira", "Read the issues")], &["acme/jira", "acme/gitlab"]);
    assert!(top(&screen, "acme/jira") < top(&screen, "Read the issues") && top(&screen, "Read the issues") < top(&screen, "acme/gitlab"));
    let screen = asked(&[("acme/jira", "Full control")], &["acme/gitlab", "acme/jira"]);
    assert!(top(&screen, "acme/jira") < top(&screen, "acme/gitlab"));
    for (text, full) in [("Full control", true), ("full: everything", true), ("FULL", true), ("Fully read only", false), ("Read the full list", false), ("", false)] {
        assert_eq!(full, texts::is_full(text), "{text}");
    }
}

#[test]
fn a_stray_key_says_no() {
    for key in [Key::Enter, Key::Space, Key::Escape] {
        let (mut screen, mut answer) = ask("claude.exe", &["acme/jira"], false, 60);
        std::thread::sleep(A_WHILE);
        screen.steps();
        screen.key(key);
        assert_eq!((false, Ok(Answer::Deny)), (screen.is_open(), answer.try_recv()), "{key:?}");
    }
}

#[test]
fn a_question_offers_only_what_can_hold() {
    let (screen, _answer) = ask("claude.exe", &["acme/jira", "acme/gitlab"], true, 60);
    assert!(screen.has("wants to read 2 secrets") && screen.has("acme/gitlab") && screen.has("Jira of Acme, read only") && screen.has("For 1 hour") && screen.has("acme/* for 1 hour"));
    assert!(!screen.has("Always allow"));
    // for whom it holds
    assert!(screen.has("\"1 hour\" is only for claude.exe, and only for these records. \"acme/*\" is also only for claude.exe, but for every record there."));
    let (screen, _answer) = ask("claude.exe", &["my corp/jira"], true, 60);
    assert!(screen.has("\"my corp/*\" is also only for claude.exe"));
    let (screen, _answer) = ask("claude.exe", &["acme/jira"], false, 60);
    assert!(screen.has("\"Always\" and \"1 hour\" are only for claude.exe, and only for this record.") && !screen.has("every record there"));
    let (reply, _answer) = Reply::new();
    let question = ReadQuestion { event: AccessEvent { go_between: true, ..event("bash.exe") }, records: vec!["acme/jira".into()], about: Default::default(), sites: Default::default(), access: Default::default(), on_server: false, every_time: false, may_remember: true, waits: Waits::default(), reply };
    assert!(Screen::new(Ask::new(question, 60)).has("only for what runs through bash.exe"));
    // of a server this would be all there is
    let (reply, _answer) = Reply::new();
    let question = ReadQuestion { event: event("claude.exe"), records: vec!["acme/jira on the server acme".into()], about: Default::default(), sites: Default::default(), access: Default::default(), on_server: true, every_time: true, may_remember: true, waits: Waits::default(), reply };
    let screen = Screen::new(Ask::new(question, 60));
    assert!(screen.has("acme/jira on the server acme") && screen.has("For 1 hour") && !screen.has("/* for 1 hour"));
    let (screen, _answer) = ask("claude.exe", &["acme/jira", "web/gitlab"], true, 60);
    assert!(!screen.has("/* for 1 hour"));
    let (screen, _answer) = ask("", &["acme/jira"], false, 60);
    assert!(screen.has("Allow once") && !screen.has("1 hour") && !screen.has("only for") && !screen.has("Always allow") && screen.has("can be allowed only once"));
}

fn ask_to_sign(signs: Signs) -> Screen {
    let (reply, answer) = Reply::new();
    let event = AccessEvent { signs: Some(signs), secret: "acme/web-ssh".into(), why: String::new(), ..event("claude.exe") };
    let question = ReadQuestion { records: vec![event.what()], event, about: [("acme/web-ssh".to_owned(), "The web server".to_owned())].into(), sites: Default::default(), access: Default::default(), on_server: false, every_time: false, may_remember: true, waits: Waits::default(), reply };
    std::mem::forget(answer); // it still waits
    Screen::new(Ask::new(question, 0))
}

#[test]
fn a_login_shows_the_user_and_the_server() {
    let login = |host_key: &str, host: &str| ask_to_sign(Signs::Login { user: "deploy".into(), host_key: host_key.into(), host: host.into(), name: String::new() });
    let mut screen = login("SHA256:made-up", "web.example.com");
    assert!(screen.has("wants to log in to a server") && screen.has("web.example.com") && screen.has("as the user deploy") && screen.has("acme/web-ssh") && screen.draws("log in") && screen.has("The web server") && screen.has("Always allow"));
    assert!(!screen.has("acme/* for 1 hour") && !screen.has("no reason given") && !screen.has("made-up"));
    assert!(screen.has("\"Always\" and \"1 hour\" are only for claude.exe, and only for the user deploy on web.example.com with this key."));
    screen.press("Details");
    assert!(screen.has("SHA256:made-up") && screen.has("this key, this user and this server only"));
    let screen = login("SHA256:made-up", "");
    assert!(screen.has("unknown") && screen.has("as the user deploy") && screen.has("Its key is SHA256:made-up") && screen.has("Always allow") && screen.has("for the user deploy on this server"));
    let screen = login("", "");
    assert!(screen.has("did not say to which server") && screen.has("Allow once") && !screen.has("1 hour") && !screen.has("Always allow"));
    assert!(ask_to_sign(Signs::File { namespace: "git".into() }).has("a commit or a tag of git"));
    assert!(ask_to_sign(Signs::File { namespace: "git".into() }).draws("sign"));
    assert!(ask_to_sign(Signs::File { namespace: "file".into() }).has("something for \"file\""));
}

#[tokio::test]
async fn a_server_and_a_key_are_called_as_the_owner_calls_them() {
    let (link, messages) = Link::new(egui::Context::default(), tokio::runtime::Handle::current());
    let open = |name: &str, access: &[(String, String)]| {
        let (reply, answer) = Reply::new();
        std::mem::forget(answer); // it still waits
        let signs = Signs::Login { user: "deploy".into(), host_key: "SHA256:made-up".into(), host: "192.0.2.7, web.lan".into(), name: name.into() };
        let event = AccessEvent { signs: Some(signs), secret: "acme/web-ssh".into(), why: String::new(), ..event("claude.exe") };
        let about = [("acme/web-ssh".to_owned(), "Key of the robot".to_owned())].into();
        let question = ReadQuestion { records: vec![event.what()], event, about, sites: Default::default(), access: access.iter().cloned().collect(), on_server: false, every_time: false, may_remember: true, waits: Waits::default(), reply };
        Screen::new(Ask::new(question, 0).linked(link.clone()))
    };
    let mut screen = open("", &[]);
    assert!(screen.has("192.0.2.7, web.lan") && screen.has("Key of the robot"));
    screen.0.get_by_label("Give it a name...").click();
    screen.steps();
    let Ok(Msg::NameServer(server)) = messages.try_recv() else { panic!("no window for the name") };
    assert_eq!((&["SHA256:made-up".to_owned()][..], "192.0.2.7, web.lan"), (&*server.ids, &*server.known_as));
    // the question that is open goes on with it, and one about another server does not
    for (id, is_it) in [("SHA256:another", false), ("SHA256:made-up", true)] {
        screen.0.state_mut().0.server_named(&[id.into()], "The web shop");
        screen.steps();
        assert_eq!(is_it, screen.0.query_by_label("The web shop").is_some());
    }
    assert!(screen.has("192.0.2.7, web.lan") && !screen.has("Give it a name") && screen.has("for the user deploy on The web shop with this key"));
    // what the key opens comes before the name of its record
    let screen = open("The web shop", &[("acme/web-ssh".into(), "All servers of the shop".into())]);
    let top = |text: &str| screen.0.get_by_label(text).rect().top();
    assert!(top("All servers of the shop") < top("acme/web-ssh") && !screen.has("Key of the robot"));
}

#[test]
fn a_warning_is_in_sight_without_the_details() {
    let question = |go_between| {
        let (reply, answer) = Reply::new();
        std::mem::forget(answer); // nobody has answered yet
        let event = AccessEvent { go_between, ..event("claude.exe") };
        Screen::new(Ask::new(ReadQuestion { event, records: vec!["acme/jira".into()], about: Default::default(), sites: Default::default(), access: Default::default(), on_server: false, every_time: false, may_remember: true, waits: Waits::default(), reply }, 0))
    };
    let screen = question(true);
    assert!(screen.has("can not see which one asks. A permission holds for all of them") && !screen.has("Started by"));
    assert!(!question(false).has("can not see which one asks") && !question(false).has("says it works in"));
}

#[test]
fn no_answer_is_no() {
    let (mut screen, mut answer) = ask("claude.exe", &["acme/jira"], false, 1);
    std::thread::sleep(Duration::from_millis(1100));
    screen.steps();
    assert!(!screen.is_open());
    drop(screen);
    assert_eq!(Err(TryRecvError::Closed), answer.try_recv());
    // answered in another window
    let (mut screen, answer) = ask("claude.exe", &["acme/jira"], false, 60);
    drop(answer);
    screen.steps();
    assert!(!screen.is_open());
}

#[test]
fn a_change_shows_every_line() {
    let line = |action: &str, what: &str, weakens| ChangeLine { action: action.into(), what: what.into(), weakens };
    for (button, allowed) in [("Allow all", true), ("Deny", false)] {
        let (reply, mut answer) = Reply::new();
        let lines = vec![line("New record", "acme/jira", false), line("Stop asking", "*/prod-*", true)];
        let mut screen = Screen::new(AskChange::new(ChangeQuestion { event: event("kk.exe"), lines, waits: Waits::default(), reply }, 60));
        assert!(screen.has("kk.exe wants to make 2 changes") && screen.has("tests") && screen.has("in its own words") && screen.has("*/prod-*") && screen.has("The red, bold lines weaken") && screen.draws("change"));
        std::thread::sleep(A_WHILE);
        screen.steps();
        screen.press(button);
        assert_eq!((false, Ok(allowed)), (screen.is_open(), answer.try_recv()));
    }
}

struct Token {
    screen: Screen,
    answer: Receiver<Option<TokenAnswer>>,
    stage: tokio::sync::watch::Sender<Stage>,
    stop: tokio_util::sync::CancellationToken,
}

fn ask_token(kind: TokenKind) -> Token {
    let (reply, answer) = Reply::new();
    let (stage, seen) = tokio::sync::watch::channel(Stage::Asking);
    let stop = tokio_util::sync::CancellationToken::new();
    let github = Some(GitHubSecret { repository: "acme/shop".into(), name: "CLAUDE_TOKEN".into() });
    let wanted = NewToken { kind, record: "claude/personal/oauthToken".into(), github, about: "Reviews of pull requests".into() };
    let (event, records) = (event("claude.exe"), vec!["claude/old".into()]);
    // the one of the second test has no signature
    let copier = if kind == TokenKind::Claude { "gh.exe (signed by Example)" } else if cfg!(windows) { r"C:\temp\gh.exe" } else { "/tmp/gh.exe" };
    let question = TokenQuestion { event, wanted, maker: "claude.exe (signed by Example)".into(), copier: copier.into(), records, replaces_copy: true, waits: Waits::default(), reply, stage: seen, stop: stop.clone(), is_begun: Default::default() };
    let mut screen = Screen::new(AskToken::new(question, 0));
    std::thread::sleep(A_WHILE);
    screen.steps();
    Token { screen, answer, stage, stop }
}

#[test]
fn a_new_token_is_named_by_the_owner_and_never_shown() {
    let Token { mut screen, mut answer, stage, stop } = ask_token(TokenKind::Claude);
    assert!(screen.draws("new") && screen.has("wants to make a new Claude token") && screen.has("Reviews of pull requests") && screen.has("GitHub secret CLAUDE_TOKEN of acme/shop") && screen.has("in place of the one there"));
    assert!(!screen.has("knows no signature"));
    screen.press("Details");
    assert!(screen.has("Copied by") && screen.has("gh.exe (signed by Example)") && screen.has("Made by"));
    std::thread::sleep(A_WHILE);
    screen.steps();
    const FROM: &str = "From (company or person)";
    assert!(screen.has("It is saved as claude/personal/oauthToken."));
    for (from, name, problem) in [("claude", "no name", "Both are letters"), ("work@acme", "new", "It is saved on this computer"), ("acme", " ", "The name is missing")] {
        screen.fill(FROM, from);
        screen.fill("Name", name);
        screen.press("Create");
        assert!(screen.has(problem) && matches!(answer.try_recv(), Err(TryRecvError::Empty)), "{from} {name}");
    }
    screen.fill(FROM, "");
    screen.fill("Name", "jira");
    assert!(screen.has("It is saved as jira."));
    screen.fill(FROM, " claude ");
    screen.fill("Name", "old");
    assert!(screen.has("There is a record claude/old already") && screen.has("only if the record has no description"));
    screen.press("Create");
    assert_eq!("claude/old", answer.try_recv().unwrap().unwrap().record);
    stage.send_replace(Stage::Browser);
    screen.steps();
    assert!(screen.has("Authorize in your browser") && screen.has("Take the account that claude/old is for") && !stop.is_cancelled());
    stage.send_replace(Stage::Made { record: "claude/old".into(), not_copied: Some("GitHub CLI says: no".into()), not_described: Some("it has one".into()) });
    drop(stage);
    screen.steps();
    assert!(screen.has("In KeyKnock as claude/old") && screen.has("It was not copied to GitHub. GitHub CLI says: no") && screen.has("The description was not written: it has one."));
    let pos = screen.0.get_by_role_and_label(egui::Role::Button, "Copy the name").rect().center();
    let mouse = |pressed| egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed, modifiers: Default::default() };
    // all in one frame: only the output of the last one is kept
    screen.0.hover_at(pos);
    screen.steps();
    screen.0.input_mut().events.extend([mouse(true), mouse(false)]);
    let copied = (0..4).any(|_| {
        screen.0.step();
        screen.0.output().platform_output.commands.contains(&egui::OutputCommand::CopyText("claude/old".into()))
    });
    screen.steps();
    assert!(copied, "nothing was copied");
    assert!(screen.has("Copied") && screen.is_open());
    screen.press("Close");
    assert!(!screen.is_open());
}

#[test]
fn a_new_token_can_be_stopped() {
    let Token { mut screen, mut answer, stop, stage: _stage } = ask_token(TokenKind::Claude);
    screen.press("Deny");
    assert!(!screen.is_open() && answer.try_recv().unwrap().is_none() && !stop.is_cancelled());
    drop(screen);

    let Token { mut screen, stage, stop, answer: _answer } = ask_token(TokenKind::Claude);
    screen.press("Create");
    stage.send_replace(Stage::Browser);
    screen.steps();
    screen.press("Stop");
    assert!(!screen.is_open() && stop.is_cancelled());

    // the window is gone, however that came
    let Token { mut screen, stop, answer: _answer, stage: _stage } = ask_token(TokenKind::Claude);
    screen.press("Create");
    drop(screen);
    assert!(stop.is_cancelled());
}

#[test]
fn a_pasted_token_does_not_show() {
    let Token { mut screen, mut answer, stage: _stage, .. } = ask_token(TokenKind::Codex);
    assert!(screen.has("gh.exe gets the token, and KeyKnock knows no signature"));
    assert!(screen.has("wants to save a new Codex token") && screen.has("Open the page where it is made"));
    screen.press("Save");
    assert!(screen.has("Paste the token first.") && screen.is_open());
    let field = |screen: &mut Screen, text: &str| {
        let field = screen.0.get_by_role_and_label(egui::Role::PasswordInput, "The token");
        field.focus();
        field.type_text(text);
        screen.steps();
    };
    field(&mut screen, " fake codex ");
    screen.press("Save");
    assert!(screen.is_open() && screen.has("spaces or line breaks"));
    // Enter, twice, is not "Deny"
    field(&mut screen, "");
    for _ in 0..2 {
        screen.0.key_press(egui::Key::Enter);
        screen.steps();
    }
    assert!(screen.is_open() && matches!(answer.try_recv(), Err(TryRecvError::Empty)));
    drop(screen);

    let Token { mut screen, mut answer, stage: _stage, .. } = ask_token(TokenKind::Codex);
    field(&mut screen, " fake-codex ");
    assert!(!screen.has("fake-codex"));
    screen.press("Save");
    let answer = answer.try_recv().unwrap().unwrap();
    assert_eq!(("claude/personal/oauthToken", "fake-codex"), (&*answer.record, answer.value.as_str()));
}

#[test]
fn the_phrase_has_to_be_typed_from_the_note() {
    struct Phrase(PhrasePages, (String, bool), Arc<std::sync::Mutex<String>>);
    impl Window for Phrase {
        fn show(&mut self, ui: &mut egui::Ui) -> bool {
            *self.2.lock().unwrap() = self.0.phrase().into();
            !matches!(self.0.show(ui, &mut self.1, false, ("Finish", "")), Step::Done(_))
        }
    }
    let words: Arc<std::sync::Mutex<String>> = Arc::default();
    let mut screen = Screen::new(Phrase(PhrasePages::default(), Default::default(), words.clone()));
    let words = words.lock().unwrap().clone();
    assert!(screen.has(&words));
    screen.press("I wrote it down");
    assert!(!screen.has(&words));
    screen.press("Finish");
    assert!(screen.is_open() && screen.has("These are not the same words"));
    screen.fill(TYPE_IT, &words.to_uppercase());
    screen.press("Finish");
    assert!(!screen.is_open());
}

const TYPE_IT: &str = "To be sure that it is written down correctly, type it from your note:";

/// The words on the screen, as the owner reads them.
fn read_phrase(screen: &Screen) -> String {
    let all = screen.0.query_all_by(|node| node.label().or(node.value()).is_some_and(|text| text.split(' ').count() == phrase::LENGTH && text.split(' ').all(|w| phrase::words().contains(&w))));
    let node = all.into_iter().next().expect("the phrase is shown");
    let text = egui_kittest::kittest::NodeT::accesskit_node(&node);
    text.label().or(text.value()).unwrap()
}

fn link() -> Link {
    Link::new(egui::Context::default(), tokio::runtime::Handle::current()).0
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_start_makes_a_store_that_opens() {
    if no_bao() {
        return;
    }
    let folder = tempfile::tempdir().unwrap();
    let data = DataFolder::new(folder.path().join("store")).unwrap();
    let port = setup::free_port();
    let settings = Settings { port, hook_port: port + 2, ..Settings::default() };
    let mut screen = Screen::new(SetupWindow::new(link(), data.clone(), settings));
    screen.press("Next");
    let words = read_phrase(&screen);
    screen.press("I wrote it down");
    screen.fill(TYPE_IT, &words);
    screen.press("Create the store");
    screen.wait_for("The store is ready");
    screen.press("Start KeyKnock");
    assert!(!screen.is_open());
    assert!(data.is_set_up() && data.open().unwrap().is_some());

    // the saved key is gone: only the phrase opens it
    data.delete_secret("open").unwrap();
    let mut screen = Screen::new(UnlockWindow::new(link(), data.clone(), data.load_settings().unwrap()));
    screen.fill("Recovery phrase", "one two three four five");
    screen.press("Open");
    screen.wait_for("These are not the words");
    screen.fill("Recovery phrase", &words);
    screen.press("Open");
    screen.wait_until(|screen| !screen.is_open());
    assert!(data.open().unwrap().is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_store_is_said_and_restored() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    let host = store.start().await;
    let backups = store.root.join("backups");
    std::fs::create_dir(&backups).unwrap();
    host.switch_on_backups(&backups).await.unwrap();
    host.stop().await;
    std::fs::remove_dir_all(store.data.bao_data()).unwrap();

    let mut screen = Screen::new(SetupWindow::lost(link(), store.data.clone(), store.settings.clone()));
    assert!(screen.has("Your secrets are not there"));
    screen.press("Restore from a backup...");
    assert!(screen.has("The history of the reads on this computer stays"));
    screen.press("Back");
    assert!(screen.has("Your secrets are not there"));
    screen.press("Restore from a backup...");
    // the newest file is filled in
    screen.fill("Recovery phrase", &store.phrase);
    screen.press("Restore");
    screen.wait_for("The store is ready");
    assert!(!store.data.is_lost());
    store.start().await.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_settings_do_what_they_say() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    store.owner.say(Answer::Always);
    let host = store.start().await;
    let wanted = Wanted::default();
    let full = Arc::new(AtomicBool::new(true));
    let mut screen = Screen::new(SettingsWindow::new(link(), store.data.clone(), host.clone(), wanted.clone(), full.clone()));

    // backups are off, so their page comes first
    assert!(screen.has("Backups are off"));
    let backups = store.root.join("backups");
    screen.fill("Folder", &backups.display().to_string());
    screen.press("Switch on backups");
    assert!(screen.has("There is no such folder"));
    std::fs::create_dir(&backups).unwrap();
    screen.press("Switch on backups");
    screen.wait_for("Backups are on");
    assert_eq!(1, files_in(&backups, ".kkbackup").len());
    assert!(screen.has("Last backup: today") && screen.has("Restored for a check") && !screen.has("changed after it"));
    write(&store.page(&host).await, "acme/new", "fake-new").await;
    screen.wait_for("One secret was changed after it");

    screen.press("Switch on...");
    screen.fill("Recovery phrase", "one two three four five");
    screen.press("Switch on");
    screen.wait_for("These are not the words");
    screen.fill("Recovery phrase", &store.phrase);
    screen.press("Switch on");
    screen.wait_for("The first copy is made");
    assert_eq!(1, files_in(&backups, ".kdbx").len());
    screen.press("Switch off");
    screen.wait_for("No more readable copies");
    assert!(host.backup().unwrap().readable.is_none());

    if cfg!(windows) {
        screen.press("General");
        screen.0.get_by_label("Do not disturb while a program fills the whole screen").click();
        screen.steps();
        assert_eq!((false, false), (full.load(Ordering::Relaxed), store.data.load_settings().unwrap().quiet_in_full_screen));
    }

    // a permission can be taken back
    write(&store.page(&host).await, "acme/jira", "fake-1").await;
    let order = Order { client: "default".into(), ..Default::default() };
    assert!(matches!(Door::new(&store.data).unwrap().read(&order, &["acme/jira".into()]).await, Ok(ReadOutcome::Values(_))));
    let [permission] = &host.permissions()[..] else { panic!("one permission") };
    wanted.page(Page::Permissions);
    screen.wait_for("always");
    screen.0.get_by_label_contains("may use acme/jira").click();
    screen.steps();
    screen.press("Take back");
    screen.wait_for("None yet.");
    screen.wait_until(|screen| !screen.has("Working..."));
    assert_eq!(("acme/jira", 0), (&*permission.record, host.permissions().len()));

    screen.press("Recovery phrase");
    screen.press("New phrase...");
    let words = read_phrase(&screen);
    screen.press("I wrote it down");
    screen.fill(TYPE_IT, &words);
    screen.press("Use this phrase");
    screen.wait_for("Done. A backup with the new phrase");
    assert!(phrase::open(&store.data.load_locks().unwrap().phrase, &store.phrase).is_err());

    // somebody changed the password on the page of OpenBao
    let page = store.page(&host).await;
    page.post(&format!("auth/userpass/users/{}/password", setup::OWNER_USER), serde_json::json!({ "password": "fake-other" })).await.unwrap();
    assert_eq!(Err(Error::OtherPassword), host.page_link().await);
    wanted.password();
    screen.wait_for("OpenBao has another owner password");
    screen.fill("Recovery phrase", &words);
    screen.press("Set it right");
    screen.wait_for("KeyKnock can open the OpenBao page again");
    host.page_link().await.unwrap();
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_history_goes_to_another_place() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    let host = store.start().await;
    let mut screen = Screen::new(SettingsWindow::new(link(), store.data.clone(), host.clone(), Wanted::default(), Arc::default()));
    write(&store.page(&host).await, "acme/hsm", "made-up-key").await;
    screen.press("Audit log");
    screen.wait_until(|screen| !screen.0.get_by_role(egui::Role::ComboBox).accesskit_node().is_disabled());
    screen.open_list();
    screen.press("Add a new one...");
    screen.press("Cancel");
    screen.press("Send a test and switch on");
    assert!(screen.has("Bot token: choose its record in the list, or add a new one there."));
    screen.open_list();
    screen.press("Add a new one...");
    screen.steps();
    screen.press("Save");
    assert!(screen.has("The bot token is missing."));
    screen.fill("From", "acme");
    screen.fill("Name", "hsm");
    screen.fill_hidden("Bot token", "made-up");
    screen.press("Save");
    screen.wait_for("There is a record acme/hsm already.");
    screen.fill("Name", "bot");
    screen.fill("Description", "Bot of Acme");
    screen.press("Save");
    screen.wait_for("Saved in KeyKnock as acme/bot.");
    let bot = host.overview(&store.root).await.unwrap().records.into_iter().find(|r| r.info.name == "acme/bot").unwrap();
    assert_eq!(("Bot of Acme", vec!["value".to_owned()]), (&*bot.info.about, bot.info.fields));
    screen.press("Send a test and switch on");
    screen.wait_for("This is not the token of a bot");
    screen.0.get_by_label("Web address").click();
    screen.steps();
    assert!(!screen.has("Bot token"));
    let port = setup::free_port();
    let heard = impostor(port);
    screen.fill("Address", &format!("http://127.0.0.1:{port}/hidden-part"));
    screen.fill_hidden("Header", "Authorization: Bearer made-up-header");
    screen.press("Send a test and switch on");
    screen.wait_for("The first message has to be there now");
    screen.wait_for("Everything was sent.");
    assert!(screen.has(&format!("On: http://127.0.0.1:{port}")) && !screen.has("hidden-part") && screen.has("Heartbeat every five minutes"));
    screen.press("Switch off");
    screen.wait_for("The audit log is off: the history stays on this computer only.");
    assert!(screen.has("Send a test and switch on") && !screen.has("hidden-part") && host.outside().is_none());
    screen.0.get_by_label("HSM").click();
    screen.steps();
    assert!(!screen.has("Heartbeat")); // it has a sensor for that
    // the address goes with a new key, and comes back with it
    let address = |screen: &Screen, name| screen.0.get_by_role_and_label(egui::Role::TextInput, name).value().unwrap_or_default();
    screen.fill("Address", &format!("http://127.0.0.1:{port}/"));
    screen.open_list();
    screen.press("Add a new one...");
    screen.steps();
    assert_eq!(format!("http://127.0.0.1:{port}/"), address(&screen, "Site"));
    screen.fill("Name", "my@hsm");
    screen.steps();
    assert!(screen.has("Both are letters"));
    screen.fill("Name", "hsm-key");
    screen.fill_hidden("Access key", "made-up-key");
    screen.press("Save");
    screen.wait_for("Saved in KeyKnock as hsm-key.");
    screen.fill("Address", "");
    for record in ["acme/hsm", "hsm-key"] {
        assert_eq!("", address(&screen, "Address"));
        screen.open_list();
        screen.press(record);
        screen.steps();
    }
    assert_eq!(format!("http://127.0.0.1:{port}"), address(&screen, "Address"));
    screen.press("Send a test and switch on");
    screen.wait_for("Everything was sent.");
    assert!(screen.has(&format!("On: HSM, http://127.0.0.1:{port}")) && !screen.has("made-up-key") && screen.has("Its key is in the record hsm-key."));
    let heard = heard.lock().unwrap().to_lowercase();
    assert!(heard.contains("sends its audit log here from now on") && heard.contains("authorization: bearer made-up-header") && heard.contains("the audit log is switched off") && heard.contains("key: made-up-key"));
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_is_added_checked_changed_and_removed() {
    if no_bao() {
        return;
    }
    // the server of somebody else is the OpenBao of another KeyKnock
    let (store, other) = tokio::join!(Store::new(5), Store::new(5));
    let (host, there) = tokio::join!(store.start(), other.start());
    let password = other.data.load_secret(&setup::client_secret("default")).unwrap();
    let mut screen = Screen::new(SettingsWindow::new(link(), store.data.clone(), host.clone(), Wanted::default(), Arc::default()));
    screen.press("Servers");
    assert!(screen.has("This computer") && screen.has(&format!("KeyKnock's own OpenBao, {}", store.settings.address())));
    // the list has come
    screen.wait_until(|screen| !screen.0.get_by_role_and_label(egui::Role::Button, "Add a server...").accesskit_node().is_disabled());
    assert!(!screen.has("Names without a place"), "there is nothing to choose from");

    screen.press("Add a server...");
    screen.press("Save and check");
    screen.wait_for("bad name");
    screen.fill("Name", "acme");
    screen.fill("Address", &other.settings.address());
    assert!(screen.has("Without https only for a server on this computer"));
    screen.fill("Mount", "nothing");
    screen.fill("User", "default");
    screen.press("Save and check");
    screen.wait_for("the password is missing");
    screen.fill_hidden("Password", &password);
    screen.press("Save and check");
    screen.wait_for("does not say that it may read anything at this mount");
    // the password that is saved stays
    screen.press("Change acme");
    assert!(!screen.has("As you like, such as work or home") && screen.has("Empty: the one that is saved stays"));
    screen.fill("Mount", "secrets");
    assert!(screen.has("acme@acme/jira is the record acme/jira in secrets on the server."));
    screen.press("Save and check");
    screen.wait_for("Saved. The login to acme works as default.");
    assert!(screen.has(&format!("{}, secrets, user default", other.settings.address())));
    screen.press("Check acme");
    screen.wait_for("The login to acme works as default.");

    // which certificate is chosen
    screen.press("Change acme");
    assert!(screen.has("Trusts the certificates that this computer trusts.") && !screen.has("valid until"));
    screen.press("Cancel");
    let info = host.servers().await.unwrap().remove(0).unwrap();
    let ca = Some(include_str!("testdata/acme-ca.pem").to_owned());
    host.change_server("acme", server::Place { ca, ..info.place.clone() }, None).await.unwrap();
    screen.press("General");
    screen.press("Servers");
    screen.wait_for("Check acme");
    screen.press("Change acme");
    assert!(screen.has("Trusts only the certificates of this CA:") && screen.has("Acme CA, valid until 2126-"));
    assert!(screen.has("SHA-256 "));
    screen.press("No CA file");
    assert!(!screen.has("Acme CA"));
    screen.press("Cancel");
    host.change_server("acme", info.place, None).await.unwrap();

    // where names without a place are read
    assert!(screen.has("this computer"));
    screen.open_list();
    screen.press("acme");
    screen.wait_until(|screen| !screen.has("Working..."));
    assert_eq!(Ok("acme".to_owned()), host.default_place());

    // a wrong password is sent once, and once more only when the owner says so
    screen.press("Change acme");
    screen.fill_hidden("Password", "made-up");
    screen.press("Save and check");
    screen.wait_for("Saved. acme: the server refused the login: wrong user or password.");
    assert!(screen.has("does not send it any more"));
    screen.press("Try again acme");
    screen.wait_for("acme: the server refused the login: wrong user or password.");
    screen.wait_until(|screen| !screen.has("Asking the server..."));
    let tries = all_lines(&there).iter().filter(|e| e.kind == AccessKind::LoginFailed).count();
    assert_eq!(2, tries);

    screen.press("Remove acme");
    assert!(screen.has("Remove acme?"));
    screen.press("Cancel");
    screen.press("Remove acme");
    screen.press("Remove");
    screen.wait_until(|screen| !screen.has("Working...") && !screen.has("Remove acme"));
    assert!(screen.has("This computer"));
    assert_eq!(Ok(vec![]), host.servers().await);
    tokio::join!(host.stop(), there.stop());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_history_can_be_filtered() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    let host = store.start().await;
    host.history.add(&AccessEvent { folder: "C:/work/shop".into(), ..event("claude.exe") }).unwrap();
    host.history.add(&AccessEvent { secret: "web/gitlab".into(), kind: AccessKind::Denied, ..event("node.exe") }).unwrap();
    let news = Arc::new(AtomicU64::new(0));
    let wanted = Arc::new(Mutex::new(None));
    let (link, messages) = Link::new(egui::Context::default(), tokio::runtime::Handle::current());
    let mut screen = Screen::new(HistoryWindow::new(link, host.clone(), news.clone(), wanted.clone()));
    assert!(screen.has("claude.exe") && screen.has("node.exe") && screen.has("DENIED"));
    screen.0.get_by_role(egui::Role::TextInput).focus();
    screen.0.run_steps(2);
    screen.0.get_by_role(egui::Role::TextInput).type_text("SHOP acme");
    screen.steps();
    assert!(screen.has("claude.exe") && !screen.has("node.exe"));
    // new lines come by themselves
    host.history.add(&AccessEvent { folder: "C:/work/shop".into(), ..event("curl.exe") }).unwrap();
    news.fetch_add(1, Ordering::Relaxed);
    screen.steps();
    assert!(screen.has("curl.exe"));
    // chosen in the corner window, while this one is open
    *wanted.lock().unwrap() = Some("web/gitlab".into());
    screen.steps();
    assert!(screen.has("node.exe") && !screen.has("curl.exe"));
    screen.0.get_by_label("web/gitlab").click();
    screen.steps();
    assert!(matches!(messages.try_recv(), Ok(Msg::Details(e, 1)) if e.secret == "web/gitlab" && e.kind == AccessKind::Denied));
    host.stop().await;
}

#[tokio::test]
async fn a_line_of_the_history_tells_all_that_is_known() {
    let (link, messages) = Link::new(egui::Context::default(), tokio::runtime::Handle::current());
    let read = AccessEvent { kind: AccessKind::Read, always: true, folder: "C:/work/shop".into(), program: "node".into(), why: "deploy the shop".into(), ..event("claude.exe (signed by Example)") };
    let open = |e: &AccessEvent, count, is_covered| Screen::new(EventWindow::new(link.clone(), e.clone(), count, is_covered));
    let mut screen = open(&read, 3, true);
    for text in ["acme/jira", "read, always allowed, 3 times", "did not ask", "Last time", "claude.exe (signed by Example)", "bash < claude", "C:/work/shop", "deploy the shop"] {
        assert!(screen.has(text), "{text}");
    }
    screen.press("History");
    assert!(screen.is_open() && matches!(messages.try_recv(), Ok(Msg::History(filter)) if filter == "acme/jira"));
    open(&AccessEvent { signs: Some(Signs::File { namespace: "git".into() }), ..read.clone() }, 1, false).press("History");
    assert!(matches!(messages.try_recv(), Ok(Msg::SshUses(e)) if e.secret == "acme/jira"));
    screen.press("Take back");
    assert!(!screen.is_open() && matches!(messages.try_recv(), Ok(Msg::TakeBack(e)) if *e == read));

    assert!(!open(&read, 1, true).has("can not see which one asks") && open(&AccessEvent { go_between: true, ..read.clone() }, 1, true).has("can not see which one asks"));
    // a login: the server is what it is about, and the key and the other names stand on their own
    let server = Signs::Login { user: "deploy".into(), host_key: "SHA256:made-up".into(), host: "web.example.com, web.lan".into(), name: String::new() };
    let login = AccessEvent { signs: Some(server), secret: "acme/web-ssh".into(), ..read.clone() };
    let mut screen = open(&login, 1, true);
    for text in ["logs in, always allowed", "User", "deploy", "SSH key", "acme/web-ssh", "Server", "web.example.com, web.lan", "Server ID", "SHA256:made-up"] {
        assert!(screen.0.query_by_label(text).is_some(), "{text}");
    }
    // the owner's own name for it
    screen.0.get_by_label("Give it a name...").click();
    screen.steps();
    let wanted = ServerToName { ids: vec!["SHA256:made-up".into()], name: String::new(), known_as: "web.example.com, web.lan".into() };
    assert!(screen.is_open() && matches!(messages.try_recv(), Ok(Msg::NameServer(server)) if server == wanted));
    screen.0.state_mut().0.server_named(&wanted.ids, "The web shop");
    screen.steps();
    for text in ["Server", "Known as", "web.example.com, web.lan", "Change the name..."] {
        assert!(screen.0.query_by_label(text).is_some(), "{text}");
    }
    assert!(screen.has("The web shop") && !screen.has("Give it a name"));
    assert!(!open(&read, 1, true).has("SSH key") && !open(&read, 1, true).has("name..."));
    let mut screen = open(&AccessEvent { kind: AccessKind::Denied, always: false, ..read }, 1, false);
    assert!(screen.has("DENIED") && !screen.has("times") && !screen.has("did not ask") && !screen.has("Take back"));
    screen.press("Close");
    assert!(!screen.is_open());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_secrets_are_listed_with_what_became_of_them() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    store.owner.say(Answer::Always);
    let host = store.start().await;
    let page = store.page(&host).await;
    for (record, about) in [("acme/gitlab", "Token of the build machine, reads packages"), ("acme/jira", "Reads the tickets of all projects"), ("web/hosting", ""), ("notes", "")] {
        write(&page, record, "fake-value").await;
        if !about.is_empty() {
            page.post(&format!("secrets/metadata/{record}"), serde_json::json!({ "custom_metadata": { "description": about, "site": format!("https://{}.example.com", record.replace('/', "-")) } })).await.unwrap();
        }
    }
    std::fs::write(store.data.root().join("clients.json"), r#"{"default":["*"],"robot":["acme/git*"]}"#).unwrap();
    let ago = |days, record: &str, app: &str| AccessEvent { time: (chrono::Local::now() - chrono::TimeDelta::days(days)).fixed_offset(), kind: AccessKind::Read, secret: record.into(), ..event(app) };
    // the old lines come first, as in a history that grew by itself
    let grown = std::fs::read(store.data.root().join("history.jsonl")).unwrap();
    std::fs::remove_file(store.data.root().join("history.jsonl")).unwrap();
    for e in [ago(45, "acme/jira", "node.exe"), ago(20, "acme/jira", "node.exe"), ago(3, "acme/gitlab", "python.exe"), AccessEvent { server: "work".into(), ..ago(1, "acme/gitlab", "other.exe") }] {
        host.history.add(&e).unwrap();
    }
    std::io::Write::write_all(&mut std::fs::OpenOptions::new().append(true).open(store.data.root().join("history.jsonl")).unwrap(), &grown).unwrap();
    let order = Order { client: "default".into(), ..Default::default() };
    assert!(matches!(Door::new(&store.data).unwrap().read(&order, &["acme/jira".into()]).await, Ok(ReadOutcome::Values(_))));
    let lines = all_lines(&host).len();

    let (link, messages) = Link::new(egui::Context::default(), tokio::runtime::Handle::current());
    let news = Arc::new(AtomicU64::new(0));
    let home = store.data.root().join("home");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh").join("config"), "Host web\n  HostName web.example.com\n  User deploy\n  IdentityFile ~/.ssh/web\nHost nas\n  IdentityFile ~/.ssh/nas\n").unwrap();
    let mut screen = Screen::new(SecretsWindow::new(link, host.clone(), home.clone(), news.clone()));
    screen.wait_for("Reads the tickets");
    assert!(screen.has("Without a company") && screen.has("3 days ago") && screen.has("never") && screen.has("1 program"));

    screen.press("acme/gitlab");
    assert!(screen.has("by python.exe") && screen.has("once in 7 days, 1 in 30 days") && screen.has("robot"));
    screen.press("web/hosting");
    assert!(screen.has("never since") && screen.has("No description") && !screen.has("robot"));
    screen.press("acme/jira");
    assert!(screen.has("once in 7 days, 2 in 30 days") && screen.has(", always") && screen.has("https://acme-jira.example.com"));
    assert!(!screen.has("fake-value"));
    screen.press("History");
    assert!(matches!(messages.try_recv(), Ok(Msg::History(filter)) if filter == "acme/jira"));
    screen.press("Value...");
    assert!(matches!(messages.try_recv(), Ok(Msg::Menu(Menu::Page))));
    screen.0.get_by_label("Copy the name").click();
    assert_eq!("acme/jira", screen.copied());
    screen.0.get_by_role_and_label(egui::Role::Button, "web/hosting").click_secondary();
    screen.steps();
    screen.0.get_by_role_and_label(egui::Role::Button, "Copy the name").click();
    assert_eq!("web/hosting", screen.copied());

    screen.0.get_by_role(egui::Role::TextInput).focus();
    screen.0.run_steps(2);
    screen.0.get_by_role(egui::Role::TextInput).type_text("BUILD");
    screen.steps();
    assert!(screen.has("acme/gitlab") && !screen.has("web/hosting"));

    screen.0.key_combination_modifiers(egui::Modifiers::COMMAND, &[Key::A]);
    screen.0.run_steps(2);
    screen.key(Key::Delete);
    screen.0.get_by_label("Not read in 30 days").click();
    screen.steps();
    assert!(screen.has("web/hosting") && !screen.has("acme/gitlab"));
    screen.0.get_by_label("Not read in 30 days").click();
    screen.steps();

    screen.0.set_size(egui::vec2(1200.0, 600.0)); // as it opens: all columns fit beside the details
    screen.steps();

    // by a column the companies are gone; the second click turns the order round
    let in_order = |screen: &Screen, names: &[&str]| {
        let tops: Vec<_> = names.iter().map(|name| screen.0.get_by_role_and_label(egui::Role::Button, name).rect().top()).collect();
        tops.is_sorted()
    };
    assert!(in_order(&screen, &["acme/gitlab", "acme/jira", "web/hosting", "notes"]) && screen.has("Without a company"));
    for (column, names) in [("Access", ["acme/jira", "acme/gitlab"]), ("Site", ["acme/gitlab", "acme/jira"]), ("Last read", ["acme/jira", "acme/gitlab"]), ("Reads without asking", ["acme/jira", "acme/gitlab"]), ("Secret", ["acme/gitlab", "acme/jira"])] {
        screen.0.get_by_label(column).click();
        screen.steps();
        assert!(in_order(&screen, &names) && screen.has("Without a company") == (column == "Secret"), "{column}");
        if column != "Secret" {
            assert!(in_order(&screen, &[names[1], "web/hosting"]), "{column}");
        }
        screen.0.get_by_label(column).click();
        screen.steps();
        assert!(in_order(&screen, &[names[1], names[0]]), "{column}, turned round");
    }
    screen.0.get_by_label("Secret").click();
    screen.steps();

    // looking is no news
    assert_eq!(lines, all_lines(&host).len());

    // the SSH keys with their servers
    let public = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa0MuJ2e2gKTKqu+UUO";
    page.post("secrets/data/acme/web-ssh", serde_json::json!({ "data": { "ssh-private-key": "fake-value" } })).await.unwrap();
    page.post("secrets/metadata/acme/web-ssh", serde_json::json!({ "custom_metadata": { "description": "Servers of the web shop", "ssh-public-key": public } })).await.unwrap();
    let signs = Signs::Login { user: "deploy".into(), host_key: "SHA256:made-up".into(), host: "web.example.com".into(), name: String::new() };
    let as_root = Signs::Login { user: "root".into(), host_key: "SHA256:made-up".into(), host: String::new(), name: String::new() };
    // the same login again, when known_hosts had another name for the server
    let older = Signs::Login { user: "deploy".into(), host_key: "SHA256:made-up".into(), host: "192.0.2.1".into(), name: String::new() };
    for (days, signs, app) in [(4, older, "older.exe"), (3, as_root, "as-root.exe")] {
        host.history.add(&AccessEvent { signs: Some(signs), ..ago(days, "acme/web-ssh", app) }).unwrap();
    }
    host.history.add(&AccessEvent { signs: Some(signs.clone()), ..ago(2, "acme/web-ssh", "ssh.exe") }).unwrap();
    host.history.add(&AccessEvent { signs: Some(Signs::File { namespace: "git".into() }), kind: AccessKind::Denied, ..ago(1, "acme/web-ssh", "git.exe") }).unwrap();
    for (kind, record, app) in [(AccessKind::Read, "acme/web-ssh-2", "other-key.exe"), (AccessKind::Ask, "acme/web-ssh", "only-asked.exe"), (AccessKind::TakenBack, "acme/web-ssh", "taken-back.exe")] {
        host.history.add(&AccessEvent { signs: Some(signs.clone()), kind, ..ago(1, record, app) }).unwrap();
    }
    news.fetch_add(1, Ordering::Relaxed);
    let wanted = Arc::new(Mutex::new(None));
    let (link, ssh_messages) = Link::new(egui::Context::default(), tokio::runtime::Handle::current());
    let mut ssh = Screen::new(SshWindow::new(link, host.clone(), home.clone(), news.clone(), wanted.clone()));
    ssh.0.set_size(egui::vec2(1100.0, 600.0));
    ssh.wait_for("acme/web-ssh");
    for (file, text) in [("web", "made up"), ("web.pub", public), ("nas", "made up")] {
        std::fs::write(home.join(".ssh").join(file), text).unwrap();
    }
    ssh.0.get_by_label("Keys").click();
    ssh.wait_for("Also still a file"); // what was known before is shown first
    assert!(ssh.has("Servers of the web shop") && ssh.has("deploy@web.example.com") && ssh.has("2 days ago") && ssh.has("nobody"));
    assert!(ssh.has("Also still a file, which programs can use without KeyKnock: ~/.ssh/web") && ssh.has("~/.ssh/nas") && ssh.has("which key it is"));
    assert!(!ssh.has("web/hosting"));
    ssh.0.get_by_label("Copy the name").click();
    assert_eq!("acme/web-ssh", ssh.copied());
    // the owner's names for a server, and for the key
    ssh.0.query_all_by_label("Name...").next().unwrap().click();
    ssh.steps();
    let Ok(Msg::NameServer(server)) = ssh_messages.try_recv() else { panic!("no window for the name") };
    assert_eq!(["SHA256:made-up"], *server.ids);
    let (link, name_messages) = Link::new(egui::Context::default(), tokio::runtime::Handle::current());
    let mut name = Screen::new(NameWindow::new(link, host.clone(), server.clone()));
    assert!(name.has(&server.known_as));
    name.fill("Name", &"long".repeat(11));
    name.press("Save");
    name.wait_for("40 is the most");
    name.fill("Name", "The web shop");
    name.press("Save");
    name.wait_until(|name| !name.is_open());
    assert!(matches!(name_messages.try_recv(), Ok(Msg::ServerNamed(ids, name)) if ids == server.ids && name == "The web shop"));
    page.send(reqwest::Method::PATCH, "secrets/metadata/acme/web-ssh", Some(&serde_json::json!({ "custom_metadata": { "access": "All servers of the shop" } }))).await.unwrap();
    news.fetch_add(1, Ordering::Relaxed);
    ssh.wait_for("All servers of the shop");
    assert!(ssh.0.query_all_by_label("The web shop").next().is_some() && ssh.has("deploy@web.example.com") && ssh.0.query_by_label("acme/web-ssh").is_some());
    // the same name for another server, and for two keys at once: said first
    let two = ServerToName { ids: vec!["SHA256:other".into(), "SHA256:third".into()], name: String::new(), known_as: "web2.example.com".into() };
    let mut name = Screen::new(NameWindow::new(Link::new(egui::Context::default(), tokio::runtime::Handle::current()).0, host.clone(), two.clone()));
    assert!(name.has("It had 2 different keys at its logins, and the name is for all of them: SHA256:other, SHA256:third"));
    name.fill("Name", "the web-shop");
    name.press("Save");
    name.wait_for("Another server is called so");
    name.press("Save");
    name.wait_until(|name| !name.is_open());
    assert!(host.name_server(&two.ids, "", false).await.unwrap());
    // and back, for what follows
    assert!(host.name_server(&server.ids, "", false).await.unwrap());
    page.send(reqwest::Method::PATCH, "secrets/metadata/acme/web-ssh", Some(&serde_json::json!({ "custom_metadata": { "access": null } }))).await.unwrap();
    news.fetch_add(1, Ordering::Relaxed);
    ssh.wait_until(|ssh| !ssh.has("The web shop") && !ssh.has("All servers of the shop"));
    let lines = all_lines(&host).len();
    ssh.0.get_by_role(egui::Role::TextInput).focus();
    ssh.0.run_steps(2);
    ssh.0.get_by_role(egui::Role::TextInput).type_text("SHOP");
    ssh.steps();
    assert!(ssh.has("web.example.com") && !ssh.has("~/.ssh/nas"));

    // who used them: of one server, and of a key; a secret is not among them
    ssh.0.get_by_label("web").click();
    ssh.steps();
    assert!(ssh.has("Used for") && ssh.has("Started by") && ssh.has("web.example.com (user deploy)") && ssh.has("ssh.exe") && ssh.has("bash < claude") && !ssh.has("signatures for git") && !ssh.has("other-key.exe"));
    assert!(ssh.has("Only for web with the key acme/web-ssh") && ssh.has("older.exe") && !ssh.has("as-root.exe"));
    ssh.0.get_by_label("web.example.com (user deploy)").click();
    ssh.steps();
    assert!(matches!(ssh_messages.try_recv(), Ok(Msg::Details(e, 1)) if e.secret == "acme/web-ssh"));
    ssh.0.get_by_label("Keys").click();
    ssh.steps();
    ssh.0.get_by_label("acme/web-ssh").click();
    ssh.steps();
    assert!(ssh.has("web.example.com (user deploy)") && ssh.has("signatures for git") && ssh.has("DENIED") && !ssh.has("acme/jira"));
    assert!(!ssh.has("other-key.exe") && !ssh.has("only-asked.exe") && !ssh.has("taken-back.exe"));
    let top = |text| ssh.0.get_by_label(text).rect().top();
    assert!(top("signatures for git") < top("web.example.com (user deploy)"), "the newest first");
    // from the corner window
    *wanted.lock().unwrap() = Some(AccessEvent { signs: Some(Signs::File { namespace: "git".into() }), ..ago(1, "acme/web-ssh", "git.exe") });
    ssh.steps();
    assert!(ssh.has("Only for signatures for git with the key acme/web-ssh") && ssh.has("DENIED") && !ssh.has("web.example.com (user deploy)"));
    ssh.0.get_by_label("Show all").click();
    ssh.steps();
    assert!(ssh.has("web.example.com (user deploy)") && ssh.has("other-key.exe") && !ssh.has("Only for"));
    ssh.0.get_by_role(egui::Role::TextInput).focus();
    ssh.0.run_steps(2);
    ssh.0.get_by_role(egui::Role::TextInput).type_text("no such");
    ssh.steps();
    assert!(ssh.has("None like that") && !ssh.has("web.example.com (user deploy)"));

    // that neither, and a new record comes by itself
    assert_eq!(lines, all_lines(&host).len());
    write(&page, "acme/build-two", "fake-value").await;
    news.fetch_add(1, Ordering::Relaxed);
    screen.wait_for("acme/build-two");
    assert!(!screen.has("web-ssh")); // the SSH keys are only in their own window

    // an ask rule is stronger than "always", not than "for an hour", and two permissions of one program are one program
    page.post(setup::RULES_PATH, serde_json::json!({ "data": { "patterns": ["acme/jira"] } })).await.unwrap();
    host.reload_rules().await.unwrap();
    news.fetch_add(1, Ordering::Relaxed);
    screen.wait_for("asks every time");
    assert!(!screen.has("1 program"));
    store.owner.say(Answer::CompanyForAnHour);
    assert!(matches!(Door::new(&store.data).unwrap().read(&order, &["acme/jira".into()]).await, Ok(ReadOutcome::Values(_))));
    screen.steps();
    assert_eq!(2, host.permissions().len());
    assert!(screen.has("1 program") && !screen.has("2 programs") && !screen.has("asks every time"));

    // a problem that is over goes away by itself
    let clients = store.data.root().join("clients.json");
    std::fs::write(&clients, "broken").unwrap();
    let mut screen = Screen::new(SecretsWindow::new(Link::new(egui::Context::default(), tokio::runtime::Handle::current()).0, host.clone(), home, news));
    screen.wait_for("It failed");
    std::fs::write(&clients, "{}").unwrap();
    screen.wait_for("acme/build-two");
    host.stop().await;
}

#[test]
fn the_second_click_of_a_double_click_answers_nothing() {
    let ask = || {
        let (reply, answer) = Reply::new();
        (Ask::new(ReadQuestion { event: event("C:\\tools\\tool.exe"), records: vec!["acme/jira".into()], about: Default::default(), sites: Default::default(), access: Default::default(), on_server: false, every_time: false, may_remember: true, waits: Waits::default(), reply }, 60), answer)
    };
    let (below, mut answer) = ask();
    let mut screen = Screen::new(below);
    std::thread::sleep(A_WHILE);
    screen.steps();
    crate::question::closed(&screen.0.ctx); // the one that lay over it
    screen.press("Allow once");
    assert_eq!(Err(TryRecvError::Empty), answer.try_recv());
    std::thread::sleep(A_WHILE);
    screen.steps();
    screen.press("Allow once");
    assert_eq!(Ok(Answer::Once), answer.try_recv());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_typed_phrase_does_not_come_back() {
    let folder = tempfile::tempdir().unwrap();
    let mut screen = Screen::new(UnlockWindow::new(link(), DataFolder::new(folder.path().join("store")).unwrap(), Settings::default()));
    screen.fill("Recovery phrase", "five made up words here");
    let undo = |screen: &mut Screen| {
        std::thread::sleep(Duration::from_millis(1100)); // egui keeps a text that has not changed for a second
        screen.0.run_steps(90);
        screen.0.key_combination_modifiers(egui::Modifiers::COMMAND, &[Key::Z]);
        screen.steps();
        screen.0.get_by_role_and_label(egui::Role::TextInput, "Recovery phrase").value().unwrap_or_default()
    };
    screen.fill("Recovery phrase", "x");
    assert_eq!("x", undo(&mut screen));
}

#[test]
fn a_game_takes_the_questions_off_the_screen() {
    let (reply, mut answer) = Reply::new();
    let question = ReadQuestion { event: event("C:\\tools\\tool.exe"), records: vec!["acme/jira".into()], about: Default::default(), sites: Default::default(), access: Default::default(), on_server: false, every_time: false, may_remember: true, waits: Waits::default(), reply };
    let mut windows = crate::windows::Windows::default();
    windows.ask("a question", "tool.exe, acme/jira".into(), Box::new(Ask::new(question, 60)));
    assert!(windows.has_questions());
    assert_eq!(["tool.exe, acme/jira"], *windows.refuse_questions());
    assert!(!windows.has_questions());
    assert_eq!(Err(TryRecvError::Closed), answer.try_recv());
}

#[test]
fn a_question_waits_and_says_when_its_program_is_gone() {
    let (reply, mut answer) = Reply::new();
    let waits = Waits(vec![Default::default()]);
    let program = waits.0[0].clone();
    let question = ReadQuestion { event: event("C:\\tools\\tool.exe"), records: vec!["acme/jira".into()], about: Default::default(), sites: Default::default(), access: Default::default(), on_server: false, every_time: false, may_remember: true, waits: waits.clone(), reply };
    let mut screen = Screen::new(Ask::new(question, 0));
    std::thread::sleep(A_WHILE);
    screen.steps();
    assert!(screen.is_open() && !screen.has("No answer in") && !screen.has("does not wait any more"));
    program.cancel();
    screen.steps();
    assert!(screen.is_open() && screen.has("does not wait any more"));
    // the buttons have moved: a click that was on its way does not count
    screen.press("Always allow");
    assert_eq!(Err(TryRecvError::Empty), answer.try_recv());
    std::thread::sleep(A_WHILE);
    screen.steps();
    screen.press("Always allow");
    assert_eq!((false, Ok(Answer::Always)), (screen.is_open(), answer.try_recv()));

    let (reply, _answer) = Reply::new();
    let lines = vec![ChangeLine { action: "new record".into(), what: "acme/jira".into(), weakens: false }];
    let screen = Screen::new(AskChange::new(ChangeQuestion { event: event("C:\\tools\\tool.exe"), lines, waits, reply }, 0));
    assert!(screen.has("Allowed, the change is still made"));
}
