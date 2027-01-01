//! Between the windows (one thread, which must never wait) and everything else (the threads of tokio).

use crate::texts;
use eframe::egui::{Context, Ui, ViewportId};
use keyknock_core::{AccessEvent, ChangeQuestion, Error, Host, ReadQuestion, Result, Signs, TokenQuestion, log};
use std::sync::{Arc, mpsc};
use tokio::runtime::Handle;

pub enum Msg {
    Event(AccessEvent),
    Problem(String),
    /// Of the backups or of the copy outside.
    StateChanged,
    Ask(ReadQuestion),
    Change(ChangeQuestion),
    Token(TokenQuestion),
    Started(Result<Arc<Host>>),
    /// Somebody changed the owner's password in OpenBao.
    OtherPassword,
    Menu(Menu),
    /// The history, only the lines with this text.
    History(String),
    /// Who used the SSH key of this line, for the same.
    SshUses(Box<AccessEvent>),
    /// All about one line of the history, and how often it came.
    Details(Box<AccessEvent>, u32),
    /// The owner wants to give a server of SSH logins a name.
    NameServer(ServerToName),
    /// Servers with these keys are called so now.
    ServerNamed(Vec<String>, String),
    /// The next read like this one asks again.
    TakeBack(Box<AccessEvent>),
    /// OpenBao has ended, KeyKnock may end too.
    Stopped,
}

/// A server of SSH logins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerToName {
    /// Its keys, "SHA256:...".
    pub ids: Vec<String>,
    /// What the owner calls it now, or empty.
    pub name: String,
    /// Its names in the files of ssh, or empty.
    pub known_as: String,
}

impl ServerToName {
    /// `None`: no login, or the program did not tell the server.
    pub fn of(signs: Option<&Signs>) -> Option<ServerToName> {
        match signs? {
            Signs::Login { host_key, host, name, .. } if !host_key.is_empty() => Some(ServerToName { ids: vec![host_key.clone()], name: name.clone(), known_as: host.clone() }),
            _ => None,
        }
    }
}

/// An open window goes on with the new name.
pub fn rename(signs: Option<&mut Signs>, ids: &[String], new: &str) {
    if let Some(Signs::Login { host_key, name, .. }) = signs
        && ids.contains(host_key)
    {
        *name = new.into();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Menu {
    Secrets,
    SshKeys,
    History,
    Page,
    Permissions,
    Settings,
    Quiet,
    /// Asks first.
    Exit,
    ExitNow,
}

impl Menu {
    pub const ALL: [(Menu, &str); 8] = [
        (Menu::Secrets, "Secrets"),
        (Menu::SshKeys, "SSH keys"),
        (Menu::History, "History"),
        (Menu::Page, "Values and rights (OpenBao page)"),
        (Menu::Permissions, "Permissions..."),
        (Menu::Settings, "Settings..."),
        (Menu::Quiet, "Do not disturb"),
        (Menu::Exit, "Exit"),
    ];
}

#[derive(Clone)]
pub struct Link {
    pub ctx: Context,
    pub runtime: Handle,
    to_app: mpsc::Sender<Msg>,
}

impl Link {
    pub fn new(ctx: Context, runtime: Handle) -> (Link, mpsc::Receiver<Msg>) {
        let (to_app, messages) = mpsc::channel();
        (Link { ctx, runtime, to_app }, messages)
    }

    pub fn send(&self, message: Msg) {
        let _ = self.to_app.send(message); // KeyKnock is ending
        self.ctx.request_repaint_of(ViewportId::ROOT);
    }
}

impl Msg {
    /// What came before this line. SSH keys have a window of their own.
    pub fn before(e: &AccessEvent) -> Msg {
        if e.signs.is_some() {
            return Msg::SshUses(e.clone().into());
        }
        Msg::History(texts::subject(e).trim_end_matches('*').into()) // "acme/*" was allowed for an hour
    }
}

impl keyknock_core::Ui for Link {
    fn event(&self, e: &AccessEvent) {
        self.send(Msg::Event(e.clone()));
    }

    fn problem(&self, text: &str) {
        self.send(Msg::Problem(text.into()));
    }

    fn state_changed(&self) {
        self.send(Msg::StateChanged);
    }

    fn ask(&self, question: ReadQuestion) {
        self.send(Msg::Ask(question));
    }

    fn ask_change(&self, question: ChangeQuestion) {
        self.send(Msg::Change(question));
    }

    fn ask_token(&self, question: TokenQuestion) {
        self.send(Msg::Token(question));
    }
}

type Done<W> = Box<dyn FnOnce(&mut W) + Send>;

/// The slow work of a window, one at a time, and the line that tells about it. `W` is the window.
pub struct Work<W> {
    running: Option<mpsc::Receiver<Result<Done<W>>>>,
    /// The text, and whether it is a problem.
    pub line: (String, bool),
}

impl<W> Default for Work<W> {
    fn default() -> Work<W> {
        Work { running: None, line: Default::default() }
    }
}

impl<W: 'static> Work<W> {
    /// Runs something in the background. `done` runs in the window, only when it worked.
    pub fn start<T: Send + 'static>(
        &mut self, link: &Link, ui: &Ui, text: &str, work: impl Future<Output = Result<T>> + Send + 'static, done: impl FnOnce(&mut W, T) + Send + 'static,
    ) {
        let (sender, receiver) = mpsc::channel();
        let (ctx, window) = (link.ctx.clone(), ui.ctx().viewport_id());
        link.runtime.spawn(async move {
            let result = work.await.map(|value| Box::new(move |w: &mut W| done(w, value)) as Done<W>);
            let _ = sender.send(result);
            ctx.request_repaint_of(window);
        });
        self.running = Some(receiver);
        self.line = (text.into(), false);
    }

    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// Call it at the start of every frame, and what it gives back with the window.
    #[must_use]
    pub fn finished(&mut self) -> Option<Done<W>> {
        let result = match self.running.as_ref()?.try_recv() {
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => Err(Error::State("this is a mistake in KeyKnock".into())),
            Ok(result) => result,
        };
        self.running = None;
        self.line = Default::default();
        match result {
            Ok(done) => return Some(done),
            Err(x @ (Error::WrongPhrase | Error::OtherPassword | Error::BadInput(_))) => {
                log::info(&format!("Refused in a window: {x}"));
                self.problem(x);
            }
            Err(x) => {
                log::error("Failed in a window", &x);
                self.problem(format!("It failed: {x}\nDetails are in KeyKnock's log."));
            }
        }
        None
    }

    pub fn problem(&mut self, text: impl ToString) {
        self.line = (text.to_string(), true);
    }

    pub fn note(&mut self, text: impl ToString) {
        self.line = (text.to_string(), false);
    }
}
