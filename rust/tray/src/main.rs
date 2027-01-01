//! KeyKnock: the icon near the clock and its windows. While it runs, OpenBao runs; when it exits, no secret is given out.
#![windows_subsystem = "windows"]

mod corner;
mod details;
mod history;
mod icon;
mod link;
mod look;
mod name_window;
mod phrase_pages;
mod question;
mod quiet;
mod secrets;
mod outside_page;
mod servers_page;
mod settings;
mod setup;
mod ssh_window;
mod system;
#[cfg(test)]
mod tests;
mod windows;

use corner::Corner;
use eframe::egui::{self, ViewportBuilder, ViewportCommand, ViewportId};
use icon::{Look, Tray};
use keyknock_core::{AccessEvent, AccessKind, DataFolder, Error, Host, Result, log, texts};
use link::{Link, Menu, Msg};
use quiet::Quiet;
use settings::{Page, SettingsWindow, Wanted};
use setup::{Message, SetupWindow, UnlockWindow};
use std::fs::TryLockError;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}, mpsc};
use std::time::Duration;
use windows::{Kind, Windows};

/// The installer finds a running KeyKnock by it and asks it to close, see `installer/keyknock.iss`.
const MAIN_WINDOW: &str = "KeyKnock in the background";
/// "directx" on Windows: do not even try OpenGL. KeyKnock sets it for itself; also for a computer whose OpenGL draws nonsense.
const DRAW_VARIABLE: &str = "KEYKNOCK_DRAW";
const DIRECTX: &str = "directx";

fn main() {
    // a mistake must not look like a silent exit; the log has it already
    match std::panic::catch_unwind(run) {
        Ok(Ok(())) => {}
        Ok(Err(x)) => {
            log::error("KeyKnock stopped", &*x);
            message(&format!("KeyKnock stopped: {x}"));
        }
        Err(_) => message("KeyKnock stopped because of a mistake in it. Nobody gets a secret until you start it again. Details are in KeyKnock's log."),
    }
}

/// Before there are windows of our own, and when they are the problem.
fn message(text: &str) {
    rfd::MessageDialog::new().set_title("KeyKnock").set_description(text).show();
}

fn run() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let data = DataFolder::usual()?;
    log::open(&data);
    system::no_libraries_of_this_folder();
    let from_variable = std::env::var_os("KEYKNOCK_DATA").is_some_and(|d| !d.is_empty());
    let program = std::env::current_exe().unwrap_or_default();
    log::info(&format!(
        "KeyKnock {} starts: {}, data folder {}{}, set up: {}",
        env!("CARGO_PKG_VERSION"),
        program.display(),
        data.root().display(),
        if from_variable { " (from KEYKNOCK_DATA)" } else { "" },
        data.is_set_up()
    ));
    std::panic::set_hook(Box::new(|x| log::warn(&format!("A mistake in KeyKnock: {x}"))));

    // the system gives the lock back however KeyKnock ends
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(data.running_lock_file())?;
    let mut result = lock.try_lock();
    for _ in 0..5 {
        // "kk status" holds it for a moment when it looks whether KeyKnock runs
        if matches!(result, Err(TryLockError::WouldBlock)) {
            std::thread::sleep(Duration::from_millis(100));
            result = lock.try_lock();
        }
    }
    match result {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            log::info("Another KeyKnock already runs with this data folder; this one exits");
            message("KeyKnock is already running: its key icon is near the clock (maybe under the ^ arrow), or one of its windows waits for you.");
            return Ok(());
        }
        Err(TryLockError::Error(x)) => return Err(x.into()),
    }

    let runtime = tokio::runtime::Runtime::new()?;
    let handle = runtime.handle().clone();
    // eframe wants a main window. It lies outside the screen and hides itself with its first frame.
    let main_window = ViewportBuilder::default().with_title(MAIN_WINDOW).with_visible(false).with_active(false).with_taskbar(false).with_decorations(false);
    let main_window = main_window.with_transparent(true).with_inner_size([1.0, 1.0]).with_position([-32000.0, -32000.0]);
    let options = eframe::NativeOptions { viewport: main_window, renderer: eframe::Renderer::Glow, ..Default::default() };
    let is_second_way = std::env::var(DRAW_VARIABLE).is_ok_and(|way| way == DIRECTX);
    #[cfg(windows)]
    let options = if is_second_way { with_directx(options) } else { options };
    let has_begun = std::cell::Cell::new(false);
    let app = |cc: &eframe::CreationContext| {
        has_begun.set(true);
        Ok(Box::new(App::new(cc.egui_ctx.clone(), handle, data, from_variable)) as Box<dyn eframe::App>)
    };
    // some of what can go wrong with OpenGL is an error of eframe, and some a panic in it
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| eframe::run_native("KeyKnock", options, Box::new(app))));
    if cfg!(windows) && !matches!(result, Ok(Ok(()))) && !has_begun.get() && !is_second_way {
        log::warn(&format!("OpenGL does not work here, KeyKnock starts again with DirectX{}", if let Ok(Err(x)) = &result { format!(": {x}") } else { String::new() }));
        drop(lock);
        std::process::Command::new(program).env(DRAW_VARIABLE, DIRECTX).spawn()?;
        return Ok(());
    }
    result.unwrap_or_else(|x| std::panic::resume_unwind(x))?;
    log::info("KeyKnock exits");
    Ok(())
}

/// For a Windows without a driver for OpenGL, or where it is not ready yet, as in a virtual machine that has just started. Windows brings a DirectX that
/// needs no graphics card. It is not the usual way, because it takes more memory.
#[cfg(windows)]
fn with_directx(mut options: eframe::NativeOptions) -> eframe::NativeOptions {
    log::info("Windows are drawn with DirectX");
    let mut setup = eframe::egui_wgpu::WgpuSetupCreateNew::without_display_handle();
    setup.instance_descriptor.backends = wgpu::Backends::DX12;
    setup.instance_descriptor.backend_options.dx12.presentation_system = wgpu::Dx12SwapchainKind::DxgiFromVisual; // or nothing is transparent
    setup.power_preference = wgpu::PowerPreference::LowPower;
    options.wgpu_options.wgpu_setup = setup.into();
    options.renderer = eframe::Renderer::Wgpu;
    options
}

struct App {
    link: Link,
    messages: mpsc::Receiver<Msg>,
    data: DataFolder,
    from_variable: bool,
    tray: Option<Tray>,
    windows: Windows,
    corner: Corner,
    quiet: Quiet,
    /// `None`: not running yet, or not any more.
    host: Option<Arc<Host>>,
    /// Counts the lines of the history.
    news: Arc<AtomicU64>,
    /// What the history window is to show.
    filter: Arc<Mutex<Option<String>>>,
    /// What the window with the SSH keys is to show.
    ssh_wanted: Arc<Mutex<Option<AccessEvent>>>,
    wanted: Wanted,
    /// The main window; eframe shows it after its first frame.
    is_hidden: bool,
    is_stopping: bool,
    is_over: bool,
}

impl App {
    fn new(ctx: egui::Context, runtime: tokio::runtime::Handle, data: DataFolder, from_variable: bool) -> App {
        look::set_up(&ctx);
        let (link, messages) = Link::new(ctx, runtime);
        let settings = data.load_settings().unwrap_or_default(); // when that fails, begin() says so
        let corner = Corner::new(link.clone());
        let mut app = App {
            link,
            messages,
            data,
            from_variable,
            tray: None,
            windows: Windows::default(),
            corner,
            quiet: Quiet::new(settings.quiet_in_full_screen),
            host: None,
            news: Arc::default(),
            filter: Arc::default(),
            ssh_wanted: Arc::default(),
            wanted: Wanted::default(),
            is_hidden: false,
            is_stopping: false,
            is_over: false,
        };
        if let Err(x) = app.begin() {
            app.failed(&x);
        }
        app
    }

    /// The store opens and KeyKnock runs, or a window helps to get there.
    fn begin(&mut self) -> Result<()> {
        let mut settings = self.data.load_settings()?;
        let (link, data) = (self.link.clone(), self.data.clone());
        if !self.data.is_set_up() {
            log::info("No store yet: showing the setup window");
            self.windows.show(&self.link.ctx, Kind::Setup, "KeyKnock: first setup", [640.0, 440.0], || Box::new(SetupWindow::new(link, data, settings)));
            return Ok(());
        }
        if self.data.is_lost() {
            self.windows.show(&self.link.ctx, Kind::Setup, "KeyKnock: the secrets are gone", [640.0, 440.0], || Box::new(SetupWindow::lost(link, data, settings)));
            return Ok(());
        }
        // before anything gets the key of the store, also the unlock window
        settings.bao_path = keyknock_core::setup::current_bao(&settings.bao_path);
        let Some(key) = self.data.open()? else {
            log::info("Waiting for the recovery phrase");
            self.windows.show(&self.link.ctx, Kind::Unlock, "KeyKnock", [640.0, 330.0], || Box::new(UnlockWindow::new(link, data, settings)));
            return Ok(());
        };
        if system::is_installed() && !self.from_variable {
            system::take_over_autostart();
        }
        self.tray = Tray::new(&self.link);
        self.link.runtime.spawn(system::show_icon_near_clock());
        self.link.runtime.spawn(async move {
            let ui = Arc::new(link.clone());
            let started = tokio::spawn(async move { Host::start(&data, &settings, key, ui).await }).await;
            link.send(Msg::Started(started.unwrap_or_else(|x| Err(Error::State(format!("this is a mistake in KeyKnock: {x}"))))));
        });
        Ok(())
    }

    fn failed(&mut self, x: &Error) {
        log::error("KeyKnock could not start", x);
        let text = format!("{x}\n\nDetails are in {}", self.data.app_log_file().display());
        self.windows.show(&self.link.ctx, Kind::Failed, "KeyKnock", [520.0, 200.0], || {
            Box::new(Message { title: "KeyKnock could not start".into(), text, act: None, close: "Exit" })
        });
    }

    fn started(&mut self, host: Arc<Host>) {
        log::info("KeyKnock is running");
        if host.backup().is_none() {
            self.quiet.note("Backups are off. Switch them on in \"Settings\" in the menu of the key icon near the clock.");
        }
        // a store other than the usual one, chosen by a variable of the terminal it was started from
        if self.from_variable {
            self.quiet.note(&format!("Uses the data folder from KEYKNOCK_DATA: {}", self.data.root().display()));
        }
        self.host = Some(host);
        self.show_state();
        if self.tray.is_none() {
            self.menu(Menu::Settings); // the only way to it is a window
        }
    }

    /// The icon says how the backups are, that the audit log does not get out, or that the owner is not to be disturbed.
    fn show_state(&self) {
        let (Some(tray), Some(host)) = (&self.tray, &self.host) else { return };
        let now = chrono::Local::now().fixed_offset();
        let outside = host.outside().and_then(|o| o.problem());
        match host.backup() {
            _ if self.quiet.chosen => tray.set(Look::Quiet, "KeyKnock. Do not disturb: every question is refused"),
            state if state.as_ref().is_none_or(|s| !s.is_problem(now)) && outside.is_some() => tray.set(Look::Warning, &format!("KeyKnock. {}, see the settings", outside.unwrap_or_default())),
            Some(state) => tray.set(if state.is_problem(now) { Look::Warning } else { Look::Usual }, &format!("KeyKnock. {}", state.text(now))),
            None => tray.set(Look::Usual, "KeyKnock. Backups are off"),
        }
    }

    fn take(&mut self, message: Msg) {
        match message {
            Msg::Started(Ok(host)) => self.started(host),
            Msg::Started(Err(x)) => self.failed(&x),
            Msg::Problem(text) => self.quiet.note(&text),
            Msg::StateChanged => {
                self.show_state();
                self.windows.repaint(&self.link.ctx, Kind::Settings);
            }
            Msg::Event(e) => {
                self.news.fetch_add(1, Ordering::Relaxed);
                self.windows.repaint(&self.link.ctx, Kind::History);
                self.windows.repaint(&self.link.ctx, Kind::Secrets);
                self.windows.repaint(&self.link.ctx, Kind::SshKeys);
                self.windows.repaint(&self.link.ctx, Kind::Settings);
                // the question has its own window, and "allowed" is followed by the read itself
                if !matches!(e.kind, AccessKind::Ask | AccessKind::AskChange | AccessKind::Allowed | AccessKind::AllowedByGrant | AccessKind::Backup) && !self.quiet.is_on() {
                    let is_covered = self.is_covered(&e);
                    self.corner.event(e, is_covered);
                }
            }
            // the reply is dropped with the question: no answer
            Msg::Ask(question) if self.quiet.is_on() => self.miss(about(&question.event, &question.records.join(", "))),
            Msg::Change(question) if self.quiet.is_on() => self.miss(about(&question.event, "a change")),
            Msg::Ask(question) => self.windows.ask(&question::Ask::title(&question), about(&question.event, &question.records.join(", ")), Box::new(question::Ask::new(question, self.answer_seconds()).linked(self.link.clone()))),
            Msg::Change(question) => self.windows.ask(&question::AskChange::title(&question), about(&question.event, "a change"), Box::new(question::AskChange::new(question, self.answer_seconds()))),
            Msg::Token(question) if self.quiet.is_on() => self.miss(about(&question.event, "a new token")),
            Msg::Token(question) => self.windows.ask(&question::AskToken::title(&question), about(&question.event, "a new token"), Box::new(question::AskToken::new(question, self.answer_seconds()))),
            Msg::OtherPassword => {
                self.wanted.password();
                self.show_settings();
            }
            Msg::Menu(item) => self.menu(item),
            Msg::History(filter) => {
                *self.filter.lock().unwrap() = Some(filter);
                self.menu(Menu::History);
                self.windows.repaint(&self.link.ctx, Kind::History);
            }
            Msg::SshUses(e) => {
                *self.ssh_wanted.lock().unwrap() = Some(*e);
                self.menu(Menu::SshKeys);
                self.windows.repaint(&self.link.ctx, Kind::SshKeys);
            }
            Msg::Details(e, count) => {
                let (ctx, link) = (self.link.ctx.clone(), self.link.clone());
                let is_covered = self.is_covered(&e);
                self.windows.forget(Kind::Event); // another line may be in it
                self.windows.show(&ctx, Kind::Event, "KeyKnock: details", [560.0, 320.0], || Box::new(details::EventWindow::new(link, *e, count, is_covered)));
                ctx.send_viewport_cmd_to(windows::id(Kind::Event), ViewportCommand::Focus);
            }
            Msg::NameServer(server) => {
                if let Some(host) = self.host.clone() {
                    let (ctx, link) = (self.link.ctx.clone(), self.link.clone());
                    self.windows.forget(Kind::Name); // another server may be in it
                    self.windows.show(&ctx, Kind::Name, "KeyKnock: name of a server", [460.0, 260.0], || Box::new(name_window::NameWindow::new(link, host, server)));
                    ctx.send_viewport_cmd_to(windows::id(Kind::Name), ViewportCommand::Focus);
                }
            }
            Msg::ServerNamed(ids, name) => self.windows.server_named(&self.link.ctx, &ids, &name),
            Msg::TakeBack(e) => {
                if let Some(host) = self.host.clone() {
                    let link = self.link.clone();
                    self.link.runtime.spawn(async move {
                        if let Err(x) = host.take_back_for(&e).await {
                            log::error("A permission was taken back, but not saved", &x);
                            link.send(Msg::Problem(format!("The permission holds no longer, but that could not be saved: {x}. KeyKnock tries it again.")));
                        }
                    });
                }
            }
            Msg::Stopped => {
                self.windows.close_all();
                self.corner.clear();
                self.is_over = true;
                self.link.ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Close);
            }
        }
    }

    /// A permission lets a read like this pass without a question.
    fn is_covered(&self, e: &AccessEvent) -> bool {
        e.kind == AccessKind::Read && self.host.as_ref().is_some_and(|host| host.is_covered(e))
    }

    fn miss(&mut self, about: String) {
        log::info(&format!("Do not disturb: refused without the owner: {about}"));
        self.quiet.miss(about);
    }

    /// The first question can come before the news that everything runs.
    fn answer_seconds(&self) -> u64 {
        self.data.load_settings().unwrap_or_default().answer_seconds
    }

    fn menu(&mut self, item: Menu) {
        let ctx = self.link.ctx.clone();
        match item {
            Menu::Exit => {
                let link = self.link.clone();
                let exit = Box::new(move || link.send(Msg::Menu(Menu::ExitNow)));
                let text = "While KeyKnock is closed, nobody gets any secret.".into();
                self.windows.show(&ctx, Kind::Message, "KeyKnock", [420.0, 160.0], || {
                    Box::new(Message { title: "Exit KeyKnock?".into(), text, act: Some(("Exit", exit)), close: "Stay" })
                });
            }
            Menu::ExitNow => {
                log::info("Exit chosen in the menu");
                self.stop();
            }
            Menu::Quiet => {
                self.quiet.chosen = !self.quiet.chosen;
                log::info(&format!("Do not disturb: {}", if self.quiet.chosen { "on" } else { "off" }));
                self.show_state();
            }
            // the rest needs a running KeyKnock
            Menu::Secrets => {
                if let Some(host) = self.host.clone() {
                    let (link, news) = (self.link.clone(), self.news.clone());
                    self.windows.show(&ctx, Kind::Secrets, "KeyKnock: secrets", [1200.0, 600.0], || Box::new(secrets::SecretsWindow::new(link, host, std::env::home_dir().unwrap_or_default(), news)));
                }
            }
            Menu::SshKeys => {
                if let Some(host) = self.host.clone() {
                    let (link, news, wanted) = (self.link.clone(), self.news.clone(), self.ssh_wanted.clone());
                    self.windows.show(&ctx, Kind::SshKeys, "KeyKnock: SSH keys", [1100.0, 600.0], || Box::new(ssh_window::SshWindow::new(link, host, std::env::home_dir().unwrap_or_default(), news, wanted)));
                }
            }
            Menu::History => {
                if let Some(host) = self.host.clone() {
                    let (link, news, filter) = (self.link.clone(), self.news.clone(), self.filter.clone());
                    self.windows.show(&ctx, Kind::History, "KeyKnock: history", [1200.0, 600.0], || Box::new(history::HistoryWindow::new(link, host, news, filter)));
                }
            }
            Menu::Permissions => {
                self.wanted.page(Page::Permissions);
                self.show_settings();
            }
            Menu::Settings => self.show_settings(),
            Menu::Page => {
                if let Some(host) = self.host.clone() {
                    let link = self.link.clone();
                    self.link.runtime.spawn(async move {
                        let opened = match host.page_link().await {
                            Ok(page) => webbrowser::open(&page).map_err(Error::from),
                            Err(x) => Err(x),
                        };
                        match opened {
                            Ok(()) => {}
                            Err(Error::OtherPassword) => link.send(Msg::OtherPassword),
                            Err(x) => {
                                log::error("Could not open the OpenBao page", &x);
                                link.send(Msg::Problem(format!("The OpenBao page did not open: {x}")));
                            }
                        }
                    });
                }
            }
        }
    }

    fn show_settings(&mut self) {
        if let Some(host) = self.host.clone() {
            let (link, data, wanted, full) = (self.link.clone(), self.data.clone(), self.wanted.clone(), self.quiet.in_full_screen.clone());
            self.windows.show(&self.link.ctx, Kind::Settings, "KeyKnock: settings", [800.0, 620.0], || Box::new(SettingsWindow::new(link, data, host, wanted, full)));
            self.windows.repaint(&self.link.ctx, Kind::Settings);
        }
    }

    fn stop(&mut self) {
        if std::mem::replace(&mut self.is_stopping, true) {
            return;
        }
        self.tray = None;
        let link = self.link.clone();
        match self.host.take() {
            Some(host) => _ = self.link.runtime.spawn(async move {
                host.stop().await;
                link.send(Msg::Stopped);
            }),
            None => link.send(Msg::Stopped),
        }
    }

    fn closed(&mut self, kind: Kind) {
        match kind {
            // the window has made a store that opens, or the owner gave up
            Kind::Setup | Kind::Unlock => {
                if self.data.is_set_up() && !self.data.is_lost() && self.data.open().is_ok_and(|key| key.is_some()) {
                    if kind == Kind::Setup && system::is_installed() && !self.from_variable {
                        system::set_autostart(true);
                    }
                    if let Err(x) = self.begin() {
                        self.failed(&x);
                    }
                } else {
                    log::info("The window was closed without a store that opens");
                    self.stop();
                }
            }
            Kind::Failed => self.stop(),
            _ => {}
        }
    }
}

fn about(e: &AccessEvent, what: &str) -> String {
    format!("{}, {what}", texts::app_name(&e.app))
}

impl eframe::App for App {
    /// Runs whenever something is new, also while the main window is hidden, and it always is.
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        while let Ok(message) = self.messages.try_recv() {
            self.take(message);
        }
        // the installer or the system wants KeyKnock to end: what has begun is finished first
        if !self.is_over && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            if self.windows.is_working() {
                log::info("Asked to close, but a window is still working");
            } else if !self.is_stopping {
                log::info("Asked to close");
                self.stop();
            }
        }
        let is_quiet = self.quiet.is_on();
        if is_quiet {
            for about in self.windows.refuse_questions() {
                self.miss(about);
            }
            for text in self.corner.clear() {
                self.quiet.note(&text);
            }
        }
        for kind in self.windows.draw(ctx) {
            self.closed(kind);
            ctx.request_repaint_of(ViewportId::ROOT);
        }
        if !is_quiet {
            self.quiet.over().iter().for_each(|text| self.corner.note(text));
            self.corner.draw(ctx, self.windows.has_questions());
        }
        // has a game begun over what is on the screen, or is it over?
        if if is_quiet { self.quiet.is_waiting() } else { self.windows.has_questions() || !self.corner.is_empty() } {
            ctx.request_repaint_after_for(Duration::from_secs(1), ViewportId::ROOT);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        // once: a command asks for the next frame, and that would go on for as long as any window is open
        if !std::mem::replace(&mut self.is_hidden, true) {
            ui.ctx().send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Visible(false));
        }
    }

    fn clear_color(&self, _: &egui::Visuals) -> [f32; 4] {
        [0.0; 4] // the corner window is transparent
    }
}
