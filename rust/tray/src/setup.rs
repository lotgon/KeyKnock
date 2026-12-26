//! The windows before KeyKnock runs: the first setup, and a store that does not open by itself.

use crate::link::{Link, Work};
use crate::phrase_pages::{PhrasePages, Step};
use crate::{look, system, windows::Window};
use eframe::egui::Ui;
use keyknock_core::{BackupState, DataFolder, Host, Result, Settings, log, setup};
use std::path::PathBuf;
use zeroize::{Zeroize, Zeroizing};

/// What protects the files on this computer.
const LOGIN_HINT: &str = "Whoever copies the files of this computer has to guess your password of Windows to read them. It should be long and random, not only a PIN.";
const DOWNLOAD_PAGE: &str = "https://github.com/openbao/openbao/releases";

fn login_hint(ui: &mut Ui) {
    if cfg!(windows) {
        look::hint(ui, LOGIN_HINT);
    }
}

/// Lets the owner choose a file, in the window of the system. `None`: nothing chosen.
async fn choose_file(title: &str, kind: &str, extension: &str) -> Result<Option<PathBuf>> {
    let dialog = rfd::AsyncFileDialog::new().set_title(title);
    let dialog = if extension.is_empty() { dialog } else { dialog.add_filter(kind, &[extension]) };
    Ok(dialog.pick_file().await.map(|file| file.path().into()))
}

enum Page {
    Welcome,
    /// There was a store, and it is gone.
    Lost,
    Phrase(PhrasePages),
    Ready,
    Restore { file: String, words: String },
}

/// The first start: the recovery phrase, then the store. Does the same as "kk setup" and "kk restore".
pub struct SetupWindow {
    link: Link,
    data: DataFolder,
    settings: Settings,
    page: Page,
    work: Work<SetupWindow>,
}

impl SetupWindow {
    pub fn new(link: Link, data: DataFolder, mut settings: Settings) -> SetupWindow {
        settings.bao_path = setup::find_bao(Some(&settings.bao_path)).unwrap_or_default();
        setup::choose_ports(&mut settings);
        log::info(&format!("Setup window: OpenBao {}", if settings.bao_path.as_os_str().is_empty() { "not found".into() } else { settings.bao_path.display().to_string() }));
        SetupWindow { link, data, settings, page: Page::Welcome, work: Work::default() }
    }

    /// For [`DataFolder::is_lost`].
    pub fn lost(link: Link, data: DataFolder, settings: Settings) -> SetupWindow {
        log::warn(&format!("The secrets are not in {} any more: showing the window for a restore", data.bao_data().display()));
        SetupWindow { link, data, settings, page: Page::Lost, work: Work::default() }
    }

    fn ask_for_backup(&mut self) {
        let last = BackupState::load(&self.data).ok().flatten().and_then(|b| b.last_file).filter(|file| file.is_file());
        self.page = Page::Restore { file: last.map(|file| file.display().to_string()).unwrap_or_default(), words: String::new() };
        self.work.line = Default::default();
    }

    /// `false`: KeyKnock ends.
    fn lost_page(&mut self, ui: &mut Ui) -> bool {
        let pressed = look::bottom(ui, &self.work.line, false, &["Restore from a backup...", "Exit"]);
        look::page(ui, "Your secrets are not there", false, |ui| {
            look::problem(ui, format!("KeyKnock keeps them in this folder, and OpenBao's file is gone:\n{}", self.data.bao_data().display()));
            ui.label("Until this is solved no program gets a secret. KeyKnock changed nothing.");
            ui.label("Did you or a cleaning program move the folder? Put it back and start KeyKnock again.");
            ui.label("Otherwise restore the newest backup with your recovery phrase. What was changed after that backup is lost.");
        });
        if pressed == Some(0) {
            self.ask_for_backup();
        }
        pressed != Some(1)
    }

    fn has_bao(&mut self) -> bool {
        let has = !self.settings.bao_path.as_os_str().is_empty();
        if !has {
            self.work.problem("Choose OpenBao's program first.");
        }
        has
    }

    /// `false`: the owner cancels.
    fn welcome(&mut self, ui: &mut Ui) -> bool {
        let pressed = look::bottom(ui, &self.work.line, self.work.is_running(), &["Next", "Cancel", "Restore from a backup..."]);
        let choose = look::page(ui, "Welcome to KeyKnock", self.work.is_running(), |ui| {
            ui.label("KeyKnock keeps your secrets in OpenBao on this computer and shows you every read.");
            ui.label(
                "There is no password to remember. The next page shows a recovery phrase, five words to write down: they bring everything back \
                 from a backup. After that KeyKnock opens by itself when you log in.",
            );
            login_hint(ui);
            look::hint(ui, format!("Data folder:  {}", self.data.root().display()));
            if !self.settings.bao_path.as_os_str().is_empty() {
                look::hint(ui, format!("OpenBao:  {}", self.settings.bao_path.display()));
                return false;
            }
            look::problem(ui, "OpenBao was not found. Download it, check its signature, and choose its program (bao):");
            ui.horizontal(|ui| {
                let choose = ui.button("Choose the program...").clicked();
                if ui.link("OpenBao releases").clicked()
                    && let Err(x) = webbrowser::open(DOWNLOAD_PAGE)
                {
                    log::error("Could not open the page of OpenBao", &x);
                }
                choose
            })
            .inner
        });
        if choose {
            let file = choose_file("Choose OpenBao's program", "bao.exe", if cfg!(windows) { "exe" } else { "" });
            self.work.start(&self.link, ui, "", file, |w, file| {
                if let Some(file) = file {
                    log::info(&format!("Setup window: OpenBao chosen: {}", file.display()));
                    w.settings.bao_path = file;
                }
            });
        }
        match pressed {
            Some(0) if self.has_bao() => (self.page, self.work.line) = (Page::Phrase(PhrasePages::default()), Default::default()),
            Some(2) if self.has_bao() => self.ask_for_backup(),
            Some(1) => return false,
            _ => {}
        }
        true
    }

    fn create(&mut self, ui: &Ui, words: Zeroizing<String>) {
        log::info("Setup window: creating the store");
        let (data, settings) = (self.data.clone(), self.settings.clone());
        self.work.start(&self.link, ui, "Creating the store...", async move { setup::run(&data, &settings, &words).await }, |w, ()| {
            log::info("Setup window: the store is created");
            w.page = Page::Ready;
        });
    }

    fn restore(&mut self, ui: &mut Ui) {
        let (working, is_lost) = (self.work.is_running(), self.data.is_lost());
        let Page::Restore { file, words } = &mut self.page else { return };
        let pressed = look::bottom(ui, &self.work.line, working, &["Restore", "Back"]);
        let (browse, entered) = look::page(ui, "Restore from a backup", working, |ui| {
            ui.label("Choose the newest .kkbackup file and type the five words of your recovery phrase.");
            let browse = ui.horizontal(|ui| {
                look::field(ui, "File", file, 330.0);
                ui.button("Browse...").clicked()
            });
            let entered = ui.horizontal(|ui| look::field(ui, "Recovery phrase", words, 430.0).1).inner;
            look::hint(
                ui,
                if is_lost {
                    "The history of the reads on this computer stays."
                } else {
                    "The secrets, their descriptions, the rules and the permissions come back. The history of the reads is not in a backup: it begins anew."
                },
            );
            login_hint(ui);
            (browse.inner, entered)
        });
        if browse {
            self.work.start(&self.link, ui, "", choose_file("Choose a backup", "KeyKnock backups", "kkbackup"), |w, chosen| {
                if let (Some(chosen), Page::Restore { file, .. }) = (chosen, &mut w.page) {
                    *file = chosen.display().to_string();
                }
            });
        } else if pressed == Some(1) {
            words.zeroize();
            (self.page, self.work.line) = (if is_lost { Page::Lost } else { Page::Welcome }, Default::default());
        } else if pressed == Some(0) || entered {
            let (from, words) = (PathBuf::from(file.trim().trim_matches('"')), Zeroizing::new(words.clone()));
            let (data, bao) = (self.data.clone(), self.settings.bao_path.clone());
            self.work.start(&self.link, ui, "Restoring...", async move { setup::restore(&data, Some(&bao), &from, &words).await }, |w, ()| {
                log::info("Setup window: the store is restored");
                if let Page::Restore { words, .. } = &mut w.page {
                    words.zeroize();
                }
                w.page = Page::Ready;
            });
        }
    }
}

impl Window for SetupWindow {
    fn show(&mut self, ui: &mut Ui) -> bool {
        if let Some(done) = self.work.finished() {
            done(self);
        }
        match &mut self.page {
            Page::Welcome => return self.welcome(ui),
            Page::Lost => return self.lost_page(ui),
            Page::Restore { .. } => self.restore(ui),
            Page::Phrase(pages) => {
                let working = self.work.is_running();
                match pages.show(ui, &mut self.work.line, working, ("Create the store", "Then KeyKnock creates your store. This takes some seconds.")) {
                    Step::Stay => {}
                    Step::Back => self.page = Page::Welcome,
                    Step::Done(words) => self.create(ui, words),
                }
            }
            Page::Ready => {
                let pressed = look::bottom(ui, &self.work.line, false, &["Start KeyKnock"]);
                look::page(ui, "The store is ready", false, |ui| {
                    ui.label("KeyKnock lives as a key icon near the clock.");
                    if system::is_installed() {
                        ui.label("It starts with Windows; you can change that in its settings.");
                    }
                    if system::HAS_DESKTOP_SETTINGS {
                        ui.label("Windows may hide new icons: in Settings, under \"Other system tray icons\", switch KeyKnock on.");
                        if ui.button("Open these Settings").clicked() {
                            system::open_taskbar_settings();
                        }
                    }
                    ui.label(
                        "Next, choose \"Settings...\" in the menu of the icon and look at the backups: without a backup the phrase can not help \
                         when this computer is lost.",
                    );
                });
                return pressed.is_none();
            }
        }
        true
    }

    fn is_working(&self) -> bool {
        self.work.is_running()
    }
}

/// The saved key does not open the store, or an older KeyKnock left it with an owner password.
pub struct UnlockWindow {
    link: Link,
    data: DataFolder,
    settings: Settings,
    words: String,
    is_open: bool,
    work: Work<UnlockWindow>,
}

impl UnlockWindow {
    pub fn new(link: Link, data: DataFolder, settings: Settings) -> UnlockWindow {
        UnlockWindow { link, data, settings, words: String::new(), is_open: false, work: Work::default() }
    }
}

impl Drop for UnlockWindow {
    fn drop(&mut self) {
        self.words.zeroize();
    }
}

impl Window for UnlockWindow {
    fn show(&mut self, ui: &mut Ui) -> bool {
        if let Some(done) = self.work.finished() {
            done(self);
        }
        let working = self.work.is_running();
        let pressed = look::bottom(ui, &self.work.line, working, &["Open", "Exit"]);
        let entered = look::page(ui, "KeyKnock needs your recovery phrase", working, |ui| {
            ui.label(
                "The store does not open by itself on this computer. Type the five words of your recovery phrase once: your secrets stay as they are, \
                 and from then on KeyKnock opens when you log in. Until then programs get no secrets.",
            );
            let entered = ui.horizontal(|ui| look::field(ui, "Recovery phrase", &mut self.words, 430.0).1).inner;
            login_hint(ui);
            entered
        });
        if pressed == Some(0) || entered {
            let (data, settings, words) = (self.data.clone(), self.settings.clone(), Zeroizing::new(self.words.clone()));
            self.work.start(&self.link, ui, "Opening...", async move { Host::recover_locked(&data, &settings, &words).await }, |w, ()| w.is_open = true);
        }
        !self.is_open && pressed != Some(1)
    }

    fn is_working(&self) -> bool {
        self.work.is_running()
    }
}

type Act = Box<dyn FnOnce() + Send>;

/// A text and buttons. The first button has the focus and is what closing the window means.
pub struct Message {
    pub title: String,
    pub text: String,
    /// The second button does something.
    pub act: Option<(&'static str, Act)>,
    pub close: &'static str,
}

impl Window for Message {
    fn show(&mut self, ui: &mut Ui) -> bool {
        ui.heading(&self.title);
        ui.label(&self.text);
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let close = ui.button(self.close);
            if ui.memory(|m| m.focused().is_none()) {
                close.request_focus();
            }
            let act = self.act.take_if(|(text, _)| ui.button(*text).clicked());
            let acted = act.is_some();
            if let Some((_, act)) = act {
                act();
            }
            !acted && !close.clicked()
        })
        .inner
    }
}
