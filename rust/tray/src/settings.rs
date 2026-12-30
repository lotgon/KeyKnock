//! Everything the owner sets up once: a list of pages on the left, the chosen page on the right.

use crate::link::{Link, Work};
use crate::phrase_pages::{PhrasePages, Step};
use crate::texts::{self, Tone};
use crate::{look, system, windows::Window};
use chrono::{DateTime, FixedOffset, Local};
use eframe::egui::{self, Panel, RichText, Ui};
use egui_extras::{Column, TableBuilder};
use crate::outside_page::{NewSecret, OutsideForm};
use crate::servers_page::ServerForm;
use keyknock_core::{DataFolder, Host, Permission, SecretRef, ServerInfo, Settings, log};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    General,
    Backups,
    Phrase,
    Permissions,
    Servers,
    Outside,
}

const PAGES: [(Page, &str); 6] = [
    (Page::General, "General"),
    (Page::Backups, "Backups"),
    (Page::Outside, "Copy of the history"),
    (Page::Phrase, "Recovery phrase"),
    (Page::Permissions, "Permissions"),
    (Page::Servers, "Servers"),
];

/// What a page is in the middle of.
pub(crate) enum Doing {
    Nothing,
    NewPhrase(PhrasePages),
    /// The phrase, to switch on the readable copy.
    Readable(String),
    /// The phrase, to set right the owner's password in OpenBao.
    Password(String),
    /// A server that is added or changed.
    Server(Box<ServerForm>),
    /// Asks once more before this one is removed.
    RemoveServer(String),
    /// A token or a key for the copy of the history.
    NewSecret(NewSecret),
}

impl Drop for Doing {
    fn drop(&mut self) {
        if let Doing::Readable(words) | Doing::Password(words) = self {
            words.zeroize();
        }
    }
}

/// Which page the rest of KeyKnock wants to be shown.
#[derive(Clone, Default)]
pub struct Wanted(Arc<Mutex<Option<(Page, bool)>>>);

impl Wanted {
    pub fn page(&self, page: Page) {
        *self.0.lock().unwrap() = Some((page, false));
    }

    /// The owner's password in OpenBao is not the one KeyKnock made.
    pub fn password(&self) {
        *self.0.lock().unwrap() = Some((Page::Phrase, true));
    }
}

pub struct SettingsWindow {
    pub(crate) link: Link,
    data: DataFolder,
    /// See [`crate::quiet::Quiet`].
    in_full_screen: Arc<AtomicBool>,
    pub(crate) host: Arc<Host>,
    wanted: Wanted,
    page: Page,
    pub(crate) doing: Doing,
    folder: String,
    /// How many secrets were changed since the last backup, and for which backup and length of the history it was counted.
    changed: ((Option<DateTime<FixedOffset>>, u64), usize),
    chosen: Vec<Permission>,
    pub(crate) outside_form: OutsideForm,
    /// Where a token or a key can come from.
    pub(crate) records: Vec<(SecretRef, String)>,
    /// `None`: not read yet, or it failed.
    pub(crate) servers: Option<Vec<Result<ServerInfo, String>>>,
    /// See [`Settings::default_place`].
    pub(crate) default_place: String,
    pub(crate) work: Work<SettingsWindow>,
}

impl SettingsWindow {
    pub fn new(link: Link, data: DataFolder, host: Arc<Host>, wanted: Wanted, in_full_screen: Arc<AtomicBool>) -> SettingsWindow {
        let backup = host.backup();
        let mut w = SettingsWindow {
            link,
            data,
            in_full_screen,
            wanted,
            page: Page::General,
            doing: Doing::Nothing,
            folder: backup.as_ref().map(|b| b.folder.display().to_string()).unwrap_or_default(),
            changed: Default::default(),
            chosen: vec![],
            outside_form: OutsideForm::default(),
            records: vec![],
            servers: None,
            default_place: String::new(),
            work: Work::default(),
            host,
        };
        // the page that needs the owner comes first
        if w.backups_need_owner() {
            w.page = Page::Backups;
        }
        w
    }

    fn backups_need_owner(&self) -> bool {
        self.host.backup().is_none_or(|b| b.is_problem(Local::now().fixed_offset()))
    }

    pub(crate) fn go(&mut self, page: Page) {
        (self.page, self.doing, self.work.line) = (page, Doing::Nothing, Default::default());
    }

    fn general(&mut self, ui: &mut Ui) {
        look::bottom(ui, &self.work.line, false, &[]);
        look::page(ui, "General", false, |ui| {
            if system::HAS_DESKTOP_SETTINGS {
                let mut on = system::autostart();
                if ui.checkbox(&mut on, "Start KeyKnock with Windows").changed() {
                    system::set_autostart(on);
                }
            }
            look::hint(ui, "While KeyKnock does not run, no program gets a secret.");
            if system::HAS_DESKTOP_SETTINGS {
                ui.add_space(8.0);
                ui.label("The key icon near the clock");
                look::hint(ui, "Windows may hide it: switch KeyKnock on under \"Other system tray icons\".");
                if ui.button("Open the taskbar settings").clicked() {
                    system::open_taskbar_settings();
                }
            }
            if system::HAS_DESKTOP_SETTINGS {
                ui.add_space(8.0);
                let mut on = self.in_full_screen.load(Ordering::Relaxed);
                if ui.checkbox(&mut on, "Do not disturb while a program fills the whole screen").changed() {
                    self.in_full_screen.store(on, Ordering::Relaxed);
                    let saved = self.data.load_settings().and_then(|s| self.data.save_settings(&Settings { quiet_in_full_screen: on, ..s }));
                    if let Err(x) = saved {
                        log::error("Could not save the settings", &x);
                    }
                }
            }
            look::hint(
                ui,
                "While you are not to be disturbed (a game, or \"Do not disturb\" in the menu of the icon), nothing comes up and every question is refused at once. \
                 What you have always allowed goes on without a question.",
            );
            ui.add_space(8.0);
            look::hint(ui, format!("KeyKnock {}, OpenBao {}", env!("CARGO_PKG_VERSION"), self.host.settings().bao_path.display()));
        });
    }

    /// Reads the whole history, but only when it has grown.
    fn changed_since(&mut self, last: Option<DateTime<FixedOffset>>) -> usize {
        let now = (last, self.data.history_file().metadata().map_or(0, |m| m.len()));
        if self.changed.0 != now {
            let count = self.host.changed_since_backup().inspect_err(|x| log::error("Could not count the changes", x)).map_or(0, |changed| changed.len());
            self.changed = (now, count);
        }
        self.changed.1
    }

    fn backups(&mut self, ui: &mut Ui) {
        let state = self.host.backup();
        let changed = state.as_ref().map_or(0, |b| self.changed_since(b.last));
        let folder = PathBuf::from(self.folder.trim().trim_matches('"'));
        // there is something to press only for a folder that is not in use yet
        let is_new = !folder.as_os_str().is_empty() && state.as_ref().is_none_or(|b| !is_same(&b.folder, &folder));
        let mut buttons = vec![];
        if is_new {
            buttons.push(if state.is_none() { "Switch on backups" } else { "Use this folder" });
        }
        if state.is_some() {
            buttons.push("Back up now");
        }
        let working = self.work.is_running();
        let pressed = look::bottom(ui, &self.work.line, working, &buttons).map(|i| buttons[i]);

        let (mut browse, mut readable) = (false, None);
        look::page(ui, "Backups", working, |ui| {
            match &state {
                Some(b) => {
                    let now = Local::now().fixed_offset();
                    let text = b.text(now) + &b.checked.map_or(String::new(), |c| format!("\nRestored for a check: {}", c.with_timezone(&Local).format("%Y-%m-%d")));
                    if b.is_problem(now) { look::problem(ui, text) } else { _ = ui.label(text) }
                    match changed {
                        0 => {}
                        1 => _ = ui.label("One secret was changed after it. The next backup saves it."),
                        n => _ = ui.label(format!("{n} secrets were changed after it. The next backup saves them.")),
                    }
                    if let Some(x) = &b.error {
                        look::problem(ui, format!("The last try failed: {x}"));
                    }
                }
                None => {
                    ui.label(
                        "Backups are off. Choose a folder that survives this computer: a folder of a cloud drive, or a network share. \
                         Every night KeyKnock saves all your secrets there, encrypted.",
                    );
                }
            }
            ui.horizontal(|ui| {
                look::field(ui, "Folder", &mut self.folder, 310.0);
                browse = ui.button("Browse...").clicked();
            });
            look::hint(ui, "A folder of a cloud drive: KeyKnock sees that the file is in the folder, not whether the drive has sent it. Look at the icon of the drive.");
            look::hint(
                ui,
                "Only your recovery phrase opens these backups. KeyKnock restores the first one, and then at least one a week, into a temporary place to see that it works. \
                 On a new computer: install KeyKnock and choose \"Restore from a backup...\" in its first window.",
            );
            if let Some(b) = &state {
                ui.add_space(8.0);
                let on = b.readable.is_some();
                ui.label(look::bold(format!("A copy that opens without KeyKnock: {}", if on { "on" } else { "off" })));
                ui.label(if on {
                    "Next to every backup there is a KeePass file with all secrets. It opens with KeePassXC and your recovery phrase."
                } else {
                    "All secrets in a KeePass file. It opens with KeePassXC and your recovery phrase, so a mistake in KeyKnock can not take them away."
                });
                if ui.button(if on { "Switch off" } else { "Switch on..." }).clicked() {
                    readable = Some(!on);
                }
            }
        });

        let host = self.host.clone();
        if browse {
            let dialog = rfd::AsyncFileDialog::new().set_title("Folder for the backups").set_directory(&folder);
            self.work.start(&self.link, ui, "", async move { Ok(dialog.pick_folder().await) }, |w, chosen| {
                if let Some(chosen) = chosen {
                    w.folder = chosen.path().display().to_string();
                }
            });
        } else if pressed == Some("Back up now") {
            self.work.start(&self.link, ui, "Saving...", async move { host.backup_now(false).await }, |w, _| w.work.note("The backup is made."));
        } else if pressed.is_some() {
            if !folder.is_dir() {
                return self.work.problem("There is no such folder.");
            }
            self.work.start(&self.link, ui, "Saving and checking, about half a minute...", async move { host.switch_on_backups(&folder).await }, |w, ()| {
                w.work.note("Backups are on. The first one is made and was restored successfully.");
            });
        } else if readable == Some(true) {
            (self.doing, self.work.line) = (Doing::Readable(String::new()), Default::default());
        } else if readable == Some(false) {
            self.work.start(&self.link, ui, "Working...", async move { host.switch_off_readable().await }, |w, ()| {
                w.work.note("No more readable copies. The files made until now are still in the folder.");
            });
        }
    }

    /// A page that needs the phrase. `true`: go on with it.
    fn words(&mut self, ui: &mut Ui, title: &str, about: [&str; 2], button: &str) -> Option<Zeroizing<String>> {
        let working = self.work.is_running();
        let pressed = look::bottom(ui, &self.work.line, working, &[button, "Cancel"]);
        let (Doing::Readable(words) | Doing::Password(words)) = &mut self.doing else { return None };
        let entered = look::page(ui, title, working, |ui| {
            ui.label(about[0]);
            let entered = ui.horizontal(|ui| look::field(ui, "Recovery phrase", words, 350.0).1).inner;
            look::hint(ui, about[1]);
            entered
        });
        if pressed == Some(1) {
            self.go(self.page);
            return None;
        }
        (pressed == Some(0) || entered).then(|| Zeroizing::new(words.clone()))
    }

    fn readable(&mut self, ui: &mut Ui) {
        let words = self.words(
            ui,
            "A copy that opens without KeyKnock",
            [
                "Next to every backup KeyKnock puts a KeePass file with all secrets. KeePassXC opens it with the same recovery phrase as the password: small letters, one space between the words.",
                "From then on KeyKnock keeps the phrase, encrypted, to make the file every night.",
            ],
            "Switch on",
        );
        if let Some(words) = words {
            let host = self.host.clone();
            self.work.start(&self.link, ui, "Saving and checking, about half a minute...", async move { host.switch_on_readable(&words).await }, |w, ()| {
                w.go(Page::Backups);
                w.work.note("Done. The first copy is made and was opened for a check. Try it yourself once with KeePassXC (keepassxc.org).");
            });
        }
    }

    fn password(&mut self, ui: &mut Ui) {
        let words = self.words(
            ui,
            "OpenBao has another owner password",
            [
                "Somebody changed the password of the account \"owner\" on the OpenBao page, so KeyKnock can not log in there for you. Type the five words of your recovery phrase: KeyKnock sets a new random password.",
                "Your secrets stay as they are. If it was not you who changed it, look into the history.",
            ],
            "Set it right",
        );
        if let Some(words) = words {
            let host = self.host.clone();
            self.work.start(&self.link, ui, "Working...", async move { host.recover_owner(&words).await }, |w, ()| {
                w.go(Page::Phrase);
                w.work.note("Done. KeyKnock can open the OpenBao page again.");
            });
        }
    }

    fn phrase(&mut self, ui: &mut Ui) {
        let working = self.work.is_running();
        if let Doing::NewPhrase(pages) = &mut self.doing {
            match pages.show(ui, &mut self.work.line, working, ("Use this phrase", "It replaces the phrase you had before.")) {
                Step::Stay => {}
                Step::Back => self.go(Page::Phrase),
                Step::Done(words) => {
                    let host = self.host.clone();
                    self.work.start(&self.link, ui, "Working...", async move { host.set_phrase(&words).await }, |w, ()| {
                        w.go(Page::Phrase);
                        w.work.note(if w.host.backup().is_some() { "Done. A backup with the new phrase follows in a minute." } else { "Done. Next, switch on the backups." });
                    });
                }
            }
            return;
        }
        look::bottom(ui, &self.work.line, working, &[]);
        look::page(ui, "Recovery phrase", working, |ui| {
            ui.label("Five words on paper bring everything back. Make new ones when you lost them, or when somebody has seen them.");
            ui.label("Then the old ones open nothing here any more. Backups made until now still open with the old ones only.");
            if ui.button("New phrase...").clicked() {
                (self.doing, self.work.line) = (Doing::NewPhrase(PhrasePages::default()), Default::default());
            }
        });
    }

    fn permissions(&mut self, ui: &mut Ui) {
        let all = self.host.permissions();
        self.chosen.retain(|c| all.iter().any(|p| p.is_same(c)));
        let working = self.work.is_running();
        let buttons: &[&str] = if self.chosen.is_empty() { &[] } else { &["Take back"] };
        let pressed = look::bottom(ui, &self.work.line, working, buttons);
        look::page(ui, "Permissions", working, |ui| {
            ui.label("These programs read these records, or log in with these SSH keys, without a question. Choose the ones to take back.");
            if all.is_empty() {
                ui.label(RichText::new("None yet.").weak());
            }
            let table = TableBuilder::new(ui).striped(true).max_scroll_height(230.0).sense(egui::Sense::click());
            let table = table.column(Column::exact(250.0).clip(true)).column(Column::exact(180.0).clip(true)).column(Column::remainder());
            table.body(|body| {
                body.rows(26.0, all.len(), |mut row| {
                    let p = &all[row.index()];
                    let at = self.chosen.iter().position(|c| c.is_same(p));
                    row.set_selected(at.is_some());
                    row.col(|ui| _ = ui.horizontal(|ui| {
                        let mut on = at.is_some();
                        let name = format!("{} may use {}", texts::app_name(&p.app), p.what());
                        let check = ui.checkbox(&mut on, "");
                        check.widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, true, on, &name));
                        if check.changed() {
                            match at {
                                Some(at) => _ = self.chosen.remove(at),
                                None => self.chosen.push(p.clone()),
                            }
                        }
                        let about = format!("{}\naccount {}, allowed {}", p.app, p.who, p.since.with_timezone(&Local).format("%Y-%m-%d %H:%M"));
                        look::one_line(ui, texts::app_in_list(&p.app)).on_hover_text(about);
                    }));
                    row.col(|ui| _ = look::one_line(ui, p.what()));
                    row.col(|ui| _ = ui.label(p.until.map_or("always".into(), |u| u.with_timezone(&Local).format("%H:%M").to_string())));
                });
            });
            look::hint(
                ui,
                "After \"Take back\" the next read asks again; what the program has read stays known to it. A program of your account can pretend to be \
                 another one, so this keeps order and is not a wall.",
            );
        });
        if pressed.is_some() {
            let (host, chosen) = (self.host.clone(), self.chosen.clone());
            let work = async move {
                for p in &chosen {
                    host.take_back(p).await?;
                }
                Ok(())
            };
            self.work.start(&self.link, ui, "Working...", work, |_, ()| {});
        }
    }
}

fn is_same(a: &Path, b: &Path) -> bool {
    let plain = |p: &Path| p.components().collect::<PathBuf>().to_string_lossy().into_owned();
    if cfg!(windows) { plain(a).to_lowercase() == plain(b).to_lowercase() } else { plain(a) == plain(b) }
}

impl Window for SettingsWindow {
    fn show(&mut self, ui: &mut Ui) -> bool {
        if let Some(done) = self.work.finished() {
            done(self);
        }
        let working = self.work.is_running();
        let wanted = if working { None } else { self.wanted.0.lock().unwrap().take() };
        if let Some((page, password)) = wanted {
            self.go(page);
            if password {
                self.doing = Doing::Password(String::new());
            }
        }
        let needs_owner = [(Page::Backups, self.backups_need_owner()), (Page::Outside, self.host.outside().is_some_and(|o| o.problem().is_some()))];
        let mut chosen = wanted.is_some();
        let list = egui::Frame::new().fill(ui.visuals().extreme_bg_color).inner_margin(10);
        Panel::left("pages").exact_size(180.0).resizable(false).frame(list).show(ui, |ui| {
            let list = egui::Layout::top_down_justified(egui::Align::Min);
            ui.add_enabled_ui(!working, |ui| ui.with_layout(list, |ui| {
                for (page, name) in PAGES {
                    let text = if page == self.page { look::bold(name) } else { RichText::new(name) };
                    let text = if needs_owner.contains(&(page, true)) { text.color(look::color(ui, Tone::Bad)) } else { text };
                    let entry = ui.add(egui::Button::selectable(page == self.page, text).min_size(egui::vec2(0.0, 36.0)));
                    if entry.clicked() {
                        self.go(page);
                        chosen = true;
                    }
                }
            }));
        });
        if chosen && self.page == Page::Servers {
            self.load_servers(ui);
        }
        if chosen && self.page == Page::Outside {
            self.load_records(ui);
        }
        match (&self.doing, self.page) {
            (Doing::Readable(_), _) => self.readable(ui),
            (Doing::Password(_), _) => self.password(ui),
            (Doing::Server(_), _) => self.server_form(ui),
            (Doing::RemoveServer(_), _) => self.remove_server(ui),
            (Doing::NewSecret(_), _) => self.new_secret(ui),
            (_, Page::General) => self.general(ui),
            (_, Page::Backups) => self.backups(ui),
            (_, Page::Phrase) => self.phrase(ui),
            (_, Page::Permissions) => self.permissions(ui),
            (_, Page::Servers) => self.servers(ui),
            (_, Page::Outside) => self.outside(ui),
        }
        true
    }

    fn is_working(&self) -> bool {
        self.work.is_running()
    }
}
