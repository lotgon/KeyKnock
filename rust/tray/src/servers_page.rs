//! The page "Servers" of the settings: OpenBao servers that somebody else runs (`aidoc/external.md`).

use crate::settings::{Doing, Page, SettingsWindow};
use crate::look;
use chrono::Utc;
use eframe::egui::{self, Ui};
use keyknock_core::server::{Login, Place, ca_certificates};
use keyknock_core::{Host, Result, ServerInfo};
use std::sync::Arc;
use zeroize::Zeroizing;

const WIDTH: f32 = 350.0;

/// What the owner types about a server.
#[derive(Default)]
pub struct ServerForm {
    /// The one that is changed. `None`: a new one.
    before: Option<ServerInfo>,
    name: String,
    address: String,
    mount: String,
    folder: String,
    ca: Option<String>,
    by_token: bool,
    user: String,
    /// The token or the password. Empty: the one that is saved already.
    secret: Zeroizing<String>,
}

impl ServerForm {
    fn of(info: &ServerInfo) -> ServerForm {
        let Place { address, mount, folder, ca, .. } = info.place.clone();
        ServerForm { name: info.name.clone(), address, mount, folder, ca, by_token: info.user.is_none(), user: info.user.clone().unwrap_or_default(), before: Some(info.clone()), ..ServerForm::default() }
    }

    fn place(&self) -> Place {
        let kv = self.before.as_ref().map(|b| b.place.kv).unwrap_or_default(); // asked for at every login, this is only for a server that does not tell
        Place { address: self.address.clone(), ca: self.ca.clone(), mount: self.mount.clone(), folder: self.folder.clone(), kv }
    }

    /// `None`: the one there is.
    fn login(&self) -> Option<Login> {
        let user = (!self.by_token).then(|| self.user.trim().to_owned());
        if self.secret.is_empty() && self.before.as_ref().is_some_and(|b| b.user == user) {
            return None;
        }
        Some(match user {
            Some(user) => Login::Password { user, password: self.secret.clone() },
            None => Login::Token(self.secret.clone()),
        })
    }

    /// What a record is called there, or nothing while it is not known.
    fn example(&self) -> Option<String> {
        let [name, mount, folder] = [&self.name, &self.mount, &self.folder].map(|t| t.trim().trim_matches('/'));
        let folder = if folder.is_empty() { String::new() } else { format!("{folder}/") };
        (!name.is_empty() && !mount.is_empty()).then(|| format!("{name}@acme/jira is the record {folder}acme/jira in {mount} on the server."))
    }
}

/// The name of a field to the left of it. `true`: Enter was pressed in it.
fn row(ui: &mut Ui, name: &str, text: &mut String, is_hidden: bool) -> bool {
    let field = if is_hidden { look::hidden_field } else { look::field };
    ui.horizontal(|ui| field(ui, name, text, WIDTH).1).inner
}

/// Where its records are, in one line.
fn place_of(info: &ServerInfo) -> String {
    let folder = if info.place.folder.is_empty() { String::new() } else { format!("/{}", info.place.folder) };
    format!("{}, {}{folder}, {}", info.place.address, info.place.mount, info.user.as_ref().map_or("token".into(), |user| format!("user {user}")))
}

type Servers = Vec<std::result::Result<ServerInfo, String>>;

/// Tries the login: the line for the owner, whether it is a problem, and the servers as they are now.
async fn check(host: Arc<Host>, name: String, before: &str) -> Result<((String, bool), Servers)> {
    let line = match host.try_server(&name).await {
        Ok(Ok(check)) => {
            let who = if check.who.is_empty() { String::new() } else { format!(" as {}", check.who) };
            match check.sees_mount {
                true => (format!("{before}The login to {name} works{who}."), false),
                false => (format!("{before}The login to {name} works{who}, but the server does not say that it may read anything at this mount. Is its name right?"), true),
            }
        }
        Ok(Err(problem)) => (format!("{before}{name}: {problem}."), true),
        Err(x) => (format!("{before}{name}: {x}"), true),
    };
    Ok((line, host.servers().await?))
}

impl SettingsWindow {
    pub(crate) fn load_servers(&mut self, ui: &Ui) {
        self.servers = None;
        self.default_place = self.host.default_place().unwrap_or_default();
        let host = self.host.clone();
        self.work.start(&self.link, ui, "", async move { host.servers().await }, |w, servers| w.servers = Some(servers));
    }

    fn check_server(&mut self, ui: &Ui, name: String, is_refused: bool) {
        let host = self.host.clone();
        let work = async move {
            if is_refused {
                host.try_login_again(&name).await?;
            }
            check(host, name, "").await
        };
        self.work.start(&self.link, ui, "Asking the server...", work, |w, (line, servers)| (w.work.line, w.servers) = (line, Some(servers)));
    }

    pub(crate) fn servers(&mut self, ui: &mut Ui) {
        let working = self.work.is_running();
        let add = look::bottom(ui, &self.work.line, working, &["Add a server..."]);
        let (mut pressed, mut chosen) = (None, None);
        look::page(ui, "Servers", working, |ui| {
            ui.label("Where the records are: on this computer, and on OpenBao servers that somebody else runs, such as the one of your company. Programs read there too, after the same question: work@acme/jira is the record acme/jira on the server work.");
            look::hint(ui, "KeyKnock only reads from such servers. The logins are in the store of this computer, and no program gets them.");
            ui.add_space(4.0);
            if self.servers.as_ref().is_some_and(|servers| !servers.is_empty()) {
                let title = |place: &str| if place.is_empty() { "this computer".to_owned() } else { place.to_owned() };
                ui.horizontal(|ui| {
                    let label = ui.label("Names without a place, such as acme/jira, are read from");
                    let names = self.servers.iter().flatten().map(|server| server.as_ref().map_or_else(|name| &**name, |info| &info.name));
                    let list = egui::ComboBox::from_id_salt("default place").selected_text(title(&self.default_place)).show_ui(ui, |ui| {
                        for place in [""].into_iter().chain(names) {
                            if ui.selectable_label(place == self.default_place, title(place)).clicked() {
                                chosen = Some(place.to_owned());
                            }
                        }
                    });
                    list.response.labelled_by(label.id);
                });
                look::hint(ui, "A record that is not there is not looked for in another place. my@acme/jira is always on this computer.");
            }
            ui.separator();
            ui.label(look::bold("This computer"));
            look::hint(ui, format!("KeyKnock's own OpenBao, {}. New records are saved here.", self.host.settings().address()));
            for server in self.servers.iter().flatten() {
                let name = server.as_ref().map_or_else(|name| name, |info| &info.name);
                let mut button = |ui: &mut Ui, text: &str, doing: fn(&ServerInfo) -> Press| {
                    let button = ui.button(text);
                    button.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, format!("{} {name}", text.trim_end_matches('.'))));
                    if button.clicked() {
                        pressed = Some(server.as_ref().map_or_else(|name| Press::Remove(name.clone()), doing));
                    }
                };
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(look::bold(name.as_str()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        button(ui, "Remove...", |info| Press::Remove(info.name.clone()));
                        if let Ok(info) = server {
                            button(ui, "Change...", |info| Press::Change(info.clone()));
                            button(ui, if info.login_refused { "Try again" } else { "Check" }, |info| Press::Check(info.name.clone(), info.login_refused));
                        }
                    });
                });
                match server {
                    Ok(info) => {
                        look::hint(ui, place_of(info));
                        if info.login_refused {
                            look::problem(ui, "The server refused this login, so KeyKnock does not send it any more: a few wrong passwords lock the account. Change it, or try it once more.");
                        }
                    }
                    Err(_) => look::problem(ui, "What KeyKnock knows about this server is damaged or was deleted on the OpenBao page. Remove it and add it again."),
                }
            }
        });
        if let Some(place) = chosen.filter(|place| *place != self.default_place) {
            let host = self.host.clone();
            let work = async move { host.set_default_place(&place).await.map(|()| place) };
            return self.work.start(&self.link, ui, "Working...", work, |w, place| w.default_place = place);
        }
        let next = match pressed {
            Some(Press::Check(name, is_refused)) => return self.check_server(ui, name, is_refused),
            Some(Press::Change(info)) => Doing::Server(Box::new(ServerForm::of(&info))),
            Some(Press::Remove(name)) => Doing::RemoveServer(name),
            None if add.is_some() => Doing::Server(Box::default()),
            None => return,
        };
        (self.doing, self.work.line) = (next, Default::default());
    }

    pub(crate) fn server_form(&mut self, ui: &mut Ui) {
        let working = self.work.is_running();
        let pressed = look::bottom(ui, &self.work.line, working, &["Save and check", "Cancel"]);
        let Doing::Server(form) = &mut self.doing else { return };
        let is_new = form.before.is_none();
        let title = if is_new { "Add a server".into() } else { format!("Change {}", form.name) };
        let (mut browse, mut entered) = (false, false);
        look::page(ui, &title, working, |ui| {
            if is_new {
                row(ui, "Name", &mut form.name, false);
                look::hint(ui, "As you like, such as work or home. It stands before the names of its records, work@acme/jira, and can not be changed later.");
            }
            row(ui, "Address", &mut form.address, false);
            if form.address.trim().to_lowercase().starts_with("http://127.0.0.1") {
                look::notable(ui, "Without https only for a server on this computer. While it does not run, another user of this computer could take its place and get the login.");
            }
            row(ui, "Mount", &mut form.mount, false);
            row(ui, "Folder in it", &mut form.folder, false);
            look::hint(ui, form.example().unwrap_or("The mount is the first part of a path on the server, such as secret. The folder can stay empty.".into()));
            ui.horizontal(|ui| {
                ui.radio_value(&mut form.by_token, false, "User and password");
                ui.radio_value(&mut form.by_token, true, "Token");
            });
            if !form.by_token {
                row(ui, "User", &mut form.user, false);
            }
            entered = row(ui, if form.by_token { "Token" } else { "Password" }, &mut form.secret, true);
            if !is_new && form.login().is_none() {
                look::hint(ui, "Empty: the one that is saved stays. Another address needs it once more.");
            }
            ui.horizontal(|ui| {
                ui.label(if form.ca.is_some() { "Trusts only the certificates of this CA:" } else { "Trusts the certificates that this computer trusts." });
                browse = ui.button(if form.ca.is_some() { "Another CA file..." } else { "CA file..." }).clicked();
                if form.ca.is_some() && ui.button("No CA file").clicked() {
                    form.ca = None;
                }
            });
            match form.ca.as_deref().map(ca_certificates) {
                None => look::hint(ui, "A server with a certificate of its own, such as one at home, needs the file of the CA that signed it."),
                Some(Err(x)) => look::problem(ui, x.to_string()),
                Some(Ok(all)) => {
                    for ca in all {
                        let until = ca.until.format("%Y-%m-%d");
                        if ca.until < Utc::now() {
                            look::problem(ui, format!("{}: expired on {until}", ca.name));
                        } else {
                            ui.label(look::bold(format!("{}, valid until {until}", ca.name)));
                        }
                        look::hint(ui, format!("SHA-256 {}", ca.fingerprint));
                    }
                }
            }
        });
        if pressed == Some(1) {
            return self.go(Page::Servers);
        }
        if browse {
            let dialog = rfd::AsyncFileDialog::new().set_title("The certificate of the server's CA (PEM)").add_filter("Certificates", &["pem", "crt", "cer"]).add_filter("All files", &["*"]);
            let work = async move {
                let Some(file) = dialog.pick_file().await else { return Ok(None) };
                Ok(Some(String::from_utf8_lossy(&file.read().await).into_owned()))
            };
            return self.work.start(&self.link, ui, "", work, |w, ca| {
                if let (Doing::Server(form), Some(ca)) = (&mut w.doing, ca) {
                    form.ca = Some(ca);
                }
            });
        }
        if pressed == Some(0) || entered {
            let (host, name, place, login) = (self.host.clone(), form.name.trim().to_owned(), form.place(), form.login());
            let work = async move {
                match login {
                    Some(login) if is_new => host.add_server(&name, place, login).await?,
                    login => host.change_server(&name, place, login).await?,
                }
                check(host, name, "Saved. ").await
            };
            self.work.start(&self.link, ui, "Asking the server...", work, |w, (line, servers)| {
                w.go(Page::Servers);
                (w.work.line, w.servers) = (line, Some(servers));
            });
        }
    }

    pub(crate) fn remove_server(&mut self, ui: &mut Ui) {
        let working = self.work.is_running();
        let pressed = look::bottom(ui, &self.work.line, working, &["Remove", "Cancel"]);
        let Doing::RemoveServer(name) = &self.doing else { return };
        look::page(ui, &format!("Remove {name}?"), working, |ui| {
            ui.label("KeyKnock forgets the server, its login and the permissions for its records. Programs that need them stop working.");
            if *name == self.default_place {
                ui.label("Names without a place are then read from this computer.");
            }
            look::hint(ui, "On the server itself nothing changes.");
        });
        match pressed {
            Some(0) => {
                let (host, name) = (self.host.clone(), name.clone());
                let work = async move {
                    host.remove_server(&name).await?;
                    host.servers().await
                };
                self.work.start(&self.link, ui, "Working...", work, |w, servers| {
                    w.go(Page::Servers);
                    w.servers = Some(servers);
                    w.default_place = w.host.default_place().unwrap_or_default();
                });
            }
            Some(_) => self.go(Page::Servers),
            None => {}
        }
    }
}

enum Press {
    /// Its name, and whether its login was refused.
    Check(String, bool),
    Change(ServerInfo),
    Remove(String),
}
