//! The servers the owner has added (`aidoc/external.md`): where they are and the login, in our own OpenBao. A server has a name that
//! only this owner knows it by, the part before the "@" in "work@acme/jira". No program can read this, also not with KeyKnock's own
//! account: the audit hook lets through only the requests of this very process.

use crate::gate::{SERVERS_DATA, SERVERS_META};
use crate::server::{Answered, Kv, Login, Place, Problem, Server, Session};
use crate::{AccessEvent, AccessKind, Error, Host, Result, SecretRef, Settings, data_folder::new_password, log, one_line, record::on_server, setup};
use reqwest::Method;
use serde_json::{Value, json};
use std::sync::atomic::Ordering;
use zeroize::Zeroizing;

/// The login works.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerCheck {
    /// The user or the display name of the token; empty when the server does not tell.
    pub who: String,
    /// `false`: the server does not say that there is this mount and that this login may read something in it.
    pub sees_mount: bool,
}

/// A server without its login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerInfo {
    /// "work" for the records work@...
    pub name: String,
    /// What permissions and history lines know it by. Random, and a new one when other secrets may be behind the name.
    pub id: String,
    pub place: Place,
    /// `None`: a token.
    pub user: Option<String>,
    /// The server refused the login. It is not sent again until the owner says so.
    pub login_refused: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct Entry {
    info: ServerInfo,
    login: Login,
}

impl Entry {
    fn to_json(&self) -> Value {
        let ServerInfo { id, place, login_refused, .. } = &self.info;
        let kv = if place.kv == Kv::V1 { 1 } else { 2 };
        let mut all = json!({ "id": id, "address": place.address, "ca": place.ca, "mount": place.mount, "folder": place.folder, "kv": kv, "login_refused": login_refused });
        match &self.login {
            Login::Token(token) => all["token"] = token.as_str().into(),
            Login::Password { user, password } => {
                all["user"] = user.as_str().into();
                all["password"] = password.as_str().into();
            }
        }
        all
    }

    /// `None`: not complete, or not as KeyKnock writes it. The owner can edit it by hand, and nothing is guessed then.
    fn from_json(name: &str, all: &Value) -> Option<Entry> {
        let text = |field: &str| all[field].as_str().filter(|t| !t.is_empty()).map(str::to_owned);
        let login = match (text("token"), text("user"), text("password")) {
            (Some(token), None, None) => Login::Token(token.into()),
            (None, Some(user), Some(password)) => Login::Password { user, password: password.into() },
            _ => return None,
        };
        let place = Place {
            address: text("address")?,
            ca: if all["ca"].is_null() { None } else { Some(text("ca")?) },
            mount: text("mount")?,
            folder: all["folder"].as_str()?.into(),
            kv: match all["kv"].as_u64()? {
                1 => Kv::V1,
                2 => Kv::V2,
                _ => return None,
            },
        };
        Some(Entry { info: ServerInfo { name: name.into(), id: text("id")?, place, user: login.user(), login_refused: all["login_refused"].as_bool()? }, login })
    }
}

impl Login {
    fn user(&self) -> Option<String> {
        if let Login::Password { user, .. } = self { Some(user.clone()) } else { None }
    }

    fn check(self) -> Result<Login> {
        let login = match self {
            Login::Token(token) => Login::Token(Zeroizing::new(token.trim().into())),
            Login::Password { user, password } => Login::Password { user: user.trim().into(), password },
        };
        let missing = match &login {
            Login::Token(token) if token.is_empty() => "token",
            Login::Password { user, .. } if user.is_empty() => "user",
            Login::Password { password, .. } if password.is_empty() => "password",
            _ => return Ok(login),
        };
        Err(Error::BadInput(format!("the {missing} is missing: the one that the server knows")))
    }
}

fn check_name(name: &str) -> Result<()> {
    // exactly what can stand before the "@"
    let is_good = format!("{name}@x").parse::<SecretRef>().is_ok_and(|r| r.place.as_deref() == Some(name));
    if !is_good || name.eq_ignore_ascii_case(SecretRef::HERE) {
        return Err(Error::BadInput(format!("bad name '{name}': use letters, digits, '-', '_' and '.', such as work; '{}' is this computer", SecretRef::HERE)));
    }
    Ok(())
}

fn data_path(name: &str) -> String {
    format!("{SERVERS_DATA}{name}")
}

/// What happened to the servers, for the history.
fn event(what: &str) -> AccessEvent {
    AccessEvent::new(AccessKind::Admin, "servers", what)
}

impl Host {
    /// The servers, by name. `Err`: the name of one that is damaged, or deleted on the OpenBao page, which keeps the older versions
    /// with their logins. It can only be removed, and must not hide the others.
    pub async fn servers(&self) -> Result<Vec<std::result::Result<ServerInfo, String>>> {
        let mut all = vec![];
        for name in self.server_names().await? {
            let content = self.server_content(&name).await?;
            all.push(self.entry_from(&name, &content).map(|entry| entry.info).ok_or(name));
        }
        Ok(all)
    }

    /// Only for the owner in KeyKnock's own window: nobody is asked.
    pub async fn add_server(&self, name: &str, place: Place, login: Login) -> Result<()> {
        check_name(name)?;
        let _writing = self.writing.lock().await;
        // two names that differ only in capital letters would be one for the ask rules and for the owner's eye
        if let Some(known) = self.server_names().await?.iter().find(|known| known.to_lowercase() == name.to_lowercase()) {
            return Err(Error::BadInput(format!("there is a server {known} already, or what is left of it: remove it first")));
        }
        let (place, login) = (Server::new(place)?.place().clone(), login.check()?);
        let info = ServerInfo { name: name.into(), id: new_id(), user: login.user(), place, login_refused: false };
        self.write_server(&Entry { info, login }).await?;
        self.refused_logins.lock().unwrap().remove(name); // of one that had this name before
        self.told("added", name).await
    }

    /// `login`: `None` keeps the one there is. Another address needs a new one: a login must not get to a server it was not made for.
    pub async fn change_server(&self, name: &str, place: Place, login: Option<Login>) -> Result<()> {
        let _writing = self.writing.lock().await;
        let before = self.known_server(name).await?;
        let place = Server::new(place)?.place().clone();
        let mut after = before.clone();
        match login {
            Some(ref login) => (after.login, after.info.login_refused) = (login.clone().check()?, false),
            None if place.address != before.info.place.address => return Err(Error::BadInput("another address needs the login once more".into())),
            None => {}
        }
        (after.info.place, after.info.user) = (place, after.login.user());
        // a new token is mostly the old one renewed, and the same records are behind it
        let secrets = |s: &ServerInfo| (s.place.address.clone(), s.place.mount.clone(), s.place.folder.clone(), s.user.clone());
        let are_others = secrets(&before.info) != secrets(&after.info);
        if are_others {
            // a question that is still open is about the old ones, so its answer holds for nothing any more
            after.info.id = new_id();
        }
        if after == before {
            return Ok(());
        }
        self.write_server(&after).await?;
        if login.is_some() {
            self.refused_logins.lock().unwrap().remove(name);
        }
        self.told("changed", name).await?;
        if are_others { self.take_back_of_gone_servers(Some(&before.info.id)).await } else { Ok(()) }
    }

    /// Forgets the server, its login and the permissions for it. On the server itself nothing changes.
    pub async fn remove_server(&self, name: &str) -> Result<()> {
        check_name(name)?;
        let _writing = self.writing.lock().await;
        // also one that is damaged or deleted already can be removed
        if !self.server_names().await?.iter().any(|known| known == name) {
            return Ok(());
        }
        let content = self.server_content(name).await?;
        let path = format!("{SERVERS_META}{name}");
        let (bao, run) = self.begin_own(&event(name), [path.clone()]).await?;
        let removed = bao.must(Method::DELETE, &path, None).await; // with its older versions, which hold logins too
        run.end(bao).await;
        removed?;
        self.refused_logins.lock().unwrap().remove(name);
        self.told("removed", name).await?;
        if self.default_place()? == name {
            self.set_default_place("").await?;
        }
        self.take_back_of_gone_servers(content["id"].as_str()).await
    }

    /// The owner says that a refused login may be sent once more.
    pub async fn try_login_again(&self, name: &str) -> Result<()> {
        let _writing = self.writing.lock().await;
        let mut entry = self.known_server(name).await?;
        entry.info.login_refused = false;
        self.write_server(&entry).await?;
        self.refused_logins.lock().unwrap().remove(name);
        self.told("allowed to send the refused login once more:", name).await
    }

    /// Tries the login, and whether the mount is there.
    pub async fn try_server(&self, name: &str) -> Result<Answered<ServerCheck>> {
        let Some((_, answer)) = self.log_in_at(name).await? else { return Err(Error::BadInput(format!("there is no server {name}"))) };
        let session = match answer {
            Ok(session) => session,
            Err(problem) => return Ok(Err(problem)),
        };
        let (who, kv) = (one_line(&session.who), session.kv("x").await); // any name will do: it is about the mount
        session.end().await;
        let kv = match kv {
            Ok(kv) => kv,
            Err(problem) => return Ok(Err(problem)),
        };
        Ok(Ok(ServerCheck { who, sees_mount: kv.is_some() }))
    }

    /// `None`: there is no such server. A password that was refused is not sent again: a few wrong ones lock the account for
    /// everybody who uses it.
    pub async fn log_in_at(&self, name: &str) -> Result<Option<(ServerInfo, Answered<Session>)>> {
        let Some(mut entry) = self.server_entry(name).await? else { return Ok(None) };
        let turn = self.server_logins.lock().unwrap().entry(name.to_owned()).or_default().clone();
        let _turn = if entry.info.user.is_some() {
            let turn = turn.lock().await;
            // the one before may just have been refused
            match self.server_entry(name).await? {
                Some(now) => entry = now,
                None => return Ok(None),
            }
            Some(turn)
        } else {
            None
        };
        if entry.info.login_refused {
            return Ok(Some((entry.info, Err(Problem::RefusedBefore))));
        }
        let mut session = Server::new(entry.info.place.clone())?.login(&entry.login).await;
        if let Ok(session) = &mut session {
            session.find_version().await; // every time: its owner can change it, and the server can have been off when it was added
        }
        if entry.info.user.is_some() && matches!(session, Err(Problem::LoginRefused | Problem::MaybeLocked)) {
            let _writing = self.writing.lock().await;
            // here first: whoever waits for the turn must see it, whatever happens to OpenBao
            self.refused_logins.lock().unwrap().insert(name.into(), (entry.info.place.address.clone(), entry.login.clone()));
            entry.info.login_refused = true;
            if let Err(x) = self.save_refusal(name).await {
                log::error(&format!("The refused login of the server {name} is noted only until KeyKnock is closed"), &x);
            }
        }
        Ok(Some((entry.info, session)))
    }

    async fn save_refusal(&self, name: &str) -> Result<()> {
        match self.server_entry(name).await? {
            // not when the owner has typed another login meanwhile
            Some(now) if now.info.login_refused => self.write_server(&now).await,
            _ => Ok(()),
        }
    }

    /// `gone`: the id that has just gone. Those that went before are looked for too: ids are never used again, so a permission for
    /// one that nothing has any more is only clutter in the owner's list.
    async fn take_back_of_gone_servers(&self, gone: Option<&str>) -> Result<()> {
        let mut known = vec![];
        for name in self.server_names().await? {
            // `None`: damaged or deleted on the OpenBao page, where the owner can still repair it. Any unknown id may be its own
            known.push(self.server_content(&name).await?["id"].as_str().map(str::to_owned));
        }
        let is_gone = |id: &str| Some(id) == gone || known.iter().all(|known| known.as_deref().is_some_and(|known| known != id));
        let mut result = Ok(());
        for p in self.permissions().iter().filter(|p| !p.server.is_empty() && is_gone(&p.server)) {
            result = result.and(self.take_back(p).await); // the others too, whatever happens to one
        }
        result
    }

    async fn told(&self, what: &str, name: &str) -> Result<()> {
        self.record(event(&format!("{what} {name}"))).map(drop)
    }

    /// Where a record is whose name does not say it: the name of a server, or empty for this computer.
    pub fn default_place(&self) -> Result<String> {
        Ok(self.data.load_settings()?.default_place)
    }

    /// Only for the owner in KeyKnock's own window: nobody is asked.
    pub async fn set_default_place(&self, place: &str) -> Result<()> {
        if !place.is_empty() && !self.known_names().await?.iter().any(|name| name == place) {
            return Err(Error::BadInput(format!("there is no server {place}")));
        }
        self.data.save_settings(&Settings { default_place: place.into(), ..self.data.load_settings()? })?;
        self.told("names without a place are now for", if place.is_empty() { "this computer" } else { place }).await
    }

    /// For what is written: only this computer takes it.
    pub(crate) fn only_here(&self, secret: SecretRef) -> Result<SecretRef> {
        match on_server(&secret.record(&self.default_place()?)) {
            None => Ok(SecretRef { place: Some(SecretRef::HERE.into()), ..secret }),
            Some((server, name)) => Err(Error::BadInput(format!(
                "{} is on the server {server}, and KeyKnock only reads there: {}@{name} is the name for this computer",
                secret.written(),
                SecretRef::HERE
            ))),
        }
    }

    pub(crate) async fn known_names(&self) -> Result<Vec<String>> {
        // a store of an older KeyKnock has no servers and no right to look for them
        if self.may_remember.load(Ordering::SeqCst) { self.server_names().await } else { Ok(vec![]) }
    }

    /// Whether the same records are still behind the name.
    pub(crate) async fn is_still(&self, server: &ServerInfo) -> Result<bool> {
        Ok(self.server_entry(&server.name).await?.is_some_and(|now| now.info.id == server.id))
    }

    // ---- in OpenBao ----------------------------------------------------------------------------------

    async fn server_names(&self) -> Result<Vec<String>> {
        let order = event("");
        self.tray(|mut bao| {
            let run = self.mark(&mut bao, &order, [SERVERS_META.into()]);
            async move {
                let names = setup::list_own(&bao, SERVERS_META).await;
                drop(run);
                // what the owner has put there under other names is not of KeyKnock
                names.map(|names| names.into_iter().filter(|name| check_name(name).is_ok()).collect())
            }
        })
        .await
    }

    /// `Null`: there is none.
    async fn server_content(&self, name: &str) -> Result<Value> {
        let (order, path) = (event(name), data_path(name));
        self.tray(|mut bao| {
            let (run, path) = (self.mark(&mut bao, &order, [path.clone()]), &path);
            async move {
                let content = setup::own_record(&bao, path).await;
                drop(run);
                content
            }
        })
        .await
    }

    async fn server_entry(&self, name: &str) -> Result<Option<Entry>> {
        if check_name(name).is_err() {
            return Ok(None);
        }
        match self.server_content(name).await? {
            Value::Null => Ok(None),
            content => match self.entry_from(name, &content) {
                None => Err(Error::State(format!("what KeyKnock knows about the server {name} is damaged: remove the server and add it again"))),
                entry => Ok(entry),
            },
        }
    }

    fn entry_from(&self, name: &str, content: &Value) -> Option<Entry> {
        let mut entry = Entry::from_json(name, content)?;
        let refused = self.refused_logins.lock().unwrap();
        entry.info.login_refused |= refused.get(name).is_some_and(|(address, login)| *address == entry.info.place.address && *login == entry.login);
        Some(entry)
    }

    async fn known_server(&self, name: &str) -> Result<Entry> {
        self.server_entry(name).await?.ok_or_else(|| Error::BadInput(format!("there is no server {name}")))
    }

    async fn write_server(&self, entry: &Entry) -> Result<()> {
        let path = data_path(&entry.info.name);
        let (bao, run) = self.begin_own(&event(&entry.info.name), [path.clone()]).await?;
        let written = bao.post(&path, json!({ "data": entry.to_json() })).await;
        run.end(bao).await;
        log::info(&format!("Server {} written: {}", entry.info.name, if written.is_ok() { "done" } else { "failed" }));
        written.map(drop)
    }
}

fn new_id() -> String {
    new_password()[..16].to_owned()
}
