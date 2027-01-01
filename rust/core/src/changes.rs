//! Changes of records, ask rules and clients. No account of a program may write to the store, so a program asks KeyKnock,
//! KeyKnock shows the owner the list and carries it out itself. The list is therefore not a claim of the program. KeyKnock
//! marks its own requests with a number known only to this process, and the audit hook refuses a write without it, also one
//! made with KeyKnock's own account.

use crate::gate::{RULES_PATH, TRAY_USER};
use crate::outside::{Place, TELEGRAM, check_address};
use crate::setup::{self, Fields, Note};
use crate::ssh::{self, SSH_FIELD};
use crate::{AccessEvent, AccessKind, BaoClient, Caller, Error, Host, Order, Reply, Result, SecretRef, Waits, data_folder::new_password, log, matches, texts};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// One change a program asks for.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Change {
    /// `secret`: such as "acme/jira-viewer#password".
    Set { secret: String, value: Zeroizing<String> },
    /// An SSH key, see [`crate::ssh::open`]. Its public part gets its place too.
    SetSshKey { record: String, key: Zeroizing<String> },
    /// What a record is and what for. An empty text removes it. `only_new`: only when the record is there and has none.
    Describe { record: String, text: String, only_new: bool },
    /// The site its secret is for, see [`setup::check_site`]. An empty one removes it.
    Site { record: String, site: String, only_new: bool },
    /// What a program can do with its secret, in a few words. An empty text removes it.
    Access { record: String, access: String },
    /// What KeyKnock calls a server of SSH logins. `server`: its key ("SHA256:..."), or a name it had at a login through KeyKnock. An empty name removes it.
    ServerName { server: String, name: String },
    AskAdd(String),
    AskRemove(String),
    ClientSet { name: String, read: Vec<String> },
    ClientRemove(String),
    /// The audit log goes to a place outside. `heartbeat`: an address, or empty.
    AuditLogOn { to: AuditLogTo, heartbeat: String },
    AuditLogOff,
    /// The nightly backups go to this folder. The first one is made and checked at once.
    BackupsTo(PathBuf),
}

/// The token or the key is always one in a record on this computer, never the value itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditLogTo {
    /// `address`: empty for the site of the record.
    Hsm { key: String, address: String },
    /// `chat`: empty for the one that wrote to the bot. `all`: every line, also reads.
    Telegram { token: String, chat: String, all: bool },
    Web { address: String },
}

/// Without the value, so that no message or log can show it.
impl fmt::Debug for Change {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Change::Set { secret, .. } => write!(f, "Set {secret}"),
            Change::SetSshKey { record, .. } => write!(f, "SetSshKey {record}"),
            Change::Describe { record, .. } => write!(f, "Describe {record}"),
            Change::Site { record, .. } => write!(f, "Site {record}"),
            Change::Access { record, .. } => write!(f, "Access {record}"),
            Change::ServerName { server, .. } => write!(f, "ServerName {server}"),
            Change::AskAdd(pattern) => write!(f, "AskAdd {pattern}"),
            Change::AskRemove(pattern) => write!(f, "AskRemove {pattern}"),
            Change::ClientSet { name, .. } => write!(f, "ClientSet {name}"),
            Change::ClientRemove(name) => write!(f, "ClientRemove {name}"),
            Change::AuditLogOn { .. } => write!(f, "AuditLogOn"), // an address can hold a secret
            Change::AuditLogOff => write!(f, "AuditLogOff"),
            Change::BackupsTo(folder) => write!(f, "BackupsTo {}", folder.display()),
        }
    }
}

/// A line of the question window: what is going to happen, without values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeLine {
    pub action: String,
    pub what: String,
    /// It gives somebody more, or makes KeyKnock ask less.
    pub weakens: bool,
}

/// What the owner is asked. KeyKnock itself does exactly these lines after the answer "yes".
#[derive(Debug)]
pub struct ChangeQuestion {
    pub event: AccessEvent,
    pub lines: Vec<ChangeLine>,
    pub waits: Waits,
    pub reply: Reply<bool>,
}

/// A request KeyKnock makes for somebody.
pub(crate) struct Running {
    pub order: AccessEvent,
    pub paths: HashSet<String>,
}

/// A number of a request in [`Host::running`].
pub(crate) struct Run<'h>(&'h Host, String);

impl Run<'_> {
    pub(crate) async fn end(self, mut bao: BaoClient) {
        drop(self);
        bao.logout().await;
    }
}

impl Drop for Run<'_> {
    fn drop(&mut self) {
        self.0.running.lock().unwrap().remove(&self.1);
    }
}

pub(crate) struct Step {
    name: String,
    lines: Vec<ChangeLine>,
    paths: Vec<String>,
    act: Act,
}

enum Act {
    /// `known`: the fields there were when the owner was asked; `None`: a new record. `ssh_key`: the public part of the one in the fields.
    Fields { record: String, fields: BTreeMap<String, Zeroizing<String>>, known: Option<Vec<String>>, ssh_key: Option<String> },
    /// `before`: the text there was when the owner was asked.
    Note { record: String, note: Note, text: String, before: String, only_new: bool },
    /// `before`: the name there was when the owner was asked.
    ServerName { id: String, name: String, before: String },
    /// `true`: add. Not the whole list: the owner may change it on the OpenBao page while the question is open.
    Rules(Vec<(bool, String)>),
    SetClient { name: String, read: Vec<String> },
    RemoveClient(String),
    AuditLogOn { place: Place, heartbeat: String },
    /// `from`: where it went when the owner was asked.
    AuditLogOff { from: String },
    /// `before`: the folder there was when the owner was asked.
    BackupsTo { folder: PathBuf, before: Option<PathBuf> },
}

fn line(action: impl Into<String>, what: impl Into<String>) -> ChangeLine {
    ChangeLine { action: action.into(), what: what.into(), weakens: false }
}

fn weaker(action: impl Into<String>, what: impl Into<String>) -> ChangeLine {
    ChangeLine { weakens: true, ..line(action, what) }
}

/// A change that the owner makes in a window of KeyKnock.
fn own_change(record: &str) -> AccessEvent {
    AccessEvent { program: "KeyKnock".into(), ..AccessEvent::new(AccessKind::Write, TRAY_USER, record) }
}

/// What came of an order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeOutcome {
    /// The names of what was changed. Empty: there was nothing to change, and nobody was asked.
    Done(Vec<String>),
    /// Denied or no answer. Nothing was changed.
    Refused(AccessKind),
}

impl Host {
    /// Asks the owner and does it. Without a yes nothing changes. Held by the caller: `changing`.
    /// `gone`: cancelled when the program waits no more.
    pub(crate) async fn carry_out(&self, order: &Order, changes: Vec<Change>, caller: &Caller, gone: CancellationToken) -> Result<ChangeOutcome> {
        if changes.is_empty() {
            return Err(Error::BadInput("no changes".into()));
        }
        let steps = self.plan(changes).await?;
        if steps.is_empty() {
            return Ok(ChangeOutcome::Done(vec![]));
        }
        let mut names: Vec<_> = steps.iter().map(|s| &*s.name).collect();
        let mut seen = HashSet::new();
        names.retain(|name| seen.insert(*name));
        let e = order.event(AccessKind::AskChange, &names.join(", ")).by(caller);
        // what weakens the protection comes first: it must not hide at the end of a long list
        let mut lines: Vec<_> = steps.iter().flat_map(|s| s.lines.clone()).collect();
        lines.sort_by_key(|l| !l.weakens);

        self.record(e.clone())?;
        let (reply, replied) = Reply::new();
        self.ui.ask_change(ChangeQuestion { event: e.clone(), lines, waits: Waits(vec![gone.clone()]), reply });
        let kind = match self.answer_to(replied, &gone, &self.in_line, &AtomicBool::new(false)).await {
            Some(true) => AccessKind::Allowed,
            Some(false) => AccessKind::Denied,
            None => AccessKind::NoAnswer,
        };
        if self.record(e.clone().now(kind))? != AccessKind::Allowed {
            return Ok(ChangeOutcome::Refused(kind));
        }
        self.carry(&e, steps).await.map(ChangeOutcome::Done)
    }

    /// The owner's answer to a question that others wait behind in `line`. `None`: there is none. `is_begun`: the owner is in
    /// the middle of it.
    pub(crate) async fn answer_to<T>(&self, replied: oneshot::Receiver<T>, gone: &CancellationToken, line: &watch::Sender<usize>, is_begun: &AtomicBool) -> Option<T> {
        // nobody waits for this one any more, and somebody waits for the next
        let gives_way = async {
            gone.cancelled().await;
            let _ = line.subscribe().wait_for(|count| *count > 0).await;
            if is_begun.load(Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            replied = replied => replied.ok(),
            _ = self.time_is_up() => None,
            _ = gives_way => None,
        }
    }

    /// A new record on this computer. Only for the owner in KeyKnock's own window: nobody is asked.
    pub async fn add_record(&self, name: &str, about: &str, site: &str, value: &str) -> Result<SecretRef> {
        let secret: SecretRef = name.trim().parse()?;
        if secret.place.is_some() {
            return Err(Error::BadInput("a new record is on this computer: write its name without \"@\"".into()));
        }
        let secret = SecretRef { place: Some(SecretRef::HERE.into()), ..secret };
        let mut changes = vec![Change::Set { secret: secret.to_string(), value: Zeroizing::new(value.trim().into()) }];
        if !about.trim().is_empty() {
            changes.push(Change::Describe { record: secret.written(), text: about.trim().into(), only_new: false });
        }
        if !site.trim().is_empty() {
            changes.push(Change::Site { record: secret.written(), site: site.into(), only_new: false });
        }
        // the owner sits before this window, and the other question may wait for hours; a change that asks nothing is done soon
        let _changing = tokio::time::timeout(Duration::from_secs(3), self.changing.lock()).await.map_err(|_| Error::State("Another change waits for your answer in a window of KeyKnock. Answer it first, then save this one.".into()))?;
        let steps = self.plan(changes).await?;
        if steps.iter().any(|step| matches!(step.act, Act::Fields { known: Some(_), .. })) {
            return Err(Error::BadInput(format!("There is a record {} already. Choose it in the list, or take another name.", secret.name)));
        }
        self.carry(&own_change(&secret.name), steps).await?;
        Ok(secret)
    }

    /// The owner calls servers with these keys so, in a window of KeyKnock: nobody is asked.
    /// `false`: another server is called so, and nothing was written. It can be the same one with a new key, so `also_taken` writes it.
    pub async fn name_server(&self, ids: &[String], name: &str, also_taken: bool) -> Result<bool> {
        // the owner sits before this window, and another question may wait for hours
        let _changing = tokio::time::timeout(Duration::from_secs(3), self.changing.lock()).await.map_err(|_| Error::State("Another change waits for your answer in a window of KeyKnock. Answer it first, then save this one.".into()))?;
        let steps = self.plan_server_names(ids.iter().map(|id| Ok((id.clone(), setup::check_server_name(name)?))).collect::<Result<_>>()?, true)?;
        if !also_taken && steps.iter().any(|step| step.lines.iter().any(|line| line.weakens)) {
            return Ok(false);
        }
        if !steps.is_empty() {
            self.carry(&own_change(""), steps).await?;
        }
        Ok(true)
    }

    /// Notes the site of a record on this computer when none is noted. Nobody is asked: the owner has just used the two together
    /// in KeyKnock's own window.
    /// Only a help, so it does not wait while the owner is asked about another change.
    pub(crate) async fn note_site(&self, record: &str, site: &str) -> Result<()> {
        let Ok(_changing) = self.changing.try_lock() else { return Ok(()) };
        let steps = self.plan(vec![Change::Site { record: format!("{}@{record}", SecretRef::HERE), site: site.into(), only_new: true }]).await?;
        if steps.is_empty() {
            return Ok(());
        }
        self.carry(&own_change(record), steps).await.map(drop)
    }

    /// Does what the owner allowed. Gives back the names of what was changed.
    pub(crate) async fn carry(&self, e: &AccessEvent, steps: Vec<Step>) -> Result<Vec<String>> {
        // a backup is waited for by itself when KeyKnock closes, and that is before this lock
        let _writing = if steps.iter().any(|step| matches!(step.act, Act::BackupsTo { .. })) { None } else { Some(self.writing.lock().await) };
        let paths: Vec<_> = steps.iter().flat_map(|s| s.paths.clone()).collect();
        let mut done = vec![];
        let (bao, run) = self.begin_own(e, paths).await?;
        let mut failed = None;
        for step in steps {
            match self.act(e, &bao, &step.act).await {
                Ok(true) => done.push(step.name),
                Ok(false) => {}
                Err(x) => {
                    failed = Some(x);
                    break;
                }
            }
        }
        run.end(bao).await;
        if let Some(x) = failed {
            let before = if done.is_empty() { "nothing".into() } else { done.join(", ") };
            log::error(&format!("A change failed after: {before}"), &x);
            return Err(Error::State(format!("{x}\nDone before that: {before}")));
        }
        Ok(done)
    }

    /// `false`: it is not needed any more.
    async fn act(&self, e: &AccessEvent, bao: &BaoClient, act: &Act) -> Result<bool> {
        match act {
            Act::Fields { record, fields, known, ssh_key } => {
                // what the window called new must not replace anything
                let made = match (setup::fields(bao, record).await?, known) {
                    (Fields::Names(_), None) => Some(record.clone()),
                    (Fields::Names(now), Some(known)) => fields.keys().find(|f| now.contains(f) && !known.contains(f)).map(|f| format!("{record}#{f}")),
                    _ => None,
                };
                if let Some(made) = made {
                    return Err(Error::State(format!("somebody made {made} meanwhile, so {record} was not written")));
                }
                setup::write_fields(bao, record, fields, known.is_none()).await?;
                if let Some(ssh_key) = ssh_key {
                    setup::write_ssh_key(bao, record, ssh_key).await?;
                }
            }
            Act::Note { record, note, text, before, only_new } => {
                let look = setup::look(bao, record).await?;
                let now = note.of(&look);
                if *only_new && !now.is_empty() {
                    return Ok(false);
                }
                if now != before {
                    return Err(Error::State(format!("somebody changed the {} of {record} meanwhile, so it was not written", note.key())));
                }
                setup::write_note(bao, record, *note, text).await?;
            }
            Act::ServerName { id, name, before } => {
                self.write_server_name(e, id, name, before).await?;
            }
            Act::Rules(wanted) => {
                let mut rules = setup::read_ask_rules(bao).await?;
                for (add, pattern) in wanted {
                    rules.retain(|r| r != pattern);
                    if *add {
                        rules.push(pattern.clone());
                    }
                }
                setup::write_ask_rules(bao, &rules).await?;
            }
            Act::SetClient { name, read } => setup::write_client(bao, &self.data, name, read).await?,
            Act::RemoveClient(name) => setup::remove_client(bao, &self.data, name).await?,
            // the owner can change the settings in KeyKnock's own window while the question is open
            Act::AuditLogOn { .. } if self.outside().is_some() => return Err(Error::State("the audit log was switched on meanwhile, so nothing was done".into())),
            Act::AuditLogOn { place, heartbeat } => Box::pin(self.switch_on_outside(place.clone(), heartbeat)).await?, // it can note a site, which is a change
            Act::AuditLogOff { from } => match self.outside() {
                None => return Ok(false),
                Some(now) if now.place != *from => return Err(Error::State(format!("the audit log goes to {} now, so it was not switched off", now.place))),
                Some(_) => _ = self.switch_off_outside().await?,
            },
            Act::BackupsTo { folder, before } => {
                if self.backup().map(|b| b.folder) != *before {
                    return Err(Error::State("somebody chose another folder for the backups meanwhile, so nothing was done".into()));
                }
                self.switch_on_backups(folder).await?;
            }
        }
        Ok(true)
    }

    /// A login of KeyKnock's own account that may write. The hook lets exactly these paths through, until [`Run::end`].
    pub(crate) async fn begin_own(&self, order: &AccessEvent, paths: impl IntoIterator<Item = String>) -> Result<(BaoClient, Run<'_>)> {
        let mut bao = BaoClient::for_order(self.settings.address(), order);
        self.login(&mut bao, TRAY_USER, &self.data.load_secret("tray")?).await?;
        let run = self.mark(&mut bao, order, paths);
        Ok((bao, run))
    }

    /// Until the result is dropped, the hook knows the requests of this client to these paths as allowed ones.
    pub(crate) fn mark(&self, bao: &mut BaoClient, order: &AccessEvent, paths: impl IntoIterator<Item = String>) -> Run<'_> {
        let number = new_password();
        bao.change = number.to_string();
        self.running.lock().unwrap().insert(number.to_string(), Running { order: order.clone(), paths: paths.into_iter().collect() });
        Run(self, number.to_string())
    }

    /// Checks the changes and says what each will do now. Changes that change nothing are left out.
    pub(crate) async fn plan(&self, changes: Vec<Change>) -> Result<Vec<Step>> {
        let mut records: Vec<(String, BTreeMap<String, Zeroizing<String>>)> = vec![];
        let mut ssh_keys = BTreeMap::new();
        let mut notes: Vec<(String, Note, String, bool)> = vec![];
        let mut servers = vec![];
        let mut rules = vec![];
        let mut clients = vec![];
        let mut settings = vec![];
        for change in changes {
            let change = match change {
                Change::SetSshKey { record, key } => {
                    let record = self.only_here(record.parse()?)?.name;
                    ssh_keys.insert(record.clone(), ssh::public_line(&ssh::parse(&key)?)?);
                    Change::Set { secret: format!("{}@{record}#{SSH_FIELD}", SecretRef::HERE), value: key }
                }
                Change::Set { secret, .. } if secret.ends_with(&format!("#{SSH_FIELD}")) => {
                    return Err(Error::BadInput("an SSH key is stored with 'kk ssh add': KeyKnock needs its public part too".into()));
                }
                change => change,
            };
            match change {
                Change::SetSshKey { .. } => unreachable!("it became a Set"),
                Change::Set { secret, value } => {
                    let secret = self.only_here(secret.parse()?)?;
                    if value.is_empty() {
                        return Err(Error::BadInput(format!("empty value for {secret}")));
                    }
                    // the fields of one record are one write
                    let at = records.iter().position(|r| r.0 == secret.name).unwrap_or_else(|| {
                        records.push((secret.name.clone(), BTreeMap::new()));
                        records.len() - 1
                    });
                    if records[at].1.insert(secret.field.clone(), value).is_some() {
                        return Err(Error::BadInput(format!("two values for {secret}")));
                    }
                }
                Change::Describe { .. } | Change::Site { .. } | Change::Access { .. } => {
                    let (record, note, text, only_new) = match change {
                        Change::Describe { record, text, only_new } => (record, Note::About, text, only_new),
                        Change::Site { record, site, only_new } => (record, Note::Site, site, only_new),
                        Change::Access { record, access } => (record, Note::Access, access, false),
                        _ => unreachable!("only these"),
                    };
                    let record = match self.only_here(record.parse()?) {
                        Ok(secret) => secret.name,
                        // the comments of a project are also about what is on a server
                        Err(Error::BadInput(_)) if only_new => continue,
                        Err(x) => return Err(x),
                    };
                    // comments of one project may be about "acme/jira" and "my@acme/jira": the first good one is taken below
                    if notes.iter().any(|n| (&n.0, n.1) == (&record, note) && !(only_new && n.3)) {
                        return Err(Error::BadInput(format!("the {} of {record} is there twice", note.key())));
                    }
                    notes.push((record, note, note.check(&text)?, only_new));
                }
                Change::ServerName { server, name } => servers.push((server.trim().to_owned(), setup::check_server_name(&name)?)),
                Change::AskAdd(pattern) => rules.push((true, pattern)),
                Change::AskRemove(pattern) => rules.push((false, pattern)),
                Change::ClientSet { name, read } => clients.push((name, Some(setup::check_reads(&read)?))),
                Change::ClientRemove(name) => clients.push((name, None)),
                change @ (Change::AuditLogOn { .. } | Change::AuditLogOff | Change::BackupsTo(_)) => settings.push(change),
            }
        }
        for (_, pattern) in &rules {
            setup::check_ask_pattern(pattern)?;
        }
        for (name, _) in &clients {
            setup::check_client_name(name)?;
        }

        // a description is shown to everybody; a comment of a project may name an address or a user, and must not hold up the values
        let has_value = |text: &str| records.iter().flat_map(|r| r.1.values()).any(|value| value.len() > 3 && text.contains(value.as_str()));
        notes.retain(|(_, _, text, only_new)| !(*only_new && has_value(text)));
        let mut described = HashSet::new();
        notes.retain(|(record, note, ..)| described.insert((record.clone(), *note)));
        if let Some((record, note, ..)) = notes.iter().find(|(_, _, text, _)| has_value(text)) {
            return Err(Error::BadInput(format!("the {} of {record} has a secret value in it", note.key())));
        }

        let made: HashSet<_> = records.iter().map(|r| r.0.clone()).collect();
        let mut steps = vec![];
        for (record, fields) in records {
            let existing = match self.tray(|bao| { let record = record.clone(); async move { setup::fields(&bao, &record).await } }).await? {
                Fields::Names(names) => Some(names),
                Fields::Missing => None,
                Fields::NotAllowed => return Err(Error::State(format!("OpenBao does not let KeyKnock look at {record}"))),
            };
            let action = |field: &String| match &existing {
                None => "new record",
                Some(names) if names.contains(field) => "replace",
                Some(_) => "new field",
            };
            let ssh_key = ssh_keys.remove(&record);
            let what = |f: &String| match &ssh_key {
                Some(key) if f == SSH_FIELD => line(format!("{}, SSH key", action(f)), format!("{record} ({})", ssh::fingerprint(key))),
                _ => line(action(f), format!("{record}#{f}")),
            };
            let lines: Vec<_> = fields.keys().map(what).collect();
            let mut paths = vec![format!("secrets/data/{record}")];
            paths.extend(ssh_key.iter().map(|_| format!("secrets/metadata/{record}")));
            steps.push(Step {
                lines,
                paths,
                name: record.clone(),
                act: Act::Fields { known: existing.map(|names| names.into_iter().collect()), record, fields, ssh_key },
            });
        }
        for (record, note, text, only_new) in notes {
            steps.extend(self.plan_note(record, note, text, only_new, &made).await?);
        }
        steps.extend(self.plan_server_names(servers, false)?);
        steps.extend(self.plan_rules(rules).await?);
        for (name, read) in clients {
            steps.push(self.plan_client(name, read).await?);
        }
        for change in settings {
            steps.extend(self.plan_setting(change).await?);
        }
        Ok(steps)
    }

    /// `made`: the records that the same order writes.
    async fn plan_note(&self, record: String, note: Note, text: String, only_new: bool, made: &HashSet<String>) -> Result<Option<Step>> {
        let look = self.tray(|bao| { let record = record.clone(); async move { setup::look(&bao, &record).await } }).await?;
        let before = note.of(&look).to_owned();
        let is_there = matches!(look.fields, Fields::Names(_)) || made.contains(&record);
        if !is_there && !only_new {
            return Err(Error::BadInput(format!("there is no record {record} to describe")));
        }
        if !is_there || before == text || only_new && !before.is_empty() {
            return Ok(None);
        }
        let mut lines = vec![];
        if !before.is_empty() {
            // later questions about this record would look harmless
            let hides = note == Note::Access && texts::is_full(&before) && !texts::is_full(&text);
            lines.push(ChangeLine { weakens: hides, ..line(format!("no more the {} of {record}", note.key()), &before) });
        }
        if !text.is_empty() {
            lines.push(line(format!("{} of {record}", note.key()), &text));
        }
        Ok(Some(Step { lines, paths: vec![format!("secrets/metadata/{record}")], name: record.clone(), act: Act::Note { record, note, text, before, only_new } }))
    }

    /// `by_owner`: in a window of KeyKnock, where the server of an open question has no login yet.
    fn plan_server_names(&self, wanted: Vec<(String, String)>, by_owner: bool) -> Result<Vec<Step>> {
        if wanted.is_empty() {
            return Ok(vec![]);
        }
        let (names, seen) = (self.ssh_server_names(), self.servers_seen()?);
        let mut steps: Vec<Step> = vec![];
        for (server, name) in wanted {
            // only where somebody has logged in with the owner's yes: a name in the files of ssh can be anybody's, and a key says nothing to him
            let mut ids: Vec<_> = if server.starts_with("SHA256:") {
                let is_known = by_owner || names.contains_key(&server) || seen.iter().any(|(id, _)| *id == server);
                if is_known { vec![server.clone()] } else { vec![] }
            } else {
                let is_it = |(id, hosts): &&(String, String)| hosts.split(", ").chain(names.get(id).map(String::as_str)).any(|known| known.eq_ignore_ascii_case(&server));
                seen.iter().filter(is_it).map(|(id, _)| id.clone()).collect()
            };
            ids.sort();
            ids.dedup();
            if ids.is_empty() {
                return Err(Error::BadInput(format!("nobody has logged in to a server {server} through KeyKnock yet. Log in there first: a name belongs to the key that the server shows then")));
            }
            for id in &ids {
                if steps.iter().any(|s| matches!(&s.act, Act::ServerName { id: other, .. } if other == id)) {
                    return Err(Error::BadInput(format!("two names for {server}")));
                }
                let before = names.get(id).cloned().unwrap_or_default();
                if before == name {
                    continue;
                }
                let hosts = seen.iter().find(|(one, hosts)| one == id && !hosts.is_empty()).map(|(_, hosts)| format!("{hosts}, "));
                let what = format!("{}{id}", hosts.unwrap_or_default());
                let mut lines = vec![];
                if !before.is_empty() {
                    lines.push(line(format!("no more called \"{before}\""), &what));
                }
                if !name.is_empty() {
                    // later questions would show the name of a server that the owner trusts
                    let is_other = |other: &String, known: &str| !ids.contains(other) && setup::as_it_looks(known) == setup::as_it_looks(&name);
                    let is_taken = names.iter().any(|(other, known)| is_other(other, known))
                        || seen.iter().any(|(other, hosts)| hosts.split(", ").any(|known| is_other(other, known)))
                        || steps.iter().any(|s| matches!(&s.act, Act::ServerName { id: other, name: known, .. } if is_other(other, known)));
                    let action = if is_taken { format!("ANOTHER server is called \"{name}\" too") } else { format!("call this server \"{name}\"") };
                    lines.push(ChangeLine { weakens: is_taken, ..line(action, &what) });
                }
                steps.push(Step { name: format!("the name of {server}"), lines, paths: vec![], act: Act::ServerName { id: id.clone(), name: name.clone(), before } });
            }
        }
        Ok(steps)
    }

    async fn plan_setting(&self, change: Change) -> Result<Vec<Step>> {
        const AUDIT_LOG: &str = "the audit log";
        let step = |name: &str, lines, act| Step { lines, paths: vec![], name: name.into(), act };
        match change {
            Change::AuditLogOff => {
                let Some(now) = self.outside() else { return Ok(vec![]) };
                Ok(vec![step(AUDIT_LOG, vec![weaker("no audit log any more to", &now.place)], Act::AuditLogOff { from: now.place })])
            }
            Change::BackupsTo(folder) => {
                if !folder.is_absolute() {
                    return Err(Error::BadInput("the folder for the backups needs its full path".into()));
                }
                let before = self.backup().map(|b| b.folder);
                if before.as_ref() == Some(&folder) {
                    return Ok(vec![]);
                }
                self.check_backup_folder(&folder)?;
                let mut lines: Vec<_> = before.as_ref().map(|before| weaker("no more backups into", before.display().to_string())).into_iter().collect();
                lines.push(weaker("backups every night into", folder.display().to_string()));
                Ok(vec![step("the backups", lines, Act::BackupsTo { folder, before })])
            }
            Change::AuditLogOn { to, heartbeat } => {
                if let Some(now) = self.outside() {
                    return Err(Error::State(format!("the audit log goes to {} already: switch that off first", now.place)));
                }
                if let AuditLogTo::Web { address } = &to {
                    check_address(address)?;
                }
                if !heartbeat.is_empty() {
                    check_address(&heartbeat)?;
                }
                let mut noted = None;
                let (place, mut lines) = match to {
                    AuditLogTo::Web { address } => (Place::web(&address, ""), vec![weaker("send the audit log to", address)]),
                    AuditLogTo::Telegram { token, chat, all } => {
                        let (secret, _) = self.key_for(&token, TELEGRAM).await?;
                        let to = if chat.is_empty() { "the one chat that wrote to the bot".into() } else { format!("the chat {chat}") };
                        let what = if all { "send the audit log, every line, to Telegram, to" } else { "send the audit log, only what needs a look, to Telegram, to" };
                        (Place::telegram(&secret.to_string(), &chat, all), vec![weaker(what, to), line("with the token in", secret.short())])
                    }
                    AuditLogTo::Hsm { key, address } => {
                        let (secret, site) = self.key_for(&key, &address).await?;
                        if site.is_empty() {
                            return Err(Error::BadInput(format!("the address of HSM is missing: name it, or note it as the site of {}", secret.name)));
                        }
                        check_address(&site)?;
                        noted = Some((secret.name.clone(), site.clone()));
                        (Place::hsm(&site, &secret.to_string()), vec![weaker("send the audit log to HSM", site), line("with the key in", secret.short())])
                    }
                };
                if !heartbeat.is_empty() {
                    lines.push(line("a heartbeat every five minutes to", &heartbeat));
                }
                let mut steps = vec![step(AUDIT_LOG, lines, Act::AuditLogOn { place, heartbeat })];
                if let Some((record, site)) = noted {
                    // after the first message: then the key has worked there
                    steps.extend(self.plan_note(record, Note::Site, site, true, &HashSet::new()).await?);
                }
                Ok(steps)
            }
            _ => unreachable!("only settings come here"),
        }
    }

    /// The record with a token or a key for this address, and the address; without one the site of the record. A key whose site is
    /// known goes nowhere else: a program could have it sent to a server of its own.
    async fn key_for(&self, key: &str, address: &str) -> Result<(SecretRef, String)> {
        let secret = SecretRef { place: Some(SecretRef::HERE.into()), ..self.only_here(key.parse()?)? };
        let look = self.tray(|bao| { let name = secret.name.clone(); async move { setup::look(&bao, &name).await } }).await?;
        if !matches!(&look.fields, Fields::Names(names) if names.contains(&secret.field)) || secret.field == SSH_FIELD {
            return Err(Error::BadInput(format!("there is no {}#{} on this computer", secret.name, secret.field)));
        }
        let address = setup::check_site(address)?;
        if !look.site.is_empty() && !address.is_empty() && look.site != address {
            return Err(Error::BadInput(format!("{} is for {}, not for {address}", secret.name, look.site)));
        }
        Ok((secret, if address.is_empty() { look.site } else { address }))
    }

    async fn plan_rules(&self, wanted: Vec<(bool, String)>) -> Result<Option<Step>> {
        if wanted.is_empty() {
            return Ok(None);
        }
        let mut rules = self.tray(|bao| async move { setup::read_ask_rules(&bao).await }).await?;
        let mut lines = vec![];
        let changes = wanted.clone();
        for (add, pattern) in wanted {
            match (add, rules.iter().position(|r| *r == pattern)) {
                (true, Some(_)) => {}
                (true, None) => {
                    lines.push(line("ask me about", &pattern));
                    rules.push(pattern);
                }
                (false, Some(at)) => {
                    rules.remove(at);
                    lines.push(weaker("STOP asking me about", pattern));
                }
                (false, None) => {
                    let known = if rules.is_empty() { "none".into() } else { rules.join(", ") };
                    return Err(Error::BadInput(format!("no rule '{pattern}'; the rules are: {known}")));
                }
            }
        }
        let step = Step { name: "ask rules".into(), lines, paths: vec![RULES_PATH.into()], act: Act::Rules(changes) };
        Ok(if step.lines.is_empty() { None } else { Some(step) })
    }

    /// `read`: `None` removes the client.
    async fn plan_client(&self, name: String, read: Option<Vec<String>>) -> Result<Step> {
        // what the client may read now, from OpenBao's own policy
        let before = self.tray(|bao| { let name = name.clone(); async move { setup::client_reads(&bao, &name).await } }).await?;
        let lines = match (&before, &read) {
            (None, None) => return Err(Error::BadInput(format!("no client '{name}'"))),
            (Some(_), None) => vec![line("remove the client", &name)],
            // one line for every entry, so that none is cut off
            (None, Some(read)) => read.iter().map(|r| line(format!("new client {name} may read"), r)).collect(),
            (Some(before), Some(read)) => {
                let more: Vec<_> = read.iter().filter(|r| !before.iter().any(|b| matches(b, r))).collect();
                if more.is_empty() {
                    read.iter().map(|r| line(format!("client {name} may read only"), r)).collect()
                } else {
                    more.into_iter().map(|r| weaker(format!("client {name} may read MORE"), r)).collect()
                }
            }
        };
        Ok(Step {
            lines,
            paths: vec![setup::client_policy(&name), setup::client_user(&name)],
            name: format!("client {name}"),
            act: match read {
                Some(read) => Act::SetClient { name, read },
                None => Act::RemoveClient(name),
            },
        })
    }
}
