//! Changes of records, ask rules and clients. No account of a program may write to the store, so a program asks KeyKnock,
//! KeyKnock shows the owner the list and carries it out itself. The list is therefore not a claim of the program. KeyKnock
//! marks its own requests with a number known only to this process, and the audit hook refuses a write without it, also one
//! made with KeyKnock's own account.

use crate::gate::{RULES_PATH, TRAY_USER};
use crate::setup::{self, Fields, Look};
use crate::ssh::{self, SSH_FIELD};
use crate::{AccessEvent, AccessKind, BaoClient, Caller, Error, Host, Order, Reply, Result, SecretRef, Waits, data_folder::new_password, log, matches, ssh_agent};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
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
    /// Leads ssh to KeyKnock, with lines in this settings file of ssh.
    SshConfig(PathBuf),
    AskAdd(String),
    AskRemove(String),
    ClientSet { name: String, read: Vec<String> },
    ClientRemove(String),
}

/// Without the value, so that no message or log can show it.
impl fmt::Debug for Change {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Change::Set { secret, .. } => write!(f, "Set {secret}"),
            Change::SetSshKey { record, .. } => write!(f, "SetSshKey {record}"),
            Change::Describe { record, .. } => write!(f, "Describe {record}"),
            Change::SshConfig(file) => write!(f, "SshConfig {}", file.display()),
            Change::AskAdd(pattern) => write!(f, "AskAdd {pattern}"),
            Change::AskRemove(pattern) => write!(f, "AskRemove {pattern}"),
            Change::ClientSet { name, .. } => write!(f, "ClientSet {name}"),
            Change::ClientRemove(name) => write!(f, "ClientRemove {name}"),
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
    Describe { record: String, text: String, before: String, only_new: bool },
    /// `true`: add. Not the whole list: the owner may change it on the OpenBao page while the question is open.
    Rules(Vec<(bool, String)>),
    SetClient { name: String, read: Vec<String> },
    RemoveClient(String),
    /// `before`: the text there was when the owner was asked.
    SshConfig { file: PathBuf, before: String, text: String },
}

fn line(action: impl Into<String>, what: impl Into<String>) -> ChangeLine {
    ChangeLine { action: action.into(), what: what.into(), weakens: false }
}

fn weaker(action: impl Into<String>, what: impl Into<String>) -> ChangeLine {
    ChangeLine { weakens: true, ..line(action, what) }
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

    /// Does what the owner allowed. Gives back the names of what was changed.
    pub(crate) async fn carry(&self, e: &AccessEvent, steps: Vec<Step>) -> Result<Vec<String>> {
        let _writing = self.writing.lock().await;
        let paths: Vec<_> = steps.iter().flat_map(|s| s.paths.clone()).collect();
        let mut done = vec![];
        let (bao, run) = self.begin_own(e, paths).await?;
        let mut failed = None;
        for step in steps {
            match self.act(&bao, &step.act).await {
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
    async fn act(&self, bao: &BaoClient, act: &Act) -> Result<bool> {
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
            Act::Describe { record, text, before, only_new } => {
                let now = setup::look(bao, record).await?.about;
                if *only_new && !now.is_empty() {
                    return Ok(false);
                }
                if now != *before {
                    return Err(Error::State(format!("somebody changed the description of {record} meanwhile, so it was not written")));
                }
                setup::write_description(bao, record, text).await?;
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
            Act::SshConfig { file, before, text } => {
                if ssh_agent::read_config(file)? != *before {
                    return Err(Error::State(format!("somebody changed {} meanwhile, so it was not written", file.display())));
                }
                ssh_agent::write_config(file, text)?;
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
        let mut descriptions: Vec<(String, String, bool)> = vec![];
        let mut rules = vec![];
        let mut clients = vec![];
        let mut config = None;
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
                Change::Describe { record, text, only_new } => {
                    let record = match self.only_here(record.parse()?) {
                        Ok(secret) => secret.name,
                        // the comments of a project are also about what is on a server
                        Err(Error::BadInput(_)) if only_new => continue,
                        Err(x) => return Err(x),
                    };
                    // comments of one project may be about "acme/jira" and "my@acme/jira": the first good one is taken below
                    if descriptions.iter().any(|d| d.0 == record && !(only_new && d.2)) {
                        return Err(Error::BadInput(format!("two descriptions for {record}")));
                    }
                    descriptions.push((record, setup::check_description(&text)?, only_new));
                }
                Change::SshConfig(file) => config = Some(file),
                Change::AskAdd(pattern) => rules.push((true, pattern)),
                Change::AskRemove(pattern) => rules.push((false, pattern)),
                Change::ClientSet { name, read } => clients.push((name, Some(setup::check_reads(&read)?))),
                Change::ClientRemove(name) => clients.push((name, None)),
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
        descriptions.retain(|(_, text, only_new)| !(*only_new && has_value(text)));
        let mut described = HashSet::new();
        descriptions.retain(|(record, ..)| described.insert(record.clone()));
        if let Some((record, ..)) = descriptions.iter().find(|(_, text, _)| has_value(text)) {
            return Err(Error::BadInput(format!("the description of {record} has a secret value in it")));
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
        for (record, text, only_new) in descriptions {
            steps.extend(self.plan_description(record, text, only_new, &made).await?);
        }
        steps.extend(self.plan_rules(rules).await?);
        for (name, read) in clients {
            steps.push(self.plan_client(name, read).await?);
        }
        if let Some(file) = config {
            steps.extend(self.plan_ssh_config(file)?);
        }
        Ok(steps)
    }

    fn plan_ssh_config(&self, file: PathBuf) -> Result<Option<Step>> {
        if !file.is_absolute() {
            return Err(Error::BadInput("name the settings file of ssh with its whole path".into()));
        }
        let before = ssh_agent::read_config(&file)?;
        let added = self.data.ssh_config(&self.settings);
        let text = ssh_agent::with_lines(&before, &added);
        if text == before {
            return Ok(None);
        }
        let mut lines: Vec<_> = added.into_iter().map(|l| line(format!("at the beginning of {}", file.display()), l)).collect();
        lines.push(match self.data.other_ssh_agent(&self.settings) {
            Some(other) => line("a key that is not in KeyKnock, without a question here", format!("KeyKnock asks {}", other.display())),
            None => line("so ssh asks no other agent", "a key that is only in another one has to be stored in KeyKnock too"),
        });
        let old = ssh_agent::old_config(&file);
        if old.exists() {
            lines.push(line("the file without KeyKnock, from the first time, is in", old.display().to_string()));
        } else if !before.is_empty() {
            lines.push(line("the file as it was stays in", old.display().to_string()));
        }
        Ok(Some(Step { name: "settings of ssh".into(), lines, paths: vec![], act: Act::SshConfig { file, before, text } }))
    }

    /// `made`: the records that the same order writes.
    async fn plan_description(&self, record: String, text: String, only_new: bool, made: &HashSet<String>) -> Result<Option<Step>> {
        let Look { fields, about: before, .. } = self.tray(|bao| { let record = record.clone(); async move { setup::look(&bao, &record).await } }).await?;
        let is_there = matches!(fields, Fields::Names(_)) || made.contains(&record);
        if !is_there && !only_new {
            return Err(Error::BadInput(format!("there is no record {record} to describe")));
        }
        if !is_there || before == text || only_new && !before.is_empty() {
            return Ok(None);
        }
        let mut lines = vec![];
        if !before.is_empty() {
            lines.push(line(format!("no more the description of {record}"), &before));
        }
        if !text.is_empty() {
            lines.push(line(format!("description of {record}"), &text));
        }
        Ok(Some(Step { lines, paths: vec![format!("secrets/metadata/{record}")], name: record.clone(), act: Act::Describe { record, text, before, only_new } }))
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
