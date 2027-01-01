//! The first read of a record by a program asks the owner, and the answer can be remembered. Lasting permissions are a
//! record of KeyKnock in OpenBao, like the ask rules: no program may write it.

use crate::gate::PERMISSIONS_PATH;
use crate::{AccessEvent, AccessKind, Host, Permission, Reply, Result, company, log, setup};
use chrono::{DateTime, FixedOffset, Local, TimeDelta};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;

// A question waits until no more reads of the process have come for so long, but not longer than the second.
const TOGETHER: Duration = Duration::from_millis(300);
const TOGETHER_AT_MOST: Duration = Duration::from_millis(1500);
const GRANT: TimeDelta = TimeDelta::hours(1);

/// More than the owner can look through: the rest is refused without a question.
pub(crate) const MOST_RECORDS: usize = 50;
/// Questions at the same time, of one program and of all: nobody can cover the screen with windows.
const MOST_OF_A_PROGRAM: usize = 5;
const MOST_QUESTIONS: usize = 20;

/// The owner's answer in the question window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    NoAnswer,
    Deny,
    Once,
    SecretForAnHour,
    /// Every record under the same first part of the name, such as acme/*.
    CompanyForAnHour,
    Always,
}

/// What the owner is asked about reads.
#[derive(Debug)]
pub struct ReadQuestion {
    pub event: AccessEvent,
    /// The records one program wants at the same moment, see [`AccessEvent::what`]: one answer for all of them.
    pub records: Vec<String>,
    /// The descriptions of those that have one.
    pub about: BTreeMap<String, String>,
    /// The sites that these are for, where one is noted.
    pub sites: BTreeMap<String, String>,
    /// What a program can do with these, where it is noted.
    pub access: BTreeMap<String, String>,
    /// Some are on a server of others. All records of its name would be the whole server, so that is not offered.
    pub on_server: bool,
    /// An ask rule matches: these are asked about on every read, so there is no "always".
    pub every_time: bool,
    /// The program is known and the store can keep a lasting permission.
    pub may_remember: bool,
    pub waits: Waits,
    /// Closed when the question needs no answer any more. Dropped without an answer: no answer.
    pub reply: Reply<Answer>,
}

/// Those who wait for the answer. Each token is cancelled when its program has given up or ended.
#[derive(Clone, Debug, Default)]
pub struct Waits(pub Vec<CancellationToken>);

impl Waits {
    /// Nobody waits any more. The question stays: an answer that is remembered helps the next read.
    pub fn is_over(&self) -> bool {
        !self.0.is_empty() && self.0.iter().all(CancellationToken::is_cancelled)
    }
}

#[derive(Clone, Copy)]
enum Given {
    Answer(Answer, Option<DateTime<FixedOffset>>),
    /// Nobody answered this question: a permission given in another one covers it.
    Permission,
}
const NOTHING: Given = Given::Answer(Answer::NoAnswer, None);

/// Reads of one process that came at the same moment.
struct Batch {
    app: String,
    every_time: bool,
    reads: Mutex<Vec<AccessEvent>>,
    waits: Mutex<Waits>,
    given: watch::Sender<Option<Given>>,
    settled: CancellationToken,
}

impl Batch {
    /// Closes a question that nobody waits for any more.
    fn give_way(&self) -> bool {
        let gives = !self.settled.is_cancelled() && self.waits.lock().unwrap().is_over();
        if gives {
            self.settled.cancel();
        }
        gives
    }
}

#[derive(Default)]
struct Waiting {
    /// Process and kind of question → the reads that are still being collected.
    collecting: HashMap<String, Arc<Batch>>,
    /// Questions on the screen.
    open: Vec<Arc<Batch>>,
}

#[derive(Default)]
pub(crate) struct Questions {
    waiting: Mutex<Waiting>,
    /// Changed only while `Host::saved` is held.
    permissions: Mutex<Vec<Permission>>,
    /// What the owner calls servers, by their keys. Changed only while `Host::saved` is held.
    server_names: Mutex<BTreeMap<String, String>>,
}

/// What OpenBao has of the permissions.
#[derive(Default)]
pub(crate) struct Saved {
    /// Whether the permissions here are those of OpenBao: only then may the whole list be written.
    loaded: bool,
    /// Taken back, but OpenBao did not take the new list yet.
    taken_back: Vec<Permission>,
}

fn is_over(p: &Permission) -> bool {
    p.until.is_some_and(|until| until <= Local::now())
}

impl Host {
    /// What is allowed now, the lasting ones and those for an hour.
    pub fn permissions(&self) -> Vec<Permission> {
        let mut now = self.questions.permissions.lock().unwrap().clone();
        now.retain(|p| !is_over(p));
        let names = self.ssh_server_names();
        now.iter_mut().filter_map(|p| p.signs.as_mut()).for_each(|signs| signs.call(&names));
        now.sort_by(|a, b| (&a.app, &a.record).cmp(&(&b.app, &b.record)));
        now
    }

    /// What the owner calls servers, by their keys ("SHA256:...").
    pub(crate) fn ssh_server_names(&self) -> BTreeMap<String, String> {
        self.questions.server_names.lock().unwrap().clone()
    }

    /// The name belongs to the key of the server, which the server proves at every login: the files of ssh, where every program can
    /// write, can not give it to another one. An empty name takes it away.
    /// `before`: the name there was when the owner decided.
    pub(crate) async fn write_server_name(&self, e: &AccessEvent, id: &str, name: &str, before: &str) -> Result<()> {
        let mut saved = self.saved.lock().await;
        if !self.may_remember() {
            return Err(crate::Error::State("this store does not let KeyKnock keep names".into()));
        }
        self.reload_permissions(&mut saved).await?; // the whole record is written
        let mut names = self.ssh_server_names();
        if names.get(id).map_or("", String::as_str) != before {
            return Err(crate::Error::State("somebody changed the name of this server meanwhile, so it was not written".into()));
        }
        if name.is_empty() {
            names.remove(id);
        } else {
            names.insert(id.into(), name.into());
        }
        self.save_permissions(e, &self.permissions(), &names, &mut saved).await?;
        *self.questions.server_names.lock().unwrap() = names;
        self.record(AccessEvent { secret: "keyknock/names of servers".into(), ..e.clone().now(AccessKind::Write) }).map(drop)
    }

    pub(crate) fn is_always(&self, e: &AccessEvent) -> bool {
        self.questions.permissions.lock().unwrap().iter().any(|p| p.until.is_none() && p.covers(e))
    }

    /// Covered without a click, now.
    pub(crate) async fn has_permission(&self, e: &AccessEvent) -> bool {
        let every_time = self.asks_every_time(&e.secret).await;
        self.for_an_hour(e).is_some() || !every_time && self.is_always(e)
    }

    /// By a permission, or after the owner's answer. The event says then which it was; `true`: by a permission.
    pub(crate) async fn decide_or_go_by_permission(self: &Arc<Self>, e: AccessEvent, asker: &str, gone: CancellationToken) -> Result<(AccessEvent, AccessKind, bool)> {
        let every_time = self.asks_every_time(&e.secret).await;
        let is_always = !every_time && self.is_always(&e);
        let kind = if is_always { AccessKind::Allowed } else { self.decide(e.clone(), asker, every_time, gone).await? };
        let by_permission = is_always || kind == AccessKind::AllowedByGrant;
        let until = if kind == AccessKind::AllowedByGrant { self.for_an_hour(&e) } else { None };
        Ok((AccessEvent { always: by_permission && until.is_none(), until, asked: !by_permission, ..e }, kind, by_permission))
    }

    pub(crate) fn for_an_hour(&self, e: &AccessEvent) -> Option<DateTime<FixedOffset>> {
        self.questions.permissions.lock().unwrap().iter().filter(|p| p.covers(e)).filter_map(|p| p.until).max()
    }

    /// Records the question and the answer. An error means that this could not be recorded, so: no.
    /// `asker`: reads with the same one that come at the same moment are one question. `gone`: cancelled when it waits no more.
    pub(crate) async fn decide(self: &Arc<Self>, request: AccessEvent, asker: &str, every_time: bool, gone: CancellationToken) -> Result<AccessKind> {
        if let Some(until) = self.for_an_hour(&request) {
            return self.record(AccessEvent { until: Some(until), ..request.now(AccessKind::AllowedByGrant) });
        }
        let mut given = self.ask_together(request.clone(), asker, every_time, gone); // first: writing the history takes a while when many reads come at once
        self.record(request.clone())?;
        let (answer, until) = match given.wait_for(Option::is_some).await.map_or(NOTHING, |given| given.unwrap_or(NOTHING)) {
            Given::Answer(answer, until) => (answer, until),
            Given::Permission => {
                let until = self.for_an_hour(&request);
                return self.record(AccessEvent { until, always: until.is_none(), ..request.now(AccessKind::AllowedByGrant) });
            }
        };
        let kind = match answer {
            Answer::NoAnswer => AccessKind::NoAnswer,
            Answer::Deny => AccessKind::Denied,
            _ => AccessKind::Allowed,
        };
        self.record(AccessEvent { until, always: answer == Answer::Always, ..request.now(kind) })
    }

    fn ask_together(self: &Arc<Self>, request: AccessEvent, asker: &str, every_time: bool, gone: CancellationToken) -> watch::Receiver<Option<Given>> {
        // not the account: it is another one for a record on a server. What a key signs is a question of its own
        let key = format!("{every_time}|{asker}|{:?}", request.signs);
        let mut waiting = self.questions.waiting.lock().unwrap();
        let too_many = match waiting.collecting.get(&key) {
            Some(batch) => {
                let reads = batch.reads.lock().unwrap();
                let records: HashSet<_> = reads.iter().map(|r| (&r.server, &r.secret)).collect();
                records.len() >= MOST_RECORDS && !records.contains(&(&request.server, &request.secret))
            }
            None => {
                let all = || waiting.collecting.values().chain(&waiting.open).filter(|b| !b.settled.is_cancelled());
                let of_it = || all().filter(|b| b.app == request.app);
                // the program gave up and asks for the same again: one question is enough
                let is_same = |b: &&Arc<Batch>| b.reads.lock().unwrap().iter().any(|r| (&r.who, &r.server, &r.secret, &r.signs) == (&request.who, &request.server, &request.secret, &request.signs));
                // only what is on the screen: the others still take reads
                let open = || waiting.open.iter();
                open().filter(|b| b.app == request.app).filter(is_same).for_each(|b| _ = b.give_way());
                of_it().count() >= MOST_OF_A_PROGRAM && !open().any(|b| b.app == request.app && b.give_way())
                    || all().count() >= MOST_QUESTIONS && !open().any(|b| b.give_way())
            }
        };
        if too_many {
            log::warn(&format!("Too many questions at once, refused: {} for {}", request.secret, request.app));
            return watch::Sender::new(Some(NOTHING)).subscribe();
        }
        let batch = waiting.collecting.entry(key.clone()).or_insert_with(|| {
            let batch = Arc::new(Batch { app: request.app.clone(), every_time, reads: Mutex::default(), waits: Mutex::default(), given: watch::Sender::new(None), settled: CancellationToken::new() });
            let (host, mine) = (self.clone(), batch.clone());
            tokio::spawn(async move {
                // whatever happens in it, the reads that wait get an answer
                let asking = tokio::spawn(host.clone().ask_soon(key.clone(), mine.clone())).await;
                let given = asking.unwrap_or_else(|x| {
                    log::error("A question failed", &x);
                    NOTHING
                });
                let mut waiting = host.questions.waiting.lock().unwrap();
                waiting.collecting.retain(|_, b| !Arc::ptr_eq(b, &mine));
                waiting.open.retain(|b| !Arc::ptr_eq(b, &mine));
                mine.given.send_replace(Some(given));
            });
            batch
        });
        batch.reads.lock().unwrap().push(request);
        batch.waits.lock().unwrap().0.push(gone);
        batch.given.subscribe()
    }

    /// Only a help for the owner: without them the question comes all the same, and soon.
    async fn notes(&self, records: &BTreeSet<String>) -> [BTreeMap<String, String>; 3] {
        let read = self.tray(|bao| async move {
            let mut found = [const { BTreeMap::new() }; 3];
            for record in records {
                let look = setup::look(&bao, record).await?;
                for (found, text) in found.iter_mut().zip([look.about, look.site, look.access]) {
                    if !text.is_empty() {
                        found.insert(record.clone(), text);
                    }
                }
            }
            Ok(found)
        });
        match tokio::time::timeout(Duration::from_secs(2), read).await {
            Ok(Ok(found)) => found,
            Ok(Err(x)) => {
                log::error("Could not read the descriptions for a question", &x);
                Default::default()
            }
            Err(_) => Default::default(),
        }
    }

    async fn ask_soon(self: Arc<Self>, key: String, batch: Arc<Batch>) -> Given {
        let end = Instant::now() + TOGETHER_AT_MOST;
        let mut count = 0;
        let reads = loop {
            tokio::time::sleep(TOGETHER).await;
            let mut waiting = self.questions.waiting.lock().unwrap();
            let reads = batch.reads.lock().unwrap();
            if reads.len() == count || Instant::now() >= end {
                waiting.collecting.remove(&key);
                waiting.open.push(batch.clone());
                break reads.clone();
            }
            count = reads.len();
        };
        let first = &reads[0];
        let known = first.may_be_kept();
        let mut answer = Answer::NoAnswer;
        let mut records: Vec<_> = reads.iter().map(AccessEvent::what).collect();
        records.sort();
        records.dedup();
        let here: BTreeSet<_> = reads.iter().filter(|r| r.server.is_empty()).map(|r| r.secret.clone()).collect();
        let [about, sites, access] = if self.is_settled(&batch) { Default::default() } else { self.notes(&here).await };
        // the answer to another question may have come while this one was collected, or nobody waits for it any more
        if !self.is_settled(&batch) && !batch.settled.is_cancelled() {
            let (reply, replied) = Reply::new();
            let waits = batch.waits.lock().unwrap().clone();
            let accounts: BTreeSet<_> = reads.iter().map(|r| &*r.who).collect();
            let event = AccessEvent { who: accounts.into_iter().collect::<Vec<_>>().join(", "), ..first.clone() };
            let on_server = reads.iter().any(|r| !r.server.is_empty());
            self.ui.ask(ReadQuestion { event, records, about, sites, access, on_server, every_time: batch.every_time, may_remember: known && self.may_remember(), waits, reply });
            tokio::select! {
                replied = replied => answer = replied.unwrap_or(Answer::NoAnswer),
                _ = self.time_is_up() => {}
                _ = batch.settled.cancelled() => {}
            }
        }
        if answer == Answer::NoAnswer && self.is_settled(&batch) {
            return Given::Permission;
        }
        // the window does not offer these, and they would hold for more than was asked
        let lasts = !matches!(answer, Answer::NoAnswer | Answer::Deny | Answer::Once);
        if lasts && !known || answer == Answer::Always && (batch.every_time || !self.may_remember()) {
            answer = Answer::Once;
        }
        let until = matches!(answer, Answer::SecretForAnHour | Answer::CompanyForAnHour).then(|| Local::now().fixed_offset() + GRANT);
        if until.is_some() || answer == Answer::Always {
            let new = |r: &AccessEvent| Permission {
                who: r.who.clone(),
                app: r.app.clone(),
                server: r.server.clone(),
                signs: r.signs.clone(),
                // of a server this would be all there is
                record: if answer == Answer::CompanyForAnHour && r.server.is_empty() { company(&r.secret) } else { r.secret.clone() },
                since: Local::now().fixed_offset(),
                until,
            };
            if let Err(x) = self.remember(first, reads.iter().map(new).collect(), until.is_none()).await {
                log::error("A permission could not be saved", &x);
                self.ui.problem(&format!("The permission could not be saved, so it holds only once: {x}"));
                return Given::Answer(Answer::Once, None);
            }
        }
        Given::Answer(answer, until)
    }

    fn is_settled(&self, batch: &Batch) -> bool {
        batch.reads.lock().unwrap().iter().all(|r| self.for_an_hour(r).is_some() || !batch.every_time && self.is_always(r))
    }

    async fn remember(&self, e: &AccessEvent, permissions: Vec<Permission>, always: bool) -> Result<()> {
        {
            let mut saved = self.saved.lock().await;
            if always && !saved.loaded {
                self.reload_permissions(&mut saved).await?;
            }
            let mut next = self.permissions();
            for new in permissions {
                next.retain(|p| !p.is_same(&new));
                next.push(new);
            }
            if always {
                self.save_permissions(e, &next, &self.ssh_server_names(), &mut saved).await?;
            }
            *self.questions.permissions.lock().unwrap() = next;
        }
        // the same program may have asked again meanwhile, in a window of its own
        let open = self.questions.waiting.lock().unwrap().open.clone();
        open.iter().filter(|b| self.is_settled(b)).for_each(|b| b.settled.cancel());
        Ok(())
    }

    /// The next read asks again. What the program got before stays known to it.
    pub async fn take_back(&self, permission: &Permission) -> Result<()> {
        let mut saved = self.saved.lock().await;
        let next = {
            let mut now = self.questions.permissions.lock().unwrap();
            if !now.iter().any(|p| p.is_same(permission)) {
                return Ok(());
            }
            now.retain(|p| !p.is_same(permission)); // holds at once, whatever happens to the list in OpenBao
            now.clone()
        };
        let e = AccessEvent { app: permission.app.clone(), server: permission.server.clone(), signs: permission.signs.clone(), ..AccessEvent::new(AccessKind::TakenBack, &permission.who, &permission.record) };
        if permission.until.is_none() {
            saved.taken_back.push(permission.clone());
        }
        self.record(e.clone())?;
        if permission.until.is_none() { self.save_permissions(&e, &next, &self.ssh_server_names(), &mut saved).await } else { Ok(()) }
    }

    /// Whether a read like this one passes without a question because of a permission.
    pub fn is_covered(&self, e: &AccessEvent) -> bool {
        self.for_an_hour(e).is_some() || !self.has_rule_for(&e.secret) && self.is_always(e)
    }

    /// Takes back all that lets a read like this one pass without a question.
    pub async fn take_back_for(&self, e: &AccessEvent) -> Result<()> {
        let mut result = Ok(());
        for p in self.permissions().iter().filter(|p| p.covers(e)) {
            result = result.and(self.take_back(p).await); // the others too, whatever happens to one
        }
        result
    }

    async fn save_permissions(&self, e: &AccessEvent, all: &[Permission], server_names: &BTreeMap<String, String>, saved: &mut Saved) -> Result<()> {
        let (bao, run) = self.begin_own(e, [PERMISSIONS_PATH.into()]).await?;
        let written = setup::write_permissions(&bao, all, server_names).await;
        run.end(bao).await;
        written?;
        saved.taken_back.clear();
        Ok(())
    }

    /// The permissions as OpenBao has them; the owner may have changed them on its page.
    pub(crate) async fn reload_permissions(&self, saved: &mut Saved) -> Result<()> {
        if !self.may_remember() {
            return Ok(());
        }
        let (mut lasting, names) = self.tray(|bao| async move { Ok((setup::read_permissions(&bao).await?, setup::read_server_names(&bao).await?)) }).await?;
        lasting.iter_mut().filter_map(|p| p.signs.as_mut()).for_each(|signs| signs.call(&names));
        *self.questions.server_names.lock().unwrap() = names.clone();
        let count = lasting.len();
        lasting.retain(|p| !saved.taken_back.iter().any(|t| t.is_same(p)));
        if lasting.len() == count {
            saved.taken_back.clear();
        } else if let Err(x) = self.save_permissions(&AccessEvent::new(AccessKind::TakenBack, "permissions", ""), &lasting, &names, saved).await {
            log::error("A permission that was taken back is still in OpenBao; KeyKnock does not go by it and tries again", &x);
        }
        let before = {
            let mut now = self.questions.permissions.lock().unwrap();
            let (hour, before): (Vec<_>, Vec<_>) = now.drain(..).partition(|p| p.until.is_some());
            *now = lasting.iter().cloned().chain(hour).collect();
            before
        };
        if !std::mem::replace(&mut saved.loaded, true) {
            log::info(&format!("Permissions: {}", lasting.len()));
            return Ok(());
        }
        for p in before.iter().filter(|b| !lasting.iter().any(|p| p.is_same(b))) {
            self.record(AccessEvent { app: p.app.clone(), server: p.server.clone(), signs: p.signs.clone(), ..AccessEvent::new(AccessKind::TakenBack, &p.who, &p.record) })?;
        }
        for p in lasting.iter().filter(|p| !before.iter().any(|b| b.is_same(p))) {
            self.record(AccessEvent::new(AccessKind::Admin, "permissions", &format!("added {} for {}", p.what(), p.app)))?;
        }
        Ok(())
    }

    fn may_remember(&self) -> bool {
        self.may_remember.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A little more than the window has, so that a click in the last second counts.
    pub(crate) async fn time_is_up(&self) {
        match self.settings.answer_seconds {
            0 => std::future::pending().await,
            seconds => tokio::time::sleep(Duration::from_secs(seconds + 5)).await,
        }
    }
}
