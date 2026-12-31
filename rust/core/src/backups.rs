//! Nightly backups of the store, and the check that they can be restored.

use crate::data_folder::new_password;
use crate::gate::TRAY_USER;
use crate::setup::{self, DEFAULT_CLIENT, Fields, client_secret};
use crate::{AccessEvent, AccessKind, BackupContent, BackupFile, BaoClient, BaoServer, Caller, DataFolder, Error, Host, KeePassEntry, KeyLock, ReadableCopy, Reported};
use crate::{Result, Settings, StoreKey, StoreLocks, Verdict, keepass_file, log, one_line, phrase};
use axum::http::StatusCode;
use chrono::{DateTime, Datelike, FixedOffset, Local, NaiveDate, TimeDelta};
use fs_err as fs;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::time::{Instant, sleep};
use zeroize::Zeroizing;

const NIGHT_HOUR: i64 = 3;
const KEEP_DAYS: i32 = 14;
const KEEP_WEEKS: i32 = 8;
const RETRY_AFTER: TimeDelta = TimeDelta::hours(1);
const CHECK_EVERY: TimeDelta = TimeDelta::days(7);

type Time = DateTime<FixedOffset>;

fn now() -> Time {
    Local::now().fixed_offset()
}

/// Whether and how backups run: backup.json in the data folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BackupState {
    pub folder: PathBuf,
    #[serde(default)]
    pub last: Option<Time>,
    #[serde(default)]
    pub last_file: Option<PathBuf>,
    #[serde(default)]
    pub tried: Option<Time>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub checked: Option<Time>,
    /// This store was made from the backup `last`, at this time.
    #[serde(default)]
    pub restored: Option<Time>,
    #[serde(default)]
    pub readable: Option<ReadableCopy>,
}

impl BackupState {
    pub fn new(folder: PathBuf) -> BackupState {
        BackupState { folder, last: None, last_file: None, tried: None, error: None, checked: None, restored: None, readable: None }
    }

    /// `None`: backups are off.
    pub fn load(data: &DataFolder) -> Result<Option<BackupState>> {
        data.load_json("backup.json")
    }

    pub fn save(&self, data: &DataFolder) -> Result<()> {
        data.save_json("backup.json", self)
    }

    /// The owner has to look at it: the last try failed, or there is no backup for two days.
    pub fn is_problem(&self, now: Time) -> bool {
        self.error.is_some() || self.last.is_none_or(|last| now - last > TimeDelta::days(2))
    }

    pub fn text(&self, now: Time) -> String {
        let state = self.last.map_or("No backup yet".into(), |last| format!("Last backup: {}", day(last, now)));
        let problem = if self.error.is_some() {
            ", then FAILED"
        } else if self.is_problem(now) {
            ", too OLD"
        } else {
            ""
        };
        state + problem
    }

    /// The last one is older than the last night, also when the computer was off at night.
    pub fn is_due(&self, now: Time) -> bool {
        let local = now.with_timezone(&Local).naive_local();
        let night = (local - TimeDelta::hours(NIGHT_HOUR)).date().and_time(Default::default()) + TimeDelta::hours(NIGHT_HOUR);
        if self.last.is_some_and(|last| last.with_timezone(&Local).naive_local() >= night) {
            return false;
        }
        self.error.is_none() || self.tried.is_none_or(|tried| now - tried >= RETRY_AFTER)
    }
}

fn day(time: Time, now: Time) -> String {
    let (time, now) = (time.with_timezone(&Local), now.with_timezone(&Local));
    match (now.date_naive() - time.date_naive()).num_days() {
        0 => time.format("today %H:%M"),
        1 => time.format("yesterday %H:%M"),
        _ => time.format("%Y-%m-%d %H:%M"),
    }
    .to_string()
}

/// The restored copy reports to this KeyKnock, because the address of the hook is part of the store and OpenBao refuses
/// another one. Empty while no check runs.
#[derive(Default)]
pub(crate) struct Copy {
    /// Its reports carry this.
    pub secret: Option<Zeroizing<String>>,
    port: u16,
    /// Marks the reads for the readable copy.
    read: Option<Zeroizing<String>>,
}

impl Host {
    /// `None`: backups are off.
    pub fn backup(&self) -> Option<BackupState> {
        self.backup.lock().unwrap().clone()
    }

    /// The secrets that were written or deleted since the last backup, or since this store was made from it: what was changed in a
    /// lost store is in the history too, but not here.
    pub fn changed_since_backup(&self) -> Result<BTreeSet<String>> {
        let mut changed = BTreeSet::new();
        if let Some(last) = self.backup().and_then(|b| b.last.max(b.restored)) {
            self.history.each(|e| {
                if e.time > last && e.server.is_empty() && matches!(e.kind, AccessKind::Write | AccessKind::Delete) && !e.secret.starts_with("keyknock/") {
                    let name = [" (description)", " (site)", " (access)", " (metadata)"].iter().find_map(|about| e.secret.strip_suffix(about));
                    changed.insert(name.unwrap_or(&e.secret).to_owned());
                }
            })?;
        }
        Ok(changed)
    }

    pub(crate) fn set_backup(&self, state: BackupState) -> Result<()> {
        state.save(&self.data)?;
        *self.backup.lock().unwrap() = Some(state);
        self.outgoing.has_backup_news();
        self.ui.state_changed();
        Ok(())
    }

    fn record_backup(&self, kind: AccessKind, text: &str) -> Result<()> {
        self.record(AccessEvent { program: "KeyKnock".into(), ..AccessEvent::new(kind, TRAY_USER, text) }).map(drop)
    }

    /// Makes the first backup, restores it for a check, and only then switches the nightly backups to this folder.
    pub async fn switch_on_backups(&self, folder: &Path) -> Result<()> {
        let folder = std::path::absolute(folder)?;
        self.check_backup_folder(&folder)?;
        let _backing = self.backing.lock().await;
        self.first(&folder, self.backup().and_then(|b| b.readable)).await?;
        self.record_backup(AccessKind::Admin, &format!("backups are on: {}", folder.display()))
    }

    pub(crate) fn check_backup_folder(&self, folder: &Path) -> Result<()> {
        check_target(folder)?;
        if folder.canonicalize()?.starts_with(self.data.root().canonicalize()?) {
            return Err(Error::BadInput("Choose a folder outside KeyKnock's own data folder.".into()));
        }
        Ok(())
    }

    /// Everything a backup does, before anything is switched on. When it fails, all stays as it was.
    async fn first(&self, folder: &Path, readable: Option<ReadableCopy>) -> Result<()> {
        let now = now();
        let names = self.names().await?;
        let (file, bytes) = self.write_backup(folder).await?;
        let entries = self.check_restore(&bytes, &names, readable.is_some()).await?;
        if let Some(copy) = &readable {
            self.write_readable(folder, copy, entries).await?;
        }
        self.set_backup(BackupState { last: Some(now), last_file: Some(file), checked: Some(now), readable, ..BackupState::new(folder.into()) })
    }

    /// From now on every backup comes with a [`ReadableCopy`]. The first one is made at once. It opens with the recovery
    /// phrase, like the backup itself.
    pub async fn switch_on_readable(&self, phrase: &str) -> Result<()> {
        let _backing = self.backing.lock().await;
        let state = self.backup().ok_or(Error::State("Switch on the backups first.".into()))?;
        self.check_phrase(phrase, "readable copy").await?;
        let copy = ReadableCopy::new(phrase, &self.store_key().key);
        self.first(&state.folder, Some(copy)).await?;
        self.record_backup(AccessKind::Admin, &format!("readable copies are on: {}", state.folder.display()))
    }

    /// No more readable copies. The files made until now stay.
    pub async fn switch_off_readable(&self) -> Result<()> {
        let _backing = self.backing.lock().await;
        match self.backup() {
            Some(state) if state.readable.is_some() => {
                self.set_backup(BackupState { readable: None, ..state })?;
                self.record_backup(AccessKind::Admin, "readable copies are off")
            }
            _ => Ok(()),
        }
    }

    /// Makes a backup now and returns its file. A failure is recorded and shown too. `check`: restore it for a check, which
    /// otherwise happens once a week.
    pub async fn backup_now(&self, check: bool) -> Result<String> {
        let _backing = self.backing.lock().await;
        let mut state = self.backup().ok_or(Error::State("Backups are off: switch them on in KeyKnock's settings (menu of its icon near the clock).".into()))?;
        let now = now();
        let done = self.make_backup(&mut state, check, now).await;
        if self.stop.is_cancelled() {
            return Err(Error::State("KeyKnock is being closed".into()));
        }
        state.tried = Some(now);
        state.error = done.as_ref().err().map(|x| x.to_string());
        self.set_backup(state)?;
        match &done {
            Ok(name) => self.record_backup(AccessKind::Backup, name)?,
            Err(x) => {
                log::error("The backup failed", x);
                self.record_backup(AccessKind::BackupFailed, &one_line(&x.to_string()))?;
                self.ui.problem(&format!("The backup failed: {x}"));
            }
        }
        done
    }

    /// `state` says afterwards what is good, also when a later step failed.
    async fn make_backup(&self, state: &mut BackupState, check: bool, now: Time) -> Result<String> {
        let names = self.names().await?;
        let (file, bytes) = self.write_backup(&state.folder).await?;
        // the readable copy is made from the restored backup, so with it every backup is checked
        let mut entries = vec![];
        if check || state.readable.is_some() || state.checked.is_none_or(|last| now - last > CHECK_EVERY) {
            state.checked = None; // when the check fails, the next backup is checked again
            entries = self.check_restore(&bytes, &names, state.readable.is_some()).await?;
            state.checked = Some(now);
        }
        state.last = Some(now); // this backup is good, whatever happens to the readable copy
        state.last_file = Some(file.clone());
        let id = self.data.load_locks()?.phrase.id;
        let today = now.with_timezone(&Local).date_naive();
        prune(&state.folder, &format!("keyknock-{id}-"), ".kkbackup", today)?;
        if let Some(copy) = &state.readable {
            self.write_readable(&state.folder, copy, entries).await.map_err(|x| Error::State(format!("The readable copy: {x}")))?;
            prune(&state.folder, &format!("keyknock-{id}-readable-"), "", today)?; // also the 7z archives of 2026-12-23
        }
        Ok(file.file_name().unwrap_or_default().display().to_string())
    }

    pub(crate) async fn run_backups(self: Arc<Self>) {
        loop {
            sleep(Duration::from_secs(60)).await;
            if self.data.is_set_up() && self.backup().is_some_and(|b| b.is_due(now())) {
                let host = self.clone();
                // a task of its own: when KeyKnock stops, `stop` waits for its end, so that nothing stays half made
                let _ = tokio::spawn(async move { host.backup_now(false).await }).await; // a failure is shown already
            }
            self.ui.state_changed(); // "today" becomes "yesterday", and a backup becomes too old
        }
    }

    fn store_key(&self) -> Arc<StoreKey> {
        self.key.lock().unwrap().clone()
    }

    async fn write_backup(&self, folder: &Path) -> Result<(PathBuf, Vec<u8>)> {
        check_target(folder)?;
        let key = self.store_key();
        let lock = self.data.load_locks()?.phrase;
        let snapshot = self.unless_closed(self.tray(|bao| async move { bao.download("sys/storage/raft/snapshot").await })).await?;
        let mut keys = BTreeMap::from([("seal".to_owned(), key.seal.clone())]);
        for name in self.data.secrets()?.into_iter().filter(|n| n == "tray" || n.starts_with("client-")) {
            let value = self.data.load_secret(&name)?;
            keys.insert(name, value);
        }
        let clients = serde_json::to_string(&setup::clients(&self.data)?).expect("always JSON");
        let bytes = BackupFile::write(&lock, &key.key, &BackupContent { time: now(), snapshot, keys, settings: self.settings.clone(), clients });
        let file = folder.join(format!("keyknock-{}-{}.kkbackup", lock.id, Local::now().format("%Y-%m-%d-%H%M%S")));
        place(&bytes, &file)?;
        log::info(&format!("Backup written: {}, {} bytes", file.display(), bytes.len()));
        Ok((file, bytes))
    }

    /// Makes the KeePass file, opens it again and compares, and only then puts it into the folder.
    async fn write_readable(&self, folder: &Path, copy: &ReadableCopy, entries: Vec<KeePassEntry>) -> Result<()> {
        let password = copy.open(&self.store_key().key)?;
        let made = tokio::task::spawn_blocking(move || {
            let made = keepass_file::write("KeyKnock", &password, &entries, now())?;
            let read = keepass_file::read(&made, &password)?;
            let holds_all = read.len() == entries.len() && entries.iter().all(|e| read.contains(e));
            if holds_all { Ok(made) } else { Err(Error::Damaged("The KeePass file holds something else than was written.")) }
        });
        let bytes = made.await??;
        let id = self.data.load_locks()?.phrase.id;
        let file = folder.join(format!("keyknock-{id}-readable-{}.kdbx", Local::now().format("%Y-%m-%d-%H%M%S")));
        place(&bytes, &file)?;
        log::info(&format!("Readable copy written: {}, {} bytes", file.display(), bytes.len()));
        Ok(())
    }

    // ---- the check -----------------------------------------------------------------------------------

    /// The copy holds every secret, so its hook lets names through and nothing else. The root token, and values for the
    /// readable copy, are for this process only.
    pub(crate) fn take_report_of_copy(&self, record: &Value) -> Result<StatusCode> {
        let Some((request, verdict)) = Reported::upcoming(record) else { return Ok(StatusCode::OK) };
        let (for_readable, port) = {
            let copy = self.copy.lock().unwrap();
            (copy.read.as_ref().is_some_and(|mark| **mark == request.change), copy.port)
        };
        let may = match verdict {
            Verdict::Pass => true,
            Verdict::Root => Caller::is_me(request.client, port),
            Verdict::Read => for_readable && Caller::is_me(request.client, port),
            Verdict::OwnerOnly => false,
        };
        if may {
            return Ok(StatusCode::OK);
        }
        let caller = Caller::find(request.client, port);
        log::warn(&format!("Refused in the copy for the check: {} on {}, {}", request.event.who, request.path, caller.chain));
        self.record(request.event.by(&caller).now(AccessKind::Refused))?;
        Ok(StatusCode::FORBIDDEN)
    }

    /// Restores the backup into a temporary store and looks for the names of all records and fields in it.
    /// `names`: what the live store held before the snapshot. `read`: also read the values, and return the entries of the
    /// readable copy; otherwise no value is read.
    async fn check_restore(&self, bytes: &[u8], names: &BTreeSet<String>, read: bool) -> Result<Vec<KeePassEntry>> {
        let folder = DataFolder::new(self.data.root().join("restore-check"))?;
        remove(&folder).await?;
        let checked = self.restore_copy(&folder, bytes, names, read).await;
        *self.copy.lock().unwrap() = Copy::default();
        if let Err(x) = remove(&folder).await {
            log::error("The restored copy could not be deleted, the next check does it", &x); // says nothing about the backup
        }
        checked
    }

    async fn restore_copy(&self, folder: &DataFolder, bytes: &[u8], names: &BTreeSet<String>, read: bool) -> Result<Vec<KeePassEntry>> {
        let content = BackupFile::read(bytes, &self.store_key().key)?;
        let settings = Settings { port: setup::free_port(), ..self.settings.clone() };
        folder.create()?;
        let secret = new_password();
        *self.copy.lock().unwrap() = Copy { secret: Some(secret.clone()), port: settings.port, read: None };
        let server = BaoServer::start(folder, &settings, &content.keys["seal"], &secret, |_| {})?;
        let looked = self.unless_closed(async {
            let bao = BaoClient::new(settings.address());
            bao.wait_for(&[501]).await?;
            server.check()?;
            self.look_into_copy(bao, &content, names, read).await
        });
        let looked = looked.await;
        server.stop().await;
        looked
    }

    /// Gives up when KeyKnock is being closed.
    async fn unless_closed<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::select! {
            done = work => done,
            _ = self.stop.cancelled() => Err(Error::State("KeyKnock is being closed".into())),
        }
    }

    async fn look_into_copy(&self, mut bao: BaoClient, content: &BackupContent, names: &BTreeSet<String>, read: bool) -> Result<Vec<KeePassEntry>> {
        load_snapshot(&mut bao, content).await?;
        let password = content.keys.get(&client_secret(DEFAULT_CLIENT)).ok_or(Error::Damaged("The backup lacks a password."))?;
        bao.login(DEFAULT_CLIENT, password).await?;
        let restored = names_in(&bao).await?;
        let missing = names.difference(&restored).count();
        if missing > 0 {
            return Err(Error::State(format!("The restored backup lacks {missing} of {} fields.", names.len())));
        }
        log::info(&format!("The backup was restored for a check: {} fields", restored.len()));
        if !read {
            return Ok(vec![]);
        }
        let mark = new_password();
        bao.change = mark.to_string();
        self.copy.lock().unwrap().read = Some(mark);
        let (mut records, mut about, mut sites) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
        for name in &restored {
            let (record, field) = name.split_once('#').unwrap_or((name, ""));
            if !records.contains_key(record) {
                let values = setup::read_secret(&bao, record).await?.unwrap_or_default();
                records.insert(record.to_owned(), values);
                let look = setup::look(&bao, record).await?;
                let access = if look.access.is_empty() { look.access } else { format!("Access: {}", look.access) };
                about.insert(record.to_owned(), [access, look.about].into_iter().filter(|text| !text.is_empty()).collect::<Vec<_>>().join("\n"));
                sites.insert(record.to_owned(), look.site);
            }
            if !records[record].contains_key(field) {
                return Err(Error::State(format!("The restored backup has no value for {name}.")));
            }
        }
        Ok(ReadableCopy::entries(&records, &about, &sites))
    }

    async fn names(&self) -> Result<BTreeSet<String>> {
        let look = async {
            let mut bao = BaoClient::of_keyknock(self.settings.address(), "check of the backup");
            self.login(&mut bao, DEFAULT_CLIENT, &self.data.load_secret(&client_secret(DEFAULT_CLIENT))?).await?;
            let names = names_in(&bao).await;
            bao.logout().await;
            names
        };
        self.unless_closed(look).await
    }
}

/// "record#field" of everything this login may see.
async fn names_in(bao: &BaoClient) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for record in setup::list_secrets(bao).await? {
        if let Fields::Names(fields) = setup::fields(bao, &record).await? {
            names.extend(fields.iter().map(|field| format!("{record}#{field}")));
        }
    }
    Ok(names)
}

fn check_target(folder: &Path) -> Result<()> {
    if folder.is_dir() { Ok(()) } else { Err(Error::BadInput(format!("There is no folder {}", folder.display()))) }
}

async fn remove(folder: &DataFolder) -> Result<()> {
    for attempt in 0.. {
        match fs::remove_dir_all(folder.root()) {
            Err(x) if x.kind() == std::io::ErrorKind::NotFound => break,
            // Windows lets go of the files of an ended process a little later
            Err(x) if attempt >= 25 => return Err(x.into()),
            Err(_) => sleep(Duration::from_millis(200)).await,
            Ok(()) => break,
        }
    }
    Ok(())
}

/// The file is there completely or not at all, and is read again before it gets its name.
fn place(bytes: &[u8], file: &Path) -> Result<()> {
    let part = file.with_added_extension("part");
    let placed = || {
        let mut f = fs::File::create(&part)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        if fs::read(&part)? != bytes {
            return Err(Error::File(format!("{} was not written correctly", part.display())));
        }
        Ok(fs::rename(&part, file)?)
    };
    let done = placed();
    if done.is_err() {
        let _ = fs::remove_file(&part);
    }
    done
}

// ---- old files ---------------------------------------------------------------------------------------

/// Keeps the newest file of each of the last days and weeks. The start of the names holds the id of this phrase, so files of
/// another store or phrase stay.
fn prune(folder: &Path, start: &str, end: &str, today: NaiveDate) -> Result<()> {
    static DATE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\d{4}-\d\d-\d\d)-\d{6}\.(kkbackup|kdbx|7z)$").unwrap());
    let mut all = vec![];
    for file in fs::read_dir(folder)? {
        let name = file?.file_name().to_string_lossy().into_owned();
        let date = name.strip_prefix(start).filter(|_| name.ends_with(end)).and_then(|rest| DATE.captures(rest)?[1].parse().ok());
        all.extend(date.map(|date: NaiveDate| (name, date)));
    }
    all.sort_by(|a, b| b.cmp(a));
    let kept = keep(&all, today);
    for (name, _) in all.iter().filter(|(name, _)| !kept.contains(&name.as_str())) {
        if let Err(x) = fs::remove_file(folder.join(name)) {
            log::error("Could not delete an old backup", &x);
        }
    }
    Ok(())
}

/// `all`: the newest first.
fn keep(all: &[(String, NaiveDate)], today: NaiveDate) -> BTreeSet<&str> {
    let mut kept = BTreeSet::new();
    let (mut days, mut weeks) = (BTreeSet::new(), BTreeSet::new());
    for (name, date) in all {
        let age = today.num_days_from_ce() - date.num_days_from_ce();
        let first_of_day = age < KEEP_DAYS && days.insert(*date);
        let first_of_week = age < 7 * KEEP_WEEKS && weeks.insert(date.iso_week());
        if first_of_day || first_of_week {
            kept.insert(name.as_str());
        }
    }
    kept
}

// ---- restore -----------------------------------------------------------------------------------------

/// See [`setup::restore`].
pub(crate) async fn restore(data: &DataFolder, bao: Option<&Path>, file: &Path, phrase: &str) -> Result<()> {
    let file = std::path::absolute(file)?;
    let bytes = fs::read(&file)?;
    let lock: KeyLock = BackupFile::read_lock(&bytes)?;
    let (words, opened) = (Zeroizing::new(phrase.to_owned()), lock.clone());
    let key = tokio::task::spawn_blocking(move || phrase::open(&opened, &words)).await??.0;
    let content = BackupFile::read(&bytes, &key)?;
    let part = |name: &str| content.keys.get(name).ok_or(Error::Damaged("The backup lacks a key."));
    part("seal").and(part("tray"))?;
    if !data.is_lost() {
        return fill(data, bao, file, phrase, lock, key, &content).await;
    }
    let aside = data.set_aside()?;
    log::info(&format!("The lost store: what is left of it is in {}", aside.display()));
    let filled = fill(data, bao, file, phrase, lock, key, &content).await;
    if let Err(x) = &filled
        && let Err(also) = data.put_back(&aside)
    {
        return Err(Error::State(format!("{x}\nAnd not all files of the old store could be put back ({also}). They are in {}", aside.display())));
    }
    filled
}

async fn fill(data: &DataFolder, bao: Option<&Path>, file: PathBuf, phrase: &str, lock: KeyLock, key: Zeroizing<[u8; 32]>, content: &BackupContent) -> Result<()> {
    let (seal, tray_password) = (content.keys["seal"].clone(), &content.keys["tray"]);
    if data.is_set_up() || data.bao_data().exists() {
        return Err(Error::State(format!("There is a store in {} already. Move that folder away first.", data.root().display())));
    }
    let settings = Settings { bao_path: setup::find_bao(bao)?, ..content.settings.clone() };
    setup::check_ports(&settings)?;
    data.create()?;
    data.save_settings(&settings)?;
    let (owner_password, plain, plain_seal) = (new_password(), key.clone(), seal.clone());
    let locks = tokio::task::spawn_blocking(move || StoreLocks::new(lock, &owner_password, &plain, &plain_seal)).await??;
    data.save_locks(&locks)?;

    let host = Host::start(data, &settings, StoreKey { key, seal }, Arc::new(setup::Silent)).await?;
    let filled = async {
        load_snapshot(&mut BaoClient::new(settings.address()), content).await?;
        host.write_new_owner(phrase).await
    };
    let filled = filled.await;
    host.stop().await;
    filled?;
    for (name, value) in content.keys.iter().filter(|(name, _)| name.starts_with("client-")) {
        data.save_secret(name, value)?;
    }
    setup::save_clients(data, &serde_json::from_str(&content.clients).map_err(|_| Error::Damaged("The backup file is damaged."))?)?;
    let state = BackupState::new(file.parent().unwrap_or(&file).to_owned());
    BackupState { last: Some(content.time), last_file: Some(file), checked: Some(now()), restored: Some(now()), ..state }.save(data)?;
    data.save_secret("tray", tray_password) // last: it marks a finished setup
}

/// Fills an empty OpenBao that runs with the seal key of the backup. Everything its own init makes is replaced. The hook port
/// must be the one of the backup: the snapshot holds the audit device, and OpenBao does not start with another address.
async fn load_snapshot(bao: &mut BaoClient, content: &BackupContent) -> Result<()> {
    bao.wait_for(&[501]).await?;
    setup::init(bao).await?;
    bao.upload("sys/storage/raft/snapshot-force", content.snapshot.clone()).await?;
    // "ready" may still mean the store before the snapshot; a login of the backup works only after it
    let tray_password = content.keys.get("tray").ok_or(Error::Damaged("The backup lacks a password."))?;
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        match bao.login(TRAY_USER, tray_password).await {
            Ok(()) => {
                bao.token = None;
                return Ok(());
            }
            Err(x) if Instant::now() > end => return Err(Error::State(format!("OpenBao did not take the snapshot: {x}"))),
            Err(_) => sleep(Duration::from_millis(100)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(text: &str) -> Time {
        chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M").unwrap().and_local_timezone(Local).unwrap().fixed_offset()
    }

    #[test]
    fn it_is_due_once_a_night() {
        for (last, now, due) in [
            ("2026-05-10 03:00", "2026-05-10 23:00", false),
            ("2026-05-10 03:00", "2026-05-11 02:59", false),
            ("2026-05-10 03:00", "2026-05-11 03:01", true),
            ("2026-05-10 14:00", "2026-05-11 09:00", true), // was off at night
            ("2026-05-11 03:05", "2026-05-11 09:00", false),
        ] {
            let state = BackupState { last: Some(local(last)), ..BackupState::new("".into()) };
            assert_eq!(due, state.is_due(local(now)), "{last} {now}");
        }
        assert!(BackupState::new("".into()).is_due(local("2026-05-11 09:00")), "there was none yet");
    }

    #[test]
    fn a_failed_one_is_tried_again_after_an_hour() {
        let now = local("2026-05-11 09:00");
        let failed = BackupState { last: Some(now - TimeDelta::days(1)), tried: Some(now), error: Some("no folder".into()), ..BackupState::new("".into()) };
        assert!(!failed.is_due(now + TimeDelta::minutes(59)));
        assert!(failed.is_due(now + TimeDelta::minutes(60)));
        assert_eq!("Last backup: yesterday 09:00, then FAILED", failed.text(now));
        let fine = BackupState { error: None, ..failed };
        assert_eq!(("Last backup: yesterday 09:00", false), (&*fine.text(now), fine.is_problem(now)));
        assert_eq!("Last backup: 2026-05-10 09:00, too OLD", fine.text(now + TimeDelta::days(3)));
    }

    #[test]
    fn old_ones_are_thinned_out() {
        let today = NaiveDate::from_ymd_opt(2026, 5, 11).unwrap();
        // two a day for a year, newest first
        let all: Vec<_> = (0..730).map(|i| (format!("f{i}"), today - TimeDelta::days(i / 2))).collect();
        let kept = keep(&all, today);
        assert!((0..14).all(|i| kept.contains(&*format!("f{}", 2 * i))), "the newest of every day");
        assert!((14 + 5..=14 + 8).contains(&kept.len()), "{}", kept.len());
        let oldest = all.iter().filter(|(name, _)| kept.contains(&**name)).map(|(_, date)| *date).min().unwrap();
        assert!((48..=55).contains(&(today - oldest).num_days()));
        // when backups stopped long ago, nothing is left by days alone: `prune` runs only after a new one was written
        assert!(keep(&[("old".into(), today - TimeDelta::days(100))], today).is_empty());
    }

    #[test]
    fn only_backups_of_this_phrase_are_thinned_out() {
        let folder = tempfile::tempdir().unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 5, 11).unwrap();
        let old = ["keyknock-aa-2025-01-01-030000.kkbackup", "keyknock-aa-2026-05-11-010000.kkbackup"];
        let stay = [
            "keyknock-aa-2026-05-11-030000.kkbackup",
            "keyknock-aa-readable-2025-01-01-030000.kdbx",
            "keyknock-bb-2025-01-01-030000.kkbackup",
            "notes.txt",
        ];
        old.iter().chain(&stay).for_each(|name| std::fs::write(folder.path().join(name), "").unwrap());
        prune(folder.path(), "keyknock-aa-", ".kkbackup", today).unwrap();
        let mut left: Vec<_> = std::fs::read_dir(folder.path()).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
        left.sort();
        assert_eq!(&stay[..], left);
    }
}
