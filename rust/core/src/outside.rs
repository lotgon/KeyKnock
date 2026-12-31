//! The audit log: every new line of the history also goes to a place outside this computer. Whoever reads a secret here can clean up here, but not there.
//!
//! The history itself is the queue: KeyKnock keeps how far it has been sent. So nothing gets lost while the place does not
//! answer or KeyKnock does not run, everything arrives in order, and a line can arrive twice.

use crate::gate::TRAY_USER;
use crate::hsm::{self, Hsm};
use crate::setup::{self, DEFAULT_CLIENT, Fields};
use crate::ssh::SSH_FIELD;
use crate::texts::{self, Tone};
use crate::{AccessEvent, AccessKind, DataFolder, Error, Host, Result, SecretRef, last_cause, log, door::Order};
use chrono::{DateTime, FixedOffset, Local, TimeDelta};
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{RequestBuilder, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, Mutex, atomic::{AtomicBool, Ordering}};
use std::time::Duration;
use tokio::{sync::Notify, time::{Instant, sleep, timeout}};
use zeroize::Zeroizing;

type Time = DateTime<FixedOffset>;

/// Where the messages go, encrypted like every key: an address can be a secret too.
const TARGET: &str = "outside";
const SENT: &str = "outside.json";

const HEARTBEAT: Duration = Duration::from_secs(5 * 60);
/// A short failure of the network is not worth the owner's attention.
const PATIENCE: Duration = Duration::from_secs(3 * 60);
const FIRST_RETRY: Duration = Duration::from_secs(2);

/// The server of Telegram's bots.
pub const TELEGRAM: &str = "https://api.telegram.org";
/// It takes 4096 of these (UTF-16) in a message.
const LONGEST_MESSAGE: usize = 4000;
/// Letters of one text. A program chooses the name of the record it asks for: a line too long for the place would hold up all that follow.
const LONGEST_TEXT: usize = 1000;

#[derive(Clone, Serialize, Deserialize)]
pub enum Place {
    Telegram {
        server: String,
        token: Zeroizing<String>,
        /// Empty: the only one that has written to the bot.
        chat: String,
        /// What Telegram calls it.
        #[serde(default)]
        name: String,
        /// Not only what the owner has to look at.
        #[serde(default)]
        all: bool,
    },
    Hsm(Hsm),
    /// Every line is posted there as JSON.
    Web {
        address: Zeroizing<String>,
        /// "Authorization: Bearer ...", or empty.
        header: Zeroizing<String>,
    },
}

#[derive(Clone, Serialize, Deserialize)]
struct Target {
    place: Place,
    /// Asked for every five minutes, so that somebody notices when that stops. Empty: a web address gets it itself.
    heartbeat: Zeroizing<String>,
}

/// What the owner sees about it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outside {
    /// Without anything secret.
    pub place: String,
    pub heartbeat: Option<String>,
    /// There are lines that were not sent yet.
    pub is_waiting: bool,
    /// The lines do not get through.
    pub error: Option<Failure>,
    pub heartbeat_error: Option<Failure>,
    /// The record that holds the token or the key.
    pub record: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    /// What went wrong at the last try.
    pub text: String,
    /// The owner has to look at it.
    pub lasts: bool,
}

impl Outside {
    /// For the icon: what the owner has to look at.
    pub fn problem(&self) -> Option<&'static str> {
        let lasts = |failure: &Option<Failure>| failure.as_ref().is_some_and(|f| f.lasts);
        match () {
            _ if lasts(&self.error) => Some("The audit log does not get out"),
            _ if lasts(&self.heartbeat_error) => Some("The heartbeat does not get out"),
            _ => None,
        }
    }
}

/// How far the history has been sent.
#[derive(Clone, Serialize, Deserialize)]
struct Sent {
    position: u64,
    /// The time of the last line that was sent.
    last: Time,
    /// The file is read from its beginning again, and lines up to `last` are known there.
    again: bool,
}

#[derive(Default)]
pub(crate) struct Outgoing {
    /// `Err`: there is one, but it can not be read.
    target: Mutex<Option<std::result::Result<Target, String>>>,
    sent: Mutex<Option<Sent>>,
    /// Since when it goes wrong, and why: the lines, the heartbeat.
    errors: Mutex<[Option<(Instant, String)>; 2]>,
    /// A new line.
    news: Notify,
    /// The state of the backups changed.
    backup_news: Notify,
    /// Another target.
    changed: [Notify; 2],
    /// Held while something is sent or the target changes.
    sending: tokio::sync::Mutex<()>,
    /// What was read from the record of the target, so that not every message is a read in the history.
    value: tokio::sync::Mutex<Option<(SecretRef, Zeroizing<String>)>>,
    /// The record has changed since then.
    is_stale: AtomicBool,
}

const LINES: usize = 0;
const ALIVE: usize = 1;

impl Outgoing {
    pub fn load(data: &DataFolder) -> Outgoing {
        if !data.has_secret(TARGET) {
            return Outgoing::default();
        }
        let target = data.load_secret(TARGET).and_then(|text| serde_json::from_str(&text).map_err(|_| Error::Damaged("the file is damaged")));
        // a missing note is like a history that was cut: it is said there
        // sending all of a long history again would flood it, so only the last days, where lines can have waited
        let lost = || Sent { position: u64::MAX, last: Local::now().fixed_offset() - TimeDelta::days(7), again: false };
        let sent = data.load_json(SENT).inspect_err(|x| log::error("It is not known which lines were sent", x)).ok().flatten().unwrap_or_else(lost);
        Outgoing { target: Mutex::new(Some(target.map_err(|x| x.to_string()))), sent: Mutex::new(Some(sent)), ..Outgoing::default() }
    }

    pub fn has_news(&self, e: &AccessEvent) {
        if matches!(e.kind, AccessKind::Write | AccessKind::Delete) && self.target().is_some_and(|t| t.place.record().is_some_and(|r| r.name == e.secret)) {
            self.is_stale.store(true, Ordering::SeqCst);
            // a new key can be what a failing audit log waits for
            self.changed.iter().for_each(Notify::notify_one);
        }
        self.news.notify_one();
    }

    pub fn has_backup_news(&self) {
        self.backup_news.notify_one();
    }

    fn target(&self) -> Option<Target> {
        self.target.lock().unwrap().as_ref().and_then(|t| t.clone().ok())
    }

    fn set(&self, target: Option<Target>, sent: Option<Sent>) {
        *self.target.lock().unwrap() = target.map(Ok);
        *self.sent.lock().unwrap() = sent;
        *self.errors.lock().unwrap() = Default::default();
        self.changed.iter().for_each(Notify::notify_one);
    }
}

struct Message<'a> {
    kind: &'static str,
    text: String,
    event: Option<&'a AccessEvent>,
    /// The phone may ring.
    is_loud: bool,
}

impl Message<'_> {
    fn alert(text: impl Into<String>) -> Message<'static> {
        Message { kind: "alert", text: text.into(), event: None, is_loud: true }
    }
}

pub(crate) fn cut(text: &str) -> String {
    match text.char_indices().nth(LONGEST_TEXT) {
        Some((end, _)) => format!("{}\u{2026}", &text[..end]),
        None => text.into(),
    }
}

/// The same for every text in it.
fn cut_all(value: &mut Value) {
    match value {
        Value::String(text) => *text = cut(text),
        Value::Object(fields) => fields.values_mut().for_each(cut_all),
        Value::Array(items) => items.iter_mut().for_each(cut_all),
        _ => {}
    }
}

/// The name of this computer: one place can get the lines of several.
pub(crate) static COMPUTER: LazyLock<String> = LazyLock::new(|| {
    let asked = || std::process::Command::new("hostname").output().ok().map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned());
    std::env::var("COMPUTERNAME").ok().or_else(asked).filter(|name| !name.is_empty()).unwrap_or("this computer".into())
});

pub(crate) static HTTP: LazyLock<reqwest::Client> = LazyLock::new(|| {
    // a redirect could take the header elsewhere
    reqwest::Client::builder().redirect(Policy::none()).connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(30)).build().expect("an HTTP client")
});

/// The status and the body. The address may hold a secret and is in no error.
pub(crate) async fn send(request: RequestBuilder) -> Result<(u16, String)> {
    let failed = |x: reqwest::Error| Error::Connection(last_cause(&x.without_url()));
    let response = request.send().await.map_err(failed)?;
    let status = response.status().as_u16();
    Ok((status, response.text().await.map_err(failed)?))
}

async fn expect_success(request: RequestBuilder) -> Result<()> {
    match send(request).await? {
        (200..300, _) => Ok(()),
        (status, _) => Err(Error::State(format!("it answered with status {status}"))),
    }
}

/// https only: on the way anybody could read which secrets there are. To 127.0.0.1 there is no way.
pub(crate) fn check_address(text: &str) -> Result<Url> {
    let bad = |why: &str| Err(Error::BadInput(format!("Bad address: {why}.")));
    match Url::parse(text.trim()) {
        Ok(url) if matches!((url.scheme(), url.host_str()), ("https", Some(_)) | ("http", Some("127.0.0.1"))) => Ok(url),
        Ok(_) => bad("it has to begin with https:// (http:// only for 127.0.0.1)"),
        Err(_) => bad("it has to be a whole one, such as https://log.example.com/keyknock"),
    }
}

/// The part of an address that is no secret.
fn site(address: &str) -> String {
    Url::parse(address).map_or(String::new(), |url| url.origin().ascii_serialization())
}

fn header(text: &str) -> Result<Option<(HeaderName, HeaderValue)>> {
    if text.trim().is_empty() {
        return Ok(None);
    }
    let parsed = text.split_once(':').and_then(|(name, value)| Some((name.trim().parse().ok()?, HeaderValue::from_str(value.trim()).ok()?)));
    let (name, mut value) = parsed.ok_or(Error::BadInput("The header has to look like \"Authorization: Bearer ...\".".into()))?;
    value.set_sensitive(true);
    Ok(Some((name, value)))
}

/// Calls a method of Telegram's bots.
async fn telegram(server: &str, token: &str, method: &str, body: Value) -> Result<Value> {
    let (status, answer) = send(HTTP.post(format!("{server}/bot{token}/{method}")).json(&body)).await?;
    let answer: Value = serde_json::from_str(&answer).unwrap_or_default();
    if status == 200 && answer["ok"] == true {
        return Ok(answer["result"].clone());
    }
    let why = answer["description"].as_str().map_or(format!("status {status}"), crate::one_line);
    Err(Error::State(format!("Telegram says: {why}")))
}

/// The chats that have written to the bot, with their names.
async fn chats(server: &str, token: &str) -> Result<BTreeMap<String, String>> {
    let updates = telegram(server, token, "getUpdates", json!({})).await?;
    let mut chats = BTreeMap::new();
    for update in updates.as_array().into_iter().flatten() {
        for kind in ["message", "channel_post", "my_chat_member"] {
            let chat = &update[kind]["chat"];
            if let Some(id) = chat["id"].as_i64() {
                let name = ["title", "first_name", "username"].iter().find_map(|name| chat[name].as_str()).unwrap_or("without a name");
                chats.insert(id.to_string(), crate::one_line(name));
            }
        }
    }
    Ok(chats)
}

impl Place {
    pub fn telegram(token: &str, chat: &str, all: bool) -> Place {
        Place::Telegram { server: TELEGRAM.into(), token: Zeroizing::new(token.trim().into()), chat: chat.trim().into(), name: String::new(), all }
    }

    pub fn hsm(address: &str, key: &str) -> Place {
        Place::Hsm(Hsm { address: address.trim().into(), key: Zeroizing::new(key.trim().into()) })
    }

    pub fn web(address: &str, header: &str) -> Place {
        Place::Web { address: Zeroizing::new(address.trim().into()), header: Zeroizing::new(header.trim().into()) }
    }

    /// The token or the key: itself, or the record that holds it, "kk:acme/hsm".
    fn hidden(&mut self) -> Option<&mut Zeroizing<String>> {
        match self {
            Place::Telegram { token, .. } => Some(token),
            Place::Hsm(hsm) => Some(&mut hsm.key),
            Place::Web { .. } => None,
        }
    }

    /// The record that holds the token or the key. A name that is none is found when it is read.
    fn record(&self) -> Option<SecretRef> {
        self.clone().hidden().filter(|text| text.starts_with(SecretRef::SCHEME)).and_then(|text| text.parse().ok())
    }

    /// With nothing secret in it.
    fn title(&self) -> String {
        match self {
            Place::Telegram { chat, name, .. } if name.is_empty() => format!("Telegram, chat {chat}"),
            Place::Telegram { chat, name, .. } => format!("Telegram, {name} (chat {chat})"),
            Place::Hsm(hsm) => format!("HSM, {}", site(&hsm.address)),
            Place::Web { address, .. } => site(address),
        }
    }

    /// Whether it can be right, and for Telegram which chat it is.
    async fn checked(self) -> Result<Place> {
        match self {
            Place::Web { address, header: text } => {
                check_address(&address)?;
                header(&text)?;
                Ok(Place::Web { address, header: text })
            }
            Place::Hsm(hsm) => {
                let url = check_address(&hsm.address)?;
                if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
                    return Err(Error::BadInput("Bad address: only the server and its port, such as https://hsm.example.com.".into()));
                }
                if hsm.key.is_empty() {
                    return Err(Error::BadInput("The access key is missing. HSM shows it on the page of a product.".into()));
                }
                hsm.register().await?;
                Ok(Place::Hsm(hsm))
            }
            Place::Telegram { server, token, chat, all, .. } => {
                // it becomes a part of an address
                let is_token = token.split_once(':').is_some_and(|(id, key)| !key.is_empty() && !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()) && key.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)));
                if !is_token {
                    return Err(Error::BadInput("This is not the token of a bot. @BotFather gives it, it looks like 123456:ABC-DEF.".into()));
                }
                check_address(&server)?;
                if !chat.is_empty() {
                    return Ok(Place::Telegram { server, token, chat, name: String::new(), all });
                }
                let mut chats = chats(&server, &token).await?;
                match (chats.len(), chats.pop_first()) {
                    (1, Some((chat, name))) => Ok(Place::Telegram { server, token, chat, name, all }),
                    (_, None) => Err(Error::BadInput("Nobody has written to this bot yet. Open it in Telegram, press Start or write anything, and try again.".into())),
                    (_, Some(first)) => {
                        let all: Vec<_> = [first].into_iter().chain(chats).map(|(chat, name)| format!("{chat} ({name})")).collect();
                        Err(Error::BadInput(format!("Several chats have written to this bot. Type the number of yours: {}", all.join(", "))))
                    }
                }
            }
        }
    }

    async fn send(&self, message: &Message<'_>) -> Result<()> {
        match self {
            Place::Telegram { server, token, chat, .. } => {
                let body = json!({
                    "chat_id": chat,
                    "text": format!("{}\n{}", *COMPUTER, message.text),
                    "disable_notification": !message.is_loud,
                    "link_preview_options": { "is_disabled": true },
                });
                telegram(server, token, "sendMessage", body).await.map(drop)
            }
            Place::Hsm(hsm) => {
                let time = message.event.map_or_else(|| Local::now().fixed_offset(), |e| e.time);
                hsm.line(&message.text, time, if message.kind == "alert" { hsm::ERROR } else { hsm::OK }, message.event.is_some_and(is_change)).await
            }
            Place::Web { address, header: text } => {
                let mut body = json!({ "type": message.kind, "computer": *COMPUTER, "time": Local::now().fixed_offset(), "text": message.text });
                if let Some(event) = message.event {
                    body["event"] = serde_json::to_value(event).expect("always JSON");
                    cut_all(&mut body["event"]);
                }
                let mut request = HTTP.post(&**address).json(&body);
                if let Some((name, value)) = header(text)? {
                    request = request.header(name, value);
                }
                expect_success(request).await
            }
        }
    }

    /// Telegram takes about one message in a second, and for a group twenty in a minute.
    fn pause(&self) -> Duration {
        if matches!(self, Place::Telegram { .. }) { Duration::from_secs(3) } else { Duration::ZERO }
    }
}

/// When to warn that the last backup is too old: once a day, and not while KeyKnock makes up for the days the computer was off.
#[derive(Default)]
struct OldBackup {
    since: Option<Instant>,
    warned: Option<Instant>,
}

impl OldBackup {
    fn stays(&mut self, is_old: bool, now: Instant) -> bool {
        self.since = if is_old { self.since.or(Some(now)) } else { None };
        self.since.is_some_and(|since| now - since >= PATIENCE)
    }

    fn needs_warning(&mut self, is_old: bool, now: Instant) -> bool {
        self.stays(is_old, now) && self.warned.is_none_or(|last| now - last > Duration::from_secs(24 * 3600))
    }
}

/// A person does not need these in a chat: the line that follows says it too.
fn is_repeated(e: &AccessEvent) -> bool {
    match e.kind {
        AccessKind::Ask | AccessKind::AskChange | AccessKind::AllowedByGrant => true,
        AccessKind::Allowed => !e.always && e.until.is_none(),
        _ => false,
    }
}

/// What happens all day long. Everything that lasts is not among it: a permission, a changed secret.
fn is_routine(e: &AccessEvent) -> bool {
    matches!(e.kind, AccessKind::Read | AccessKind::NotFound | AccessKind::Backup)
}

fn is_change(e: &AccessEvent) -> bool {
    matches!(e.kind, AccessKind::Write | AccessKind::Delete | AccessKind::TakenBack | AccessKind::Admin) || e.kind == AccessKind::Allowed && !is_repeated(e)
}

fn is_loud(e: &AccessEvent) -> bool {
    texts::tone(e.kind) == Tone::Bad || e.kind == AccessKind::Admin
}

/// As many of these lines as go into one message, and that message; `None` when there is nothing to say.
fn next_message<'a>(place: &Place, lines: &[(&'a AccessEvent, u64)]) -> (usize, Option<Message<'a>>) {
    let Some((first, _)) = lines.first() else { return (0, None) };
    let Place::Telegram { all, .. } = place else {
        return (1, Some(Message { kind: "history", text: cut(&texts::line(first)), event: Some(first), is_loud: is_loud(first) }));
    };
    let mut message = Message { kind: "history", text: String::new(), event: None, is_loud: false };
    let mut count = 0;
    for (e, _) in lines {
        if !is_repeated(e) && (*all || !is_routine(e)) {
            let line = cut(&texts::line(e));
            let length = |text: &str| text.encode_utf16().count();
            if !message.text.is_empty() && length(&message.text) + length(&line) > LONGEST_MESSAGE - 200 {
                break; // room for the name of the computer
            }
            message.text += if message.text.is_empty() { "" } else { "\n" };
            message.text += &line;
            message.is_loud |= is_loud(e);
        }
        count += 1;
    }
    (count, (!message.text.is_empty()).then_some(message))
}

impl Host {
    /// `None`: the history stays on this computer only.
    pub fn outside(&self) -> Option<Outside> {
        let [error, heartbeat_error] = self.outgoing.errors.lock().unwrap().clone().map(|e| e.map(|(since, text)| Failure { text, lasts: since.elapsed() >= PATIENCE }));
        let sent = self.outgoing.sent.lock().unwrap().as_ref().map(|sent| sent.position);
        let is_waiting = self.history.size().ok() != sent;
        Some(match self.outgoing.target.lock().unwrap().as_ref()? {
            Err(x) => {
                let text = format!("what KeyKnock knows about it can not be read, switch it off and on again: {x}");
                Outside { place: "unknown".into(), heartbeat: None, is_waiting, error: Some(Failure { text, lasts: true }), heartbeat_error: None, record: None }
            }
            Ok(target) => Outside {
                place: target.place.title(),
                heartbeat: match &target.place {
                    _ if !target.heartbeat.is_empty() => Some(site(&target.heartbeat)),
                    Place::Web { .. } | Place::Hsm(_) => Some(target.place.title()),
                    Place::Telegram { .. } => None,
                },
                is_waiting,
                error,
                heartbeat_error,
                record: target.place.record().map(|record| record.short()),
            },
        })
    }

    /// The records a token or a key can come from, one entry for each field, with its site. No values.
    pub async fn records_for_outside(&self) -> Result<Vec<(SecretRef, String)>> {
        let records = self.records_of(&Order { client: DEFAULT_CLIENT.into(), ..Order::default() }).await?;
        let fields = records.into_iter().flat_map(|r| r.fields.into_iter().filter(|f| f != SSH_FIELD).map(move |field| (SecretRef { place: Some(SecretRef::HERE.into()), name: r.name.clone(), field }, r.site.clone())));
        Ok(fields.collect())
    }

    /// The token or key of the place, when a record holds it.
    async fn filled(&self, mut place: Place) -> Result<Place> {
        let Some(hidden) = place.hidden().filter(|text| text.starts_with(SecretRef::SCHEME)) else { return Ok(place) };
        let secret = self.only_here(hidden.parse()?)?;
        let mut value = self.outgoing.value.lock().await;
        if self.outgoing.is_stale.swap(false, Ordering::SeqCst) || value.as_ref().is_none_or(|(of, _)| *of != secret) {
            *value = None;
            let read = self.read_for_outside(&secret).await?;
            *value = Some((secret, read));
        }
        hidden.clone_from(&value.as_ref().expect("just read").1);
        drop(value);
        Ok(place)
    }

    /// Nobody is asked: the owner chose the record in KeyKnock's own window. But it is a line in the history like every read.
    async fn read_for_outside(&self, secret: &SecretRef) -> Result<Zeroizing<String>> {
        let missing = || Error::State(format!("there is no {}#{} on this computer", secret.name, secret.field));
        let event = Order { client: DEFAULT_CLIENT.into(), ..Order::default() }.event(AccessKind::Read, &secret.name);
        let event = AccessEvent { program: "KeyKnock".into(), why: "To send the audit log".into(), ..event };
        let mut bao = self.login_of(DEFAULT_CLIENT, &event).await?;
        let read = async {
            // tried again and again while it is missing, and this look leaves no line
            match setup::fields(&bao, &secret.name).await? {
                Fields::Names(names) if secret.field != SSH_FIELD && names.contains(&secret.field) => {}
                _ => return Err(missing()),
            }
            let mut marked = bao.clone();
            let _run = self.mark(&mut marked, &event, [secret.data_path()]);
            let value = setup::read_secret(&marked, &secret.name).await?.and_then(|mut fields| fields.remove(&secret.field));
            value.map(|value| Zeroizing::new(value.trim().to_owned())).ok_or_else(missing)
        }
        .await;
        bao.logout().await;
        read
    }

    /// Sends a first message, and only when it arrived the history follows from now on.
    /// The token or the key can be the name of a record that holds it, "kk:acme/hsm": then only that name is kept.
    pub async fn switch_on_outside(&self, mut place: Place, heartbeat: &str) -> Result<()> {
        let typed = place.hidden().cloned();
        self.outgoing.is_stale.store(true, Ordering::SeqCst);
        let mut target = Target { place: self.filled(place).await?.checked().await?, heartbeat: Zeroizing::new(heartbeat.trim().into()) };
        if !target.heartbeat.is_empty() {
            check_address(&target.heartbeat)?;
        }
        // before the first message, which promises that more will come
        if !target.heartbeat.is_empty() {
            expect_success(HTTP.get(&*target.heartbeat)).await.map_err(|x| Error::State(format!("The address for the heartbeat: {x}")))?;
        }
        let hello = Message { kind: "hello", text: "KeyKnock sends its audit log here from now on.".into(), event: None, is_loud: true };
        target.place.send(&hello).await?;
        let title = target.place.title();
        let address = if let Place::Hsm(hsm) = &target.place { hsm.address.to_string() } else { String::new() };
        if let (Some(hidden), Some(typed)) = (target.place.hidden(), typed) {
            *hidden = typed;
        }
        let record = target.place.record().filter(|_| !address.is_empty());
        {
            let _sending = self.outgoing.sending.lock().await;
            let sent = Sent { position: self.history.size()?, last: Local::now().fixed_offset(), again: false };
            self.data.save_json(SENT, &sent)?;
            self.data.save_secret(TARGET, &Zeroizing::new(serde_json::to_string(&target).expect("always JSON")))?;
            self.outgoing.set(Some(target), Some(sent));
        }
        self.ui.state_changed();
        self.record_outside(&format!("the audit log goes to {title}"))?;
        // the key has just worked there
        if let Some(record) = record && let Err(x) = self.note_site(&record.name, &address).await {
            log::error(&format!("The site of {} could not be noted", record.name), &x);
        }
        Ok(())
    }

    /// The last line that goes out says so. `false`: it did not get there.
    pub async fn switch_off_outside(&self) -> Result<bool> {
        self.record_outside("the audit log is switched off")?;
        let last = async {
            loop {
                match self.send_next().await {
                    Ok(false) => break,
                    Ok(true) => sleep(self.outgoing.target().map_or(Duration::ZERO, |target| target.place.pause())).await,
                    Err(x) => {
                        log::error("The last lines did not reach the place outside yet", &x);
                        sleep(Duration::from_secs(3)).await;
                    }
                }
            }
        };
        let arrived = timeout(Duration::from_secs(15), last).await.is_ok() && self.outgoing.target().is_some();
        let _sending = self.outgoing.sending.lock().await;
        self.data.delete_secret(TARGET)?;
        self.outgoing.set(None, None);
        *self.outgoing.value.lock().await = None;
        self.ui.state_changed();
        Ok(arrived)
    }

    fn record_outside(&self, text: &str) -> Result<()> {
        self.record(AccessEvent { program: "KeyKnock".into(), ..AccessEvent::new(AccessKind::Admin, TRAY_USER, text) }).map(drop)
    }

    /// One message with the next lines. `true`: there can be more.
    async fn send_next(&self) -> Result<bool> {
        let _sending = self.outgoing.sending.lock().await;
        let Some(target) = self.outgoing.target() else { return Ok(false) };
        let Some(mut sent) = self.outgoing.sent.lock().unwrap().clone() else { return Ok(false) };
        let place = self.filled(target.place).await?;
        let keep = |sent: Sent| {
            self.data.save_json(SENT, &sent)?;
            *self.outgoing.sent.lock().unwrap() = Some(sent);
            Ok(true)
        };
        let Some(lines) = self.history.after(sent.position, 100)? else {
            log::warn("The history is shorter than what was sent of it");
            place.send(&Message::alert("The history on that computer was cut, or KeyKnock lost its note about what it had sent. Lines may be missing here, and lines of the last days may come again.")).await?;
            return keep(Sent { position: 0, again: true, ..sent });
        };
        let Some((_, end)) = lines.last() else { return Ok(false) };
        let is_known = |e: &AccessEvent| sent.again && e.time <= sent.last;
        // a damaged line is left out, as in the window
        let new: Vec<_> = lines.iter().filter_map(|(e, end)| Some((e.as_ref().filter(|e| !is_known(e))?, *end))).collect();
        let (count, message) = next_message(&place, &new);
        if let Some(message) = message {
            place.send(&message).await?;
        }
        sent.position = if count == new.len() { *end } else { new[count - 1].1 };
        if let Some((e, _)) = count.checked_sub(1).map(|at| new[at]) {
            (sent.last, sent.again) = (e.time, false);
        }
        keep(sent)
    }

    /// Keeps what went wrong, and tells the owner's windows. Returns how long to wait before the next try.
    fn note_outside(&self, what: usize, done: std::result::Result<(), &Error>, retry: &mut Duration) -> Duration {
        let mut errors = self.outgoing.errors.lock().unwrap();
        let had = errors[what].take();
        let Err(x) = done else {
            drop(errors);
            *retry = FIRST_RETRY;
            if had.is_some() {
                log::info("The place outside answers again");
                self.ui.state_changed();
            }
            return Duration::ZERO;
        };
        if had.as_ref().is_none_or(|(_, before)| *before != x.to_string()) {
            log::error(if what == LINES { "The audit log could not be sent" } else { "The heartbeat could not be sent" }, x);
        }
        errors[what] = Some((had.map_or_else(Instant::now, |(since, _)| since), x.to_string()));
        drop(errors);
        self.ui.state_changed();
        let wait = *retry;
        *retry = (wait * 2).min(HEARTBEAT);
        wait
    }

    pub(crate) async fn send_outside(self: Arc<Self>) {
        let out = &self.outgoing;
        let mut retry = FIRST_RETRY;
        loop {
            let done = self.send_next().await;
            if out.target().is_none() {
                out.changed[LINES].notified().await;
                continue;
            }
            let wait = self.note_outside(LINES, done.as_ref().map(drop), &mut retry);
            match done {
                Ok(true) => sleep(out.target().map_or(Duration::ZERO, |target| target.place.pause())).await,
                Ok(false) => out.news.notified().await,
                Err(_) => tokio::select! {
                    _ = sleep(wait) => {}
                    _ = out.changed[LINES].notified() => {}
                },
            }
        }
    }

    /// Nobody can say of themselves that they do not run any more, so somebody outside has to miss this.
    pub(crate) async fn send_heartbeats(self: Arc<Self>) {
        let out = &self.outgoing;
        let mut retry = FIRST_RETRY;
        let mut old_backup = OldBackup::default();
        // what HSM knows: the last backup, its error, whether it stays old
        let mut told = None;
        loop {
            let Some(target) = out.target() else {
                out.changed[ALIVE].notified().await;
                continue;
            };
            // KeyKnock runs also when the record with the token is gone, so an address for the heartbeat hears it all the same
            // and of Telegram only a warning about the backup needs it
            let place = if matches!(target.place, Place::Telegram { .. }) { Ok(target.place) } else { self.filled(target.place).await };
            let mut done = async {
                match &place {
                    _ if !target.heartbeat.is_empty() => expect_success(HTTP.get(&*target.heartbeat)).await,
                    Err(x) => Err(Error::State(x.to_string())),
                    Ok(place @ Place::Web { .. }) => place.send(&Message { kind: "heartbeat", text: format!("KeyKnock {} runs", env!("CARGO_PKG_VERSION")), event: None, is_loud: false }).await,
                    Ok(Place::Hsm(hsm)) => hsm.alive(Local::now().fixed_offset()).await,
                    Ok(Place::Telegram { .. }) => Ok(()),
                }
            }
            .await;
            // a backup that failed is in the history, one that did not even begin is not
            let now = Local::now().fixed_offset();
            let backup = self.backup();
            let is_old = backup.as_ref().is_some_and(|b| b.error.is_none() && b.is_problem(now));
            if let Ok(Place::Hsm(hsm)) = &place {
                let is_old = old_backup.stays(is_old, Instant::now());
                let state = backup.as_ref().map(|b| (b.last, b.error.clone(), is_old));
                if done.is_ok() && told.as_ref() != Some(&state) {
                    match hsm.backup(backup.as_ref(), is_old, now).await {
                        Ok(()) => told = Some(state),
                        Err(x) => done = Err(x),
                    }
                }
            } else if old_backup.needs_warning(is_old, Instant::now()) && let (Some(backup), Ok(place)) = (backup, &place) {
                match async { self.filled(place.clone()).await?.send(&Message::alert(backup.text(now))).await }.await {
                    Ok(()) => old_backup.warned = Some(Instant::now()),
                    Err(x) => log::error("The warning about the backup could not be sent", &x),
                }
            }
            let wait = self.note_outside(ALIVE, done.as_ref().copied(), &mut retry);
            tokio::select! {
                _ = sleep(if done.is_ok() { HEARTBEAT } else { wait }) => {}
                _ = out.backup_news.notified(), if matches!(place, Ok(Place::Hsm(_))) => {}
                _ = out.changed[ALIVE].notified() => told = None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_old_backup_is_worth_a_warning_when_it_stays_old() {
        let (start, hour) = (Instant::now(), Duration::from_secs(3600));
        let mut old = OldBackup::default();
        assert!(!old.needs_warning(true, start)); // the computer was off
        assert!(!old.needs_warning(false, start + HEARTBEAT)); // made up for
        assert!(!old.needs_warning(true, start + hour));
        assert!(old.needs_warning(true, start + hour + HEARTBEAT));
        assert!(old.needs_warning(true, start + hour + HEARTBEAT * 2)); // the first could not be sent
        old.warned = Some(start + hour + HEARTBEAT * 2);
        assert!(!old.needs_warning(true, start + hour * 20));
        assert!(old.needs_warning(true, start + hour * 26));
    }

    #[test]
    fn a_failure_that_lasts_is_named_by_what_fails() {
        let failure = |lasts| Some(Failure { text: "made-up".into(), lasts });
        let state = |error, heartbeat_error| Outside { place: String::new(), heartbeat: None, is_waiting: false, error, heartbeat_error, record: None }.problem();
        assert_eq!((None, None), (state(None, None), state(failure(false), failure(false))));
        assert_eq!(Some("The heartbeat does not get out"), state(failure(false), failure(true)));
        assert_eq!(Some("The audit log does not get out"), state(failure(true), failure(true)));
    }
}
