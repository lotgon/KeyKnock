//! The door for programs: kk → KeyKnock → OpenBao. KeyKnock keeps the login, looks who asks, decides, and only then reads.
//! Nothing of it depends on the audit hook, so it works for an OpenBao that somebody else runs too (issue 37). Our own
//! OpenBao keeps the hook as a second lock: it lets through what was decided here, and decides by itself about everybody
//! who goes around the door.
//!
//! Both sides know the key of the door, which only this user can read. KeyKnock proves that it knows it first: while KeyKnock is
//! closed, anybody can take its port, and must get neither the key nor a new password.

use crate::data_folder::new_password;
use crate::host::{may_pass, same};
use crate::questions::MOST_RECORDS;
use crate::record::on_server;
use crate::server::{Answered, Problem, Session};
use crate::setup::{self, DEFAULT_CLIENT, Fields, Look, client_secret};
use crate::ssh::SSH_FIELD;
use crate::{AccessEvent, AccessKind, BaoClient, Caller, Change, ChangeOutcome, DataFolder, Error, Host, NewToken, Outside, Result, SecretRef, ServerInfo, TokenOutcome, log, one_line};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router, routing::post};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::future::try_join_all;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// A web page can not send this header, and another user of this computer can not read the key for it.
const DOOR_HEADER: &str = "X-KeyKnock-Door";
const DOOR_SECRET: &str = "door";

/// Who wants something and what for. `why`, `program` and `folder` are what the program says; KeyKnock shows them and does
/// not go by them.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Order {
    /// The account in OpenBao, usually [`setup::DEFAULT_CLIENT`].
    pub client: String,
    pub why: String,
    pub program: String,
    pub folder: String,
}

impl Order {
    pub(crate) fn event(&self, kind: AccessKind, secret: &str) -> AccessEvent {
        AccessEvent {
            program: one_line(&self.program),
            why: one_line(&self.why),
            folder: one_line(&self.folder),
            request_id: Some(new_password()[..32].to_owned()),
            ..AccessEvent::new(kind, &one_line(&self.client), secret)
        }
    }
}

/// All values, or none and why. The names are those that were asked for, such as "acme/jira-viewer#password".
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadOutcome {
    Values(BTreeMap<String, Zeroizing<String>>),
    /// There is no such record or field on this computer. `elsewhere`: records of these names on servers, such as "work@acme/jira".
    Missing { names: Vec<String>, elsewhere: Vec<String> },
    /// OpenBao does not let this account read these records.
    NotAllowed(Vec<String>),
    /// The owner or KeyKnock said no, or nobody answered: the record and what happened.
    Refused(Vec<(String, AccessKind)>),
    /// The server that these records are on gave nothing, or KeyKnock knows no server of this name. `kind`: `RefusedByServer`, `NotFound` (then with the fields) or `Failed`.
    ServerFailed { server: String, records: Vec<String>, why: String, kind: AccessKind },
}

/// What a variable of keyknock.env points to on this computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VarState {
    Present,
    MissingRecord,
    MissingField,
    NotAllowed,
    /// On a server, which did not tell whether it is there.
    OnServer,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarCheck {
    pub state: VarState,
    /// An ask rule matches: the owner is asked on every read.
    pub asks: bool,
    /// The description of the record, or empty.
    #[serde(default)]
    pub about: String,
    /// The site of the record, or empty.
    #[serde(default)]
    pub site: String,
    /// What a program can do with it, or empty.
    #[serde(default)]
    pub access: String,
    /// The server that this is about, or empty for this computer.
    #[serde(default)]
    pub server: String,
    /// Why the server told nothing, or empty.
    #[serde(default)]
    pub problem: String,
    /// For a record that is missing: those of the same name in other places, such as "work@acme/jira" or "my@acme/jira".
    #[serde(default)]
    pub elsewhere: Vec<String>,
}

/// The records of one server.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRecords {
    pub server: String,
    /// Such as "work@acme/jira", without fields and descriptions.
    pub names: Vec<String>,
    /// The server has more than these.
    pub is_more: bool,
    /// Why it told nothing, or empty.
    pub problem: String,
}

/// A record without its values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordInfo {
    pub name: String,
    /// Empty when the account may not look at the record, or when its name is none KeyKnock could read.
    pub fields: Vec<String>,
    /// An ask rule matches: the owner is asked on every read.
    pub asks: bool,
    /// Its description, or empty.
    #[serde(default)]
    pub about: String,
    /// The site its secret is for, or empty.
    #[serde(default)]
    pub site: String,
    /// What a program can do with its secret, or empty.
    #[serde(default)]
    pub access: String,
    /// The public part of an SSH key ("ssh-ed25519 AAAA..."), or empty.
    #[serde(default)]
    pub ssh_key: String,
}

#[derive(Serialize, Deserialize)]
struct ReadRequest {
    order: Order,
    secrets: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct TokenRequest {
    order: Order,
    wanted: NewToken,
}

#[derive(Serialize, Deserialize)]
struct ChangeRequest {
    order: Order,
    changes: Vec<Change>,
}

// ---- KeyKnock's side -----------------------------------------------------------------------------

/// The key is a new one for every run.
pub(crate) fn routes(data: &DataFolder) -> Result<Router<Arc<Host>>> {
    let key = Arc::new(new_password());
    data.save_secret(DOOR_SECRET, &key)?;
    Ok(Router::new()
        .route("/read", post(read))
        .route("/check", post(check))
        .route("/list", post(list))
        .route("/servers", post(list_servers))
        .route("/rules", post(rules))
        .route("/change", post(change))
        .route("/new", post(new_token))
        .route("/backup", post(backup))
        .route("/outside", post(async |State(host): State<Arc<Host>>| Json(host.outside())))
        .route_layer(from_fn_with_state(key.clone(), only_with_key))
        .route("/hello", post(async move |question: String| proof(&key, &question))))
}

/// KeyKnock's answer to a random text.
fn proof(key: &str, question: &str) -> String {
    let mut hmac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC takes a key of any length");
    hmac.update(b"KEYKNOCK-DOOR-1 ");
    hmac.update(question.as_bytes());
    STANDARD.encode(hmac.finalize().into_bytes())
}

async fn only_with_key(State(key): State<Arc<Zeroizing<String>>>, request: Request, next: Next) -> Response {
    match request.headers().get(DOOR_HEADER) {
        Some(given) if same(given.as_bytes(), key.as_bytes()) => next.run(request).await,
        _ => (StatusCode::UNAUTHORIZED, "the key of the door is missing").into_response(),
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = match self {
            Error::BadInput(_) | Error::BadRecordName(_) => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, self.to_string()).into_response()
    }
}

async fn read(State(host): State<Arc<Host>>, ConnectInfo(from): ConnectInfo<SocketAddr>, Json(wanted): Json<ReadRequest>) -> Result<Json<ReadOutcome>> {
    // a task of its own: when the program ends meanwhile, the question and its line in the history still come to an end
    let gone = CancellationToken::new();
    let _here = gone.clone().drop_guard();
    tokio::spawn(async move { host.read_for(&wanted.order, &wanted.secrets, from, gone).await }).await?.map(Json)
}

async fn check(State(host): State<Arc<Host>>, Json(wanted): Json<ReadRequest>) -> Result<Json<Vec<VarCheck>>> {
    // a task of its own: a login that was made is ended, also when nobody waits any more
    tokio::spawn(async move {
        let mut bao = host.login_of(&wanted.order.client, &wanted.order.event(AccessKind::Read, "")).await?;
        let mut there = BTreeMap::new();
        let checked = host.check_with(&bao, &mut there, &wanted.order.client, &wanted.secrets).await;
        bao.logout().await;
        tokio::spawn(async move { futures_util::future::join_all(there.into_values().flatten().map(|at| at.session.end())).await });
        checked
    })
    .await?
    .map(Json)
}

async fn list(State(host): State<Arc<Host>>, Json(order): Json<Order>) -> Result<Json<Vec<RecordInfo>>> {
    host.records_of(&order).await.map(Json)
}

async fn list_servers(State(host): State<Arc<Host>>, Json(order): Json<Order>) -> Result<Json<Vec<ServerRecords>>> {
    host.password_of(&order.client)?;
    // as for a read, see `read_with`
    let names = if order.client == DEFAULT_CLIENT { host.known_names().await? } else { vec![] };
    // a task of its own: a login that was made is ended, also when nobody waits any more
    tokio::spawn(async move { futures_util::future::join_all(names.into_iter().map(|name| host.list_there(name))).await }).await.map(Json).map_err(Error::from)
}

async fn rules(State(host): State<Arc<Host>>) -> Result<Json<Vec<String>>> {
    host.reload_rules().await.map(Json)
}

/// A program that waits until the changes of others are decided.
pub(crate) struct InLine(watch::Sender<usize>);

impl InLine {
    pub(crate) fn new(line: &watch::Sender<usize>) -> InLine {
        line.send_modify(|count| *count += 1);
        InLine(line.clone())
    }
}

impl Drop for InLine {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

async fn change(State(host): State<Arc<Host>>, ConnectInfo(from): ConnectInfo<SocketAddr>, Json(wanted): Json<ChangeRequest>) -> Result<Json<ChangeOutcome>> {
    // who gives up while others are asked about does not get a window later
    let in_line = InLine::new(&host.in_line);
    let turn = host.changing.clone().lock_owned().await;
    drop(in_line);
    let gone = CancellationToken::new();
    let _here = gone.clone().drop_guard();
    tokio::spawn(async move {
        let _turn = turn;
        host.password_of(&wanted.order.client)?;
        let caller = host.find_door_caller(from).await?;
        host.carry_out(&wanted.order, wanted.changes, &caller, gone).await
    })
    .await?
    .map(Json)
}

async fn new_token(State(host): State<Arc<Host>>, ConnectInfo(from): ConnectInfo<SocketAddr>, Json(wanted): Json<TokenRequest>) -> Result<Json<TokenOutcome>> {
    let gone = CancellationToken::new();
    let _here = gone.clone().drop_guard();
    tokio::spawn(async move {
        host.password_of(&wanted.order.client)?;
        let caller = host.find_door_caller(from).await?;
        host.make_token(&wanted.order, wanted.wanted, &caller, gone).await
    })
    .await?
    .map(Json)
}

async fn backup(State(host): State<Arc<Host>>) -> Result<Json<String>> {
    tokio::spawn(async move { host.backup_now(false).await }).await?.map(Json)
}

/// A login at a server of others, for one order.
struct There {
    info: ServerInfo,
    session: Session,
}

impl There {
    /// A line about a record there: the account is the one on the server.
    fn event(&self, e: AccessEvent) -> AccessEvent {
        let who = one_line(&self.session.who);
        AccessEvent { who: if who.is_empty() { "?".into() } else { who }, server: self.info.id.clone(), ..e }
    }

    /// The names of the fields, as far as the server tells before a read.
    async fn look(&self, record: &str) -> Answered<Option<Vec<String>>> {
        if self.session.may_read(record).await? == Some(false) {
            return Err(Problem::NotAllowed);
        }
        self.session.fields(record).await
    }
}

/// A program that lacks a record is not held up by a server that has nothing to do with it.
const PATIENCE_FOR_HINT: Duration = Duration::from_secs(3);

const NO_SERVER: &str = "KeyKnock knows no server of this name: the owner adds it in the settings, on the page \"Servers\"";

/// The server of a record that is on one.
fn server_of(record: &str) -> &str {
    on_server(record).unwrap_or_default().0
}

/// `elsewhere`: see [`VarCheck::elsewhere`].
fn not_on_server(mut names: Vec<String>, elsewhere: &[String]) -> ReadOutcome {
    let server = server_of(&names[0]).to_owned();
    names.retain(|name| server_of(name) == server);
    let there_is = if elsewhere.is_empty() { String::new() } else { format!(", but there is {}", elsewhere.join(", ")) };
    ReadOutcome::ServerFailed { server, records: names, why: format!("it has no such record or field{there_is}"), kind: AccessKind::NotFound }
}

/// The records of the same names in other places. `all`: from [`Host::all_places`].
fn elsewhere<'a>(all: &[String], missing: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut found = vec![];
    for record in missing {
        let record = record.split('#').next().unwrap_or_default();
        let (place, name) = on_server(record).unwrap_or((SecretRef::HERE, record));
        found.extend(all.iter().filter(|other| on_server(other).is_some_and(|(at, other)| other == name && at != place)).cloned());
    }
    found.sort();
    found.dedup();
    found
}

impl Host {
    async fn find_door_caller(&self, from: SocketAddr) -> Result<Caller> {
        let server = self.settings.hook_port;
        let client = if let SocketAddr::V4(client) = from { Some(client) } else { None };
        Ok(tokio::task::spawn_blocking(move || Caller::find(client, server)).await?)
    }

    /// The name of the client is shown to the owner and is a part of a path, so nothing goes on with one that is none.
    fn password_of(&self, client: &str) -> Result<Zeroizing<String>> {
        let name = client_secret(client);
        if client.is_empty() || client.contains(|c: char| !c.is_ascii_alphanumeric() && c != '-') || !self.data.has_secret(&name) {
            return Err(Error::BadInput(format!("no client '{}' on this computer: create it with 'kk client set'", one_line(client))));
        }
        self.data.load_secret(&name)
    }

    pub(crate) async fn login_of(&self, client: &str, e: &AccessEvent) -> Result<BaoClient> {
        let password = self.password_of(client)?;
        let mut bao = BaoClient::for_order(self.settings.address(), e);
        self.login(&mut bao, client, &password).await?;
        Ok(bao)
    }

    /// What a server tells about a field before it is read: the state and, when it tells nothing, why. No value is read, and nobody is asked.
    async fn check_there(&self, there: &mut BTreeMap<String, std::result::Result<There, String>>, (name, inner): (&str, &str), field: &str) -> (VarState, String) {
        if !there.contains_key(name) {
            let at = match self.log_in_if_known(name).await {
                Ok(Some((info, Ok(session)))) => Ok(There { info, session }),
                Ok(Some((_, Err(problem)))) => Err(problem.to_string()),
                Ok(None) => Err(NO_SERVER.into()),
                Err(x) => Err(x.to_string()), // one that is damaged says nothing about the others
            };
            there.insert(name.into(), at);
        }
        let at = match &there[name] {
            Ok(at) => at,
            Err(problem) => return (VarState::OnServer, problem.clone()),
        };
        match at.look(inner).await {
            Ok(None) => (VarState::OnServer, String::new()),
            Ok(Some(names)) if names.iter().any(|n| n == field) => (VarState::Present, String::new()),
            Ok(Some(_)) => (VarState::MissingField, String::new()),
            Err(Problem::Missing) => (VarState::MissingRecord, String::new()),
            Err(Problem::NotAllowed) => (VarState::NotAllowed, String::new()),
            Err(problem) => (VarState::OnServer, problem.to_string()),
        }
    }

    /// `None`: there is no server of this name.
    async fn log_in_if_known(&self, name: &str) -> Result<Option<(ServerInfo, Answered<Session>)>> {
        if self.known_names().await?.iter().any(|known| known == name) { self.log_in_at(name).await } else { Ok(None) }
    }

    /// The names of all records in all places, always with the place, for a hint where a missing one is. No server is asked for
    /// a name: the name of a record of another place is none of its business.
    async fn all_places(self: &Arc<Self>, bao: &BaoClient) -> Result<Vec<String>> {
        let mut all: Vec<_> = setup::list_secrets(bao).await?.iter().map(|name| format!("{}@{name}", SecretRef::HERE)).collect();
        let ask = |name| {
            let host = self.clone();
            // a task of its own: a login that was made is ended, also when nobody waits for the list any more
            tokio::time::timeout(PATIENCE_FOR_HINT, tokio::spawn(async move { host.list_there(name).await }))
        };
        let servers = futures_util::future::join_all(self.known_names().await?.into_iter().map(ask)).await;
        all.extend(servers.into_iter().flatten().flatten().flat_map(|at| at.names));
        Ok(all)
    }

    async fn list_there(&self, server: String) -> ServerRecords {
        let listed = match self.log_in_at(&server).await {
            Ok(Some((_, Ok(session)))) => {
                let listed = session.list().await;
                session.end().await;
                listed.map_err(|problem| match problem {
                    Problem::NotAllowed | Problem::EndedOrNotAllowed => "it does not tell this login which records it has".into(),
                    problem => problem.to_string(),
                })
            }
            Ok(Some((_, Err(problem)))) => Err(problem.to_string()),
            Ok(None) => Err("it was just removed".into()),
            Err(x) => Err(x.to_string()),
        };
        match listed {
            Ok(listed) => {
                // others can not be asked for, and are not KeyKnock's to print
                let names = listed.names.iter().map(|name| format!("{server}@{name}")).filter(|name| name.parse::<SecretRef>().is_ok_and(|r| r.written() == *name)).collect();
                ServerRecords { server, names, is_more: listed.is_more, problem: String::new() }
            }
            Err(problem) => ServerRecords { server, problem, ..Default::default() },
        }
    }

    async fn check_with(self: &Arc<Self>, bao: &BaoClient, there: &mut BTreeMap<String, std::result::Result<There, String>>, client: &str, secrets: &[String]) -> Result<Vec<VarCheck>> {
        let default_place = self.default_place()?;
        let mut known = BTreeMap::new();
        let mut result = vec![];
        let mut missing = vec![];
        for secret in secrets {
            let secret: SecretRef = secret.parse()?;
            let record = secret.record(&default_place);
            let asks = self.asks_every_time(&record).await;
            let check = if let Some(at) = on_server(&record) {
                // the rights of a restricted account say nothing about a server
                let nothing = VarCheck { state: VarState::NotAllowed, asks, about: String::new(), site: String::new(), access: String::new(), server: String::new(), problem: String::new(), elsewhere: vec![] };
                if client == DEFAULT_CLIENT {
                    let (state, problem) = self.check_there(there, at, &secret.field).await;
                    VarCheck { state, server: at.0.into(), problem, ..nothing }
                } else {
                    nothing
                }
            } else {
                if !known.contains_key(&record) {
                    known.insert(record.clone(), setup::look(bao, &record).await?);
                }
                let Look { fields, about, site, access, .. } = &known[&record];
                let state = match fields {
                    Fields::NotAllowed => VarState::NotAllowed,
                    Fields::Missing => VarState::MissingRecord,
                    Fields::Names(names) if names.contains(&secret.field) => VarState::Present,
                    Fields::Names(_) => VarState::MissingField,
                };
                VarCheck { state, asks, about: about.clone(), site: site.clone(), access: access.clone(), server: String::new(), problem: String::new(), elsewhere: vec![] }
            };
            if check.state == VarState::MissingRecord {
                missing.push((result.len(), record));
            }
            result.push(check);
        }
        if !missing.is_empty() && client == DEFAULT_CLIENT {
            let all = self.all_places(bao).await?;
            for (i, record) in missing {
                result[i].elsewhere = elsewhere(&all, [&*record]);
            }
        }
        Ok(result)
    }

    /// All records the account of the order may see.
    pub(crate) async fn records_of(&self, order: &Order) -> Result<Vec<RecordInfo>> {
        let mut bao = self.login_of(&order.client, &order.event(AccessKind::Read, "")).await?;
        let records = self.list_with(&bao).await;
        bao.logout().await;
        records
    }

    async fn list_with(&self, bao: &BaoClient) -> Result<Vec<RecordInfo>> {
        let mut result = vec![];
        for name in setup::list_secrets(bao).await? {
            // the owner can make any name on the OpenBao page, and an odd one would be a path to something else
            let Look { fields, about, site, access, ssh_key } = if name.parse::<SecretRef>().is_ok() { setup::look(bao, &name).await? } else { Look::nothing(Fields::Missing) };
            let fields = if let Fields::Names(fields) = fields { fields } else { vec![] };
            let ssh_key = if fields.iter().any(|f| f == SSH_FIELD) { ssh_key } else { String::new() };
            result.push(RecordInfo { asks: self.asks_every_time(&name).await, name, fields, about, site, access, ssh_key });
        }
        Ok(result)
    }

    async fn read_for(self: &Arc<Self>, order: &Order, secrets: &[String], from: SocketAddr, gone: CancellationToken) -> Result<ReadOutcome> {
        let default_place = self.default_place()?;
        let mut records: BTreeMap<String, Vec<SecretRef>> = BTreeMap::new();
        for secret in secrets {
            let secret: SecretRef = secret.parse()?;
            if secret.field == SSH_FIELD {
                return Err(Error::BadInput(format!("{} is an SSH key, which no program gets: ssh logs in with it through KeyKnock, see 'kk help'", secret.written())));
            }
            records.entry(secret.record(&default_place)).or_default().push(secret);
        }
        let outcome = self.read_records(order, &records, from, gone).await;
        // no hook hears of it when OpenBao does not answer
        if let Err(Error::Connection(why)) = &outcome {
            log::warn(&format!("OpenBao gave nothing for {}: {why}", records.keys().cloned().collect::<Vec<_>>().join(", ")));
            let caller = self.find_door_caller(from).await?;
            for record in records.keys().filter(|record| on_server(record).is_none()) {
                self.record(order.event(AccessKind::Failed, record).by(&caller))?;
            }
        }
        outcome
    }

    async fn read_records(self: &Arc<Self>, order: &Order, records: &BTreeMap<String, Vec<SecretRef>>, from: SocketAddr, gone: CancellationToken) -> Result<ReadOutcome> {
        let mut bao = self.login_of(&order.client, &order.event(AccessKind::Read, "")).await?;
        let mut there = BTreeMap::new();
        let outcome = self.read_with(&mut bao, &mut there, order, records, from, gone).await;
        bao.logout().await; // whatever came of it: a login that is left behind stays in OpenBao for weeks
        // the program does not wait for a slow server
        tokio::spawn(async move { futures_util::future::join_all(there.into_values().map(|at: There| at.session.end())).await });
        outcome
    }

    /// The lines and the outcome when a server gives nothing. `e`: of one of the records.
    fn server_failed(&self, e: &AccessEvent, records: Vec<String>, problem: &Problem) -> Result<ReadOutcome> {
        use Problem::*;
        let server = server_of(&records[0]).to_owned();
        let refused = matches!(problem, LoginRefused | RefusedBefore | MaybeLocked | SecondFactor | NotAllowed | EndedOrNotAllowed);
        let kind = if refused { AccessKind::RefusedByServer } else { AccessKind::Failed };
        log::warn(&format!("The server {server} gave nothing for {}: {problem}", records.join(", ")));
        for record in &records {
            self.record(AccessEvent { secret: record.clone(), ..e.clone().now(kind) })?;
        }
        Ok(ReadOutcome::ServerFailed { server, records, why: problem.to_string(), kind })
    }

    /// `there`: the logins at servers, by name. The caller ends them.
    async fn read_with(
        self: &Arc<Self>, bao: &mut BaoClient, there: &mut BTreeMap<String, There>, order: &Order, records: &BTreeMap<String, Vec<SecretRef>>, from: SocketAddr, gone: CancellationToken,
    ) -> Result<ReadOutcome> {
        // what can not be read anyway is said before anybody is asked
        let (mut missing, mut not_here, mut not_allowed, mut on_servers) = (vec![], vec![], vec![], vec![]);
        for (record, wanted) in records {
            if on_server(record).is_some() {
                // the rights of a restricted account say nothing about a server
                if order.client == DEFAULT_CLIENT { &mut on_servers } else { &mut not_allowed }.push(record.clone());
                continue;
            }
            match setup::fields(bao, record).await? {
                Fields::NotAllowed => not_allowed.push(record.clone()),
                Fields::Missing => {
                    missing.extend(wanted.iter().map(SecretRef::full));
                    not_here.push(&**record);
                }
                Fields::Names(names) => missing.extend(wanted.iter().filter(|s| !names.contains(&s.field)).map(SecretRef::full)),
            }
        }
        if !not_allowed.is_empty() {
            return Ok(ReadOutcome::NotAllowed(not_allowed));
        }
        if !missing.is_empty() {
            let elsewhere = if order.client == DEFAULT_CLIENT && !not_here.is_empty() { elsewhere(&self.all_places(bao).await?, not_here) } else { vec![] };
            return Ok(ReadOutcome::Missing { names: missing, elsewhere });
        }
        let caller = self.find_door_caller(from).await?;
        let mut missing_there = vec![];
        for record in &on_servers {
            let ((name, inner), wanted) = (on_server(record).unwrap_or_default(), &records[record]);
            let e = order.event(AccessKind::Ask, record).by(&caller);
            let of_server = || on_servers.iter().filter(|r| server_of(r) == name).cloned().collect();
            if !there.contains_key(name) {
                match self.log_in_if_known(name).await? {
                    Some((info, Ok(session))) => drop(there.insert(name.into(), There { info, session })),
                    Some((info, Err(problem))) => {
                        return self.server_failed(&AccessEvent { who: info.user.unwrap_or("?".into()), server: info.id, ..e }, of_server(), &problem);
                    }
                    None => return Ok(ReadOutcome::ServerFailed { server: name.into(), records: of_server(), why: NO_SERVER.into(), kind: AccessKind::Failed }),
                }
            }
            let at = &there[name];
            match at.look(inner).await {
                Ok(None) => {} // only the read will tell
                Ok(Some(names)) => missing_there.extend(wanted.iter().filter(|s| !names.contains(&s.field)).map(|s| format!("{record}#{}", s.field))),
                Err(Problem::Missing) => missing_there.extend(wanted.iter().map(|s| format!("{record}#{}", s.field))),
                Err(problem) => return self.server_failed(&at.event(e), vec![record.clone()], &problem),
            }
        }
        if !missing_there.is_empty() {
            let elsewhere = elsewhere(&self.all_places(bao).await?, missing_there.iter().map(|name| &**name));
            return Ok(not_on_server(missing_there, &elsewhere));
        }

        let asker = caller.pid.map_or(from.to_string(), |pid| pid.to_string());
        let decide = async |record: &String| {
            let e = order.event(AccessKind::Ask, record).by(&caller);
            let e = if on_server(record).is_some() { there[server_of(record)].event(e) } else { e };
            self.decide_or_go_by_permission(e, &asker, gone.clone()).await
        };
        let start = Instant::now();
        let mut decided = vec![];
        // more would not fit into one window: the next question comes when this one is allowed
        for some in records.keys().collect::<Vec<_>>().chunks(MOST_RECORDS) {
            decided.extend(try_join_all(some.iter().map(|record| decide(record))).await?);
            if decided.iter().any(|(_, kind, _)| !may_pass(*kind)) {
                break;
            }
        }
        // while the owner thought about one record, the permission for another may have ended or been taken back
        while decided.iter().all(|(_, kind, _)| may_pass(*kind)) {
            let mut ended = vec![];
            for (i, (e, _, by_permission)) in decided.iter().enumerate() {
                if *by_permission && !self.has_permission(e).await {
                    ended.push((i, e.secret.clone()));
                }
            }
            ended.truncate(MOST_RECORDS);
            if ended.is_empty() {
                break;
            }
            let again = try_join_all(ended.iter().map(|(_, record)| decide(record))).await?;
            ended.iter().zip(again).for_each(|((i, _), new)| decided[*i] = new);
        }
        let refused: Vec<_> = decided.iter().filter(|(_, kind, _)| !may_pass(*kind)).map(|(e, kind, _)| (e.secret.clone(), *kind)).collect();
        if !refused.is_empty() {
            return Ok(ReadOutcome::Refused(refused));
        }

        // a login ends after an hour, and the owner may take longer
        let is_late = start.elapsed() > Duration::from_secs(60);
        if is_late {
            let fresh = self.login_of(&order.client, &order.event(AccessKind::Read, "")).await?;
            std::mem::replace(bao, fresh).logout().await;
        }
        for (name, at) in there.iter_mut() {
            if !self.is_still(&at.info).await? {
                return Err(Error::State(format!("the server {name} was changed meanwhile, so the answer was about other records: start it again")));
            }
            if is_late
                && at.info.user.is_some()
                && let Some((info, Ok(session))) = self.log_in_at(name).await?
                && info.id == at.info.id
            {
                tokio::spawn(std::mem::replace(&mut at.session, session).end()); // when it fails, the read says why
            }
        }
        // a server can fail, and then nothing was read for nothing
        decided.sort_by_key(|(e, _, _)| e.server.is_empty());
        let mut values = BTreeMap::new();
        for (e, _, _) in decided {
            let mut fields = if e.server.is_empty() {
                let run = self.mark(bao, &e, [format!("secrets/data/{}", e.secret)]);
                let read = setup::read_secret(bao, &e.secret).await;
                drop(run);
                read?.unwrap_or_default()
            } else {
                let (name, inner) = on_server(&e.secret).unwrap_or_default();
                match there[name].session.read(inner).await {
                    Ok(fields) => {
                        self.record(e.clone().now(AccessKind::Read))?; // no hook hears of it: without this line nobody gets the value
                        fields
                    }
                    Err(Problem::Missing) => {
                        self.record(e.clone().now(AccessKind::NotFound))?;
                        Default::default()
                    }
                    Err(problem) => return self.server_failed(&e, vec![e.secret.clone()], &problem),
                }
            };
            let mut got: BTreeMap<&String, Zeroizing<String>> = BTreeMap::new();
            for secret in &records[&e.secret] {
                match fields.remove(&secret.field) {
                    Some(value) => drop(got.insert(&secret.field, value)),
                    None if got.contains_key(&secret.field) => {} // asked for twice
                    None if !e.server.is_empty() => return Ok(not_on_server(vec![format!("{}#{}", e.secret, secret.field)], &[])),
                    None => return Ok(ReadOutcome::Missing { names: vec![secret.full()], elsewhere: vec![] }),
                }
                // under every name it was asked for: "acme/jira" and "my@acme/jira" can be the same
                values.insert(secret.full(), got[&secret.field].clone());
            }
        }
        Ok(ReadOutcome::Values(values))
    }
}

// ---- the program's side ----------------------------------------------------------------------------

fn not_running() -> Error {
    Error::Connection("KeyKnock does not run, start it first".into())
}

/// What a program of this user (kk) can ask a running KeyKnock for.
pub struct Door {
    http: reqwest::Client,
    address: String,
    key: Zeroizing<String>,
}

impl Door {
    pub fn new(data: &DataFolder) -> Result<Door> {
        if !data.is_set_up() {
            return Err(Error::BadInput(format!("KeyKnock is not set up in {}: run 'kk setup'", data.root().display())));
        }
        if !data.has_secret(DOOR_SECRET) {
            return Err(not_running()); // the first start makes the key
        }
        Ok(Door {
            http: reqwest::Client::builder().no_proxy().build()?, // no limit: the owner may take long to answer
            address: format!("http://127.0.0.1:{}", data.load_settings()?.hook_port),
            key: data.load_secret(DOOR_SECRET)?,
        })
    }

    async fn call<T: DeserializeOwned>(&self, what: &str, body: &impl Serialize) -> Result<T> {
        let failed = |x: reqwest::Error| match x.is_connect() {
            true => not_running(),
            false => Error::Connection(format!("KeyKnock stopped answering, its history says what was done ({})", Error::from(x))),
        };
        let question = new_password();
        let hello = self.http.post(format!("{}/hello", self.address)).timeout(Duration::from_secs(10)).body(question.to_string());
        let answer = hello.send().await.map_err(failed)?.bytes().await.map_err(failed)?;
        if !same(&answer, proof(&self.key, &question).as_bytes()) {
            return Err(Error::State(format!("another program than KeyKnock answers at {}", self.address)));
        }
        let request = self.http.post(format!("{}/{what}", self.address)).header(DOOR_HEADER, self.key.as_str()).json(body);
        let response = request.send().await.map_err(failed)?;
        match response.status() {
            StatusCode::OK => response.json().await.map_err(failed),
            StatusCode::BAD_REQUEST => Err(Error::BadInput(response.text().await.map_err(failed)?)),
            _ => Err(Error::State(response.text().await.map_err(failed)?)),
        }
    }

    /// Waits for the owner's answer when there is a question. `secrets`: such as "acme/jira-viewer#password".
    pub async fn read(&self, order: &Order, secrets: &[String]) -> Result<ReadOutcome> {
        self.call("read", &ReadRequest { order: order.clone(), secrets: secrets.into() }).await
    }

    /// Reads no value, so nothing is shown to the owner and nothing is asked. In the order of `secrets`.
    pub async fn check(&self, order: &Order, secrets: &[String]) -> Result<Vec<VarCheck>> {
        self.call("check", &ReadRequest { order: order.clone(), secrets: secrets.into() }).await
    }

    /// Waits for the owner, who may take long in the browser.
    pub async fn new_token(&self, order: &Order, wanted: &NewToken) -> Result<TokenOutcome> {
        self.call("new", &TokenRequest { order: order.clone(), wanted: wanted.clone() }).await
    }

    /// All records.
    pub async fn list(&self, order: &Order) -> Result<Vec<RecordInfo>> {
        self.call("list", order).await
    }

    /// The records of the servers of others, as far as these tell. Can take some seconds when one does not answer.
    pub async fn list_servers(&self, order: &Order) -> Result<Vec<ServerRecords>> {
        self.call("servers", order).await
    }

    /// The ask rules.
    pub async fn rules(&self) -> Result<Vec<String>> {
        self.call("rules", &()).await
    }

    /// Waits for the owner's answer.
    pub async fn change(&self, order: &Order, changes: &[Change]) -> Result<ChangeOutcome> {
        self.call("change", &ChangeRequest { order: order.clone(), changes: changes.into() }).await
    }

    /// Where the audit log goes, or `None`.
    pub async fn outside(&self) -> Result<Option<Outside>> {
        self.call("outside", &()).await
    }

    /// Makes a backup now. Returns its file.
    pub async fn backup(&self) -> Result<String> {
        self.call("backup", &()).await
    }
}
