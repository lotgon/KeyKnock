//! An OpenBao that somebody else runs (`aidoc/external.md`). What this client can not do, nobody can call by mistake: it asks for the
//! state, logs in and out, looks and reads. It never sets up, opens or changes a server.

use crate::bao_client::{PLAIN, login_path};
use crate::setup::values;
use crate::{Error, Result, last_cause};
use chrono::{DateTime, Utc};
use percent_encoding::utf8_percent_encode;
use reqwest::header::{HeaderValue, LOCATION};
use reqwest::{Certificate, Method, Url, redirect::Policy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use x509_parser::pem::Pem;
use zeroize::Zeroizing;

/// Where the records of a server are. Checked by [`Server::new`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Place {
    /// "https://bao.example.com:8200"
    pub address: String,
    /// The certificates (PEM) to trust instead of those the system trusts.
    pub ca: Option<String>,
    pub mount: String,
    /// Where in the mount the records are, or empty.
    pub folder: String,
    pub kv: Kv,
}

/// A certificate in a CA file, for the owner to see which one it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaCertificate {
    pub name: String,
    pub until: DateTime<Utc>,
    /// SHA-256, as openssl and browsers write it.
    pub fingerprint: String,
}

/// The certificates of a CA file (PEM). An error when there is none, or one that can not be read.
pub fn ca_certificates(pem: &str) -> Result<Vec<CaCertificate>> {
    let bad = |x: &str| Error::BadInput(format!("the CA file can not be used: {x}"));
    let mut all = vec![];
    for block in Pem::iter_from_buffer(pem.as_bytes()) {
        let block = block.map_err(|x| bad(&x.to_string()))?;
        if block.label != "CERTIFICATE" {
            continue; // a key, for example
        }
        let certificate = block.parse_x509().map_err(|x| bad(&x.to_string()))?;
        let subject = certificate.subject();
        let name = subject.iter_common_name().next().and_then(|n| n.as_str().ok()).map_or_else(|| subject.to_string(), str::to_owned);
        let until = DateTime::from_timestamp(certificate.validity().not_after.timestamp(), 0).ok_or_else(|| bad("a date in it is wrong"))?;
        let fingerprint = Sha256::digest(&block.contents).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
        all.push(CaCertificate { name, until, fingerprint });
    }
    if all.is_empty() { Err(Error::BadInput("the CA file holds no certificate: it has to be a PEM file".into())) } else { Ok(all) }
}

/// The version of the key-value store at a mount.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kv {
    V1,
    #[default]
    V2,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Login {
    Token(Zeroizing<String>),
    Password { user: String, password: Zeroizing<String> },
}

/// Why a server gave nothing. The texts are for the owner.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum Problem {
    #[error("the server is not set up yet, its owner has to do that")]
    NotSetUp,
    #[error("the server is sealed, its owner has to open it")]
    Sealed,
    #[error("the server is not reachable: {0}")]
    NotReachable(String),
    #[error("the certificate of the server is not trusted: {0}")]
    NotTrusted(String),
    #[error("no OpenBao answers at this address (status {0}); is it http instead of https, or another port?")]
    NotOpenBao(u16),
    #[error("the server sends to another address, {0}; KeyKnock does not follow, because the login would go along")]
    Moved(String),
    #[error("the server refused the login: wrong user or password")]
    LoginRefused,
    /// Nothing was sent, see [`crate::Host::log_in_at`].
    #[error("the server refused this login before, and KeyKnock does not send it again by itself: a few wrong passwords lock the account")]
    RefusedBefore,
    /// Both get the same answer.
    #[error("the server refused the login: the account is locked after wrong passwords (wait 15 minutes), or the server has no login with user and password")]
    MaybeLocked,
    #[error("the server wants a second factor for this login, which KeyKnock can not give; its owner can make a token for you")]
    SecondFactor,
    #[error("the login to the server has ended or was taken back")]
    LoginEnded,
    #[error("the server does not allow this account to read it")]
    NotAllowed,
    #[error("the server refused: the login has ended, or this account may not read it")]
    EndedOrNotAllowed,
    #[error("the server has no such record")]
    Missing,
    #[error("the server answered with status {0}")]
    Other(u16),
}

/// The names of the records on a server, as far as it tells.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    pub names: Vec<String>,
    /// There are more: in folders this login may not list, or too many to ask for.
    pub is_more: bool,
}

/// Enough for a list to read. A company can have many thousands, and each folder is a request.
const MOST_NAMES: usize = 1000;
const LONGEST_LISTING: Duration = Duration::from_secs(10);

/// An answer about one record is much smaller. More would only fill the memory of KeyKnock.
const LARGEST_ANSWER: usize = 4 << 20;

pub type Answered<T> = std::result::Result<T, Problem>;

#[derive(Clone)]
pub struct Server {
    http: reqwest::Client,
    place: Place,
}

/// A login at a server.
pub struct Session {
    server: Server,
    token: Zeroizing<String>,
    /// The user or the display name of the token; empty when the server does not tell.
    pub who: String,
    /// Made by [`Server::login`] with a password, so it is ours to end. The owner's own token is not.
    is_ours: bool,
}

impl Server {
    pub fn new(place: Place) -> Result<Server> {
        let place = Place { address: check_address(&place.address)?, mount: check_path("mount", &place.mount)?, folder: check_path("folder", &place.folder)?, ..place };
        if place.mount.is_empty() {
            return Err(Error::BadInput("the mount is missing: the first part of the path on the server, such as 'secret'".into()));
        }
        // a header with the token would follow a redirect to another address
        let mut http = reqwest::Client::builder().no_proxy().redirect(Policy::none()).connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(30));
        if let Some(ca) = &place.ca {
            let certificates = Certificate::from_pem_bundle(ca.as_bytes()).unwrap_or_default();
            if certificates.is_empty() {
                return Err(Error::BadInput("the CA file holds no certificate: it has to be a PEM file".into()));
            }
            http = http.tls_certs_only(certificates);
        }
        let http = http.build().map_err(|x| Error::BadInput(format!("the CA file can not be used: {}", last_cause(&x))))?;
        Ok(Server { http, place })
    }

    pub fn place(&self) -> &Place {
        &self.place
    }

    /// Whether somebody could log in there now.
    pub async fn state(&self) -> Answered<()> {
        let (status, body) = self.send(Method::GET, "sys/health", None, None).await?;
        match status {
            // the others are servers of a cluster that hand a request on
            200 | 429 | 472 | 473 => Ok(()),
            501 => Err(Problem::NotSetUp),
            503 if body["sealed"] == true => Err(Problem::Sealed),
            _ => Err(Problem::Other(status)),
        }
    }

    /// One try. After a refusal the caller must not try again by itself: a few wrong passwords lock the account for everybody who uses it.
    pub async fn login(&self, login: &Login) -> Answered<Session> {
        match login {
            Login::Token(token) => {
                let mut session = Session { server: self.clone(), token: token.clone(), who: String::new(), is_ours: false };
                session.who = session.look_up().await?.unwrap_or_default();
                Ok(session)
            }
            Login::Password { user, password } => {
                let (status, body) = self.send(Method::POST, &login_path(user), None, Some(json!({ "password": **password }))).await?;
                match (status, body["auth"]["client_token"].as_str()) {
                    // with an empty token beside it
                    (200, _) if body["auth"]["mfa_requirement"].is_object() => Err(Problem::SecondFactor),
                    (200, Some(token)) if !token.is_empty() => Ok(Session { server: self.clone(), token: Zeroizing::new(token.into()), who: user.clone(), is_ours: true }),
                    (400, _) => Err(Problem::LoginRefused),
                    (403, _) => Err(Problem::MaybeLocked),
                    _ => Err(self.why(status).await),
                }
            }
        }
    }

    /// The status and the JSON of the answer. An error only when it can not be an answer of OpenBao.
    async fn send(&self, method: Method, path: &str, token: Option<&str>, body: Option<Value>) -> Answered<(u16, Value)> {
        let mut request = self.http.request(method, format!("{}/v1/{path}", self.place.address));
        if let Some(token) = token {
            // a text that is no header can not be a token either
            let mut token = HeaderValue::from_str(token).map_err(|_| Problem::LoginEnded)?;
            token.set_sensitive(true);
            request = request.header("X-Vault-Token", token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request.send().await.map_err(no_answer)?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            let to = response.headers().get(LOCATION).and_then(|to| to.to_str().ok()).and_then(|to| Url::parse(to).ok());
            return Err(Problem::Moved(to.map_or("not named".into(), |to| to.origin().ascii_serialization())));
        }
        let mut bytes = vec![];
        while let Some(more) = response.chunk().await.map_err(no_answer)? {
            bytes.extend_from_slice(&more);
            if bytes.len() > LARGEST_ANSWER {
                return Err(Problem::NotOpenBao(status));
            }
        }
        match serde_json::from_slice(&bytes) {
            Ok(body @ Value::Object(_)) => Ok((status, body)),
            _ if status == 204 => Ok((status, Value::Null)),
            _ => Err(Problem::NotOpenBao(status)),
        }
    }

    /// For an answer that says nothing by itself: a sealed server refuses everything with 503.
    async fn why(&self, status: u16) -> Problem {
        match self.state().await {
            Err(x) if status == 503 => x,
            _ => Problem::Other(status),
        }
    }
}

impl Session {
    /// All fields of a record.
    pub async fn read(&self, record: &str) -> Answered<BTreeMap<String, Zeroizing<String>>> {
        let body = self.get(&self.path("data", record)?).await?;
        let fields = match self.server.place.kv {
            Kv::V1 => &body["data"],
            Kv::V2 => &body["data"]["data"],
        };
        values(fields).ok_or(Problem::Missing)
    }

    /// The names of the fields, without reading a value. `None`: only a read would tell.
    pub async fn fields(&self, record: &str) -> Answered<Option<Vec<String>>> {
        if self.server.place.kv == Kv::V1 {
            return Ok(None);
        }
        match self.get(&self.path("subkeys", record)?).await {
            Ok(body) => Ok(body["data"]["subkeys"].as_object().map(|f| f.keys().cloned().collect())),
            Err(Problem::NotAllowed | Problem::EndedOrNotAllowed) => Ok(None),
            Err(x) => Err(x),
        }
    }

    /// Whether the server would let this login read the record. `None`: it does not tell this login.
    pub async fn may_read(&self, record: &str) -> Answered<Option<bool>> {
        let path = self.path("data", record)?;
        let (status, body) = self.send(Method::POST, "sys/capabilities-self", Some(json!({ "paths": [path] }))).await?;
        match status {
            200 => Ok(body["data"][&path].as_array().map(|rights| rights.iter().any(|r| r == "read" || r == "root"))),
            403 => match self.refusal().await {
                Problem::NotAllowed | Problem::EndedOrNotAllowed => Ok(None),
                x => Err(x),
            },
            _ => Err(self.server.why(status).await),
        }
    }

    /// The names of all records in the folder of this server.
    pub async fn list(&self) -> Answered<Listed> {
        let place = &self.server.place;
        let kind = if place.kv == Kv::V2 { "/metadata" } else { "" };
        let root = format!("{}{kind}/{}", place.mount, if place.folder.is_empty() { String::new() } else { format!("{}/", place.folder) });
        let end = Instant::now() + LONGEST_LISTING;
        let mut all = Listed::default();
        let mut folders = vec![String::new()];
        while let Some(folder) = folders.pop() {
            let body = match self.ask(Method::from_bytes(b"LIST").expect("a method"), &format!("{root}{folder}")).await {
                Ok(body) => body,
                Err(Problem::Missing) => continue, // empty
                Err(Problem::NotAllowed | Problem::EndedOrNotAllowed) if !folder.is_empty() => {
                    all.is_more = true;
                    continue;
                }
                Err(x) => return Err(x),
            };
            for key in body["data"]["keys"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                match key.strip_suffix('/') {
                    Some(name) if is_path(name) => folders.push(format!("{folder}{key}")),
                    None if is_path(key) => all.names.push(format!("{folder}{key}")),
                    _ => {} // no name of a record
                }
            }
            if all.names.len() > MOST_NAMES || (!folders.is_empty() && Instant::now() > end) {
                all.is_more = true;
                break;
            }
        }
        all.names.sort();
        all.names.truncate(MOST_NAMES);
        Ok(all)
    }

    /// Goes by what the server says about its mount from here on, not by [`Place::kv`]. When it does not tell, nothing changes.
    pub(crate) async fn find_version(&mut self) {
        // any name will do: it is about the mount
        if let Ok(Some(kv)) = self.kv("x").await {
            self.server.place.kv = kv;
        }
    }

    /// The version of the store at the mount, whatever [`Place::kv`] says. `None`: the server does not tell this login.
    pub async fn kv(&self, record: &str) -> Answered<Option<Kv>> {
        let place = &self.server.place;
        let path = format!("sys/internal/ui/mounts/{}/{}", place.mount, place.of(record)?);
        match self.get(&path).await {
            Ok(body) if body["data"]["type"] != "kv" => Ok(None),
            Ok(body) => Ok(Some(if body["data"]["options"]["version"] == "2" { Kv::V2 } else { Kv::V1 })),
            Err(Problem::NotAllowed | Problem::EndedOrNotAllowed) => Ok(None),
            Err(x) => Err(x),
        }
    }

    /// Ends a login made with a password. Without an answer it ends by itself later.
    pub async fn end(self) {
        if self.is_ours {
            let _ = self.send(Method::POST, "auth/token/revoke-self", Some(json!({}))).await;
        }
    }

    async fn get(&self, path: &str) -> Answered<Value> {
        self.ask(Method::GET, path).await
    }

    async fn ask(&self, method: Method, path: &str) -> Answered<Value> {
        let path: Vec<_> = path.split('/').map(|part| utf8_percent_encode(part, PLAIN).to_string()).collect();
        let (status, body) = self.send(method, &path.join("/"), None).await?;
        match status {
            200 => Ok(body),
            403 => Err(self.refusal().await),
            404 => Err(Problem::Missing),
            _ => Err(self.server.why(status).await),
        }
    }

    /// An ended login and a missing right are both 403, and only their texts differ, which can change. So the server is asked for the login.
    async fn refusal(&self) -> Problem {
        match self.look_up().await {
            Ok(Some(_)) => Problem::NotAllowed,
            Ok(None) => Problem::EndedOrNotAllowed,
            Err(x) => x,
        }
    }

    /// The name of this login. `None`: the server does not tell, which is no proof of a good login.
    async fn look_up(&self) -> Answered<Option<String>> {
        let (status, body) = self.send(Method::GET, "auth/token/lookup-self", None).await?;
        match status {
            200 if !body["data"].is_object() => Err(Problem::NotOpenBao(status)),
            200 => Ok(Some(body["data"]["display_name"].as_str().unwrap_or_default().into())),
            // the text of a token that is not known; without the right to ask for itself a good token gets a longer one
            403 if body["errors"] == json!(["permission denied"]) => Err(Problem::LoginEnded),
            403 => Ok(None),
            _ => Err(self.server.why(status).await),
        }
    }

    async fn send(&self, method: Method, path: &str, body: Option<Value>) -> Answered<(u16, Value)> {
        self.server.send(method, path, Some(&self.token), body).await
    }

    /// As the server's policies name it, not yet for a URL. `kind`: what of the record, only in version 2.
    fn path(&self, kind: &str, record: &str) -> Answered<String> {
        let place = &self.server.place;
        let record = place.of(record)?;
        Ok(match place.kv {
            Kv::V1 => format!("{}/{record}", place.mount),
            Kv::V2 => format!("{}/{kind}/{record}", place.mount),
        })
    }
}

impl Place {
    /// The record in its folder. A name that would lead out of there is none of ours.
    fn of(&self, record: &str) -> Answered<String> {
        if !is_path(record) {
            return Err(Problem::Missing);
        }
        Ok(if self.folder.is_empty() { record.into() } else { format!("{}/{record}", self.folder) })
    }
}

/// https only. Over http anybody on the way could read the login; to 127.0.0.1 there is no way.
fn check_address(text: &str) -> Result<String> {
    let bad = |why: &str| Err(Error::BadInput(format!("bad address: {why}, such as https://bao.example.com:8200")));
    let Ok(url) = Url::parse(text.trim()) else { return bad("it has to be a whole one") };
    if !url.username().is_empty() || url.password().is_some() {
        return bad("without a user or a password");
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return bad("only the server and its port");
    }
    match (url.scheme(), url.host_str()) {
        ("https", Some(_)) | ("http", Some("127.0.0.1")) => Ok(url.origin().ascii_serialization()),
        _ => bad("it has to begin with https:// (http:// only for 127.0.0.1)"),
    }
}

/// ".." would lead out of the mount.
fn is_path(text: &str) -> bool {
    !text.split('/').any(|part| part.is_empty() || part == "." || part == ".." || part.chars().any(char::is_control))
}

/// A path without slashes at its ends, or nothing.
fn check_path(what: &str, text: &str) -> Result<String> {
    let path = text.trim().trim_matches('/');
    if !path.is_empty() && !is_path(path) {
        return Err(Error::BadInput(format!("bad {what}: '{path}'")));
    }
    Ok(path.into())
}

fn no_answer(x: reqwest::Error) -> Problem {
    let cause = if x.is_timeout() { "no answer in time".into() } else { last_cause(&x) };
    if x.is_connect() && cause.contains("certificate") { Problem::NotTrusted(cause) } else { Problem::NotReachable(cause) }
}
