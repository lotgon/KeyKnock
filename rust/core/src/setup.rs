//! First setup, and the records and accounts of KeyKnock in OpenBao.

use crate::bao_client::{CHANGE_HEADER, FOLDER_HEADER, PROGRAM_HEADER, WHY_HEADER};
use crate::access_event::all_in_one_line;
use crate::data_folder::new_password;
pub use crate::gate::{OWNER_USER, PERMISSIONS_PATH, RULES_PATH};
use crate::gate::{RULES_MOUNT, SERVERS_DATA, SERVERS_META, TRAY_USER};
use crate::{BaoClient, DataFolder, Error, Host, KeyLock, Permission, Result, SecretRef, Settings, StoreKey, StoreLocks, Ui, crypto, log, phrase, ssh};
use chrono::DateTime;
use regex::Regex;
use reqwest::{Method, Url};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use zeroize::Zeroizing;

/// The account of the recovery phrase, see `recovery.rs`.
pub const PHRASE_USER: &str = "phrase";
pub(crate) const OWNER_PATH: &str = "auth/userpass/users/owner";
/// The account of everything that comes through the door and names no other one. It may read every record.
pub const DEFAULT_CLIENT: &str = "default";
const DOWNLOAD_PAGE: &str = "https://github.com/openbao/openbao/releases";

pub(crate) struct Silent;
impl Ui for Silent {}

pub fn find_bao(given: Option<&Path>) -> Result<PathBuf> {
    let name = if cfg!(windows) { "bao.exe" } else { "bao" };
    let mut places: Vec<PathBuf> = given.map(Path::to_owned).into_iter().collect();
    places.extend(std::env::var_os("KEYKNOCK_BAO").map(PathBuf::from));
    places.extend(std::env::current_exe().ok().map(|exe| exe.with_file_name(name)));
    places.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).map(|folder| folder.join(name)));
    match places.iter().find(|p| p.is_file()) {
        Some(found) => Ok(std::path::absolute(found)?),
        None => Err(Error::State(format!("{name} not found. Download OpenBao from {DOWNLOAD_PAGE}, check its signature and put {name} next to KeyKnock."))),
    }
}

/// OpenBao's program for a store that is there: the one beside this program, when the saved one is gone or came with another copy of
/// KeyKnock (it moved, for example into Program Files). One that the owner chose elsewhere stays.
pub fn current_bao(saved: &Path) -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_default();
    bao_beside(&exe, saved).unwrap_or_else(|| saved.to_owned())
}

fn bao_beside(program: &Path, saved: &Path) -> Option<PathBuf> {
    let own = program.with_file_name(if cfg!(windows) { "bao.exe" } else { "bao" });
    let is_of_a_copy = || saved.with_file_name(program.file_name().unwrap_or_default()).is_file();
    (own.is_file() && (!saved.is_file() || is_of_a_copy())).then_some(own)
}

/// Another port when another program has the usual one. Only for a new store: afterwards it stays in the settings.
pub fn choose_ports(settings: &mut Settings) {
    let at = |port| Settings { port, hook_port: port + 2, ..settings.clone() };
    if check_ports(settings).is_err()
        && let Some(free) = (1..100).map(|i| at(8200 + 10 * i)).find(|s| check_ports(s).is_ok())
    {
        log::info(&format!("Port {} is in use, the new store gets {}", settings.port, free.port));
        *settings = free;
    }
}

/// Locks for a new store key, the opened store, and the password of OpenBao's account of the phrase.
pub(crate) async fn new_locks(phrase: &str, owner_password: &str, seal: &str) -> Result<(StoreLocks, StoreKey, Zeroizing<String>)> {
    let (phrase, owner_password, seal) = (Zeroizing::new(phrase.to_owned()), Zeroizing::new(owner_password.to_owned()), Zeroizing::new(seal.to_owned()));
    // Argon2id takes most of a second for each lock
    tokio::task::spawn_blocking(move || {
        let key = Zeroizing::new(crypto::random());
        let (lock, account): (KeyLock, _) = phrase::lock(&phrase, &key)?;
        Ok((StoreLocks::new(lock, &owner_password, &key, &seal)?, StoreKey { key, seal }, account))
    })
    .await?
}

/// Creates the store. The owner must have written down the phrase before; it is all the owner has.
pub async fn run(data: &DataFolder, settings: &Settings, phrase: &str) -> Result<()> {
    if data.is_set_up() {
        return Err(Error::State(format!("KeyKnock is already set up in {}", data.root().display())));
    }
    if data.bao_data().exists() {
        return Err(Error::State(format!("{} holds an unfinished setup. Move that folder away and run the setup again.", data.root().display())));
    }
    let settings = Settings { bao_path: find_bao(Some(&settings.bao_path))?, ..settings.clone() };
    check_ports(&settings)?;
    data.create()?;
    data.save_settings(&settings)?;
    let owner_password = new_password();
    let (locks, key, account) = new_locks(phrase, &owner_password, &new_password()).await?;
    data.save_locks(&locks)?;
    data.save_open(&key.key, &owner_password)?;

    let host = Host::start(data, &settings, key, Arc::new(Silent)).await?;
    let filled = fill(&settings, data, &owner_password, &account).await;
    host.stop().await;
    data.save_secret("tray", &filled?) // last: it marks a finished setup
}

/// Makes a store from a backup file and its recovery phrase, in a data folder that has none yet or has lost it. Nightly backups go on into
/// the folder of the file.
pub async fn restore(data: &DataFolder, bao: Option<&Path>, file: &Path, phrase: &str) -> Result<()> {
    crate::backups::restore(data, bao, file, phrase).await
}

/// Everything a new OpenBao needs. Returns the password of KeyKnock's own account.
async fn fill(settings: &Settings, data: &DataFolder, owner_password: &str, account: &str) -> Result<Zeroizing<String>> {
    let mut bao = BaoClient::new(settings.address());
    if bao.health().await != 501 {
        return Err(Error::State("this OpenBao is already initialized".into()));
    }
    init(&mut bao).await?;
    bao.post("sys/auth/userpass", json!({ "type": "userpass" })).await?;
    for mount in [SecretRef::MOUNT, RULES_MOUNT] {
        bao.post(&format!("sys/mounts/{mount}"), json!({ "type": "kv", "options": { "version": "2" } })).await?;
    }
    show_headers(&bao).await?;
    tray_policy(&bao).await?;
    policy(&bao, "keyknock-owner", r#"path "*" { capabilities = ["create", "read", "update", "patch", "delete", "list", "sudo"] }"#).await?;
    let tray_password = new_password();
    bao.post(&format!("auth/userpass/users/{TRAY_USER}"), json!({ "password": *tray_password, "token_policies": ["keyknock-tray"] })).await?;
    write_owner(&bao, owner_password).await?;
    write_phrase_user(&bao, account).await?;
    // Everything that runs through kk uses this account, so a project needs no setup in the store.
    write_client(&bao, data, DEFAULT_CLIENT, &["*".into()]).await?;
    bao.logout().await;
    Ok(tray_password)
}

/// The client gets the root token. OpenBao's own recovery key is dropped: the recovery phrase does its work, and nobody can
/// make a root token later.
pub(crate) async fn init(bao: &mut BaoClient) -> Result<()> {
    let init = bao.must(Method::PUT, "sys/init", Some(&json!({ "recovery_shares": 1, "recovery_threshold": 1 }))).await?;
    bao.token = Some(Zeroizing::new(init["root_token"].as_str().ok_or(Error::State("OpenBao returned no root token".into()))?.into()));
    bao.wait_for(&[200]).await
}

/// The owner's account with this password. A login lives one hour.
pub(crate) async fn write_owner(bao: &BaoClient, password: &str) -> Result<()> {
    let user = json!({ "password": password, "token_policies": ["keyknock-owner"], "token_ttl": "1h", "token_max_ttl": "1h" });
    bao.post(OWNER_PATH, user).await.map(drop)
}

/// The account of the recovery phrase: it may write the owner's account and nothing else.
pub(crate) async fn write_phrase_user(owner: &BaoClient, password: &str) -> Result<()> {
    policy(owner, "keyknock-phrase", &format!(r#"path "{OWNER_PATH}" {{ capabilities = ["create", "update"] }}"#)).await?;
    let user = json!({ "password": password, "token_policies": ["keyknock-phrase"], "token_ttl": "5m", "token_max_ttl": "5m" });
    owner.post(&format!("auth/userpass/users/{PHRASE_USER}"), user).await.map(drop)
}

/// These headers are shown in the history as they are, the rest stays out of the audit records.
async fn show_headers(bao: &BaoClient) -> Result<()> {
    for header in [WHY_HEADER, PROGRAM_HEADER, FOLDER_HEADER, CHANGE_HEADER] {
        bao.post(&format!("sys/config/auditing/request-headers/{header}"), json!({ "hmac": false })).await?;
    }
    Ok(())
}

/// KeyKnock's own account carries out the changes the owner allowed. It can write but not read a value, and the hook refuses
/// its writes unless they belong to an allowed change. The hook also refuses it the servers, unless this process asks.
async fn tray_policy(bao: &BaoClient) -> Result<()> {
    let text = format!(
        r#"
path "sys/storage/raft/snapshot" {{ capabilities = ["read"] }}
path "{RULES_PATH}" {{ capabilities = ["create", "read", "update"] }}
path "{PERMISSIONS_PATH}" {{ capabilities = ["create", "read", "update"] }}
path "{SERVERS_DATA}*" {{ capabilities = ["create", "read", "update"] }}
path "{SERVERS_META}*" {{ capabilities = ["list", "delete"] }}
path "secrets/data/*" {{ capabilities = ["create", "update", "patch"] }}
path "secrets/subkeys/*" {{ capabilities = ["read"] }}
path "secrets/metadata/*" {{ capabilities = ["patch"] }}
path "sys/policies/acl/client-*" {{ capabilities = ["create", "read", "update", "delete"] }}
path "auth/userpass/users/*" {{ capabilities = ["create", "update", "delete"] }}
path "{OWNER_PATH}" {{ capabilities = ["deny"] }}
path "auth/userpass/users/{PHRASE_USER}" {{ capabilities = ["deny"] }}
path "auth/userpass/users/{TRAY_USER}" {{ capabilities = ["deny"] }}
"#
    );
    policy(bao, "keyknock-tray", &text).await
}

/// Whether KeyKnock's account has all the rights of [`tray_policy`]. Not in a store made by an older KeyKnock.
pub(crate) async fn is_current(tray: &BaoClient) -> Result<bool> {
    let rights = [("secrets/data/x", "patch"), ("secrets/metadata/x", "patch"), (PERMISSIONS_PATH, "update"), ("keyknock/metadata/servers/x", "delete")];
    let answer = tray.post("sys/capabilities-self", json!({ "paths": rights.map(|r| r.0) })).await?;
    Ok(rights.iter().all(|(path, right)| list(&answer["data"][path]).any(|c| c == *right)))
}

/// Brings a store made by an older KeyKnock up to date.
pub(crate) async fn update(owner: &BaoClient) -> Result<()> {
    show_headers(owner).await?;
    policy(owner, "client-default", &client_policy_text(DEFAULT_CLIENT, &["*".into()])).await?;
    tray_policy(owner).await // last: `is_current` looks at it
}

async fn policy(bao: &BaoClient, name: &str, text: &str) -> Result<()> {
    bao.must(Method::PUT, &format!("sys/policies/acl/{name}"), Some(&json!({ "policy": text }))).await.map(drop)
}

fn list(value: &Value) -> impl Iterator<Item = &str> {
    value.as_array().into_iter().flatten().filter_map(Value::as_str)
}

// ---- clients ---------------------------------------------------------------------------------

static CLIENT_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[a-z0-9][a-z0-9-]{0,40}$").unwrap());
static READ_PATH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\*|[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9][A-Za-z0-9_.-]*)*(/\*|\*)?)$").unwrap());
static ASK_PATTERN: LazyLock<Regex> = LazyLock::new(|| Regex::new("^([A-Za-z0-9_.*-]+@)?[A-Za-z0-9_.*-]+(/[A-Za-z0-9_.*-]+)*$").unwrap());
static POLICY_READ: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?m)^path "secrets/data/([^"]+)""#).unwrap());

pub(crate) fn client_policy(name: &str) -> String {
    format!("sys/policies/acl/client-{name}")
}

pub(crate) fn client_user(name: &str) -> String {
    format!("auth/userpass/users/{name}")
}

/// The saved password of a client.
pub fn client_secret(name: &str) -> String {
    format!("client-{name}")
}

/// Client name → what it may read. A copy for display; OpenBao enforces its own policy.
pub fn clients(data: &DataFolder) -> Result<BTreeMap<String, Vec<String>>> {
    Ok(data.load_json("clients.json")?.unwrap_or_default())
}

pub(crate) fn save_clients(data: &DataFolder, all: &BTreeMap<String, Vec<String>>) -> Result<()> {
    data.save_json("clients.json", all)
}

pub(crate) async fn write_client(owner: &BaoClient, data: &DataFolder, name: &str, read: &[String]) -> Result<()> {
    let password = new_password();
    policy(owner, &format!("client-{name}"), &client_policy_text(name, read)).await?;
    owner.post(&client_user(name), json!({ "password": *password, "token_policies": [format!("client-{name}")], "token_ttl": "1h", "token_max_ttl": "1h" })).await?;
    data.save_secret(&client_secret(name), &password)?;
    let mut all = clients(data)?;
    all.insert(name.into(), read.into());
    save_clients(data, &all)
}

pub(crate) async fn remove_client(owner: &BaoClient, data: &DataFolder, name: &str) -> Result<()> {
    owner.must(Method::DELETE, &client_user(name), None).await?;
    owner.must(Method::DELETE, &client_policy(name), None).await?;
    data.delete_secret(&client_secret(name))?;
    let mut all = clients(data)?;
    all.remove(name);
    save_clients(data, &all)
}

/// Each entry is a record name, or a prefix ending with * ("acme/*", "acme/jira-*").
pub(crate) fn check_reads(read: &[String]) -> Result<Vec<String>> {
    let mut paths: Vec<_> = read.iter().map(|p| p.trim().to_owned()).filter(|p| !p.is_empty()).collect();
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        return Err(Error::BadInput("a client needs at least one record it may read".into()));
    }
    match paths.iter().find(|p| !READ_PATH.is_match(p)) {
        Some(bad) => Err(Error::BadInput(format!("bad record '{bad}': use company/service, or a prefix ending with * such as acme/*"))),
        None => Ok(paths),
    }
}

fn client_policy_text(name: &str, paths: &[String]) -> String {
    let mut lines = vec![];
    for path in paths {
        // subkeys: the names of the fields without their values, so that KeyKnock can say what is missing before anything is read
        for kind in ["data", "subkeys"] {
            lines.push(format!(r#"path "secrets/{kind}/{path}" {{ capabilities = ["read"] }}"#));
        }
    }
    if name == DEFAULT_CLIENT {
        lines.push(r#"path "secrets/metadata/*" { capabilities = ["list"] }"#.into());
    }
    lines.push(format!(r#"path "{RULES_PATH}" {{ capabilities = ["read"] }}"#));
    lines.join("\n")
}

/// What a client may read according to OpenBao, or `None` when there is no such client.
pub(crate) async fn client_reads(bao: &BaoClient, name: &str) -> Result<Option<Vec<String>>> {
    let path = client_policy(name);
    match bao.send(Method::GET, &path, None).await? {
        (404, _) => Ok(None),
        (status @ 300.., _) => Err(Error::Bao { status, message: format!("rights of client {name}: {status}") }),
        (_, body) => Ok(Some(POLICY_READ.captures_iter(body["data"]["policy"].as_str().unwrap_or_default()).map(|c| c[1].to_owned()).collect())),
    }
}

pub(crate) fn check_client_name(name: &str) -> Result<()> {
    if !CLIENT_NAME.is_match(name) || [OWNER_USER, PHRASE_USER, TRAY_USER, DEFAULT_CLIENT].contains(&name) {
        return Err(Error::BadInput(format!("bad client name '{name}': use lower case letters, digits and '-'; owner, phrase, keyknock and default are taken")));
    }
    Ok(())
}

// ---- ask rules and permissions -----------------------------------------------------------------

/// The content of a record of KeyKnock itself; `null` when it was never written.
pub(crate) async fn own_record(bao: &BaoClient, path: &str) -> Result<Value> {
    let (status, mut body) = bao.send(Method::GET, path, None).await?;
    // 404 without an error is "nothing yet"; with one it is a store without the keyknock mount
    if status == 404 && body["errors"].as_array().is_none_or(Vec::is_empty) {
        return Ok(Value::Null);
    }
    if status >= 300 {
        return Err(Error::Bao { status, message: format!("reading {path}: {status}") });
    }
    Ok(body["data"]["data"].take())
}

/// The names under a path of KeyKnock itself that ends with a slash.
pub(crate) async fn list_own(bao: &BaoClient, path: &str) -> Result<Vec<String>> {
    let (status, body) = bao.send(Method::from_bytes(b"LIST").expect("a method"), path, None).await?;
    match status {
        404 => Ok(vec![]),
        300.. => Err(Error::Bao { status, message: format!("LIST {path}: {status}") }),
        _ => Ok(list(&body["data"]["keys"]).map(str::to_owned).collect()),
    }
}

/// The ask rules: records the owner must allow on every read. Empty when none were set.
pub async fn read_ask_rules(bao: &BaoClient) -> Result<Vec<String>> {
    Ok(list(&own_record(bao, RULES_PATH).await?["patterns"]).filter(|p| !p.is_empty()).map(str::to_owned).collect())
}

pub(crate) fn check_ask_pattern(pattern: &str) -> Result<()> {
    if ASK_PATTERN.is_match(pattern) {
        return Ok(());
    }
    Err(Error::BadInput(format!("bad pattern '{pattern}': use a record name, * stands for any text: acme/jira-admin, acme/prod-*, */prod-*, work@* for all of the server work")))
}

/// Replaces the ask rules.
pub async fn write_ask_rules(bao: &BaoClient, patterns: &[String]) -> Result<()> {
    bao.post(RULES_PATH, json!({ "data": { "patterns": patterns } })).await.map(drop)
}

pub async fn read_permissions(bao: &BaoClient) -> Result<Vec<Permission>> {
    let saved = own_record(bao, PERMISSIONS_PATH).await?;
    // the owner can edit it by hand: an entry that is not complete allows nothing
    let text = |p: &Value, name: &str| p[name].as_str().filter(|t| !t.is_empty()).map(str::to_owned);
    let permission = |p: &Value, server: String| {
        let since = p["since"].as_str().and_then(|s| DateTime::parse_from_rfc3339(s).ok());
        let since = since.unwrap_or_default();
        Some(Permission { who: text(p, "account")?, app: text(p, "program")?, server, record: text(p, "record")?, signs: None, since, until: None })
    };
    let signs = |p: &Value| Some(Permission { signs: Some(serde_json::from_value(p["signs"].clone()).ok()?), ..permission(p, String::new())? });
    let all = |key: &str| saved[key].as_array().into_iter().flatten();
    let here = all("permissions").filter_map(|p| permission(p, String::new()));
    Ok(here.chain(all(ON_SERVERS).filter_map(|p| permission(p, text(p, "server")?))).chain(all(SSH).filter_map(signs)).collect())
}

/// Permissions for records on servers. A list of its own: a KeyKnock that knows no servers would take one for a record of the same name here.
const ON_SERVERS: &str = "server_permissions";
/// Permissions to sign with an SSH key. A list of its own for the same reason: they let nobody read the record.
const SSH: &str = "ssh_permissions";

/// What the owner calls servers, by their keys ("SHA256:..."). In the same record, because KeyKnock's own account may write it in every store.
const SERVER_NAMES: &str = "ssh_server_names";
const LONGEST_SERVER_NAME: usize = 40;

/// The owner's name for a server: one line, or empty.
pub(crate) fn check_server_name(name: &str) -> Result<String> {
    let name = all_in_one_line(name);
    match name.chars().count() {
        ..=LONGEST_SERVER_NAME => Ok(name),
        n => Err(Error::BadInput(format!("the name is too long: {n} letters, and {LONGEST_SERVER_NAME} is the most"))),
    }
}

/// Two names that look the same to a person give the same: small and big letters, signs between them, and the Cyrillic and Greek letters
/// and the digits that are drawn like Latin ones.
pub(crate) fn as_it_looks(name: &str) -> String {
    let latin = |c| match c {
        'а' | 'α' => 'a', 'в' | 'β' => 'b', 'с' | 'ϲ' => 'c', 'ԁ' => 'd', 'е' | 'ё' | 'ε' => 'e', 'н' => 'h', 'і' | 'ї' | 'ι' | 'l' | '1' | '|' => 'i', 'ј' => 'j',
        'к' | 'κ' => 'k', 'м' => 'm', 'о' | 'ο' | '0' => 'o', 'р' | 'ρ' => 'p', 'ѕ' => 's', 'т' | 'τ' => 't', 'υ' | 'у' | 'γ' => 'y', 'ν' => 'v', 'х' | 'χ' => 'x',
        c => c,
    };
    let name = name.to_lowercase();
    let looks: String = name.chars().map(latin).filter(|c| c.is_alphanumeric()).collect();
    if looks.is_empty() { name } else { looks }
}

pub async fn read_server_names(bao: &BaoClient) -> Result<BTreeMap<String, String>> {
    let saved = own_record(bao, PERMISSIONS_PATH).await?;
    let names = saved[SERVER_NAMES].as_object().into_iter().flatten();
    Ok(names.filter_map(|(id, name)| Some((id.clone(), check_server_name(name.as_str()?).ok().filter(|name| !name.is_empty())?))).collect())
}

/// Replaces the lasting permissions and the names of servers; permissions for an hour are left out.
pub async fn write_permissions(bao: &BaoClient, all: &[Permission], server_names: &BTreeMap<String, String>) -> Result<()> {
    let entry = |p: &Permission| json!({ "account": p.who, "program": p.app, "record": p.record, "since": p.since.to_rfc3339() });
    let (ssh, others): (Vec<_>, Vec<_>) = all.iter().filter(|p| p.until.is_none()).partition(|p| p.signs.is_some());
    let (here, there): (Vec<_>, Vec<_>) = others.into_iter().partition(|p| p.server.is_empty());
    let there = there.into_iter().map(|p| {
        let mut entry = entry(p);
        entry["server"] = p.server.as_str().into();
        entry
    });
    let ssh = ssh.into_iter().map(|p| {
        let mut entry = entry(p);
        // the name of the server has its own place, here it would be the old one after a change
        let mut signs = p.signs.clone();
        signs.iter_mut().for_each(|signs| signs.call(&BTreeMap::new()));
        entry["signs"] = json!(signs);
        entry
    });
    let data = json!({ "permissions": here.into_iter().map(entry).collect::<Vec<_>>(), ON_SERVERS: there.collect::<Vec<_>>(), SSH: ssh.collect::<Vec<_>>(), SERVER_NAMES: server_names });
    bao.post(PERMISSIONS_PATH, json!({ "data": data })).await.map(drop)
}

// ---- secrets -----------------------------------------------------------------------------------

/// Names of all records, such as "acme/jira-viewer".
pub async fn list_secrets(bao: &BaoClient) -> Result<Vec<String>> {
    let mut names = vec![];
    let mut folders = vec![String::new()];
    while let Some(folder) = folders.pop() {
        let (status, body) = bao.send(Method::from_bytes(b"LIST").expect("a method"), &format!("secrets/metadata/{folder}"), None).await?;
        match status {
            404 => continue,
            300.. => return Err(Error::Bao { status, message: format!("LIST {folder}: {status}") }),
            _ => {}
        }
        for key in list(&body["data"]["keys"]) {
            let to = if key.ends_with('/') { &mut folders } else { &mut names };
            to.push(format!("{folder}{key}"));
        }
    }
    names.sort();
    Ok(names)
}

/// What there is of a record, without a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fields {
    Names(Vec<String>),
    /// There is no such record.
    Missing,
    /// OpenBao does not let this account see it.
    NotAllowed,
}

pub async fn fields(bao: &BaoClient, record: &str) -> Result<Fields> {
    Ok(look(bao, record).await?.fields)
}

/// What everybody may know of a record.
pub(crate) struct Look {
    pub fields: Fields,
    /// Its description, or empty.
    pub about: String,
    /// The site its secret is for, or empty.
    pub site: String,
    /// What a program can do with its secret, or empty.
    pub access: String,
    /// The public part of an SSH key, or empty. It stays when the key itself is deleted.
    pub ssh_key: String,
}

impl Look {
    pub(crate) fn nothing(fields: Fields) -> Look {
        Look { fields, about: String::new(), site: String::new(), access: String::new(), ssh_key: String::new() }
    }
}

pub(crate) async fn look(bao: &BaoClient, record: &str) -> Result<Look> {
    let (status, body) = bao.send(Method::GET, &format!("secrets/subkeys/{record}"), None).await?;
    let metadata = &body["data"]["metadata"]["custom_metadata"];
    match status {
        403 => Ok(Look::nothing(Fields::NotAllowed)),
        404 => Ok(Look { ssh_key: ssh::from_metadata(metadata), ..Look::nothing(Fields::Missing) }),
        300.. => Err(Error::Bao { status, message: format!("fields of {record}: {status}") }),
        _ => {
            let names = body["data"]["subkeys"].as_object().map(|f| f.keys().cloned().collect()).unwrap_or_default();
            let about = all_in_one_line(metadata[Note::About.key()].as_str().unwrap_or_default());
            // the owner can write anything there on the OpenBao page
            let site = check_site(metadata[Note::Site.key()].as_str().unwrap_or_default()).unwrap_or_default();
            let access = check_access(metadata[Note::Access.key()].as_str().unwrap_or_default()).unwrap_or_default();
            Ok(Look { fields: Fields::Names(names), about, site, access, ssh_key: ssh::from_metadata(metadata) })
        }
    }
}

/// What is noted at a record, beside its values: OpenBao's page shows it under "Metadata". It is no secret and stays when the value changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Note {
    About,
    Site,
    Access,
}

impl Note {
    pub(crate) fn key(self) -> &'static str {
        match self {
            Note::About => "description",
            Note::Site => "site",
            Note::Access => "access",
        }
    }

    pub(crate) fn check(self, text: &str) -> Result<String> {
        match self {
            Note::About => check_description(text),
            Note::Site => check_site(text),
            Note::Access => check_access(text),
        }
    }

    pub(crate) fn of(self, look: &Look) -> &str {
        match self {
            Note::About => &look.about,
            Note::Site => &look.site,
            Note::Access => &look.access,
        }
    }
}

/// OpenBao takes no more, in bytes.
pub const LONGEST_DESCRIPTION: usize = 512;

pub fn check_description(text: &str) -> Result<String> {
    let text = all_in_one_line(text);
    if text.len() > LONGEST_DESCRIPTION {
        return Err(Error::BadInput(format!("the description is too long: {} bytes, and {LONGEST_DESCRIPTION} is the most (about 250 letters that are not Latin)", text.len())));
    }
    Ok(text)
}

/// The site a secret is for: "https://jira.example.com", "https" when nothing is before it. Everybody sees it, so it keeps only the
/// server and the port: what comes after them can hold a secret. A mistake is not repeated in the message.
pub fn check_site(text: &str) -> Result<String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(String::new());
    }
    let url = Url::parse(&if text.contains("://") { text.to_owned() } else { format!("https://{text}") }).ok();
    let is_plain = |url: &Url| matches!(url.scheme(), "http" | "https") && url.has_host() && url.username().is_empty() && url.password().is_none() && url.query().is_none() && url.fragment().is_none();
    let site = url.filter(is_plain).map(|url| url.origin().ascii_serialization()).filter(|site| site.len() <= LONGEST_DESCRIPTION);
    site.ok_or_else(|| Error::BadInput("a site is an address such as https://jira.example.com, without a login, \"?\" and \"#\"".into()))
}

/// The first line of a question, so it has to be short. In letters.
const LONGEST_ACCESS: usize = 100;

/// What a program can do with a secret: "Read the issues of all projects".
pub fn check_access(text: &str) -> Result<String> {
    let text = all_in_one_line(text);
    match text.chars().count() {
        ..=LONGEST_ACCESS => Ok(text),
        n => Err(Error::BadInput(format!("the access is too long: {n} letters, and {LONGEST_ACCESS} is the most. The rest belongs into the description"))),
    }
}

/// Of a record that is there. An empty text removes it. What else somebody noted there stays.
pub(crate) async fn write_note(bao: &BaoClient, record: &str, note: Note, text: &str) -> Result<()> {
    let text = if text.is_empty() { Value::Null } else { text.into() };
    bao.must(Method::PATCH, &format!("secrets/metadata/{record}"), Some(&json!({ "custom_metadata": { note.key(): text } }))).await.map(drop)
}

/// The public part of an SSH key, beside the record with the private one.
pub(crate) async fn write_ssh_key(bao: &BaoClient, record: &str, public_line: &str) -> Result<()> {
    bao.must(Method::PATCH, &format!("secrets/metadata/{record}"), Some(&json!({ "custom_metadata": ssh::to_metadata(public_line)? }))).await.map(drop)
}

/// All fields of one record, or `None` when there is no such record.
pub async fn read_secret(bao: &BaoClient, record: &str) -> Result<Option<BTreeMap<String, Zeroizing<String>>>> {
    let (status, body) = bao.send(Method::GET, &format!("secrets/data/{record}"), None).await?;
    match status {
        404 => Ok(None),
        300.. => Err(Error::Bao { status, message: format!("GET {record}: {status}") }),
        _ => Ok(values(&body["data"]["data"])),
    }
}

/// The fields of a record as OpenBao gives them.
pub(crate) fn values(fields: &Value) -> Option<BTreeMap<String, Zeroizing<String>>> {
    let text = |v: &Value| Zeroizing::new(v.as_str().map_or_else(|| if v.is_null() { String::new() } else { v.to_string() }, str::to_owned));
    fields.as_object().map(|f| f.iter().map(|(name, value)| (name.clone(), text(value))).collect())
}

/// Sets fields of a record and keeps its other fields, without reading any value.
pub async fn write_fields(bao: &BaoClient, record: &str, fields: &BTreeMap<String, Zeroizing<String>>, is_new: bool) -> Result<()> {
    let method = if is_new { Method::POST } else { Method::PATCH };
    let fields: BTreeMap<_, _> = fields.iter().map(|(name, value)| (name, value.as_str())).collect();
    bao.must(method, &format!("secrets/data/{record}"), Some(&json!({ "data": fields }))).await.map(drop)
}

// ---- ports -------------------------------------------------------------------------------------

/// A port that is free together with the next two (OpenBao uses the next one, KeyKnock the one after). All are below 32768:
/// from there on Linux gives them to connections that go out, and a free one may be taken a moment later.
/// Not one of the last ones either: who got it may not have opened it yet.
pub fn free_port() -> u16 {
    static LAST: Mutex<VecDeque<u16>> = Mutex::new(VecDeque::new());
    let mut last = LAST.lock().unwrap();
    loop {
        let port = 21000 + u16::from_le_bytes(crypto::random()) % 3900 * 3;
        if !last.contains(&port) && (port..port + 3).all(is_free) {
            last.push_back(port);
            if last.len() > 1000 {
                last.pop_front();
            }
            return port;
        }
    }
}

fn is_free(port: u16) -> bool {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
}

/// KeyKnock must never talk to an OpenBao it did not start.
pub fn check_ports(settings: &Settings) -> Result<()> {
    // On Linux a program that is just being started holds every open port of ours for a moment, also one that was only tried.
    let is_taken = |port: &u16| (0..5).all(|n| {
        std::thread::sleep(std::time::Duration::from_millis(if n == 0 { 0 } else { 100 }));
        !is_free(*port)
    });
    match [settings.port, settings.port + 1, settings.hook_port].into_iter().find(is_taken) {
        Some(port) => Err(Error::State(format!("Port {port} is in use: KeyKnock or another OpenBao is running. Nothing was changed."))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_err as fs;

    #[test]
    fn a_moved_keyknock_takes_its_own_openbao() {
        let folder = tempfile::tempdir().unwrap();
        let make = |name: &str| {
            let file = folder.path().join(name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, "").unwrap();
            file
        };
        let bao = if cfg!(windows) { "bao.exe" } else { "bao" };
        let new = make("new/KeyKnock");
        let chosen = make(&format!("chosen/{bao}"));
        assert_eq!(None, bao_beside(&new, Path::new("gone")), "there is none beside it");
        let own = make(&format!("new/{bao}"));
        assert_eq!(Some(own.clone()), bao_beside(&new, Path::new("gone")));
        assert_eq!(None, bao_beside(&new, &chosen), "the owner's choice stays");
        make("old/KeyKnock");
        assert_eq!(Some(own), bao_beside(&new, &make(&format!("old/{bao}"))));
    }

    #[test]
    fn a_new_store_goes_around_a_port_in_use() {
        let (port, _taken) = (20000..).find_map(|port| Some((port, TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()?))).unwrap();
        let mut settings = Settings { port, hook_port: port + 2, ..Settings::default() };
        choose_ports(&mut settings);
        assert_ne!(port, settings.port);
        assert_eq!(settings.port + 2, settings.hook_port);
    }
}
