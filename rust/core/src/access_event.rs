use crate::permission::{Signs, what};
use crate::gate::{RULES_MOUNT, SERVERS_DATA, TRAY_USER};
use crate::{Caller, SecretRef, Verdict, judge};
use chrono::{DateTime, FixedOffset, Local};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, SocketAddrV4};
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessKind {
    Read,
    NotFound,
    Ask,
    AskChange,
    Allowed,
    AllowedByGrant,
    Denied,
    NoAnswer,
    Refused,
    Write,
    Delete,
    LoginFailed,
    Admin,
    Backup,
    BackupFailed,
    TakenBack,
    /// `Refused` is KeyKnock's own no, this one is that of a server of others.
    RefusedByServer,
    /// A server of others gave no answer, or none that helps.
    Failed,
}

/// One line of the history. It never holds a secret value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AccessEvent {
    pub time: DateTime<FixedOffset>,
    pub kind: AccessKind,
    /// The account in OpenBao, ours or that of `server`.
    pub who: String,
    /// The id of the server the record is on, see [`crate::ServerInfo`]; empty: our own OpenBao.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    /// The record.
    pub secret: String,
    /// It is not read by the program: KeyKnock signs this with the SSH key in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signs: Option<Signs>,
    /// What the program says it is, or what kk is going to start. Not checked, see `app`.
    #[serde(default)]
    pub program: String,
    #[serde(default)]
    pub why: String,
    #[serde(default)]
    pub folder: String,
    /// The program that asks, as KeyKnock sees it. Empty: unknown.
    #[serde(default)]
    pub app: String,
    /// The processes it came through, such as "kk < bash < claude".
    #[serde(default)]
    pub chain: String,
    /// `app` only runs something for somebody else, and nobody better was found.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub go_between: bool,
    /// OpenBao's id of the request: the same for a question, its answer and the read. For a change KeyKnock's own number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// For a permission "for an hour": when it ends. Also of a read that went by it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<FixedOffset>>,
    /// Allowed from now on, or a read that went by such a permission.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub always: bool,
    /// The owner was asked about this very read.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asked: bool,
}

/// What OpenBao reported about a request.
#[derive(Clone, Debug, PartialEq)]
pub struct Reported {
    pub event: AccessEvent,
    pub path: String,
    /// The number KeyKnock gave to its own request.
    pub change: String,
    /// The client's end of the connection. `None`: not told, or not an address of this computer's kind.
    pub client: Option<SocketAddrV4>,
}

static LOGIN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^auth/[^/]+/login/(.+)$").unwrap());
static SECRET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([^/]+)/(data|metadata|delete|undelete|destroy|subkeys)/(.*)$").unwrap());
static ADMIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(sys/(policies|policy|mounts|auth|audit|config|seal|storage|generate-root|rekey|rotate)|auth/[^/]+/(users|create|role)|identity/)").unwrap()
});
static SPACES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\s\p{C}]+").unwrap());

impl AccessEvent {
    pub fn new(kind: AccessKind, who: &str, secret: &str) -> AccessEvent {
        AccessEvent {
            time: Local::now().fixed_offset(),
            kind,
            who: who.into(),
            server: String::new(),
            secret: secret.into(),
            signs: None,
            program: String::new(),
            why: String::new(),
            folder: String::new(),
            app: String::new(),
            chain: String::new(),
            go_between: false,
            request_id: None,
            until: None,
            always: false,
            asked: false,
        }
    }

    /// The record as the owner sees it.
    pub fn what(&self) -> String {
        what(&self.secret, &self.server, self.signs.as_ref())
    }

    /// A permission can be for longer than once: it is known for whom, and for which server.
    pub fn may_be_kept(&self) -> bool {
        !self.app.is_empty() && !matches!(&self.signs, Some(Signs::Login { host_key, .. }) if host_key.is_empty())
    }

    pub(crate) fn by(self, caller: &Caller) -> AccessEvent {
        AccessEvent { app: caller.app.clone(), chain: caller.chain.clone(), go_between: caller.go_between, ..self }
    }

    pub(crate) fn now(self, kind: AccessKind) -> AccessEvent {
        AccessEvent { time: Local::now().fixed_offset(), kind, ..self }
    }
}

fn client(request: &Value) -> Option<SocketAddrV4> {
    let port = request["remote_port"].as_u64()?.try_into().ok()?;
    match text(&request["remote_address"]).parse::<IpAddr>().ok()?.to_canonical() {
        IpAddr::V4(ip) => Some(SocketAddrV4::new(ip, port)),
        IpAddr::V6(_) => None,
    }
}

impl Reported {
    /// What happened: OpenBao's "response" record as a history line, or `None` when there is nothing to show.
    pub fn done(audit: &Value) -> Option<Reported> {
        if audit["type"] != "response" || !audit["request"].is_object() {
            return None;
        }
        let request = &audit["request"];
        let (path, operation) = (text(&request["path"]), text(&request["operation"]));
        let error = text(&audit["error"]);
        // a wrong password, a policy that can not be read: OpenBao says such a mistake in its answer, as a hash, and not as an error
        let failed = !error.is_empty() || audit["response"]["data"]["error"].is_string();
        // a mistake of OpenBao or of the request is no refusal
        let failure = if ["permission denied", "invalid token", "bad token"].iter().any(|no| error.contains(no)) { AccessKind::Refused } else { AccessKind::Failed };
        let who = account(text(&audit["auth"]["display_name"]));

        let (kind, who, secret) = if let Some(login) = LOGIN.captures(path) {
            if !failed {
                return None;
            }
            (AccessKind::LoginFailed, login.get(1)?.as_str(), String::new())
        } else if let Some((mount, area, record)) = record_path(path) {
            // Reading the ask rules is not news: they are no secret, and kk reads them on every run.
            // KeyKnock's own failed reads of them are in its log, not repeated in the history at every retry.
            // The owner's read of a server is one, because a login is in it.
            if mount == RULES_MOUNT && operation == "read" && (who == TRAY_USER || !failed && !path.starts_with(SERVERS_DATA)) {
                return None;
            }
            let is_about = area == "metadata";
            // the form of the OpenBao page sends all settings, whatever was changed there
            let only = |of: &Value, name| of.as_object().is_some_and(|of| of.len() == 1 && of.contains_key(name));
            let notes = |name| only(&request["data"], "custom_metadata") && only(&request["data"]["custom_metadata"], name);
            let names_only = matches!(operation, "list" | "help") || area != "data" && operation == "read";
            let response = &audit["response"];
            let kind = match operation {
                _ if names_only && !failed => return None,
                _ if failed => failure,
                _ if !response["wrap_info"].is_null() => AccessKind::Read, // a wrapped answer hands the secret over too
                "read" if response["data"]["data"].is_null() => AccessKind::NotFound,
                "read" => AccessKind::Read,
                "delete" => AccessKind::Delete,
                _ if matches!(area, "delete" | "destroy") => AccessKind::Delete,
                _ => AccessKind::Write,
            };
            // the value stays when only these change
            let what = match kind {
                AccessKind::Write if is_about && notes("description") => format!("{record} (description)"),
                AccessKind::Write if is_about && notes("site") => format!("{record} (site)"),
                AccessKind::Write if is_about && notes("access") => format!("{record} (access)"),
                AccessKind::Write if is_about => format!("{record} (metadata)"),
                _ => record,
            };
            (kind, who, what)
        } else {
            let change = matches!(operation, "create" | "update" | "delete" | "patch");
            let shown = if change { ADMIN.is_match(path) } else { path.starts_with("sys/storage/raft/snapshot") };
            if !shown || who == TRAY_USER && operation == "read" {
                return None;
            }
            (if failed { failure } else { AccessKind::Admin }, who, path.to_owned())
        };
        Some(Reported::new(kind, who, &secret, request))
    }

    fn new(kind: AccessKind, who: &str, secret: &str, request: &Value) -> Reported {
        let header = |name: &str| one_line(&percent_encoding::percent_decode_str(text(&request["headers"][name][0])).decode_utf8_lossy());
        Reported {
            event: AccessEvent {
                program: header("x-keyknock-program"),
                why: header("x-keyknock-why"),
                folder: header("x-keyknock-folder"),
                request_id: request["id"].as_str().map(str::to_owned),
                ..AccessEvent::new(kind, if who.is_empty() { "?" } else { who }, secret)
            },
            path: text(&request["path"]).into(),
            change: header("x-keyknock-change"),
            client: client(request),
        }
    }

    /// A request that is about to run, and what it needs: OpenBao's "request" record. `None` for anything else, and for a
    /// request that OpenBao refuses by itself.
    pub fn upcoming(audit: &Value) -> Option<(Reported, Verdict)> {
        let request = &audit["request"];
        // No rights or a bad token: not worth a question.
        if audit["type"] != "request" || !request.is_object() || !text(&audit["error"]).is_empty() {
            return None;
        }
        let path = text(&request["path"]);
        let name = text(&audit["auth"]["display_name"]);
        let record = match record_path(path) {
            Some((SecretRef::MOUNT, _, record)) => record,
            _ => path.to_owned(),
        };
        Some((Reported::new(AccessKind::Ask, account(name), &record, request), judge(name, text(&request["operation"]), path)))
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

/// The account of a login: OpenBao's display name without the login method.
fn account(display_name: &str) -> &str {
    display_name.strip_prefix("userpass-").unwrap_or(display_name)
}

/// Mount, area ("data", "metadata"...) and record of a path in a kv mount.
/// The owner's records live in one mount, so its name is left out: "secrets/data/acme/jira" is "acme/jira".
fn record_path(path: &str) -> Option<(&str, &str, String)> {
    let [mount, area, record] = SECRET.captures(path)?.extract().1;
    if matches!(mount, "sys" | "auth" | "identity") {
        return None;
    }
    Some((mount, area, if mount == SecretRef::MOUNT { record.into() } else { format!("{mount}/{record}") }))
}

/// A text a program gave, for one line of a window or the history: no line ends, no invisible signs, not endless.
pub fn one_line(text: &str) -> String {
    all_in_one_line(text).chars().take(300).collect()
}

pub(crate) fn all_in_one_line(text: &str) -> String {
    SPACES.replace_all(text, " ").trim().into()
}
