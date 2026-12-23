use crate::gate::{RULES_MOUNT, TRAY_USER};
use crate::{SecretRef, Verdict, judge};
use chrono::{DateTime, FixedOffset, Local};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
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
}

/// One line of the history. It never holds a secret value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AccessEvent {
    pub time: DateTime<FixedOffset>,
    pub kind: AccessKind,
    /// The account in OpenBao.
    pub who: String,
    /// The record.
    pub secret: String,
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
    /// For a permission "for an hour": when it ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<FixedOffset>>,
    /// Allowed from now on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub always: bool,
}

/// A request that is about to run.
#[derive(Clone, Debug, PartialEq)]
pub struct Upcoming {
    pub event: AccessEvent,
    /// What it needs.
    pub verdict: Verdict,
    /// The kv mount of a record: "secrets" for the owner's records, "keyknock" for KeyKnock's own.
    pub mount: String,
    pub path: String,
    /// The number KeyKnock gave to its own write.
    pub change: String,
    pub remote_port: u16,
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
            secret: secret.into(),
            program: String::new(),
            why: String::new(),
            folder: String::new(),
            app: String::new(),
            chain: String::new(),
            go_between: false,
            request_id: None,
            until: None,
            always: false,
        }
    }

    /// Turns an OpenBao audit record into a history line, or `None` when there is nothing to show.
    pub fn from_audit(audit: &Value) -> Option<AccessEvent> {
        if audit["type"] != "response" || !audit["request"].is_object() {
            return None;
        }
        let request = &audit["request"];
        let (path, operation) = (text(&request["path"]), text(&request["operation"]));
        let failed = !text(&audit["error"]).is_empty();
        let who = account(text(&audit["auth"]["display_name"]));

        let (kind, who, secret) = if let Some(login) = LOGIN.captures(path) {
            if !failed {
                return None;
            }
            (AccessKind::LoginFailed, login.get(1)?.as_str(), String::new())
        } else if let Some((mount, area, record)) = record_path(path) {
            // Reading the ask rules is not news: they are no secret, and kk reads them on every run.
            // KeyKnock's own failed reads of them are in its log, not repeated in the history at every retry.
            if mount == RULES_MOUNT && operation == "read" && (!failed || who == TRAY_USER) {
                return None;
            }
            let names_only = matches!(operation, "list" | "help") || area != "data" && operation == "read";
            let response = &audit["response"];
            let kind = match operation {
                _ if names_only && !failed => return None,
                _ if failed => AccessKind::Refused,
                _ if !response["wrap_info"].is_null() => AccessKind::Read, // a wrapped answer hands the secret over too
                "read" if response["data"]["data"].is_null() => AccessKind::NotFound,
                "read" => AccessKind::Read,
                "delete" => AccessKind::Delete,
                _ if matches!(area, "delete" | "destroy") => AccessKind::Delete,
                _ => AccessKind::Write,
            };
            (kind, who, record)
        } else {
            let change = matches!(operation, "create" | "update" | "delete" | "patch");
            let shown = if change { ADMIN.is_match(path) } else { path.starts_with("sys/storage/raft/snapshot") };
            if !shown || who == TRAY_USER && operation == "read" {
                return None;
            }
            (if failed { AccessKind::Refused } else { AccessKind::Admin }, who, path.to_owned())
        };
        Some(AccessEvent::of_request(kind, who, &secret, request))
    }

    fn of_request(kind: AccessKind, who: &str, secret: &str, request: &Value) -> AccessEvent {
        let header = |name: &str| one_line(&percent_encoding::percent_decode_str(text(&request["headers"][name][0])).decode_utf8_lossy());
        AccessEvent {
            program: header("x-keyknock-program"),
            why: header("x-keyknock-why"),
            folder: header("x-keyknock-folder"),
            request_id: request["id"].as_str().map(str::to_owned),
            ..AccessEvent::new(kind, if who.is_empty() { "?" } else { who }, secret)
        }
    }
}

impl Upcoming {
    /// OpenBao's "request" record. `None` for anything else, and for a request that OpenBao refuses by itself.
    pub fn from_audit(audit: &Value) -> Option<Upcoming> {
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
        Some(Upcoming {
            event: AccessEvent::of_request(AccessKind::Ask, account(name), &record, request),
            verdict: judge(name, text(&request["operation"]), path),
            mount: path.split_once('/').map_or("", |(mount, _)| mount).into(),
            path: path.into(),
            change: one_line(text(&request["headers"]["x-keyknock-change"][0])),
            remote_port: request["remote_port"].as_u64().and_then(|p| p.try_into().ok()).unwrap_or(0),
        })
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
    SPACES.replace_all(text, " ").trim().chars().take(300).collect()
}
