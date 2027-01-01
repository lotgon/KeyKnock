use crate::{AccessEvent, matches, record::on_server};
use serde::{Deserialize, Serialize};
use chrono::{DateTime, FixedOffset, Local};
use std::collections::BTreeMap;

/// What a program wants an SSH key to sign.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Signs {
    /// `host_key`: "SHA256:...", which the server has proven; empty: the program did not tell. `host`: the names of this key in known_hosts,
    /// only for the owner, or empty. `name`: what the owner calls the server with this key, or empty.
    Login {
        user: String,
        host_key: String,
        host: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        name: String,
    },
    /// A file, or with the namespace "git" a commit or a tag.
    File { namespace: String },
}

/// The names of a server decide nothing.
impl PartialEq for Signs {
    fn eq(&self, other: &Signs) -> bool {
        match (self, other) {
            (Signs::Login { user, host_key, .. }, Signs::Login { user: other_user, host_key: other_key, .. }) => user == other_user && host_key == other_key,
            (Signs::File { namespace }, Signs::File { namespace: other }) => namespace == other,
            _ => false,
        }
    }
}

impl Signs {
    /// "web.example.com (user deploy)": the server is what the owner looks for (his wish, 2026-12-29).
    pub fn what(&self) -> String {
        match self {
            Signs::Login { user, host_key, .. } if host_key.is_empty() => format!("unknown server (user {user})"),
            Signs::Login { user, host_key, host, name } => format!("{} (user {user})", [name, host, host_key].into_iter().find(|text| !text.is_empty()).unwrap_or(host_key)),
            Signs::File { namespace } => format!("signatures for {namespace}"),
        }
    }

    /// `names`: what the owner calls the servers now, by their keys.
    pub(crate) fn call(&mut self, names: &BTreeMap<String, String>) {
        if let Signs::Login { host_key, name, .. } = self {
            *name = names.get(host_key).cloned().unwrap_or_default();
        }
    }
}

/// One program may read one record without a question, or sign with an SSH key.
#[derive(Clone, Debug, PartialEq)]
pub struct Permission {
    /// The account in OpenBao.
    pub who: String,
    /// The program, see [`AccessEvent::app`].
    pub app: String,
    /// The id of the server the record is on, see [`crate::ServerInfo`]; empty: our own OpenBao.
    pub server: String,
    /// A record, exactly: "acme/jira", on a server "work@acme/jira". Only for an hour also "acme/*".
    pub record: String,
    /// With an SSH key: only this. `None`: the record may be read.
    pub signs: Option<Signs>,
    pub since: DateTime<FixedOffset>,
    /// `None`: always, until the owner takes it back. Otherwise kept in memory only.
    pub until: Option<DateTime<FixedOffset>>,
}

impl Permission {
    pub fn covers(&self, e: &AccessEvent) -> bool {
        let record = match self.until {
            None => self.record == e.secret,
            Some(until) => until > Local::now() && matches(&self.record, &e.secret),
        };
        record && !self.app.is_empty() && self.who == e.who && self.server == e.server && self.signs == e.signs && same_app(&self.app, &e.app)
    }

    /// For the owner, see [`what`].
    pub fn what(&self) -> String {
        what(&self.record, &self.server, self.signs.as_ref())
    }

    /// The same permission, whenever it was given.
    pub fn is_same(&self, other: &Permission) -> bool {
        self.who == other.who && same_app(&self.app, &other.app) && self.server == other.server && self.record == other.record && self.signs == other.signs && self.until == other.until
    }
}

/// "acme/jira", or "acme/jira on the server work": behind the same name here is another secret. Or "web.example.com (user deploy), key acme/web-ssh".
pub(crate) fn what(record: &str, server: &str, signs: Option<&Signs>) -> String {
    if let Some(signs) = signs {
        return format!("{}, key {record}", signs.what());
    }
    match on_server(record) {
        Some((place, name)) if !server.is_empty() => format!("{name} on the server {place}"),
        _ => record.into(),
    }
}

/// A program is often known by its path, and Windows does not tell capital letters apart there.
fn same_app(a: &str, b: &str) -> bool {
    if cfg!(windows) { a.to_lowercase() == b.to_lowercase() } else { a == b }
}

/// "acme/*" for acme/jira. A record without a company stands for itself only.
pub fn company(record: &str) -> String {
    match record.split_once('/') {
        Some((first, _)) if !first.is_empty() => format!("{first}/*"),
        _ => record.into(),
    }
}
