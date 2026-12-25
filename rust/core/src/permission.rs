use crate::{AccessEvent, matches, record::on_server};
use chrono::{DateTime, FixedOffset, Local};

/// One program may read one record without a question.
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
        record && !self.app.is_empty() && self.who == e.who && self.server == e.server && same_app(&self.app, &e.app)
    }

    /// For the owner, see [`with_server`].
    pub fn what(&self) -> String {
        with_server(&self.record, &self.server)
    }

    /// The same permission, whenever it was given.
    pub fn is_same(&self, other: &Permission) -> bool {
        self.who == other.who && same_app(&self.app, &other.app) && self.server == other.server && self.record == other.record && self.until == other.until
    }
}

/// "acme/jira", or "acme/jira on the server work": behind the same name here is another secret.
pub(crate) fn with_server(record: &str, server: &str) -> String {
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
