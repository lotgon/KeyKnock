use crate::{Error, Result};
use std::{fmt, str::FromStr};

/// A field of a record: "kk:acme/jira-viewer#password", or "kk:acme/gitlab" for the field "value".
/// A record is named by company (or area) and service, with a role when one service has several accounts, or only by service.
/// Before an "@" stands where it is: "kk:work@acme/jira" is on the server work, "kk:my@acme/jira" on this computer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SecretRef {
    /// `None`: the place by default, which every owner chooses, see [`crate::Settings::default_place`].
    pub place: Option<String>,
    pub name: String,
    pub field: String,
}

impl SecretRef {
    pub const SCHEME: &str = "kk:";
    pub const DEFAULT_FIELD: &str = "value";
    pub const MOUNT: &str = "secrets";
    /// The place that is this computer. No server can have this name.
    pub const HERE: &str = "my";

    pub fn data_path(&self) -> String {
        format!("{}/data/{}", Self::MOUNT, self.name)
    }

    /// The record this means: "acme/jira" on this computer, "work@acme/jira" on the server work. `default_place`: empty for this computer.
    pub(crate) fn record(&self, default_place: &str) -> String {
        match self.place.as_deref().unwrap_or(default_place) {
            "" | Self::HERE => self.name.clone(),
            server => format!("{server}@{}", self.name),
        }
    }

    /// As it was written, without the field: "acme/jira" or "work@acme/jira".
    pub fn written(&self) -> String {
        self.place.as_ref().map_or(String::new(), |place| format!("{place}@")) + &self.name
    }

    /// Without the place, and with the field only when it is another than "value".
    pub fn short(&self) -> String {
        if self.field == Self::DEFAULT_FIELD { self.name.clone() } else { format!("{}#{}", self.name, self.field) }
    }

    /// As it was written, always with the field.
    pub fn full(&self) -> String {
        format!("{}#{}", self.written(), self.field)
    }
}

/// The server and the name there, of a record as KeyKnock keeps it. `None`: it is on this computer.
pub(crate) fn on_server(record: &str) -> Option<(&str, &str)> {
    record.split_once('@')
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}{}", Self::SCHEME, self.written())?;
        if self.field != Self::DEFAULT_FIELD { write!(f, "#{}", self.field) } else { Ok(()) }
    }
}

impl FromStr for SecretRef {
    type Err = Error;

    fn from_str(text: &str) -> Result<SecretRef> {
        let plain = text.strip_prefix(Self::SCHEME).unwrap_or(text);
        let (record, field) = plain.split_once('#').unwrap_or((plain, Self::DEFAULT_FIELD));
        let (place, name) = record.split_once('@').map_or((None, record), |(place, name)| (Some(place), name));
        let plain = |c: char| c.is_ascii_alphanumeric();
        let part = |p: &str| p.starts_with(plain) && p.chars().all(|c| plain(c) || "_.-".contains(c));
        let good = place.is_none_or(part)
            && name.split('/').all(part)
            && !field.is_empty()
            && field.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
        if good { Ok(SecretRef { place: place.map(str::to_owned), name: name.into(), field: field.into() }) } else { Err(Error::BadRecordName(text.into())) }
    }
}

/// An ask rule goes by the name, wherever the record is: "acme/prod-*" is also about "work@acme/prod-db". And "*/prod-*" is also
/// about a record that is only called "prod-db". It must not be got around by "acme/Prod-db" next to "acme/prod-db" either:
/// OpenBao tells them apart.
pub(crate) fn has_rule(pattern: &str, record: &str) -> bool {
    let (pattern, record) = (pattern.to_lowercase(), record.to_lowercase());
    let (place, name) = on_server(&record).unwrap_or((SecretRef::HERE, &record));
    matches(&pattern, &record) || matches(&pattern, name) || matches(&pattern, &format!("{place}@{name}")) || !name.contains('/') && matches(&pattern, &format!("{place}/{name}"))
}

/// An ask rule: a record name, or a pattern where * stands for any text ("acme/prod-*", "*/jira-admin").
pub fn matches(pattern: &str, record: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(mut rest) = record.strip_prefix(parts.next().unwrap_or_default()) else { return false };
    let mut parts: Vec<_> = parts.collect();
    let Some(last) = parts.pop() else { return rest.is_empty() };
    for part in parts {
        let Some(at) = rest.find(part) else { return false };
        rest = &rest[at + part.len()..];
    }
    rest.ends_with(last)
}

#[cfg(test)]
mod tests {
    #[test]
    fn another_case_does_not_get_around_an_ask_rule() {
        for (rule, record) in [("*/prod-*", "acme/Prod-db"), ("acme/Jira", "acme/jira"), ("acme/*", "ACME/x")] {
            assert!(super::has_rule(rule, record), "{rule} {record}");
        }
        assert!(!super::has_rule("*/prod-*", "acme/test"));
    }

    #[test]
    fn an_ask_rule_holds_wherever_the_record_is() {
        for (rule, record) in [("acme/prod-*", "work@acme/prod-db"), ("*/prod-*", "work@prod-db"), ("*/prod-*", "prod-db"), ("work@*", "work@jira"), ("my@*", "acme/jira")] {
            assert!(super::has_rule(rule, record), "{rule} {record}");
        }
        for (rule, record) in [("work@*", "acme/jira"), ("my@*", "work@acme/jira"), ("acme/prod-*", "work@other/prod-db"), ("work@acme/jira", "acme/jira")] {
            assert!(!super::has_rule(rule, record), "{rule} {record}");
        }
    }
}
