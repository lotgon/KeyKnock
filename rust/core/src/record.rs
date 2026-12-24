use crate::{Error, Result};
use std::{fmt, str::FromStr};

/// A field of a record: "kk:acme/jira-viewer#password", or "kk:acme/gitlab" for the field "value".
/// A record is named by company (or area) and service, with a role when one service has several accounts.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SecretRef {
    pub name: String,
    pub field: String,
}

impl SecretRef {
    pub const SCHEME: &str = "kk:";
    pub const DEFAULT_FIELD: &str = "value";
    pub const MOUNT: &str = "secrets";

    pub fn data_path(&self) -> String {
        format!("{}/data/{}", Self::MOUNT, self.name)
    }

    /// The first part of the name: the company or area.
    pub fn first(&self) -> &str {
        self.name.split('/').next().unwrap_or_default()
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}{}", Self::SCHEME, self.name)?;
        if self.field != Self::DEFAULT_FIELD { write!(f, "#{}", self.field) } else { Ok(()) }
    }
}

impl FromStr for SecretRef {
    type Err = Error;

    fn from_str(text: &str) -> Result<SecretRef> {
        let plain = text.strip_prefix(Self::SCHEME).unwrap_or(text);
        let (name, field) = plain.split_once('#').unwrap_or((plain, Self::DEFAULT_FIELD));
        let plain = |c: char| c.is_ascii_alphanumeric();
        let part = |p: &str| p.starts_with(plain) && p.chars().all(|c| plain(c) || "_.-".contains(c));
        let good = name.contains('/')
            && name.split('/').all(part)
            && !field.is_empty()
            && field.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
        if good { Ok(SecretRef { name: name.into(), field: field.into() }) } else { Err(Error::BadRecordName(text.into())) }
    }
}

/// An ask rule must not be got around by a record "acme/Prod-db" next to "acme/prod-db": OpenBao tells them apart.
pub(crate) fn matches_any_case(pattern: &str, record: &str) -> bool {
    matches(&pattern.to_lowercase(), &record.to_lowercase())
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
            assert!(super::matches_any_case(rule, record), "{rule} {record}");
        }
        assert!(!super::matches_any_case("*/prod-*", "acme/test"));
    }
}
