use crate::{Error, KeePassEntry, Result, crypto, keepass_file::clean, phrase};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const BOUND: &[u8] = b"KEYKNOCK-READABLE-1";
const STANDARD: [(&str, &[&str]); 3] = [("UserName", &["user", "username", "login"]), ("Password", &["password", "value"]), ("URL", &["url"])];

/// The second kind of backup: all secrets in a KeePass file. KeePassXC or any other KeePass app opens it with the recovery
/// phrase, so a mistake in KeyKnock or a broken OpenBao can not take the secrets away.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ReadableCopy {
    /// The recovery phrase, encrypted with the store key: the file needs the words themselves, every night.
    #[serde(with = "crypto::base64_json")]
    phrase: Vec<u8>,
}

impl ReadableCopy {
    pub fn new(phrase: &str, store_key: &[u8; 32]) -> ReadableCopy {
        ReadableCopy { phrase: crypto::encrypt(store_key, phrase::normalize(phrase).as_bytes(), BOUND) }
    }

    /// The password of the file.
    pub fn open(&self, store_key: &[u8; 32]) -> Result<Zeroizing<String>> {
        const FAILED: Error = Error::Damaged("KeyKnock can not open the phrase for the readable copy. Switch the copy off and on in the settings.");
        let phrase = crypto::decrypt(store_key, &self.phrase, BOUND).ok_or(FAILED)?;
        Ok(Zeroizing::new(std::str::from_utf8(&phrase).map_err(|_| FAILED)?.to_owned()))
    }

    /// The entries of the file. "acme/jira-viewer" is the entry "jira-viewer" in the group "acme"; user, password and url go
    /// where every KeePass app shows them, the other fields keep their names. `about`: the descriptions, in the notes.
    /// `sites`: they are the URL of a record that has none of its own.
    pub fn entries(records: &BTreeMap<String, BTreeMap<String, Zeroizing<String>>>, about: &BTreeMap<String, String>, sites: &BTreeMap<String, String>) -> Vec<KeePassEntry> {
        let of = |notes: &BTreeMap<String, String>, record| notes.get(record).cloned().unwrap_or_default();
        records.iter().map(|(record, fields)| entry(record, fields, &of(about, record), &of(sites, record))).collect()
    }
}

fn entry(record: &str, fields: &BTreeMap<String, Zeroizing<String>>, about: &str, site: &str) -> KeePassEntry {
    let mut groups: Vec<_> = record.split('/').filter(|p| !p.is_empty()).map(str::to_owned).collect();
    let title = groups.pop().unwrap_or(record.into());
    let mut result = BTreeMap::from([("Title".to_owned(), Zeroizing::new(title))]);
    let mut notes = if about.is_empty() { String::new() } else { format!("{about}\n\n") };
    notes += &format!("KeyKnock: {record}");
    let mut placed = vec![];
    for (standard, names) in STANDARD {
        if let Some(name) = names.iter().find(|n| fields.contains_key(**n)) {
            result.insert(standard.into(), fields[*name].clone());
            notes += &format!("\n{standard}: field {name}");
            placed.push(*name);
        }
    }
    if !site.is_empty() && !result.contains_key("URL") {
        result.insert("URL".into(), Zeroizing::new(site.into()));
        notes += "\nURL: the site of the record";
    }
    for (field, value) in fields.iter().filter(|(field, _)| !placed.contains(&field.as_str())) {
        // a field called "Title" or "Notes" must not replace the one of KeePass
        let mut key = clean(field);
        while ["Title", "UserName", "Password", "URL", "Notes"].contains(&&*key) || result.contains_key(&key) {
            key = format!("field {key}");
        }
        result.insert(key, value.clone());
    }
    result.insert("Notes".into(), Zeroizing::new(notes));
    KeePassEntry { groups, fields: result }
}
