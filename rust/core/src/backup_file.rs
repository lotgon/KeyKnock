use crate::{Error, KeyLock, Result, Settings, crypto};
use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const MARK: &[u8] = b"KEYKNOCK-BACKUP-1\n";
const DAMAGED: Error = Error::Damaged("The backup file is damaged.");

/// What a backup holds. All of it is encrypted in the file.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BackupContent {
    pub time: DateTime<FixedOffset>,
    /// OpenBao's own snapshot, encrypted by OpenBao with the seal key.
    #[serde(with = "crypto::base64_json")]
    pub snapshot: Vec<u8>,
    /// The seal key and the passwords of KeyKnock's accounts.
    pub keys: BTreeMap<String, Zeroizing<String>>,
    pub settings: Settings,
    /// JSON of its own: client name → what it may read.
    pub clients: String,
}

/// A backup file: a mark, the [`KeyLock`] of the recovery phrase as one line of JSON, the content encrypted with the store key.
/// So the nightly backup needs no phrase. The lock of the owner password is not in it.
pub struct BackupFile;

impl BackupFile {
    pub fn write(phrase: &KeyLock, key: &[u8; 32], content: &BackupContent) -> Vec<u8> {
        let lock = serde_json::to_vec(phrase).expect("a lock is always JSON");
        let head = [MARK, &lock, b"\n"].concat();
        let plain = Zeroizing::new(serde_json::to_vec(content).expect("the content is always JSON"));
        let encrypted = crypto::encrypt(key, &plain, &head);
        [head, encrypted].concat()
    }

    pub fn read_lock(file: &[u8]) -> Result<KeyLock> {
        Ok(Self::head(file)?.0)
    }

    /// Fails when the file is damaged, or belongs to another key.
    pub fn read(file: &[u8], key: &[u8; 32]) -> Result<BackupContent> {
        let (head, encrypted) = file.split_at(Self::head(file)?.1);
        serde_json::from_slice(&crypto::decrypt(key, encrypted, head).ok_or(DAMAGED)?).map_err(|_| DAMAGED)
    }

    fn head(file: &[u8]) -> Result<(KeyLock, usize)> {
        let rest = file.strip_prefix(MARK).ok_or(Error::Damaged("This is not a KeyKnock backup."))?;
        let end = rest.iter().position(|&b| b == b'\n').ok_or(DAMAGED)?;
        Ok((serde_json::from_slice(&rest[..end]).map_err(|_| DAMAGED)?, MARK.len() + end + 1))
    }
}
