//! What opens the store: the recovery phrase, and in older stores an owner password.

use crate::{Error, Result, crypto};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

const USUAL_MEMORY_KB: u32 = 256 * 1024;
const LOCK: &[u8] = b"KEYKNOCK-LOCK-1";
const SEAL: &[u8] = b"KEYKNOCK-SEAL-1";

/// 32 bytes that are wiped from the memory after use.
pub type Key = Zeroizing<[u8; 32]>;

/// A key locked with a text a person knows: Argon2id makes the key of the lock from the text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct KeyLock {
    /// Tells the locks apart, for file names.
    pub id: String,
    pub memory_kb: u32,
    pub iterations: u32,
    pub lanes: u32,
    #[serde(with = "crypto::base64_json")]
    pub salt: Vec<u8>,
    /// The locked key.
    #[serde(with = "crypto::base64_json")]
    pub key: Vec<u8>,
}

impl KeyLock {
    /// The usual numbers and a new salt; nothing is locked with it yet.
    pub(crate) fn fresh() -> KeyLock {
        KeyLock {
            id: crypto::random::<3>().iter().map(|b| format!("{b:02x}")).collect(),
            memory_kb: USUAL_MEMORY_KB,
            iterations: 3,
            lanes: 4,
            salt: crypto::random::<16>().to_vec(),
            key: vec![],
        }
    }

    /// The lock, and what Argon2id made from the text.
    pub fn new(text: &str, key: &[u8; 32]) -> Result<(KeyLock, Key)> {
        let mut lock = KeyLock::fresh();
        let stretched = lock.stretch(text)?;
        lock.key = crypto::encrypt(&stretched, key, LOCK);
        Ok((lock, stretched))
    }

    /// Takes most of a second and 256 MB, on purpose: so does every guess of a thief.
    pub fn stretch(&self, text: &str) -> Result<Key> {
        self.stretch_bytes(text.as_bytes())
    }

    pub(crate) fn stretch_bytes(&self, text: &[u8]) -> Result<Key> {
        const DAMAGED: Error = Error::Damaged("The file is damaged.");
        // the numbers come from a file: do not let a damaged one take all memory
        if !(8..=4 * USUAL_MEMORY_KB).contains(&self.memory_kb) || !(1..=20).contains(&self.iterations) || !(1..=16).contains(&self.lanes) {
            return Err(DAMAGED);
        }
        let params = Params::new(self.memory_kb, self.iterations, self.lanes, Some(32)).map_err(|_| DAMAGED)?;
        let mut key = Key::default();
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(text, &self.salt, key.as_mut())
            .map_err(|_| DAMAGED)?;
        Ok(key)
    }

    /// The key, or `None` when the text was another one.
    pub fn open(&self, stretched: &Key) -> Option<Key> {
        to_key(&crypto::decrypt(stretched, &self.key, LOCK)?)
    }
}

fn to_key(bytes: &[u8]) -> Option<Key> {
    bytes.try_into().ok().map(Zeroizing::new)
}

/// The recovery phrase: random words, so that it can be written down and typed without mistakes.
pub mod phrase {
    use super::{Key, KeyLock};
    use crate::{Error, Result, crypto};
    use hmac::{Hmac, KeyInit, Mac};
    use std::sync::LazyLock;
    use zeroize::Zeroizing;

    pub const LENGTH: usize = 5;

    static WORDS: LazyLock<Vec<&str>> =
        LazyLock::new(|| include_str!("words.txt").split_whitespace().collect());

    pub fn words() -> &'static [&'static str] {
        &WORDS
    }

    pub fn generate() -> Zeroizing<String> {
        let words: Vec<_> = (0..LENGTH).map(|_| WORDS[below(WORDS.len() as u32) as usize]).collect();
        Zeroizing::new(words.join(" "))
    }

    /// Every number below `end` is equally likely: a plain remainder would prefer the first ones.
    fn below(end: u32) -> u32 {
        let fair = u32::MAX - u32::MAX % end;
        loop {
            let n = u32::from_le_bytes(crypto::random());
            if n < fair {
                return n % end;
            }
        }
    }

    /// The letters of a Russian or Ukrainian keyboard, and what the same keys give on an English one.
    const OTHER_KEYBOARD: (&str, &str) = ("йцукенгшщзфывапролдячсмитьі", "qwertyuiopasdfghjklzxcvbnms");

    /// Capital letters, line ends, commas and more than one space do not matter, and neither does a keyboard that is still in Cyrillic.
    pub fn normalize(typed: &str) -> Zeroizing<String> {
        let english = |c| OTHER_KEYBOARD.0.chars().position(|other| other == c).map_or(c, |i| OTHER_KEYBOARD.1.as_bytes()[i] as char);
        let mut lower = Zeroizing::new(String::with_capacity(typed.len() * 2)); // a text that grows leaves copies in the memory
        lower.extend(typed.chars().flat_map(char::to_lowercase).map(english));
        let words: Vec<_> = lower.split([' ', '\t', '\r', '\n', ',', '-', '.']).filter(|w| !w.is_empty()).collect();
        Zeroizing::new(words.join(" "))
    }

    /// The lock, and the password of OpenBao's account of the phrase.
    pub fn lock(phrase: &str, key: &[u8; 32]) -> Result<(KeyLock, Zeroizing<String>)> {
        let (lock, stretched) = KeyLock::new(&normalize(phrase), key)?;
        Ok((lock, account_password(&stretched)))
    }

    /// The key, and the password of OpenBao's account of the phrase.
    pub fn open(lock: &KeyLock, phrase: &str) -> Result<(Key, Zeroizing<String>)> {
        let stretched = lock.stretch(&normalize(phrase))?;
        Ok((lock.open(&stretched).ok_or(Error::WrongPhrase)?, account_password(&stretched)))
    }

    // From the phrase and not from the store key: a running KeyKnock holds the store key, but can not set a new owner password with it.
    fn account_password(stretched: &Key) -> Zeroizing<String> {
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(stretched.as_ref()).expect("HMAC takes a key of any length");
        mac.update(b"keyknock account of the phrase");
        Zeroizing::new(mac.finalize().into_bytes().iter().map(|b| format!("{b:02X}")).collect())
    }
}

/// What an opened store needs, in memory only.
pub struct StoreKey {
    /// The store key, which also encrypts the backups.
    pub key: Key,
    /// OpenBao's seal key.
    pub seal: Zeroizing<String>,
}

/// Not the values: a log would print them.
impl fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("StoreKey")
    }
}

/// The locks of the store. A random store key opens the seal key, and both the recovery phrase and the owner password
/// open the store key. One file, so that a change happens completely or not at all.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct StoreLocks {
    pub phrase: KeyLock,
    pub password: KeyLock,
    /// The seal key, encrypted with the store key.
    #[serde(with = "crypto::base64_json")]
    pub seal: Vec<u8>,
}

impl StoreLocks {
    /// Locks for a store key that the phrase opens already.
    pub fn new(phrase: KeyLock, password: &str, key: &[u8; 32], seal: &str) -> Result<StoreLocks> {
        Ok(StoreLocks { phrase, password: KeyLock::new(password, key)?.0, seal: crypto::encrypt(key, seal.as_bytes(), SEAL) })
    }

    pub fn open_with_password(&self, password: &str) -> Result<StoreKey> {
        self.with(self.password.open(&self.password.stretch(password)?).ok_or(Error::WrongPassword)?)
    }

    pub fn open_with_phrase(&self, phrase: &str) -> Result<StoreKey> {
        self.with(phrase::open(&self.phrase, phrase)?.0)
    }

    pub fn with(&self, key: Key) -> Result<StoreKey> {
        const DAMAGED: Error = Error::Damaged("The locks of the store are damaged.");
        let seal = crypto::decrypt(&key, &self.seal, SEAL).ok_or(DAMAGED)?;
        let seal = Zeroizing::new(std::str::from_utf8(&seal).map_err(|_| DAMAGED)?.to_owned());
        Ok(StoreKey { key, seal })
    }
}
