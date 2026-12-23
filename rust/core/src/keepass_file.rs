//! Writes a KeePass file, format KDBX 4.0 (https://keepass.info/help/kb/kdbx.html): AES-256, Argon2id with the numbers of
//! [`KeyLock`]. Reads back only what it wrote, as a check.

use crate::{Error, KeyLock, Result, crypto};
use aes::Aes256;
use base64::{Engine, engine::general_purpose::STANDARD};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, StreamCipher, block_padding::Pkcs7};
use chacha20::ChaCha20;
use chrono::{DateTime, FixedOffset};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use zeroize::Zeroizing;

const MARK: [u8; 12] = [0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0, 0, 4, 0];
const AES_256: [u8; 16] = [0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF];
const ARGON2ID: [u8; 16] = [0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6];
const BLOCK_SIZE: usize = 1024 * 1024;
/// Not hidden by a KeePass app.
const OPEN: [&str; 4] = ["Title", "UserName", "URL", "Notes"];

// the fields of the outer header
const END: u8 = 0;
const CIPHER: u8 = 2;
const COMPRESSION: u8 = 3;
const SEED: u8 = 4;
const IV: u8 = 7;
const KDF: u8 = 11;

const DAMAGED: Error = Error::Damaged("Another password, or the KeePass file is damaged.");
const FOREIGN: Error = Error::Damaged("This is not a KeePass file of KeyKnock.");

#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    /// From the outside in.
    pub groups: Vec<String>,
    /// KeePass's own are Title, UserName, Password, URL and Notes.
    pub fields: BTreeMap<String, Zeroizing<String>>,
}

pub fn write(name: &str, password: &str, entries: &[Entry], time: DateTime<FixedOffset>) -> Result<Vec<u8>> {
    let (seed, iv, stream) = (crypto::random::<32>(), crypto::random::<16>(), Zeroizing::new(crypto::random::<64>()));
    let kdf = KeyLock::fresh();
    let mut file = MARK.to_vec();
    for (id, value) in [(CIPHER, &AES_256[..]), (COMPRESSION, &1u32.to_le_bytes()), (SEED, &seed), (IV, &iv), (KDF, &write_kdf(&kdf)), (END, b"\r\n\r\n")] {
        field(&mut file, id, value);
    }
    let (key, mac) = keys(&kdf, password, &seed)?;
    let sums = [&Sha256::digest(&file)[..], &sum(&mac, u64::MAX, &[&file])].concat();
    file.extend(sums);

    // inner header: the values are encrypted once more inside the text (3: ChaCha20)
    let mut plain = Zeroizing::new(vec![]);
    field(&mut plain, 1, &3u32.to_le_bytes());
    field(&mut plain, 2, &*stream);
    field(&mut plain, 0, &[]);
    text(&mut plain, name, entries, time, &mut inner(&*stream));
    let mut zip = GzEncoder::new(vec![], Compression::default());
    zip.write_all(&plain)?;
    let content = cbc::Encryptor::<Aes256>::new((&*key).into(), &iv.into()).encrypt_padded_vec::<Pkcs7>(&zip.finish()?);
    // the last block is an empty one
    for (index, block) in content.chunks(BLOCK_SIZE).chain([&[][..]]).enumerate() {
        file.extend(block_sum(&mac, index as u64, block));
        file.extend((block.len() as u32).to_le_bytes());
        file.extend(block);
    }
    Ok(file)
}

fn field(to: &mut Vec<u8>, id: u8, value: &[u8]) {
    to.push(id);
    to.extend((value.len() as u32).to_le_bytes());
    to.extend(value);
}

/// The entries of a file made by [`write`].
pub fn read(file: &[u8], password: &str) -> Result<Vec<Entry>> {
    let mut rest = Rest(file);
    if rest.take(MARK.len())? != MARK {
        return Err(FOREIGN);
    }
    let header = rest.fields()?;
    let get = |id: u8| header.get(&id).copied().ok_or(DAMAGED);
    if get(CIPHER)? != AES_256 {
        return Err(FOREIGN);
    }
    let head = &file[..file.len() - rest.0.len()];
    let (key, mac) = {
        // the header is checked before Argon2 goes by its numbers
        if rest.take(32)? != &Sha256::digest(head)[..] {
            return Err(DAMAGED);
        }
        keys(&read_kdf(get(KDF)?)?, password, get(SEED)?)?
    };
    if rest.take(32)? != sum(&mac, u64::MAX, &[head]) {
        return Err(DAMAGED);
    }
    let mut content = vec![];
    for index in 0.. {
        let expected = rest.take(32)?;
        let block = rest.sized()?;
        if expected != block_sum(&mac, index, block) {
            return Err(DAMAGED);
        }
        if block.is_empty() {
            break;
        }
        content.extend(block);
    }
    let iv: [u8; 16] = get(IV)?.try_into().map_err(|_| DAMAGED)?;
    let zip = cbc::Decryptor::<Aes256>::new((&*key).into(), &iv.into()).decrypt_padded_vec::<Pkcs7>(&content).map_err(|_| DAMAGED)?;
    let mut plain = Zeroizing::new(vec![]);
    GzDecoder::new(&*zip).read_to_end(&mut plain).map_err(|_| DAMAGED)?;
    let mut rest = Rest(&plain);
    let stream = *rest.fields()?.get(&2).ok_or(DAMAGED)?;
    entries(rest.0, &mut inner(stream)).ok_or(DAMAGED)
}

struct Rest<'f>(&'f [u8]);

impl<'f> Rest<'f> {
    fn take(&mut self, count: usize) -> Result<&'f [u8]> {
        let (part, rest) = self.0.split_at_checked(count).ok_or(DAMAGED)?;
        self.0 = rest;
        Ok(part)
    }

    fn sized(&mut self) -> Result<&'f [u8]> {
        let size = self.take(4)?.try_into().map_err(|_| DAMAGED)?;
        self.take(u32::from_le_bytes(size) as usize)
    }

    /// Up to the one with the number 0.
    fn fields(&mut self) -> Result<BTreeMap<u8, &'f [u8]>> {
        let mut fields = BTreeMap::new();
        while !fields.contains_key(&0) {
            let id = self.take(1)?[0];
            fields.insert(id, self.sized()?);
        }
        Ok(fields)
    }
}

// ---- keys ------------------------------------------------------------------------------------------

type Mac64 = Zeroizing<[u8; 64]>;

fn keys(kdf: &KeyLock, password: &str, seed: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Mac64)> {
    // KeePass stretches the hash of the hash of the password: a password is one of several possible parts of its key
    let stretched = kdf.stretch_bytes(&Sha256::digest(Sha256::digest(password)))?;
    let key = Sha256::new().chain_update(seed).chain_update(*stretched).finalize();
    let mac = Sha512::new().chain_update(seed).chain_update(*stretched).chain_update([1]).finalize();
    Ok((Zeroizing::new(key.into()), Zeroizing::new(mac.into())))
}

fn sum(mac: &Mac64, index: u64, parts: &[&[u8]]) -> [u8; 32] {
    let key = Sha512::new().chain_update(index.to_le_bytes()).chain_update(**mac).finalize();
    let mut hmac = Hmac::<Sha256>::new_from_slice(&key).expect("HMAC takes a key of any length");
    parts.iter().for_each(|p| hmac.update(p));
    hmac.finalize().into_bytes().into()
}

fn block_sum(mac: &Mac64, index: u64, block: &[u8]) -> [u8; 32] {
    sum(mac, index, &[&index.to_le_bytes(), &(block.len() as u32).to_le_bytes(), block])
}

/// The cipher of the values inside the text. It runs on from one value to the next, in the order of the file.
fn inner(key: &[u8]) -> ChaCha20 {
    let hash = Sha512::digest(key);
    ChaCha20::new_from_slices(&hash[..32], &hash[32..44]).expect("the sizes fit")
}

// ---- the numbers of Argon2, in KeePass's "variant dictionary" ----------------------------------------

fn write_kdf(l: &KeyLock) -> Vec<u8> {
    let mut to = vec![0, 1];
    let (lanes, memory, iterations, version) = (l.lanes.to_le_bytes(), (l.memory_kb as u64 * 1024).to_le_bytes(), (l.iterations as u64).to_le_bytes(), 0x13u32.to_le_bytes());
    let items: [(u8, &str, &[u8]); 6] = [(0x42, "$UUID", &ARGON2ID), (0x42, "S", &l.salt), (4, "P", &lanes), (5, "M", &memory), (5, "I", &iterations), (4, "V", &version)];
    for (kind, key, value) in items {
        field(&mut to, kind, key.as_bytes());
        to.extend((value.len() as u32).to_le_bytes());
        to.extend(value);
    }
    to.push(0);
    to
}

fn read_kdf(bytes: &[u8]) -> Result<KeyLock> {
    let mut rest = Rest(bytes);
    rest.take(2)?;
    let mut items = BTreeMap::new();
    while rest.take(1)? != [0] {
        let key = rest.sized()?;
        items.insert(key, rest.sized()?);
    }
    let get = |key: &str| items.get(key.as_bytes()).copied().ok_or(DAMAGED);
    let number = |key: &str| -> Result<u64> {
        let mut bytes = [0; 8];
        let value = get(key)?;
        bytes.get_mut(..value.len()).ok_or(DAMAGED)?.copy_from_slice(value);
        Ok(u64::from_le_bytes(bytes))
    };
    if get("$UUID")? != ARGON2ID {
        return Err(FOREIGN);
    }
    let small = |n: u64| u32::try_from(n).map_err(|_| DAMAGED);
    Ok(KeyLock { memory_kb: small(number("M")? / 1024)?, iterations: small(number("I")?)?, lanes: small(number("P")?)?, salt: get("S")?.into(), ..KeyLock::fresh() })
}

// ---- the text --------------------------------------------------------------------------------------

#[derive(Default)]
struct Group<'e> {
    name: String,
    entries: Vec<&'e Entry>,
    groups: Vec<Group<'e>>,
}

struct Text<'t> {
    to: &'t mut Vec<u8>,
    /// Seconds since the year 1.
    now: String,
    cipher: &'t mut ChaCha20,
}

fn text(to: &mut Vec<u8>, name: &str, entries: &[Entry], time: DateTime<FixedOffset>, cipher: &mut ChaCha20) {
    let mut root = Group { name: name.into(), ..Group::default() };
    for entry in entries {
        let group = entry.groups.iter().fold(&mut root, |group, name| {
            let at = group.groups.iter().position(|g| g.name == *name).unwrap_or_else(|| {
                group.groups.push(Group { name: name.clone(), ..Group::default() });
                group.groups.len() - 1
            });
            &mut group.groups[at]
        });
        group.entries.push(entry);
    }
    const YEAR_1_TO_1970: i64 = 62_135_596_800;
    let mut text = Text { to, now: STANDARD.encode((time.timestamp() + YEAR_1_TO_1970).to_le_bytes()), cipher };
    text.raw("<?xml version=\"1.0\" encoding=\"utf-8\"?><KeePassFile><Meta><Generator>KeyKnock</Generator>");
    text.element("DatabaseName", name);
    let now = text.now.clone();
    text.element("DatabaseNameChanged", &now);
    text.raw("<MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName><ProtectPassword>True</ProtectPassword>");
    text.raw("<ProtectURL>False</ProtectURL><ProtectNotes>False</ProtectNotes></MemoryProtection><RecycleBinEnabled>False</RecycleBinEnabled></Meta><Root>");
    text.group(&root);
    text.raw("</Root></KeePassFile>");
}

impl Text<'_> {
    fn raw(&mut self, text: &str) {
        self.to.extend(text.as_bytes());
    }

    fn element(&mut self, name: &str, value: &str) {
        self.raw(&format!("<{name}>"));
        self.escaped(value);
        self.raw(&format!("</{name}>"));
    }

    fn escaped(&mut self, text: &str) {
        for c in clean(text).chars() {
            match c {
                '&' => self.raw("&amp;"),
                '<' => self.raw("&lt;"),
                '>' => self.raw("&gt;"),
                '\r' => self.raw("&#xD;"), // a reader would make a plain line end of it
                c => self.raw(c.encode_utf8(&mut [0; 4])),
            }
        }
    }

    fn id(&mut self) {
        self.element("UUID", &STANDARD.encode(crypto::random::<16>()));
    }

    fn times(&mut self) {
        let now = self.now.clone();
        self.raw("<Times>");
        for name in ["CreationTime", "LastModificationTime", "LastAccessTime", "ExpiryTime", "LocationChanged"] {
            self.element(name, &now);
        }
        self.raw("<Expires>False</Expires><UsageCount>0</UsageCount></Times>");
    }

    /// A reader wants the entries of a group before the groups in it. The cipher follows the same order.
    fn group(&mut self, group: &Group) {
        self.raw("<Group>");
        self.id();
        self.element("Name", &group.name);
        self.times();
        self.raw("<IsExpanded>True</IsExpanded>");
        for entry in &group.entries {
            self.raw("<Entry>");
            self.id();
            self.times();
            for (key, value) in &entry.fields {
                self.raw("<String>");
                self.element("Key", key);
                if OPEN.contains(&&**key) && value.chars().all(is_xml) {
                    self.element("Value", value);
                } else {
                    let mut bytes = Zeroizing::new(value.as_bytes().to_vec());
                    self.cipher.apply_keystream(&mut bytes);
                    self.raw(&format!("<Value Protected=\"True\">{}</Value>", STANDARD.encode(&*bytes)));
                }
                self.raw("</String>");
            }
            self.raw("</Entry>");
        }
        group.groups.iter().for_each(|g| self.group(g));
        self.raw("</Group>");
    }
}

fn entries(text: &[u8], cipher: &mut ChaCha20) -> Option<Vec<Entry>> {
    fn child<'a, 'd>(of: roxmltree::Node<'a, 'd>, name: &str) -> Option<roxmltree::Node<'a, 'd>> {
        of.children().find(|n| n.has_tag_name(name))
    }
    let file = roxmltree::Document::parse(std::str::from_utf8(text).ok()?).ok()?;
    let root = child(child(file.root_element(), "Root")?, "Group")?;
    let mut result = vec![];
    for entry in root.descendants().filter(|n| n.has_tag_name("Entry")) {
        let mut fields = BTreeMap::new();
        for field in entry.children().filter(|n| n.has_tag_name("String")) {
            let value = child(field, "Value")?;
            let is_protected = value.attribute("Protected").is_some();
            let mut value = Zeroizing::new(value.text().unwrap_or_default().to_owned());
            if is_protected {
                let mut bytes = Zeroizing::new(STANDARD.decode(&*value).ok()?);
                cipher.apply_keystream(&mut bytes);
                value = Zeroizing::new(std::str::from_utf8(&bytes).ok()?.to_owned());
            }
            fields.insert(child(field, "Key")?.text().unwrap_or_default().to_owned(), value);
        }
        let above = entry.ancestors().filter(|n| n.has_tag_name("Group")).take_while(|g| *g != root);
        let mut groups: Vec<_> = above.map(|g| child(g, "Name").and_then(|n| n.text()).unwrap_or_default().to_owned()).collect();
        groups.reverse();
        result.push(Entry { groups, fields });
    }
    Some(result)
}

fn is_xml(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{FFFD}' | '\u{10000}'..)
}

/// What XML can not hold, such as a zero byte, is written like \u0000. A value with it goes the way of a protected one.
pub(crate) fn clean(text: &str) -> String {
    text.chars().map(|c| if is_xml(c) { c.to_string() } else { format!("\\u{:04x}", c as u32) }).collect()
}
