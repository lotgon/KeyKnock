//! The same on Linux and macOS.

use crate::crypto;
use keyring::{Entry, Error};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::{collections::HashMap, fs, io, sync::Mutex};
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;

/// The keyring of the login (Secret Service, Keychain) holds one key for a data folder, the files are encrypted with it.
/// So copied files are useless without the login, like with DPAPI on Windows.
fn key(folder: &Path, may_make: bool) -> io::Result<Key> {
    // asked once: a service on the other side of the session bus, and on macOS perhaps a question of the system
    static KNOWN: Mutex<Option<HashMap<std::path::PathBuf, Key>>> = Mutex::new(None);
    let mut known = KNOWN.lock().unwrap_or_else(|x| x.into_inner());
    let known = known.get_or_insert_default();
    if let Some(key) = known.get(folder) {
        return Ok(key.clone());
    }
    // on a thread of its own: the library of the keyring waits with "block_on", which panics on a thread of tokio
    let key = std::thread::scope(|s| s.spawn(|| ask_keyring(folder, may_make)).join()).unwrap_or_else(|_| Err(io::Error::other("the keyring of this login does not work")))?;
    known.insert(folder.to_owned(), key.clone());
    Ok(key)
}

fn ask_keyring(folder: &Path, may_make: bool) -> io::Result<Key> {
    let failed = |x: Error| io::Error::other(format!("the keyring of this login does not work: {x}"));
    let entry = Entry::new("KeyKnock", &folder.display().to_string()).map_err(failed)?;
    match entry.get_secret() {
        Ok(secret) => Ok(Zeroizing::new(Zeroizing::new(secret).as_slice().try_into().map_err(|_| io::Error::other("the key in the keyring is damaged"))?)),
        Err(Error::NoEntry) if may_make => {
            let key: Key = Zeroizing::new(crypto::random());
            entry.set_secret(key.as_ref()).map_err(failed)?;
            Ok(key)
        }
        Err(Error::NoEntry) => Err(io::Error::other("the keyring of this login has no key for this folder")),
        Err(x) => Err(failed(x)),
    }
}

const BOUND: &[u8] = b"KEYKNOCK-FILE-1";

/// `folder`: a new key is made only as long as nothing in it needs an older one.
pub fn protect(folder: &Path, plain: &[u8]) -> io::Result<Vec<u8>> {
    let is_new = fs::read_dir(folder.join("keys")).map_or(true, |mut files| files.next().is_none());
    Ok(crypto::encrypt(&*key(folder, is_new)?, plain, BOUND))
}

pub fn unprotect(folder: &Path, protected: &[u8]) -> io::Result<Vec<u8>> {
    let plain = crypto::decrypt(&*key(folder, false)?, protected, BOUND);
    plain.map(|p| p.to_vec()).ok_or_else(|| io::Error::other("the file is damaged or belongs to another login"))
}

/// A new folder that only this user may enter.
pub fn create_private_folder(folder: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(folder)
}

/// Ends a process together with us, also after a crash: a shell waits for the end of a pipe that only we hold.
pub struct Leash(Option<Child>);

impl Leash {
    pub fn new() -> io::Result<Leash> {
        Ok(Leash(None))
    }

    pub fn hold(&mut self, child: &tokio::process::Child) -> io::Result<()> {
        self.let_go();
        let Some(pid) = child.id() else { return Ok(()) }; // it has ended already
        let watcher = Command::new("/bin/sh")
            .args(["-c", "read -r _; kill -9 \"$1\" 2>/dev/null", "sh", &pid.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        self.0 = Some(watcher);
        Ok(())
    }

    /// Before the number of an ended process can belong to somebody else.
    fn let_go(&mut self) {
        if let Some(mut watcher) = self.0.take() {
            let _ = watcher.kill();
            let _ = watcher.wait();
        }
    }
}

impl Drop for Leash {
    fn drop(&mut self) {
        self.let_go();
    }
}
