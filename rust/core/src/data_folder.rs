use crate::{Error, Result, StoreKey, StoreLocks, crypto, log, system};
use base64::{Engine, engine::general_purpose::STANDARD};
use fs_err as fs;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Settings {
    pub port: u16,
    /// Where KeyKnock itself listens: OpenBao's audit reports and the door for programs.
    pub hook_port: u16,
    pub bao_path: PathBuf,
    /// How long a question waits for the owner. 0: until there is an answer. Not the name of the first version (C#), which always
    /// had a limit and wrote it into every store.
    #[serde(rename = "QuestionSeconds")]
    pub answer_seconds: u64,
    /// No windows while a program fills the whole screen; questions then get no answer.
    pub quiet_in_full_screen: bool,
    /// Where a record is whose name does not say it: the name of a server, or empty for this computer.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub default_place: String,
    /// Programs KeyKnock runs for a new token. `None`: it looks for them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claude_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gh_path: Option<PathBuf>,
    /// The SSH agent that gets what KeyKnock has no key for. `None`: the usual one of this system. Empty: nobody.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub other_ssh_agent: Option<PathBuf>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings { port: 8200, hook_port: 8202, bao_path: PathBuf::new(), answer_seconds: 0, quiet_in_full_screen: true, default_place: String::new(), claude_path: None, gh_path: None, other_ssh_agent: None }
    }
}

impl Settings {
    pub fn address(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

/// Everything KeyKnock keeps on disk. Only this user (and the administrators) may open the folder, and keys and passwords
/// in it are encrypted for the login of this user, so copied files are useless elsewhere.
#[derive(Clone, Debug)]
pub struct DataFolder {
    root: PathBuf,
}

impl DataFolder {
    pub fn new(root: impl AsRef<Path>) -> Result<DataFolder> {
        Ok(DataFolder { root: std::path::absolute(root)? })
    }

    /// KEYKNOCK_DATA, or .keyknock in the home folder.
    pub fn usual() -> Result<DataFolder> {
        match std::env::var_os("KEYKNOCK_DATA").filter(|d| !d.is_empty()) {
            Some(folder) => DataFolder::new(folder),
            None => DataFolder::new(std::env::home_dir().ok_or(Error::State("This user has no home folder.".into()))?.join(".keyknock")),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn bao_data(&self) -> PathBuf {
        self.root.join("openbao")
    }

    pub fn bao_config(&self) -> PathBuf {
        self.root.join("openbao.hcl")
    }

    pub fn history_file(&self) -> PathBuf {
        self.root.join("history.jsonl")
    }

    /// OpenBao's output.
    pub fn bao_log_file(&self) -> PathBuf {
        self.root.join("openbao-server.log")
    }

    /// KeyKnock's own log.
    pub fn app_log_file(&self) -> PathBuf {
        self.root.join("keyknock.log")
    }

    /// A running KeyKnock holds a lock on it.
    pub fn running_lock_file(&self) -> PathBuf {
        self.root.join("running.lock")
    }

    /// Does KeyKnock run with this folder?
    pub fn is_in_use(&self) -> bool {
        let lock = std::fs::File::open(self.running_lock_file());
        lock.is_ok_and(|file| matches!(file.try_lock_shared(), Err(std::fs::TryLockError::WouldBlock)))
    }

    pub fn is_set_up(&self) -> bool {
        self.has_secret("tray")
    }

    /// There was a store, and the file of OpenBao with all secrets is gone. OpenBao would begin an empty one in its place.
    pub fn is_lost(&self) -> bool {
        self.is_set_up() && self.bao_data().join("vault.db").try_exists().is_ok_and(|there| !there)
    }

    /// Makes room for a restored store: what is left of the lost one goes into a folder beside the history, which stays. Returns
    /// that folder.
    pub(crate) fn set_aside(&self) -> Result<PathBuf> {
        let aside = self.root.join(format!("lost-{}", chrono::Local::now().format("%Y%m%d-%H%M%S")));
        fs::create_dir(&aside)?;
        for name in self.of_the_store()? {
            if let Err(x) = fs::rename(self.root.join(&name), aside.join(&name)) {
                self.move_back(&aside)?;
                return Err(x.into());
            }
        }
        Ok(aside)
    }

    /// Undoes [`Self::set_aside`]. What was made meanwhile goes away.
    pub(crate) fn put_back(&self, aside: &Path) -> Result<()> {
        for name in self.of_the_store()? {
            let made = self.root.join(name);
            if made.is_dir() { fs::remove_dir_all(&made)? } else { fs::remove_file(&made)? }
        }
        self.move_back(aside)
    }

    fn move_back(&self, aside: &Path) -> Result<()> {
        for entry in fs::read_dir(aside)? {
            let entry = entry?;
            fs::rename(entry.path(), self.root.join(entry.file_name()))?;
        }
        Ok(fs::remove_dir(aside)?)
    }

    /// Everything but the history, the logs, the lock of the running KeyKnock and what was set aside before.
    fn of_the_store(&self) -> Result<Vec<std::ffi::OsString>> {
        let mut names = vec![];
        for entry in fs::read_dir(&self.root)? {
            let name = entry?.file_name();
            let text = name.to_string_lossy();
            if !(text.starts_with("history.") || text.contains(".log") || text == "running.lock" || text.starts_with("lost-")) {
                names.push(name);
            }
        }
        Ok(names)
    }

    pub fn create(&self) -> Result<()> {
        // an empty folder made by somebody else has their access rights; one that holds something stays
        if fs::symlink_metadata(&self.root).is_ok_and(|m| m.is_dir()) {
            let _ = fs::remove_dir(&self.root);
        }
        if !self.root.exists() {
            fs::create_dir_all(self.root.parent().unwrap_or(&self.root))?;
            system::create_private_folder(&self.root)?;
        }
        Ok(())
    }

    pub fn load_settings(&self) -> Result<Settings> {
        Ok(self.load_json("settings.json")?.unwrap_or_default())
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        self.save_json("settings.json", settings)
    }

    /// `None`: there is no such file.
    pub(crate) fn load_json<T: for<'d> Deserialize<'d>>(&self, name: &str) -> Result<Option<T>> {
        let file = self.root.join(name);
        if !file.exists() {
            return Ok(None);
        }
        serde_json::from_slice(&fs::read(&file)?).map(Some).map_err(|x| Error::File(format!("{}: {x}", file.display())))
    }

    pub(crate) fn save_json(&self, name: &str, value: &impl Serialize) -> Result<()> {
        write_whole(&self.root.join(name), &serde_json::to_vec_pretty(value).expect("always JSON"))
    }

    // ---- keys and passwords ----------------------------------------------------------------------

    fn secret(&self, name: &str) -> PathBuf {
        self.root.join("keys").join(format!("{name}.bin"))
    }

    pub fn has_secret(&self, name: &str) -> bool {
        self.secret(name).exists()
    }

    pub fn save_secret(&self, name: &str, value: &str) -> Result<()> {
        let bytes = system::protect(&self.root, value.as_bytes())?;
        fs::create_dir_all(self.root.join("keys"))?;
        write_whole(&self.secret(name), &bytes)
    }

    pub fn load_secret(&self, name: &str) -> Result<Zeroizing<String>> {
        let file = self.secret(name);
        let failed = |x: &dyn std::fmt::Display| Error::File(format!("{}: {x}", file.display()));
        let plain = system::unprotect(&self.root, &fs::read(&file)?).map_err(|x| failed(&x))?;
        String::from_utf8(plain).map(Zeroizing::new).map_err(|_| failed(&"damaged"))
    }

    pub fn delete_secret(&self, name: &str) -> Result<()> {
        if self.has_secret(name) { Ok(fs::remove_file(self.secret(name))?) } else { Ok(()) }
    }

    /// The names of all saved keys and passwords.
    pub fn secrets(&self) -> Result<Vec<String>> {
        let mut names = vec![];
        for file in fs::read_dir(self.root.join("keys"))? {
            let name = file?.file_name();
            names.extend(name.to_str().and_then(|n| n.strip_suffix(".bin")).map(str::to_owned));
        }
        names.sort();
        Ok(names)
    }

    // ---- what opens the store ----------------------------------------------------------------------

    pub fn load_locks(&self) -> Result<StoreLocks> {
        serde_json::from_str(&self.load_secret("lock")?).map_err(|_| Error::Damaged("The locks of the store are damaged."))
    }

    pub(crate) fn save_locks(&self, locks: &StoreLocks) -> Result<()> {
        self.save_secret("lock", &Zeroizing::new(serde_json::to_string(locks).expect("always JSON")))
    }

    /// The store opens by itself: its key lies here, together with the random password of the owner's account in OpenBao.
    pub(crate) fn save_open(&self, key: &[u8; 32], owner_password: &str) -> Result<()> {
        self.save_secret("open", &Zeroizing::new(format!("{} {owner_password}", STANDARD.encode(key))))
    }

    /// The password KeyKnock made for the owner's account. `None`: the owner has one of their own (a store of the first version, C#).
    pub(crate) fn owner_password(&self) -> Result<Option<Zeroizing<String>>> {
        if !self.has_secret("open") {
            return Ok(None);
        }
        Ok(self.load_secret("open")?.split_once(' ').map(|(_, password)| Zeroizing::new(password.to_owned())))
    }

    /// `None`: the saved key is not there or does not fit. The recovery phrase opens the store and saves it again.
    pub fn open(&self) -> Result<Option<StoreKey>> {
        if !self.has_secret("open") {
            return Ok(None);
        }
        let opened = || {
            let saved = self.load_secret("open")?;
            let key = Zeroizing::new(STANDARD.decode(saved.split(' ').next().unwrap_or_default()).unwrap_or_default());
            let key = key.as_slice().try_into().map_err(|_| Error::Damaged("The saved key is damaged."))?;
            self.load_locks()?.with(Zeroizing::new(key))
        };
        match opened() {
            Ok(key) => Ok(Some(key)),
            Err(x) => {
                log::error("The saved key does not open the store, KeyKnock asks for the recovery phrase", &x);
                Ok(None)
            }
        }
    }
}

/// The new content completely or the old one, also after a crash.
pub(crate) fn write_whole(file: &Path, content: &[u8]) -> Result<()> {
    let mut new = file.as_os_str().to_owned();
    new.push(".new");
    let mut f = fs::File::create(&new)?;
    f.write_all(content)?;
    f.sync_all()?;
    drop(f);
    Ok(fs::rename(&new, file)?)
}

/// 64 hexadecimal digits.
pub(crate) fn new_password() -> Zeroizing<String> {
    Zeroizing::new(crypto::random::<32>().iter().map(|b| format!("{b:02x}")).collect())
}
