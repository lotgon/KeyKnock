//! The recovery phrase. It has an account of its own in OpenBao, whose password is made from the phrase and whose only right
//! is to write the owner's account. The audit hook lets even that through only while a recovery runs, and only from this process.

use crate::data_folder::new_password;
use crate::setup::{self, OWNER_PATH, OWNER_USER, PHRASE_USER};
use crate::{AccessEvent, AccessKind, BaoClient, Caller, DataFolder, Error, Host, KeyLock, ReadableCopy, Result, Settings, log, phrase};
use std::net::SocketAddrV4;
use std::sync::{Arc, atomic::Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

/// Who changed the owner's password, for the history.
pub(crate) const RECOVERY_PHRASE: &str = "recovery phrase";

/// The store key and the password of the phrase's account.
async fn open_phrase(lock: KeyLock, phrase: &str) -> Result<(crate::locks::Key, Zeroizing<String>)> {
    let phrase = Zeroizing::new(phrase.to_owned());
    tokio::task::spawn_blocking(move || phrase::open(&lock, &phrase)).await?
}

impl Host {
    /// The address of the OpenBao page, as a link that logs in: it works once and for a minute, because the browser gets it
    /// on its command line and keeps it in its history.
    pub async fn page_link(&self) -> Result<String> {
        let password = self.data.owner_password()?.ok_or(Error::OtherPassword)?;
        self.check_server()?;
        let bao = BaoClient::of_keyknock(self.settings.address(), "the OpenBao page");
        let token = bao.login_once(OWNER_USER, &password, Duration::from_secs(60)).await.map_err(|x| if x.status() == Some(400) { Error::OtherPassword } else { x })?;
        // "logout" first: with an old login in the browser the page would not take the link
        Ok(format!("{}/ui/vault/logout?wrapped_token={token}", self.settings.address()))
    }

    pub(crate) fn is_recovery(&self, path: &str, client: Option<SocketAddrV4>) -> bool {
        self.recovering.load(Ordering::SeqCst) && path == OWNER_PATH && Caller::is_me(client, self.settings.port)
    }

    pub(crate) async fn check_phrase(&self, phrase: &str, what_for: &str) -> Result<(crate::locks::Key, Zeroizing<String>)> {
        let opened = open_phrase(self.data.load_locks()?.phrase, phrase).await;
        if opened.as_ref().is_err_and(|x| *x == Error::WrongPhrase) {
            self.record(AccessEvent { program: "KeyKnock".into(), ..AccessEvent::new(AccessKind::LoginFailed, RECOVERY_PHRASE, what_for) })?;
        }
        opened
    }

    /// Gives the owner's account in OpenBao a new random password, after somebody changed it on the page.
    pub async fn recover_owner(self: &Arc<Self>, phrase: &str) -> Result<()> {
        // a task of its own: a caller who gives up must not leave half of it done
        let (host, phrase) = (self.clone(), Zeroizing::new(phrase.to_owned()));
        tokio::spawn(async move {
            host.write_new_owner(&phrase).await?;
            host.check_again().await;
            Ok(())
        })
        .await?
    }

    pub(crate) async fn write_new_owner(&self, phrase: &str) -> Result<()> {
        let _locking = self.locking.lock().await;
        let (key, account) = self.check_phrase(phrase, "new owner password").await?;
        let password = new_password();
        let (new, plain) = (password.clone(), key.clone());
        let lock = tokio::task::spawn_blocking(move || KeyLock::new(&new, &plain)).await??.0;
        let changed = crate::StoreLocks { password: lock, ..self.data.load_locks()? };

        // both places get the new password; after a crash in between, the phrase does it again
        let mut bao = BaoClient::of_keyknock(self.settings.address(), "new owner password");
        self.login(&mut bao, PHRASE_USER, &account).await?;
        self.recovering.store(true, Ordering::SeqCst);
        let written = setup::write_owner(&bao, &password).await;
        self.recovering.store(false, Ordering::SeqCst);
        written?;
        self.data.save_locks(&changed)?;
        self.data.save_open(&key, &password)?;
        bao.logout().await;
        log::info("The owner's account has a new password, set with the recovery phrase");
        Ok(())
    }

    /// The store does not open by itself (the saved key is gone, or the C# version left it with an owner password): OpenBao
    /// runs for a moment, and after that it does.
    pub async fn recover_locked(data: &DataFolder, settings: &Settings, phrase: &str) -> Result<()> {
        let locks = data.load_locks()?;
        let key = locks.with(open_phrase(locks.phrase.clone(), phrase).await?.0)?;
        setup::check_ports(settings)?;
        let host = Host::start(data, settings, key, Arc::new(setup::Silent)).await?;
        let done = host.recover_owner(phrase).await;
        host.stop().await;
        done
    }

    /// A new phrase and a new store key. Older backups still open with the older phrase.
    pub async fn set_phrase(self: &Arc<Self>, phrase: &str) -> Result<()> {
        let (host, phrase) = (self.clone(), Zeroizing::new(phrase.to_owned()));
        tokio::spawn(async move {
            host.write_new_phrase(&phrase).await?;
            host.check_again().await;
            Ok(())
        })
        .await?
    }

    fn phrase_holds(&self, but: &str, x: &Error) {
        log::error(&format!("The new phrase holds, but {but}"), x);
        self.ui.problem(&format!("The new recovery phrase holds, keep it. But {but}. {x}"));
    }

    async fn write_new_phrase(&self, phrase: &str) -> Result<()> {
        let _locking = self.locking.lock().await;
        let _backing = self.backing.lock().await; // a backup must not mix two phrases
        let password = self.data.owner_password()?.ok_or(Error::OtherPassword)?;
        let mut owner = BaoClient::of_keyknock(self.settings.address(), "new recovery phrase");
        self.login(&mut owner, OWNER_USER, &password).await.map_err(|x| if x.status() == Some(400) { Error::OtherPassword } else { x })?;
        let seal = self.key.lock().unwrap().seal.clone();
        let (locks, key, account) = setup::new_locks(phrase, &password, &seal).await?;
        setup::update(&owner).await?;
        setup::write_phrase_user(&owner, &account).await?;
        let key = Arc::new(key);
        self.data.save_locks(&locks)?; // from here on only the new phrase opens the store, so nothing below may look like a failure of it
        *self.key.lock().unwrap() = key.clone(); // at once: a backup takes the lock from the disk and the key from here
        if let Err(x) = self.data.save_open(&key.key, &password) {
            self.phrase_holds("KeyKnock can not open the store by itself: the next start needs the phrase", &x);
        }
        // the next backup is due at once
        let state = self.backup.lock().unwrap().clone();
        if let Some(state) = state {
            let readable = state.readable.as_ref().map(|_| ReadableCopy::new(phrase, &key.key));
            self.set_backup(crate::BackupState { readable, ..crate::BackupState::new(state.folder) })
                .unwrap_or_else(|x| self.phrase_holds("the settings of the backups could not be saved: switch them on again", &x));
        }
        owner.logout().await;
        log::info("The store has a new recovery phrase");
        Ok(())
    }
}
