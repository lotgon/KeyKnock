//! Backups, their check, the readable copy and the recovery phrase, with a real OpenBao.

mod common;

use chrono::Local;
use common::*;
use keyknock_core::*;
use reqwest::Method;
use serde_json::json;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// A store with three records, one of which is asked about, and a folder for its backups.
async fn a_store() -> (Store, Arc<Host>, BaoClient, PathBuf) {
    let store = Store::new(3).await;
    let host = store.start().await;
    let page = store.page(&host).await;
    write(&page, "acme/jira#password", "fake-jira-pass").await;
    write(&page, "acme/gitlab", "fake-gitlab-token").await;
    write(&page, "acme/prod-db#key", "fake-line-1\nfake-line-2").await;
    setup::write_ask_rules(&page, &["acme/prod-*".into()]).await.unwrap();
    let target = store.root.join("target");
    std::fs::create_dir(&target).unwrap();
    (store, host, page, target)
}

fn is_problem(host: &Host) -> bool {
    host.backup().unwrap().is_problem(Local::now().fixed_offset())
}

fn copies(folder: &std::path::Path) -> Vec<PathBuf> {
    files_in(folder, "-readable-")
}

/// "group/title#field=value" of everything in the KeePass file.
fn text(file: &std::path::Path, password: &str) -> Result<Vec<String>> {
    let entries = read_keepass_file(&std::fs::read(file).unwrap(), password)?;
    let line = |e: &KeePassEntry, name: &String| format!("{}/{}#{name}={}", e.groups.join("/"), *e.fields["Title"], *e.fields[name]);
    Ok(entries.iter().flat_map(|e| e.fields.keys().map(|name| line(e, name)).collect::<Vec<_>>()).collect())
}

/// Runs `what`, while a program with the password of the usual account tries to read from the copy restored for the check.
/// Returns also what the program got.
async fn with_a_thief<T>(store: &Store, secret: &'static str, what: impl Future<Output = T>) -> (T, BTreeSet<String>) {
    let (config, data) = (store.data.root().join("restore-check").join("openbao.hcl"), store.data.clone());
    let end = CancellationToken::new();
    let ended = end.clone();
    let thief = tokio::spawn(async move {
        let mut seen = BTreeSet::new();
        let port = regex::Regex::new(r"127\.0\.0\.1:(\d+)").unwrap();
        while !ended.is_cancelled() {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let Ok(text) = std::fs::read_to_string(&config) else { continue };
            let Some(port) = port.captures(&text) else { continue };
            let mut bao = BaoClient::new(format!("http://127.0.0.1:{}", &port[1]));
            if bao.login("default", &data.load_secret("client-default").unwrap()).await.is_err() {
                continue;
            }
            let secret: SecretRef = secret.parse().unwrap();
            while let Ok((status, body)) = bao.send(Method::GET, &secret.data_path(), None).await {
                seen.insert(if status == 200 { body.to_string() } else { status.to_string() });
            }
        }
        seen
    });
    let result = what.await;
    end.cancel();
    (result, thief.await.unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_can_be_restored_with_its_phrase() {
    if no_bao() {
        return;
    }
    let (store, host, page, target) = a_store().await;
    let elsewhere = store.root.join("elsewhere");
    store.owner.change.lock().unwrap().replace(true);
    let door = Door::new(&store.data).unwrap();
    let order = Order { client: "default".into(), ..Order::default() };
    let viewer = Change::ClientSet { name: "viewer".into(), read: vec!["acme/jira".into()] };
    door.change(&order, &[viewer]).await.unwrap();

    // off: no backup, and it says how to switch it on
    assert!(host.backup().is_none());
    assert!(matches!(door.backup().await, Err(Error::State(text)) if text.contains("switch them on")));
    assert!(matches!(host.switch_on_backups(&elsewhere).await, Err(Error::BadInput(_))));
    assert!(matches!(host.switch_on_backups(store.data.root()).await, Err(Error::BadInput(_))));
    assert!(host.backup().is_none());

    // on: the first backup is made and restored for a check at once; a program that finds the copy gets no value from it
    let (done, stolen) = with_a_thief(&store, "acme/gitlab", host.switch_on_backups(&target)).await;
    done.unwrap();
    assert_eq!(BTreeSet::from(["500".to_owned()]), stolen);
    assert!(host.backup().unwrap().checked.is_some());
    assert!(!is_problem(&host));
    let files = files_in(&target, "");
    assert_eq!(1, files.len(), "{files:?}");
    assert!(!store.data.root().join("restore-check").exists());
    assert_eq!(200, page.health().await);

    // nothing secret can be read in the file, and the phrase is stored nowhere
    let content = String::from_utf8_lossy(&std::fs::read(&files[0]).unwrap()).into_owned();
    let key = store.data.open().unwrap().unwrap();
    let tray = store.data.load_secret("tray").unwrap();
    for secret in ["fake-", "gitlab", &key.seal, &tray, &store.phrase] {
        assert!(!content.contains(secret));
    }
    for name in ["backup.json", "history.jsonl", "settings.json"] {
        assert!(!std::fs::read_to_string(store.data.root().join(name)).unwrap().contains(&**store.phrase), "{name}");
    }

    // the target is gone: shown and recorded; when it is back, the next backup clears it
    std::fs::rename(&target, &elsewhere).unwrap();
    assert!(host.backup_now(false).await.is_err());
    assert!(is_problem(&host));
    assert!(host.backup().unwrap().text(Local::now().fixed_offset()).contains("FAILED"));
    assert_eq!(1, store.owner.problems.lock().unwrap().len());
    assert_eq!([AccessKind::BackupFailed], *kinds(&host, 1));
    std::fs::rename(&elsewhere, &target).unwrap();
    let name = door.backup().await.unwrap();
    assert!(!is_problem(&host));
    assert_eq!([AccessKind::Backup], *kinds(&host, 1));
    host.stop().await;

    // another computer: nothing but the file and the phrase
    let file = target.join(name);
    let other = DataFolder::new(store.root.join("other")).unwrap();
    assert_eq!(Err(Error::WrongPhrase), setup::restore(&other, None, &file, &phrase::generate()).await);
    assert!(!other.root().exists());
    let typed = format!("  {}\n", store.phrase.to_uppercase().replace(' ', ",  "));
    setup::restore(&other, None, &file, &typed).await.unwrap();
    assert!(matches!(setup::restore(&other, None, &file, &store.phrase).await, Err(Error::State(_)))); // never over a store
    let settings = other.load_settings().unwrap();
    let ui = Arc::new(Owner::default());
    ui.say(Answer::Once);
    let host = Host::start(&other, &settings, other.open().unwrap().unwrap(), ui).await.unwrap();
    assert_eq!(["acme/prod-*"], *host.ask_rules());
    let mut client = BaoClient::new(settings.address());
    client.login("default", &other.load_secret("client-default").unwrap()).await.unwrap();
    assert_eq!("fake-gitlab-token", read(&client, "acme/gitlab").await);
    client.login("viewer", &other.load_secret("client-viewer").unwrap()).await.unwrap();
    assert_eq!("403", read(&client, "acme/gitlab").await);
    assert_eq!(vec!["default", "viewer"], setup::clients(&other).unwrap().into_keys().collect::<Vec<_>>());
    // the owner's page opens there, backups go on with the same phrase, and it still sets a new password
    let page = store.follow(&host.page_link().await.unwrap()).await.unwrap();
    assert_eq!("fake-jira-pass", read(&page, "acme/jira#password").await);
    host.backup_now(false).await.unwrap();
    host.recover_owner(&store.phrase).await.unwrap();
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn every_backup_brings_a_copy_that_opens_without_keyknock() {
    if no_bao() {
        return;
    }
    let (store, host, page, target) = a_store().await;
    assert!(matches!(host.switch_on_readable(&store.phrase).await, Err(Error::State(_)))); // backups first
    host.switch_on_backups(&target).await.unwrap();
    for wrong in [phrase::generate(), Default::default()] {
        assert_eq!(Err(Error::WrongPhrase), host.switch_on_readable(&wrong).await);
    }
    assert!(host.backup().unwrap().readable.is_none());
    assert!(copies(&target).is_empty());

    // a record with a question is in it too, and nobody is asked: the phrase was the answer
    let typed = format!(" {}", store.phrase.to_uppercase());
    page.post("secrets/metadata/acme/jira", json!({ "custom_metadata": { "description": "Jira of Acme" } })).await.unwrap();
    let (done, stolen) = with_a_thief(&store, "acme/jira#password", host.switch_on_readable(&typed)).await;
    done.unwrap();
    assert_eq!(BTreeSet::from(["500".to_owned()]), stolen);
    store.owner.no_question();
    let made = copies(&target);
    assert_eq!(1, made.len());
    let first = text(&made[0], &store.phrase).unwrap();
    assert!(first.contains(&"acme/jira#Password=fake-jira-pass".into()));
    assert!(first.contains(&"acme/prod-db#key=fake-line-1\nfake-line-2".into()));
    assert!(first.iter().any(|line| line.starts_with("acme/jira#Notes=Jira of Acme\n\nKeyKnock: acme/jira")), "{first:?}");

    // nothing readable stays behind, and no value or phrase is in the files KeyKnock writes
    assert!(!store.data.root().join("restore-check").exists());
    for name in ["backup.json", "history.jsonl"] {
        let content = std::fs::read_to_string(store.data.root().join(name)).unwrap();
        assert!(!content.contains("fake-") && !content.contains(&**store.phrase), "{name}");
    }

    // the next backup has the new value; one copy a day stays, and an archive of 2026-12-23 is thinned out with the others
    write(&page, "acme/jira#password", "fake-second-pass").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let name = made[0].to_str().unwrap();
    std::fs::write(format!("{}000000.7z", &name[..name.len() - "HHmmss.kdbx".len()]), "").unwrap();
    host.backup_now(false).await.unwrap();
    let made = copies(&target);
    assert_eq!(1, made.len(), "{made:?}");
    assert!(text(&made[0], &store.phrase).unwrap().contains(&"acme/jira#Password=fake-second-pass".into()));

    // switched off: backups go on without it, and the file stays
    host.switch_off_readable().await.unwrap();
    host.backup_now(false).await.unwrap();
    assert_eq!(made, copies(&target));
    assert!(!is_problem(&host));
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_copy_goes_on_in_another_folder_and_with_a_new_phrase() {
    if no_bao() {
        return;
    }
    let (store, host, _, target) = a_store().await;
    host.switch_on_backups(&target).await.unwrap();
    host.switch_on_readable(&store.phrase).await.unwrap();
    let second = target.join("second");
    std::fs::create_dir(&second).unwrap();
    host.switch_on_backups(&second).await.unwrap();
    let old = copies(&second).remove(0);
    let new_phrase = phrase::generate();
    host.set_phrase(&new_phrase).await.unwrap();
    host.backup_now(false).await.unwrap();
    let new = copies(&second).into_iter().find(|f| *f != old).unwrap();
    assert!(text(&new, &new_phrase).unwrap().contains(&"acme/jira#Password=fake-jira-pass".into()));
    // the old phrase still opens the old file, and only that
    assert!(text(&new, &store.phrase).is_err());
    assert!(text(&old, &store.phrase).is_ok());
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn when_only_the_copy_fails_the_backup_counts() {
    if no_bao() {
        return;
    }
    let (store, host, _, target) = a_store().await;
    host.stop().await;
    // the saved phrase of the copy belongs to another store key
    let readable = Some(ReadableCopy::new(&phrase::generate(), &[0; 32]));
    BackupState { readable, ..BackupState::new(target.clone()) }.save(&store.data).unwrap();
    let host = store.start().await;
    let error = host.backup_now(false).await.unwrap_err();
    assert!(error.to_string().contains("readable copy"), "{error}");
    assert!(is_problem(&host));
    let state = host.backup().unwrap();
    assert!(state.last.is_some() && state.checked.is_some());
    assert_eq!(vec![state.last_file.unwrap()], files_in(&target, ""));
    host.switch_off_readable().await.unwrap();
    host.backup_now(false).await.unwrap();
    assert!(!is_problem(&host));
    assert!(copies(&target).is_empty());
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_that_does_not_open_is_noticed() {
    if no_bao() {
        return;
    }
    let (store, host, page, target) = a_store().await;
    host.switch_on_backups(&target).await.unwrap();
    // OpenBao knows another password of KeyKnock's account than the one that goes into the backup. The running KeyKnock does
    // not notice, it is logged in; a restored store would be of no use.
    let set = async |password: &str| page.post("auth/userpass/users/keyknock/password", json!({ "password": password })).await.unwrap();
    set("fake-other-password").await;
    let error = host.backup_now(true).await.unwrap_err();
    assert!(error.to_string().contains("did not take the snapshot"), "{error}");
    assert!(is_problem(&host));
    assert!(host.backup().unwrap().checked.is_none());
    assert!(!store.data.root().join("restore-check").exists());
    set(&store.data.load_secret("tray").unwrap()).await;
    host.backup_now(false).await.unwrap(); // checked again, because the last check failed
    assert!(host.backup().unwrap().checked.is_some());
    assert!(!is_problem(&host));
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_leaves_nothing_half_done() {
    if no_bao() {
        return;
    }
    let (store, host, _, target) = a_store().await;
    host.switch_on_backups(&target).await.unwrap();

    // while a backup is checked: the restored copy and its OpenBao are gone
    let copy = store.data.root().join("restore-check");
    let closed = async {
        while !copy.join("openbao").join("raft").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        host.stop().await;
    };
    let (backup, ()) = tokio::join!(host.backup_now(true), closed);
    assert!(matches!(backup, Err(Error::State(text)) if text.contains("closed")));
    assert!(!copy.exists());
    assert!(!is_problem(&host));

    // while the store gets a new phrase: it has it, everywhere
    let host = store.start().await;
    let new_phrase = phrase::generate();
    let closed = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        host.stop().await;
    };
    let (set, ()) = tokio::join!(host.set_phrase(&new_phrase), closed);
    set.unwrap();
    let host = store.start().await;
    host.recover_owner(&new_phrase).await.unwrap(); // OpenBao knows it too
    let file = target.join(host.backup_now(false).await.unwrap());
    host.stop().await;
    let other = DataFolder::new(store.root.join("other")).unwrap();
    setup::restore(&other, None, &file, &new_phrase).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_phrase_is_all_the_owner_has() {
    if no_bao() {
        return;
    }
    let (store, host, _, _) = a_store().await;
    let (first, second) = (&store.phrase, phrase::generate());
    let before = store.data.open().unwrap().unwrap();

    // the link of the menu logs the owner in, once, and for an hour at most
    let link = host.page_link().await.unwrap();
    let page = store.follow(&link).await.unwrap();
    assert_eq!("fake-gitlab-token", read(&page, "acme/gitlab").await);
    let ttl = page.get("auth/token/lookup-self").await.unwrap()["data"]["ttl"].as_u64().unwrap();
    assert!((1..=3600).contains(&ttl), "{ttl}");
    assert!(store.follow(&link).await.is_none());

    // a new phrase: still open, with a new store key
    host.set_phrase(&second).await.unwrap();
    let after = store.data.open().unwrap().unwrap();
    assert_eq!(before.seal, after.seal);
    assert_ne!(before.key, after.key);
    assert!(store.data.load_locks().unwrap().open_with_phrase(&second).unwrap().key == after.key);
    store.page(&host).await;

    // wrong words change nothing and are recorded
    assert_eq!(Err(Error::WrongPhrase), host.recover_owner(first).await);
    let line = all_lines(&host).remove(0);
    assert_eq!((AccessKind::LoginFailed, "recovery phrase"), (line.kind, &*line.who));

    // the owner's password was changed on the page itself: said, and the phrase sets it right
    let page = store.page(&host).await;
    page.post("auth/userpass/users/owner", json!({ "password": "changed-on-the-page" })).await.unwrap();
    assert_eq!(Err(Error::OtherPassword), host.page_link().await);
    host.recover_owner(&format!("{} ", second.to_uppercase())).await.unwrap();
    store.page(&host).await;
    let recovered = all_lines(&host).iter().filter(|e| (e.kind, &*e.who, &*e.secret) == (AccessKind::Admin, "recovery phrase", "auth/userpass/users/owner")).count();
    assert_eq!(1, recovered);

    // the account of the phrase is of no use outside KeyKnock's own recovery, and not even the owner makes a root token
    let mut thief = store.client();
    let account = phrase::open(&store.data.load_locks().unwrap().phrase, &second).unwrap().1;
    thief.login(setup::PHRASE_USER, &account).await.unwrap();
    let attack = json!({ "password": "fake-thief-pass" });
    assert_eq!(500, thief.send(Method::POST, "auth/userpass/users/owner", Some(&attack)).await.unwrap().0);
    assert_eq!("403", read(&thief, "acme/gitlab").await);
    assert_eq!(405, thief.send(Method::GET, "sys/generate-root/attempt", None).await.unwrap().0);
    store.page(&host).await;
    host.stop().await;

    // the saved key is gone or belongs to another store: the phrase opens it, and after that it opens by itself
    for spoil in [None, Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= password")] {
        match spoil {
            None => store.data.delete_secret("open").unwrap(),
            Some(other) => store.data.save_secret("open", other).unwrap(),
        }
        assert!(store.data.open().unwrap().is_none());
        assert_eq!(Err(Error::WrongPhrase), Host::recover_locked(&store.data, &store.settings, first).await);
        Host::recover_locked(&store.data, &store.settings, &second).await.unwrap();
        assert_eq!(before.seal, store.data.open().unwrap().unwrap().seal);
    }
    let host = store.start().await;
    assert_eq!("fake-gitlab-token", read(&store.page(&host).await, "acme/gitlab").await);
    host.stop().await;

    // nothing secret in any file KeyKnock or OpenBao writes as text
    for file in [store.data.history_file(), store.data.bao_log_file(), store.data.app_log_file(), store.data.bao_config()] {
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        for secret in [&**first, &*second, &*before.seal, &*account, "fake-"] {
            assert!(!text.contains(secret), "a secret is in {}", file.display());
        }
    }
}

/// By hand, with a store of the C# version: KEYKNOCK_TEST_STORE is its folder, KEYKNOCK_TEST_PHRASE its phrase, both made up.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "only by hand: needs a store that another version made"]
async fn opens_a_store_of_another_version() {
    let var = |name| std::env::var(name).unwrap();
    let data = DataFolder::new(var("KEYKNOCK_TEST_STORE")).unwrap();
    let phrase = var("KEYKNOCK_TEST_PHRASE");
    let settings = data.load_settings().unwrap();
    let owner = Arc::new(Owner::default());
    owner.say(Answer::Always);
    let host = Host::start(&data, &settings, data.open().unwrap().expect("opens by itself"), owner.clone()).await.unwrap();
    println!("rules {:?}, permissions {}, backup {:?}", host.ask_rules(), host.permissions().len(), host.backup().map(|b| (b.last_file, b.readable.is_some())));
    let mut page = BaoClient::new(settings.address());
    page.token = Some(zeroize::Zeroizing::new(host.page_link().await.unwrap().split_once("wrapped_token=").unwrap().1.into()));
    let body = page.send(Method::POST, "sys/wrapping/unwrap", None).await.unwrap().1;
    page.token = Some(zeroize::Zeroizing::new(body["auth"]["client_token"].as_str().unwrap().into()));
    assert_eq!("fake-from-csharp", read(&page, "acme/from-csharp").await);
    write(&page, "acme/from-rust", "fake-from-rust").await;
    let door = Door::new(&data).unwrap();
    let order = Order { client: "default".into(), ..Order::default() };
    let got = door.read(&order, &["acme/from-csharp".into(), "acme/from-rust".into()]).await.unwrap();
    assert!(matches!(got, ReadOutcome::Values(values) if values.len() == 2));
    let folder = tempfile::tempdir().unwrap();
    let old = folder.path().join("old.kkbackup");
    std::fs::copy(host.backup().unwrap().last_file.unwrap(), &old).unwrap(); // the next one takes its place
    host.backup_now(true).await.unwrap();
    println!("backup {}", host.backup().unwrap().last_file.unwrap().display());
    host.recover_owner(&phrase).await.unwrap();
    host.stop().await;
    assert!(owner.problems.lock().unwrap().is_empty());

    // and its backup
    let other = DataFolder::new(folder.path().join("store")).unwrap();
    setup::restore(&other, None, &old, &phrase).await.unwrap();
    assert_eq!(vec!["default"], setup::clients(&other).unwrap().into_keys().collect::<Vec<_>>());
}
