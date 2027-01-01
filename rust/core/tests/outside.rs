//! The audit log outside this computer, against made-up places.

mod common;

use axum::{Router, extract::State, http::{HeaderMap, StatusCode, Uri}};
use common::{Store, no_bao, read, write};
use keyknock_core::{AccessEvent, AccessKind, Answer, BackupState, Change, ChangeOutcome, AuditLogTo, Door, Error, Failure, Host, Order, OutsidePlace};
use serde_json::{Value, json};
use std::pin::Pin;
use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering::SeqCst}};
use std::time::{Duration, Instant};

/// A web address, and the bots of Telegram at the same one.
#[derive(Default)]
struct Place {
    is_down: AtomicBool,
    /// Only the address for the heartbeat.
    is_deaf: AtomicBool,
    /// The path, the header "Authorization" (the one of HSM: "Key") and the body.
    got: Mutex<Vec<(String, String, Value)>>,
    chats: Mutex<Vec<(i64, &'static str)>>,
}

async fn take(State(place): State<Arc<Place>>, uri: Uri, headers: HeaderMap, body: String) -> (StatusCode, String) {
    if place.is_down.load(SeqCst) {
        return (StatusCode::BAD_GATEWAY, "made-up failure".into());
    }
    let path = uri.path().to_owned();
    if path.starts_with("/alive") && place.is_deaf.load(SeqCst) {
        return (StatusCode::NOT_FOUND, String::new());
    }
    let mut result = json!({});
    if path.ends_with("/getUpdates") {
        result = place.chats.lock().unwrap().iter().map(|(id, name)| json!({ "update_id": 1, "message": { "chat": { "id": id, "first_name": name } } })).collect();
    } else {
        let header = headers.get("authorization").or(headers.get("key")).map_or("", |h| h.to_str().unwrap()).to_owned();
        place.got.lock().unwrap().push((path.clone(), header, serde_json::from_str(&body).unwrap_or_default()));
    }
    if path.contains("wrong") {
        return (StatusCode::UNAUTHORIZED, json!({ "ok": false, "description": "Unauthorized" }).to_string());
    }
    if path.starts_with("/api/sensors/") && headers.get("key").is_none_or(|key| key != "made-up-key") {
        return (StatusCode::NOT_ACCEPTABLE, "Invalid access key".into());
    }
    (StatusCode::OK, json!({ "ok": true, "result": result }).to_string())
}

impl Place {
    async fn start() -> (Arc<Place>, String) {
        let place = Arc::new(Place::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(axum::serve(listener, Router::new().fallback(take).with_state(place.clone())).into_future());
        (place, address)
    }

    /// The bodies of this type that came until now.
    fn of(&self, kind: &str) -> Vec<Value> {
        self.got.lock().unwrap().iter().filter(|(_, _, body)| body["type"] == kind).map(|(_, _, body)| body.clone()).collect()
    }

    fn lines(&self) -> Vec<String> {
        self.of("history").iter().map(|body| format!("{} {}", body["event"]["Kind"].as_str().unwrap(), body["event"]["Secret"].as_str().unwrap())).collect()
    }

    fn all(&self) -> String {
        format!("{:?}", self.got.lock().unwrap())
    }
}

#[track_caller]
fn wait_for(what: impl Fn() -> bool) -> impl Future<Output = ()> {
    let at = std::panic::Location::caller();
    async move {
        let start = Instant::now();
        while !what() {
            assert!(start.elapsed() < Duration::from_secs(30), "it did not come: {at}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn made_up(host: &Host, secret: &str) {
    host.history.add(&AccessEvent::new(AccessKind::Read, "default", secret)).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_web_address_gets_every_line_in_order_and_no_value() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    store.owner.say(Answer::Once);
    let host = store.start().await;
    write(&store.page(&host).await, "acme/before", "fake-value-0").await;
    let (place, address) = Place::start().await;
    assert_eq!(None, host.outside());

    // nothing is switched on when the first message does not arrive
    place.is_down.store(true, SeqCst);
    let web = || OutsidePlace::web(&format!("{address}/hidden-part"), "Authorization: Bearer made-up-header");
    assert_eq!(Err(Error::State("it answered with status 502".into())), host.switch_on_outside(web(), "").await);
    place.is_down.store(false, SeqCst);
    for bad in ["http://example.com/x", "example.com", ""] {
        assert!(matches!(host.switch_on_outside(OutsidePlace::web(bad, ""), "").await, Err(Error::BadInput(_))), "{bad}");
    }
    assert!(matches!(host.switch_on_outside(OutsidePlace::web(&address, "no header"), "").await, Err(Error::BadInput(_))));
    assert_eq!(None, host.outside());
    assert_eq!("[]", place.all());

    host.switch_on_outside(web(), "").await.unwrap();
    wait_for(|| place.lines().len() == 1 && !place.of("heartbeat").is_empty()).await;
    assert_eq!([format!("Admin the audit log goes to {address}")], *place.lines()); // and none from before
    assert!(place.got.lock().unwrap().iter().all(|(path, header, _)| path == "/hidden-part" && header == "Bearer made-up-header"));
    let page = store.page(&host).await;
    write(&page, "acme/jira", "fake-value-1").await;
    let program = store.login("default").await;
    assert_eq!("fake-value-1", read(&program, "acme/jira").await);
    wait_for(|| place.lines().iter().any(|l| l == "Read acme/jira")).await;
    let texts: Vec<_> = place.of("history").iter().map(|b| b["text"].as_str().unwrap().to_owned()).collect();
    assert!(texts.iter().any(|t| t.contains("read, you allowed it: acme/jira | ")), "{texts:?}");

    // the longest name a program can think of does not hold up the others
    made_up(&host, &"\u{1f600}".repeat(100_000));
    assert_eq!("fake-value-1", read(&program, "acme/jira").await);
    wait_for(|| place.lines().iter().filter(|l| *l == "Read acme/jira").count() == 2).await;
    assert!(place.of("history").iter().all(|body| body.to_string().len() < 20_000));

    // the place is down: reads go on, and everything comes later
    place.is_down.store(true, SeqCst);
    for _ in 0..3 {
        assert_eq!("fake-value-1", read(&program, "acme/jira").await);
    }
    wait_for(|| host.outside().unwrap().error.is_some()).await;
    let state = host.outside().unwrap();
    assert_eq!((&*address, Some(Failure { text: "it answered with status 502".into(), lasts: false }), None), (&*state.place, state.error.clone(), state.problem()));
    host.stop().await;
    let host = store.start().await; // also over an end of KeyKnock
    place.is_down.store(false, SeqCst);
    let sent = |host: &Host| host.history.last(100_000).unwrap().iter().rev().map(|e| format!("{:?} {}", e.kind, if e.secret.chars().count() > 1000 { e.secret.chars().take(1000).chain(['\u{2026}']).collect() } else { e.secret.clone() })).skip_while(|l| !l.starts_with("Admin the audit log goes")).collect::<Vec<_>>();
    wait_for(|| place.lines() == sent(&host) && host.outside().unwrap().error.is_none()).await;
    assert!(place.lines().iter().filter(|l| *l == "Read acme/jira").count() == 5);

    // somebody deletes the history: that is said, and what was sent does not come again
    let count = place.lines().len();
    let last = host.history.last(1).unwrap().remove(0);
    std::fs::remove_file(store.data.history_file()).unwrap();
    host.history.add(&last).unwrap();
    made_up(&host, "acme/after");
    assert_eq!("fake-value-1", read(&program, "acme/jira").await);
    wait_for(|| !place.of("alert").is_empty() && place.lines().last().is_some_and(|l| l == "Read acme/jira") && place.lines().len() > count + 1).await;
    assert_eq!("Read acme/after", place.lines()[count]);

    // the last line says that nothing comes any more
    assert!(host.switch_off_outside().await.unwrap());
    assert_eq!("Admin the audit log is switched off", place.lines().pop().unwrap());
    assert!(host.outside().is_none() && !store.data.has_secret("outside"));
    let count = place.lines().len();
    assert_eq!("fake-value-1", read(&program, "acme/jira").await);
    host.stop().await;
    assert_eq!(count, place.lines().len());
    assert!(!place.all().contains("fake-value"));
    let left = std::fs::read_to_string(store.data.history_file()).unwrap() + &std::fs::read_to_string(store.data.root().join("outside.json")).unwrap();
    assert!(!left.contains("hidden-part") && !left.contains("made-up-header"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_chat_of_telegram_gets_the_lines_together() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    let host = store.start().await;
    let (place, address) = Place::start().await;
    let bot = |token: &str, chat: &str| match OutsidePlace::telegram(token, chat, true) {
        OutsidePlace::Telegram { token, chat, name, all, .. } => OutsidePlace::Telegram { server: address.clone(), token, chat, name, all },
        web => web,
    };
    let refused = async |place| host.switch_on_outside(place, "").await.unwrap_err().to_string();
    assert!(refused(bot("../../x", "")).await.contains("not the token of a bot"));
    assert_eq!("Telegram says: Unauthorized", refused(bot("1:wrong", "")).await);
    assert!(refused(bot("1:made-up", "")).await.contains("Nobody has written to this bot yet"));
    *place.chats.lock().unwrap() = vec![(7, "Anna"), (-8, "Ops")];
    assert!(refused(bot("1:made-up", "")).await.contains("-8 (Ops), 7 (Anna)"));
    place.chats.lock().unwrap().pop();
    place.got.lock().unwrap().clear();

    // the heartbeat has an address of its own, or there is none
    host.switch_on_outside(bot("1:made-up", ""), &format!("{address}/alive/hidden-part")).await.unwrap();
    let state = host.outside().unwrap();
    assert_eq!(("Telegram, Anna (chat 7)", Some(&*address)), (&*state.place, state.heartbeat.as_deref()));
    made_up(&host, &"\u{1f600}".repeat(100_000));
    for n in 0..150 {
        made_up(&host, &format!("acme/{n}-{}", "x".repeat(40)));
    }
    host.history.add(&AccessEvent::new(AccessKind::Ask, "default", "acme/asked")).unwrap();
    host.history.add(&AccessEvent::new(AccessKind::Denied, "default", "acme/denied")).unwrap();
    let messages = || place.got.lock().unwrap().iter().filter(|(path, ..)| path == "/bot1:made-up/sendMessage").map(|(_, _, body)| body.clone()).collect::<Vec<_>>();
    wait_for(|| messages().last().is_some_and(|m| m["text"].as_str().unwrap().contains("DENIED: acme/denied"))).await;
    let messages = messages();
    let text = messages.iter().map(|m| m["text"].as_str().unwrap()).collect::<Vec<_>>().join("\n");
    assert!((3..=8).contains(&messages.len()) && messages.iter().all(|m| m["chat_id"] == "7" && m["text"].as_str().unwrap().encode_utf16().count() <= 4096), "{}", messages.len());
    assert!((0..150).all(|n| text.matches(&format!("acme/{n}-")).count() == 1) && !text.contains("acme/asked"));
    // only what needs a look makes a sound
    assert_eq!((&json!(true), &json!(false)), (&messages[2]["disable_notification"], &messages.last().unwrap()["disable_notification"]));
    assert!(place.got.lock().unwrap().iter().any(|(path, ..)| path == "/alive/hidden-part"));
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeat_that_fails_is_told_apart() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    let host = store.start().await;
    let (place, address) = Place::start().await;
    let alive = format!("{address}/alive");
    place.is_deaf.store(true, SeqCst);
    let error = host.switch_on_outside(OutsidePlace::web(&address, ""), &alive).await.unwrap_err().to_string();
    assert_eq!(("The address for the heartbeat: it answered with status 404", "[]"), (&*error, &*place.all())); // nothing was promised
    place.is_deaf.store(false, SeqCst);
    host.switch_on_outside(OutsidePlace::web(&address, ""), &alive).await.unwrap();
    wait_for(|| place.lines().len() == 1).await;
    host.stop().await;

    // the computer was off for three days: no false alarm about the backup
    let now = chrono::Local::now().fixed_offset();
    BackupState { last: Some(now - chrono::TimeDelta::days(3)), ..BackupState::new(store.root.join("backups")) }.save(&store.data).unwrap();
    place.is_deaf.store(true, SeqCst);
    let host = store.start().await;
    wait_for(|| host.outside().unwrap().heartbeat_error.is_some()).await;
    tokio::time::sleep(Duration::from_secs(3)).await; // tried again after 2
    let state = host.outside().unwrap();
    assert_eq!((0, None, "it answered with status 404"), (place.of("alert").len(), state.error, &*state.heartbeat_error.unwrap().text));

    place.is_down.store(true, SeqCst);
    assert!(!host.switch_off_outside().await.unwrap());
    assert_eq!(None, host.outside());
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_note_or_a_damaged_target_is_not_silent() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    let host = store.start().await;
    let (place, address) = Place::start().await;
    host.switch_on_outside(OutsidePlace::web(&address, ""), "").await.unwrap();
    wait_for(|| place.lines().len() == 1).await;
    host.stop().await;
    std::fs::remove_file(store.data.root().join("outside.json")).unwrap();
    made_up(&host, "acme/waited"); // it is not lost with the note
    let host = store.start().await;
    wait_for(|| !place.of("alert").is_empty() && place.lines().iter().any(|l| l == "Read acme/waited") && !host.outside().unwrap().is_waiting).await;
    host.stop().await;

    store.data.save_secret("outside", "made-up damage").unwrap();
    let host = store.start().await;
    let state = host.outside().unwrap();
    assert!(state.problem().is_some() && state.error.unwrap().text.contains("can not be read"));
    assert!(!host.switch_off_outside().await.unwrap());
    assert_eq!(None, host.outside());
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_chat_gets_only_what_needs_a_look() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    let host = store.start().await;
    let (place, address) = Place::start().await;
    let OutsidePlace::Telegram { token, chat, name, all, .. } = OutsidePlace::telegram("1:made-up", "7", false) else { unreachable!() };
    host.switch_on_outside(OutsidePlace::Telegram { server: address, token, chat, name, all }, "").await.unwrap();
    made_up(&host, "acme/read");
    host.history.add(&AccessEvent::new(AccessKind::Denied, "default", "acme/denied")).unwrap();
    made_up(&host, "acme/read");
    host.history.add(&AccessEvent { always: true, ..AccessEvent::new(AccessKind::Allowed, "default", "acme/for-good") }).unwrap();
    host.history.add(&AccessEvent::new(AccessKind::Delete, "owner", "acme/gone")).unwrap();
    host.history.add(&AccessEvent::new(AccessKind::BackupFailed, "", "made-up disk is full")).unwrap();
    wait_for(|| place.all().contains("made-up disk is full")).await;
    wait_for(|| !host.outside().unwrap().is_waiting).await;
    assert!(["DENIED: acme/denied", "acme/for-good", "acme/gone"].iter().all(|line| place.all().contains(line)) && !place.all().contains("acme/read"), "{}", place.all());
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hsm_shows_the_history_the_backup_and_that_keyknock_runs() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    let host = store.start().await;
    let (place, address) = Place::start().await;
    for bad in ["http://example.com", "https://example.com/api"] {
        assert!(matches!(host.switch_on_outside(OutsidePlace::hsm(bad, "made-up-key"), "").await, Err(Error::BadInput(_))), "{bad}");
    }
    assert!(matches!(host.switch_on_outside(OutsidePlace::hsm(&address, ""), "").await, Err(Error::BadInput(_))));
    let error = host.switch_on_outside(OutsidePlace::hsm(&address, "another-key"), "").await.unwrap_err();
    assert_eq!("HSM says: Invalid access key", error.to_string());
    assert_eq!(None, host.outside());
    place.got.lock().unwrap().clear();

    host.switch_on_outside(OutsidePlace::hsm(&format!("{address}/"), "made-up-key"), "").await.unwrap();
    assert_eq!((format!("HSM, {address}"), Some(format!("HSM, {address}"))), host.outside().map(|o| (o.place, o.heartbeat)).unwrap());
    // the bodies for this sensor
    let sent = |method: &str, sensor: &str| {
        let got = place.got.lock().unwrap();
        let is_it = |path: &str, body: &Value| path == format!("/api/sensors/{method}") && body["path"].as_str().is_some_and(|p| p.starts_with("KeyKnock/") && p.ends_with(&format!("/{sensor}")));
        got.iter().filter(|(path, _, body)| is_it(path, body)).map(|(_, _, body)| body.clone()).collect::<Vec<_>>()
    };
    let backup = || sent("double", "Backup").last().map(|b| (b["status"].as_u64().unwrap(), b["value"].as_f64().unwrap(), b["comment"].as_str().unwrap().to_owned()));
    assert_eq!((1, 1, 1, 1), (sent("addOrUpdate", "Changes").len(), sent("addOrUpdate", "History").len(), sent("addOrUpdate", "Backup").len(), sent("addOrUpdate", "Alive").len()));
    wait_for(|| !sent("bool", "Alive").is_empty() && backup().is_some()).await;
    assert_eq!((2, 0.0, "Backups are off".into()), backup().unwrap());

    write(&store.page(&host).await, "acme/jira", "fake-value-1").await;
    wait_for(|| sent("string", "History").iter().any(|b| b["value"].as_str().unwrap().contains("acme/jira"))).await;
    let line = sent("string", "History").pop().unwrap();
    assert_eq!(Some(&line["value"]), sent("string", "Changes").last().map(|b| &b["value"]));
    let changes = sent("string", "Changes").len();
    let time = chrono::DateTime::parse_from_rfc3339(line["time"].as_str().unwrap()).unwrap();
    assert!((time - host.history.last(1).unwrap()[0].time).abs() < chrono::TimeDelta::seconds(1));

    let program = store.login("default").await;
    store.owner.say(Answer::Once);
    assert_eq!("fake-value-1", read(&program, "acme/jira").await);
    wait_for(|| sent("string", "History").last().unwrap()["value"].as_str().unwrap().contains("read, you allowed it: acme/jira")).await;
    assert_eq!(changes, sent("string", "Changes").len());

    // a backup, and one that fails
    let folder = store.root.join("backups");
    std::fs::create_dir(&folder).unwrap();
    host.switch_on_backups(&folder).await.unwrap();
    wait_for(|| backup().unwrap().0 == 1).await;
    let (_, size, comment) = backup().unwrap();
    let file = host.backup().unwrap().last_file.unwrap();
    let day = host.backup().unwrap().last.unwrap().format("Last backup: %Y-%m-%d %H:%M").to_string();
    assert_eq!((std::fs::metadata(&file).unwrap().len() as f64, day), (size, comment));
    std::fs::remove_dir_all(&folder).unwrap();
    std::fs::write(&folder, "in the way").unwrap();
    host.backup_now(false).await.unwrap_err();
    wait_for(|| backup().unwrap().0 == 3).await;
    assert!(backup().unwrap().2.contains(", then FAILED: "), "{:?}", backup());
    host.stop().await;
    assert!(place.got.lock().unwrap().iter().all(|(_, key, _)| key == "made-up-key"));
    assert!(!place.all().contains("fake-value"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_key_of_the_place_can_stay_in_its_record() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    let host = store.start().await;
    let (place, address) = Place::start().await;
    let page = store.page(&host).await;
    let hsm = |record: &str| OutsidePlace::hsm(&address, record);
    let error = host.switch_on_outside(hsm("kk:acme/hsm"), "").await.unwrap_err();
    assert_eq!("there is no acme/hsm#value on this computer", error.to_string());
    write(&page, "acme/hsm", "another-key").await;
    assert_eq!("HSM says: Invalid access key", host.switch_on_outside(hsm("kk:acme/hsm"), "").await.unwrap_err().to_string());
    write(&page, "acme/hsm", "made-up-key").await;
    assert_eq!(vec![("acme/hsm".to_owned(), String::new())], host.records_for_outside().await.unwrap().into_iter().map(|(r, site)| (r.short(), site)).collect::<Vec<_>>());
    host.switch_on_outside(hsm("kk:acme/hsm"), "").await.unwrap();
    assert_eq!(Some("acme/hsm".into()), host.outside().unwrap().record);
    // it worked there, so that is its site from now on
    assert_eq!(address, host.records_for_outside().await.unwrap()[0].1);
    let kept = store.data.load_secret("outside").unwrap();
    assert!(kept.contains("kk:acme/hsm") && !kept.contains("made-up-key"));

    // one read for all the messages, and nobody was asked
    let is_sent = |text: &str| place.got.lock().unwrap().iter().any(|(path, key, body)| path == "/api/sensors/string" && key == "made-up-key" && body["value"].as_str().unwrap().contains(text));
    let reads = |host: &Host| host.history.last(1000).unwrap().iter().filter(|e| e.kind == AccessKind::Read && e.secret == "acme/hsm" && e.program == "KeyKnock").count();
    let before = reads(&host);
    for name in ["acme/one", "acme/two", "acme/three"] {
        write(&page, name, "fake-value").await;
        wait_for(|| is_sent(name)).await;
    }
    assert_eq!(before, reads(&host));
    store.owner.no_question();

    // no key at all: that is said, and trying again writes no lines
    page.must(reqwest::Method::DELETE, "secrets/data/acme/hsm", None).await.unwrap();
    wait_for(|| host.outside().unwrap().error.is_some_and(|x| x.text == "there is no acme/hsm#value on this computer")).await;
    let lines = host.history.last(1000).unwrap().len();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(lines, host.history.last(1000).unwrap().len());

    // another key is taken as soon as it is there
    write(&page, "acme/hsm", "another-key").await;
    wait_for(|| host.outside().unwrap().error.is_some()).await;
    write(&page, "acme/hsm", "made-up-key").await;
    wait_for(|| !host.outside().unwrap().is_waiting && host.outside().unwrap().error.is_none()).await;
    host.stop().await;

    let host = store.start().await;
    write(&store.page(&host).await, "acme/after", "fake-value").await;
    wait_for(|| is_sent("acme/after")).await;
    host.stop().await;
    assert!(!place.all().contains("fake-value"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_open_question_does_not_hold_up_the_settings() {
    if no_bao() {
        return;
    }
    let store = Store::shared(100).await;
    let host = store.start().await;
    let (_place, address) = Place::start().await;
    write(&store.page(&host).await, "acme/hsm", "made-up-key").await;
    *store.owner.keep_changes.lock().unwrap() = true;
    let door = Door::new(&store.data).unwrap();
    let asking = tokio::spawn(async move {
        let order = Order { client: "default".into(), ..Default::default() };
        door.change(&order, &[Change::AskAdd("acme/other".into())]).await
    });
    wait_for(|| !store.owner.open_changes.lock().unwrap().is_empty()).await;
    let error = host.add_record("acme/new", "", "", "fake-value").await.unwrap_err().to_string();
    assert!(error.starts_with("Another change waits for your answer"), "{error}");
    let on = host.switch_on_outside(OutsidePlace::hsm(&address, "kk:acme/hsm"), "");
    tokio::time::timeout(Duration::from_secs(30), on).await.expect("it does not wait for the other question").unwrap();
    assert!(!asking.is_finished());
    for question in store.owner.open_changes.lock().unwrap().drain(..) {
        question.reply.send(false);
    }
    asking.await.unwrap().unwrap();
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_can_ask_for_other_settings() {
    if no_bao() {
        return;
    }
    let store = Store::shared(100).await;
    let owner = &store.owner;
    let host = store.start().await;
    let (place, address) = Place::start().await;
    let page = store.page(&host).await;
    write(&page, "acme/hsm", "made-up-key").await;
    write(&page, "acme/other", "made-up-key").await;
    page.must(reqwest::Method::PATCH, "secrets/metadata/acme/other", Some(&json!({ "custom_metadata": { "site": "https://other.example.com" } }))).await.unwrap();
    let door = Door::new(&store.data).unwrap();
    let order = Order { client: "default".into(), why: "tidy up".into(), ..Default::default() };
    let change = async |change: Change| door.change(&order, &[change]).await;
    let hsm = |key: &str, address: &str| Change::AuditLogOn { to: AuditLogTo::Hsm { key: key.into(), address: address.into() }, heartbeat: String::new() };

    let web = |address: &str, heartbeat: &str| Change::AuditLogOn { to: AuditLogTo::Web { address: address.into() }, heartbeat: heartbeat.into() };

    // nobody is asked about what can not work, and a key does not go to another site than its own
    for (wrong, why) in [
        (hsm("acme/none", &address), "there is no acme/none#value on this computer"),
        (hsm("acme/hsm", ""), "the address of HSM is missing"),
        (hsm("acme/other", &address), "acme/other is for https://other.example.com, not for http://127.0.0.1"),
        (Change::AuditLogOn { to: AuditLogTo::Telegram { token: "acme/other".into(), chat: "7".into(), all: false }, heartbeat: String::new() }, "acme/other is for https://other.example.com, not for https://api.telegram.org"),
        (Change::BackupsTo("backups".into()), "the folder for the backups needs its full path"),
        (Change::BackupsTo(store.root.join("none")), "There is no folder"),
        (Change::BackupsTo(store.data.root().into()), "Choose a folder outside KeyKnock's own data folder"),
        (hsm("acme/hsm", "http://hsm.example.com"), "Bad address: it has to begin with https://"),
        (web("http://log.example.com", ""), "Bad address: it has to begin with https://"),
        (web("https://log.example.com", "alive.example.com"), "Bad address"),
    ] {
        let Err(Error::BadInput(error)) = change(wrong).await else { panic!("{why}") };
        assert!(error.starts_with(why), "{error}");
    }
    assert_eq!(Ok(ChangeOutcome::Done(vec![])), change(Change::AuditLogOff).await);
    assert!(owner.changes.lock().unwrap().is_empty() && place.all() == "[]");

    owner.change.lock().unwrap().replace(false);
    assert_eq!(Ok(ChangeOutcome::Refused(AccessKind::Denied)), change(hsm("acme/hsm", &address)).await);
    assert_eq!(vec![format!("!send the audit log to HSM: {address}"), "with the key in: acme/hsm".into(), format!("site of acme/hsm: {address}")], owner.change_question());
    assert!(host.outside().is_none() && place.all() == "[]");

    owner.change.lock().unwrap().replace(true);
    let done = |what: &[&str]| Ok(ChangeOutcome::Done(what.iter().map(|w| w.to_string()).collect()));
    assert_eq!(done(&["the audit log", "acme/hsm"]), change(hsm("acme/hsm", &address)).await);
    owner.change_question();
    assert_eq!(Some("acme/hsm"), door.outside().await.unwrap().unwrap().record.as_deref());
    assert!(host.records_for_outside().await.unwrap().iter().any(|(record, site)| record.name == "acme/hsm" && *site == address));
    let Err(Error::State(error)) = change(hsm("acme/hsm", "")).await else { panic!("it is on") };
    assert!(error.contains("already"), "{error}");
    assert_eq!(done(&["the audit log"]), change(Change::AuditLogOff).await);
    assert_eq!(vec![format!("!no audit log any more to: HSM, {address}")], owner.change_question());
    assert!(host.outside().is_none());

    // now the record knows its address
    assert_eq!(done(&["the audit log"]), change(hsm("acme/hsm", "")).await);
    owner.change_question();

    // the owner changes it in KeyKnock's own window while the question is open: only what the question showed is done
    let answer_after = async |asked: Change, meanwhile: Pin<Box<dyn Future<Output = ()> + '_>>| {
        *owner.keep_changes.lock().unwrap() = true;
        let answering = async {
            wait_for(|| !owner.open_changes.lock().unwrap().is_empty()).await;
            meanwhile.await;
            owner.open_changes.lock().unwrap().remove(0).reply.send(true);
        };
        let result = tokio::join!(change(asked), answering).0;
        *owner.keep_changes.lock().unwrap() = false;
        owner.change_question();
        result
    };
    let off = || Box::pin(async { host.switch_off_outside().await.map(drop).unwrap() });
    let on = || Box::pin(async { host.switch_on_outside(OutsidePlace::web(&address, ""), "").await.unwrap() });
    assert_eq!(done(&[]), answer_after(Change::AuditLogOff, off()).await);
    let result = answer_after(hsm("acme/hsm", ""), on()).await;
    assert!(matches!(&result, Err(Error::State(x)) if x.contains("switched on meanwhile")), "{result:?}");
    host.switch_off_outside().await.unwrap();

    // KeyKnock closes in the middle of the first backup: neither waits for the other for ever
    let folder = store.root.join("backups");
    std::fs::create_dir_all(&folder).unwrap();
    let asking = change(Change::BackupsTo(folder.clone()));
    let closing = async {
        wait_for(|| !owner.changes.lock().unwrap().is_empty()).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        host.stop().await;
    };
    let both = tokio::time::timeout(Duration::from_secs(100), async { tokio::join!(asking, closing) }).await;
    both.expect("it closes").0.ok();
    assert_eq!(vec![format!("!backups every night into: {}", folder.display())], owner.change_question());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_heartbeat_goes_on_without_the_token() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    let host = store.start().await;
    let (place, address) = Place::start().await;
    let page = store.page(&host).await;
    write(&page, "acme/bot", "1:made-up").await;
    let OutsidePlace::Telegram { token, chat, name, all, .. } = OutsidePlace::telegram("kk:acme/bot", "7", false) else { unreachable!() };
    host.switch_on_outside(OutsidePlace::Telegram { server: address.clone(), token, chat, name, all }, &format!("{address}/alive")).await.unwrap();
    assert!(place.all().contains("/bot1:made-up/sendMessage"));
    let beats = || place.got.lock().unwrap().iter().filter(|(path, ..)| path == "/alive").count();
    wait_for(|| beats() >= 2).await; // the try before it was switched on is one
    let before = beats();
    page.must(reqwest::Method::DELETE, "secrets/data/acme/bot", None).await.unwrap(); // a change of the record wakes it
    wait_for(|| beats() > before && host.outside().unwrap().error.is_some()).await;
    assert_eq!(None, host.outside().unwrap().heartbeat_error);
    host.stop().await;
}
