//! What programs get and change through the door, and what they can not do around it.

mod common;

use common::*;
use keyknock_core::*;
use reqwest::Method;
use serde_json::{Value, json};
use std::sync::atomic::Ordering;
use zeroize::Zeroizing;

fn order(why: &str) -> Order {
    Order { client: setup::DEFAULT_CLIENT.into(), why: why.into(), program: "kk test".into(), folder: "/work".into() }
}

fn set(secret: &str, value: &str) -> Change {
    Change::Set { secret: secret.into(), value: Zeroizing::new(value.into()) }
}

fn client(name: &str, read: &[&str]) -> Change {
    Change::ClientSet { name: name.into(), read: read.iter().map(|r| r.to_string()).collect() }
}

fn names(all: &[&str]) -> Vec<String> {
    all.iter().map(|n| n.to_string()).collect()
}

fn values(all: &[(&str, &str)]) -> ReadOutcome {
    ReadOutcome::Values(all.iter().map(|(n, v)| (n.to_string(), Zeroizing::new(v.to_string()))).collect())
}

/// `ReadOutcome` prints nothing by itself, because it holds values. These are made up.
#[track_caller]
fn same(expected: ReadOutcome, actual: Result<ReadOutcome>) {
    let text = |o: &ReadOutcome| serde_json::to_string(o).unwrap();
    assert_eq!(text(&expected), text(&actual.unwrap()));
}

async fn a_store() -> Store {
    let store = Store::new(3).await;
    store.owner.first_is_fine.store(true, Ordering::SeqCst);
    store
}

async fn fill(page: &BaoClient) {
    for (secret, value) in [
        ("acme/jira-viewer#url", "https://jira.example.com"),
        ("acme/jira-viewer#password", "fake-viewer-pass"),
        ("acme/jira-admin#password", "fake-admin-pass"),
        ("acme/prod-db#password", "fake-prod-pass"),
        ("acme/gitlab", "fake-gitlab-token"),
    ] {
        write(page, secret, value).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_door_gives_what_the_owner_allows() {
    if no_bao() {
        return;
    }
    let store = a_store().await;
    let owner = &store.owner;
    let host = store.start().await;
    let page = store.page(&host).await;
    fill(&page).await;
    setup::write_ask_rules(&page, &names(&["acme/jira-admin", "*/prod-*"])).await.unwrap();
    let door = Door::new(&store.data).unwrap();
    let (viewer, admin, gitlab) = ("acme/jira-viewer#password", "acme/jira-admin#password", "acme/gitlab");

    // names, states and rules: nothing in the history, nobody asked, and no login is left behind
    let logins = async || page.get("auth/token/accessors?list=true").await.unwrap()["data"]["keys"].as_array().unwrap().len();
    let logins_before = logins().await;
    assert_eq!(names(&["acme/jira-admin", "*/prod-*"]), door.rules().await.unwrap()); // the new rules are in the history now
    let before = all_lines(&host).len();
    let looked = door.check(&order(""), &names(&[viewer, admin, "acme/jira-viewer#user", "acme/none"])).await.unwrap();
    let states: Vec<_> = looked.iter().map(|c| (c.state, c.asks)).collect();
    assert_eq!(vec![(VarState::Present, false), (VarState::Present, true), (VarState::MissingField, false), (VarState::MissingRecord, false)], states);
    let record = |name: &str, fields: &[&str], asks| RecordInfo { name: name.into(), fields: names(fields), asks, about: String::new(), site: String::new(), access: String::new(), ssh_key: String::new() };
    let all = [record("acme/gitlab", &["value"], false), record("acme/jira-admin", &["password"], true), record("acme/jira-viewer", &["password", "url"], false), record("acme/prod-db", &["password"], true)];
    assert_eq!(all, *door.list(&order("")).await.unwrap());
    assert_eq!(names(&["acme/jira-admin", "*/prod-*"]), door.rules().await.unwrap());
    assert_eq!(before, all_lines(&host).len());

    // several fields of a record are one read, shown with everything the program says and with who it really is
    door.read(&order(""), &names(&[viewer])).await.unwrap(); // the first one is allowed for always
    let before = all_lines(&host).len();
    let got = door.read(&order("report"), &names(&[viewer, "acme/jira-viewer#url"])).await;
    same(values(&[(viewer, "fake-viewer-pass"), ("acme/jira-viewer#url", "https://jira.example.com")]), got);
    let lines = all_lines(&host);
    assert_eq!(before + 1, lines.len());
    let line = &lines[0];
    let shown = (line.kind, &*line.who, &*line.secret, &*line.program, &*line.folder, &*line.why);
    assert_eq!((AccessKind::Read, "default", "acme/jira-viewer", "kk test", "/work", "report"), shown);
    assert!(line.app.contains("changes"), "{}", line.app);
    // the reason why nobody was asked, or that the owner was
    let how = || host.history.last(1).unwrap().iter().map(|e| (e.kind, e.asked, e.always, e.until)).next().unwrap();
    assert_eq!((AccessKind::Read, false, true, None), how());
    same(values(&[("acme/gitlab#value", "fake-gitlab-token")]), door.read(&order(""), &names(&[gitlab])).await);
    assert_eq!((AccessKind::Read, true, false, None), how());

    // what is not there is said before anybody is asked, and nothing is read
    let before = all_lines(&host).len();
    let got = door.read(&order(""), &names(&[admin, "acme/none", "acme/gitlab#user"])).await;
    same(ReadOutcome::Missing { names: names(&["acme/gitlab#user", "acme/none#value"]), elsewhere: vec![] }, got);
    assert_eq!(before, all_lines(&host).len());
    assert_eq!(logins_before, logins().await);
    owner.no_question();

    // an ask rule: nothing without a yes; one question for all records of one command
    let both = names(&[admin, "acme/prod-db#password", gitlab]);
    let refused = |kind| ReadOutcome::Refused(vec![("acme/jira-admin".into(), kind), ("acme/prod-db".into(), kind)]);
    same(refused(AccessKind::NoAnswer), door.read(&order("clean up"), &both).await);
    owner.question();
    assert!(owner.open.lock().unwrap().remove(0).reply.is_closed());
    owner.say(Answer::Deny);
    same(refused(AccessKind::Denied), door.read(&order(""), &both).await);
    owner.question();
    owner.say(Answer::Once);
    let all = [(admin, "fake-admin-pass"), ("acme/prod-db#password", "fake-prod-pass"), ("acme/gitlab#value", "fake-gitlab-token")];
    same(values(&all), door.read(&order(""), &both).await);
    let asked = owner.question();
    assert_eq!((names(&["acme/jira-admin", "acme/prod-db"]), true), (asked.records, asked.every_time));

    // for an hour: this record, then the whole company; the same whether through the door or past it
    let direct = store.login("default").await;
    owner.say(Answer::SecretForAnHour);
    same(values(&[(admin, "fake-admin-pass")]), door.read(&order(""), &names(&[admin])).await);
    owner.question();
    owner.say(Answer::Deny);
    assert_eq!("fake-admin-pass", read(&direct, admin).await);
    assert_eq!([AccessKind::Read, AccessKind::AllowedByGrant], *kinds(&host, 2));
    let e = host.history.last(1).unwrap().remove(0);
    assert_eq!((false, false, true), (e.asked, e.always, e.until.is_some()));
    same(values(&[(admin, "fake-admin-pass")]), door.read(&order(""), &names(&[admin])).await);
    owner.no_question();
    assert_eq!("500", read(&direct, "acme/prod-db#password").await);
    owner.question();
    forget_hours(&host).await;
    owner.say(Answer::CompanyForAnHour);
    assert_eq!("fake-prod-pass", read(&direct, "acme/prod-db#password").await);
    owner.question();
    owner.say(Answer::Deny);
    assert_eq!("fake-admin-pass", read(&direct, admin).await);
    owner.no_question();
    forget_hours(&host).await;
    assert_eq!("500", read(&direct, admin).await);
    owner.question();

    // a new rule holds for the very next read, and the owner's own page never asks
    setup::write_ask_rules(&page, &names(&["acme/jira-admin", "acme/gitlab"])).await.unwrap();
    assert_eq!("500", read(&direct, gitlab).await);
    owner.question();
    assert_eq!("fake-admin-pass", read(&page, admin).await);
    owner.no_question();

    // a restricted client gets its own list only
    owner.change.lock().unwrap().replace(true);
    door.change(&order(""), &[client("agent", &["acme/jira-viewer"])]).await.unwrap();
    let agent = Order { client: "agent".into(), ..order("") };
    same(values(&[(viewer, "fake-viewer-pass")]), door.read(&agent, &names(&[viewer])).await);
    same(ReadOutcome::NotAllowed(names(&["acme/gitlab"])), door.read(&agent, &names(&[viewer, gitlab])).await);
    assert_eq!(VarState::NotAllowed, door.check(&agent, &names(&[gitlab])).await.unwrap()[0].state);
    owner.no_question();

    // names that are none, accounts that are none, and the door without its key
    for bad in ["acme/*", "../keyknock/data/ask", "acme/", "a@b@c", ""] {
        assert!(matches!(door.read(&order(""), &names(&[bad])).await, Err(Error::BadRecordName(_) | Error::BadInput(_))), "{bad}");
    }
    let hidden = format!("owner{}/../client-default", "\u{2800}".repeat(300)); // Windows finds client-default.bin with it
    for bad in ["nobody", "", "../tray", "owner", "keyknock", &hidden] {
        let as_bad = Order { client: bad.into(), ..order("") };
        assert!(matches!(door.read(&as_bad, &names(&[viewer])).await, Err(Error::BadInput(_))), "{bad}");
        assert!(matches!(door.change(&as_bad, &[set("made/order", "x")]).await, Err(Error::BadInput(_))), "{bad}");
    }
    owner.no_question();
    let body = json!({ "order": order(""), "secrets": [viewer] }).to_string();
    for headers in [&[][..], &[("X-KeyKnock-Door", "")], &[("X-KeyKnock-Door", "0123")]] {
        for what in ["/read", "/check", "/list", "/rules", "/change", "/backup"] {
            let (status, answer) = raw(store.settings.hook_port, "POST", what, headers, &body);
            assert_eq!(401, status, "{what}: {answer}");
        }
    }

    assert_eq!(403, raw(store.settings.hook_port, "POST", "/audit", &[("X-KeyKnock-Hook", "0123")], &body).0);

    // no value in any file KeyKnock writes as text; and a closed KeyKnock says so
    host.stop().await;
    for file in [store.data.history_file(), store.data.app_log_file(), store.data.bao_log_file()] {
        assert!(!std::fs::read_to_string(&file).unwrap_or_default().contains("fake-"), "{}", file.display());
    }
    assert_eq!(Err(Error::Connection("KeyKnock does not run, start it first".into())), door.rules().await);

    // another program at the port of the door gets neither the key nor a new password
    let heard = impostor(store.settings.hook_port);
    let answer = door.change(&order(""), &[set("made/order", "fake-new")]).await;
    assert!(matches!(&answer, Err(Error::State(text)) if text.contains("another program")), "{answer:?}");
    let heard = heard.lock().unwrap();
    assert!(heard.contains("/hello") && !heard.contains("fake-new") && !heard.contains(&**store.data.load_secret("door").unwrap()), "{heard}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_goes_only_to_the_own_openbao() {
    if no_bao() {
        return;
    }
    let store = Store::new(3).await;
    let heard = impostor(store.settings.port);
    let key = store.data.open().unwrap().unwrap();
    let started = Host::start(&store.data, &store.settings, key, store.owner.clone()).await;
    assert!(matches!(started, Err(Error::Connection(text)) if text.contains("another program")));
    let heard = heard.lock().unwrap();
    assert!(heard.contains("sys/health") && !heard.contains("password"), "{heard}");
}

/// The owner says yes after `meanwhile`.
async fn while_open(owner: &Owner, door: &Door, change: Change, meanwhile: impl Future<Output = ()>) -> Result<ChangeOutcome> {
    *owner.keep_changes.lock().unwrap() = true;
    let answer = async {
        while owner.open_changes.lock().unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        meanwhile.await;
        let question = owner.open_changes.lock().unwrap().remove(0);
        question.reply.send(true);
    };
    let (order, changes) = (order(""), [change]);
    let (done, ()) = tokio::join!(door.change(&order, &changes), answer);
    *owner.keep_changes.lock().unwrap() = false;
    done
}

async fn forget_hours(host: &Host) {
    for p in host.permissions().iter().filter(|p| p.until.is_some()) {
        host.take_back(p).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_need_the_owner() {
    if no_bao() {
        return;
    }
    let store = a_store().await;
    let owner = &store.owner;
    let host = store.start().await;
    let page = store.page(&host).await;
    fill(&page).await;
    let door = Door::new(&store.data).unwrap();
    let say = |answer: Option<bool>| *owner.change.lock().unwrap() = answer;
    let done = |what: &[&str]| Ok(ChangeOutcome::Done(names(what)));
    let refused = |kind| Ok(ChangeOutcome::Refused(kind));
    let add = |pattern: &str| Change::AskAdd(pattern.into());
    let remove = |pattern: &str| Change::AskRemove(pattern.into());

    // rules: the owner sees what it does, KeyKnock does it, and it is recorded as a change by who asked
    say(Some(true));
    assert_eq!(done(&["ask rules"]), door.change(&order("admin is dangerous"), &[add("acme/jira-admin")]).await);
    assert_eq!(names(&["ask me about: acme/jira-admin"]), owner.change_question());
    assert_eq!(done(&["ask rules"]), door.change(&order(""), &[add("*/prod-*"), add("acme/old")]).await);
    owner.change_question();
    // nothing to change, and a rule that is none: no question
    assert_eq!(done(&[]), door.change(&order(""), &[add("acme/old")]).await);
    assert!(matches!(door.change(&order(""), &[remove("acme/no-such-rule")]).await, Err(Error::BadInput(_))));
    assert!(owner.changes.lock().unwrap().is_empty());
    // no, and no answer: nothing changes
    say(Some(false));
    assert_eq!(refused(AccessKind::Denied), door.change(&order(""), &[remove("acme/old")]).await);
    assert_eq!(names(&["!STOP asking me about: acme/old"]), owner.change_question());
    say(None);
    assert_eq!(refused(AccessKind::NoAnswer), door.change(&order(""), &[remove("acme/old")]).await);
    assert_eq!(names(&["acme/jira-admin", "*/prod-*", "acme/old"]), door.rules().await.unwrap());
    say(Some(true));
    assert_eq!(done(&["ask rules"]), door.change(&order(""), &[remove("acme/old")]).await);
    assert_eq!(names(&["acme/jira-admin", "*/prod-*"]), door.rules().await.unwrap());
    owner.changes.lock().unwrap().clear();
    let lines = all_lines(&host);
    let has = |kind, who: &str, secret: &str| lines.iter().any(|e| (e.kind, &*e.who, &*e.secret) == (kind, who, secret));
    assert!(lines.iter().any(|e| (e.kind, &*e.who, &*e.secret, &*e.why) == (AccessKind::Write, "default", "keyknock/ask", "admin is dangerous")));
    assert!(has(AccessKind::AskChange, "default", "ask rules"));
    assert!(has(AccessKind::Admin, "ask rules", "removed acme/old"));

    // what the owner changes on the OpenBao page while a question is open stays: an answer is about the lines in the window
    let more = names(&["acme/jira-admin", "*/prod-*", "acme/meanwhile"]);
    let changed = while_open(owner, &door, add("acme/last"), async { setup::write_ask_rules(&page, &more).await.unwrap() }).await;
    assert_eq!(done(&["ask rules"]), changed);
    assert_eq!(names(&["acme/jira-admin", "*/prod-*", "acme/meanwhile", "acme/last"]), door.rules().await.unwrap());
    let changed = while_open(owner, &door, set("made/meanwhile#password", "fake-x"), write(&page, "made/meanwhile#user", "fake-user")).await;
    assert!(matches!(changed, Err(Error::State(text)) if text.contains("meanwhile")));
    assert_eq!("fake-user", read(&page, "made/meanwhile#user").await);
    let changed = while_open(owner, &door, set("made/meanwhile#token", "fake-x"), write(&page, "made/meanwhile#token", "fake-token")).await;
    assert!(matches!(changed, Err(Error::State(text)) if text.contains("made/meanwhile#token")));
    assert_eq!("fake-token", read(&page, "made/meanwhile#token").await);
    setup::write_ask_rules(&page, &names(&["acme/jira-admin", "*/prod-*"])).await.unwrap();
    owner.changes.lock().unwrap().clear();

    // values: a new record, a second field, a replaced one; the other fields stay
    for (secret, value, line) in [
        ("made/by-click#password", "fake-set-1", "new record: made/by-click#password"),
        ("made/by-click#user", "fake-set-2", "new field: made/by-click#user"),
        ("made/by-click#password", "fake-set-2", "replace: made/by-click#password"),
    ] {
        assert_eq!(done(&["made/by-click"]), door.change(&order(""), &[set(secret, value)]).await);
        assert_eq!(names(&[line]), owner.change_question());
    }
    assert_eq!(("fake-set-2".into(), "fake-set-2".into()), (read(&page, "made/by-click#password").await, read(&page, "made/by-click#user").await));
    say(Some(false));
    for secret in ["made/by-click#password", "made/never"] {
        assert_eq!(refused(AccessKind::Denied), door.change(&order(""), &[set(secret, "fake-set-3")]).await);
    }
    assert_eq!(("fake-set-2".into(), "404".into()), (read(&page, "made/by-click#password").await, read(&page, "made/never").await));
    owner.changes.lock().unwrap().clear();
    say(Some(true));
    // many at once: one question
    let many = [set("many/one#password", "fake-a"), set("many/two", "fake-c"), set("many/one#user", "fake-b")];
    assert_eq!(done(&["many/one", "many/two"]), door.change(&order(""), &many).await);
    assert_eq!(names(&["new record: many/one#password", "new record: many/one#user", "new record: many/two#value"]), owner.change_question());
    assert_eq!(("fake-b".into(), "fake-c".into()), (read(&page, "many/one#user").await, read(&page, "many/two").await));

    // clients: getting more is marked, getting less is not
    for (read, line) in [
        (&["acme/gitlab"][..], "new client robot may read: acme/gitlab"),
        (&["acme/gitlab", "acme/jira-*"], "!client robot may read MORE: acme/jira-*"),
        (&["acme/jira-viewer"], "client robot may read only: acme/jira-viewer"),
    ] {
        assert_eq!(done(&["client robot"]), door.change(&order(""), &[client("robot", read)]).await);
        assert_eq!(names(&[line]), owner.change_question());
    }
    let robot = store.login("robot").await;
    assert_eq!(("fake-viewer-pass".into(), "403".into()), (read(&robot, "acme/jira-viewer#password").await, read(&robot, "acme/gitlab").await));
    assert_eq!(done(&["client robot"]), door.change(&order(""), &[Change::ClientRemove("robot".into())]).await);
    assert_eq!(names(&["remove the client: robot"]), owner.change_question());
    assert!(!store.data.has_secret("client-robot"));

    // an order with a bad part is refused as a whole, before anybody is asked
    let good = set("made/order", "fake-order");
    let bad = [
        vec![],
        vec![good.clone(), set("../keyknock/data/ask", "x")],
        vec![good.clone(), set("made/empty", "")],
        vec![good.clone(), client("keyknock", &["*"])],
        vec![good.clone(), client("owner", &["*"])],
        vec![good.clone(), client("evil", &["*\" { }\npath \"x"])],
        vec![good.clone(), good.clone()],
    ];
    for changes in bad {
        let answer = door.change(&order(""), &changes).await;
        assert!(matches!(answer, Err(Error::BadInput(_))), "{changes:?}: {answer:?}");
    }
    assert!(owner.changes.lock().unwrap().is_empty());
    // the dangerous line is on top of a mixed list
    say(Some(false));
    door.change(&order(""), &[good.clone(), remove("*/prod-*")]).await.unwrap();
    assert_eq!(names(&["!STOP asking me about: */prod-*", "new record: made/order#value"]), owner.change_question());
    assert_eq!("404", read(&page, "made/order").await);
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_writes_or_reads_around_keyknock() {
    if no_bao() {
        return;
    }
    let store = a_store().await;
    let owner = &store.owner;
    let host = store.start().await;
    let page = store.page(&host).await;
    fill(&page).await;
    let rules = names(&["acme/jira-admin", "*/prod-*"]);
    setup::write_ask_rules(&page, &rules).await.unwrap();
    owner.say(Answer::Deny);
    let status = async |bao: &BaoClient, method: Method, path: &str, body: Option<&Value>| bao.send(method, path, body).await.unwrap().0;

    // no account of a program may write; KeyKnock's own account may not either without the owner's yes, also not with a made-up number
    let program = store.login("default").await;
    let tray = store.tray().await;
    let value = json!({ "data": { "value": "fake-attack" } });
    let attacks = [
        ("secrets/data/acme/gitlab", value.clone()),
        ("secrets/data/made/attack", value.clone()),
        (setup::RULES_PATH, json!({ "data": { "patterns": [] } })),
        ("sys/policies/acl/keyknock-client-evil", json!({ "policy": "path \"*\" { capabilities = [\"read\"] }" })),
        ("auth/userpass/users/evil", json!({ "password": "fake-attack-pass", "token_policies": ["keyknock-owner"] })),
        ("auth/userpass/users/owner", json!({ "password": "fake-attack-pass" })),
        ("sys/mounts/evil", json!({ "type": "kv" })),
    ];
    let token = tray.token.clone().unwrap();
    for (path, body) in &attacks {
        assert_eq!(403, status(&program, Method::POST, path, Some(body)).await, "{path}");
        for number in ["", "0123456789"] {
            let headers = [("X-Vault-Token", &**token), ("X-KeyKnock-Change", number)];
            let (status, _) = raw(store.settings.port, "POST", &format!("/v1/{path}"), &headers, &body.to_string());
            assert!((400..=500).contains(&status), "{path}: {status}");
        }
    }
    assert_eq!(500, status(&tray, Method::POST, "secrets/data/acme/gitlab", Some(&value)).await);
    assert_eq!(AccessKind::Refused, all_lines(&host)[0].kind);
    assert_eq!("403", read(&tray, "acme/gitlab").await); // it can not read a value at all
    assert_eq!(403, status(&program, Method::GET, "sys/policies/acl/keyknock-owner", None).await);
    assert_eq!(("fake-gitlab-token".into(), "404".into()), (read(&page, "acme/gitlab").await, read(&page, "made/attack").await));
    assert_eq!(rules, setup::read_ask_rules(&program).await.unwrap());

    // a path KeyKnock does not know is refused even when a policy allows it
    let all = json!({ "policy": "path \"*\" { capabilities = [\"create\", \"read\", \"update\", \"list\", \"sudo\"] }" });
    page.must(Method::PUT, "sys/policies/acl/loose", Some(&all)).await.unwrap();
    page.post("auth/userpass/users/loose", json!({ "password": "fake-loose-pass", "token_policies": ["loose"] })).await.unwrap();
    let mut loose = store.client();
    loose.login("loose", "fake-loose-pass").await.unwrap();
    for path in ["sys/mounts", "secrets/config", "sys/policies/acl/keyknock-owner", "sys/storage/raft/snapshot"] {
        assert_eq!(500, status(&loose, Method::GET, path, None).await, "{path}");
    }
    assert_eq!(500, status(&loose, Method::POST, "secrets/data/acme/gitlab", Some(&value)).await);
    assert_eq!(500, status(&loose, Method::POST, "auth/token/create", Some(&json!({}))).await);
    // another spelling of a path does not get around an ask rule
    let token = loose.token.clone().unwrap();
    for odd in ["acme/jira-admin/", "acme//jira-admin", "acme/%6Aira-admin", "acme/x/../jira-admin", "acme/./jira-admin", "acme/jira-admin?version=1", "ACME/jira-admin"] {
        let (status, answer) = raw(store.settings.port, "GET", &format!("/v1/secrets/data/{odd}"), &[("X-Vault-Token", &**token)], "");
        assert!(status != 200 && !answer.contains("fake-"), "{odd}: {answer}");
    }

    // wrong passwords do not lock the right one out
    for _ in 0..7 {
        assert!(store.client().login("default", "fake-wrong").await.is_err());
    }
    store.login("default").await;

    // OpenBao keeps working after refusals
    write(&page, "other/after-refusals", "fake-after").await;
    assert_eq!("fake-after", read(&page, "other/after-refusals").await);
    assert_eq!(200, page.health().await);
    assert!(owner.problems.lock().unwrap().is_empty());
    host.stop().await;
}

fn site(record: &str, site: &str, only_new: bool) -> Change {
    Change::Site { record: record.into(), site: site.into(), only_new }
}

fn describe(record: &str, text: &str, only_new: bool) -> Change {
    Change::Describe { record: record.into(), text: text.into(), only_new }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_says_what_it_is_for() {
    if no_bao() {
        return;
    }
    let store = a_store().await;
    let owner = &store.owner;
    let host = store.start().await;
    let page = store.page(&host).await;
    write(&page, "acme/jira", "fake-jira").await;
    // a store of an older KeyKnock: the right to describe is missing, and comes with the next start
    let policy = page.get("sys/policies/acl/keyknock-tray").await.unwrap()["data"]["policy"].as_str().unwrap().to_owned();
    let older: Vec<_> = policy.lines().filter(|l| !l.contains("secrets/metadata/")).collect();
    assert_ne!(policy.lines().count(), older.len());
    page.must(Method::PUT, "sys/policies/acl/keyknock-tray", Some(&json!({ "policy": older.join("\n") }))).await.unwrap();
    host.stop().await;
    let host = store.start().await;
    let page = store.page(&host).await;
    // what the owner noted on the page of OpenBao stays
    page.post("secrets/metadata/acme/jira", json!({ "custom_metadata": { "until": "2027" } })).await.unwrap();
    let door = Door::new(&store.data).unwrap();
    let about = async |record: &str| door.list(&order("")).await.unwrap().into_iter().find(|r| r.name == record).unwrap().about;
    let change = async |changes: &[Change]| door.change(&order("tidy up"), changes).await;

    owner.change.lock().unwrap().replace(false);
    assert_eq!(Ok(ChangeOutcome::Refused(AccessKind::Denied)), change(&[describe("acme/jira", "Jira", false)]).await);
    assert_eq!(vec!["description of acme/jira: Jira"], owner.change_question());
    assert_eq!("", about("acme/jira").await);

    owner.change.lock().unwrap().replace(true);
    let done = |records: &[&str]| Ok(ChangeOutcome::Done(names(records)));
    assert_eq!(done(&["acme/jira"]), change(&[describe("acme/jira", " Jira of Acme,\n reads only, 5 € ", false)]).await);
    owner.change_question();
    assert_eq!("Jira of Acme, reads only, 5 €", about("acme/jira").await);
    let notes = page.get("secrets/metadata/acme/jira").await.unwrap()["data"]["custom_metadata"].clone();
    assert_eq!(json!({ "description": "Jira of Acme, reads only, 5 €", "until": "2027" }), notes);
    let line = &all_lines(&host).into_iter().find(|l| l.kind == AccessKind::Write && l.program == "kk test").unwrap();
    assert_eq!(("acme/jira (description)", "tidy up"), (&*line.secret, &*line.why));

    // a new value keeps it, and the question about the record shows it
    assert!(change(&[set("acme/jira", "fake-jira-2")]).await.is_ok());
    owner.change_question();
    let checked = door.check(&order(""), &names(&["acme/jira", "acme/none"])).await.unwrap();
    assert_eq!(vec!["Jira of Acme, reads only, 5 €", ""], checked.iter().map(|c| &*c.about).collect::<Vec<_>>());
    owner.first_is_fine.store(false, Ordering::SeqCst);
    owner.say(Answer::Once);
    same(values(&[("acme/jira#value", "fake-jira-2")]), door.read(&order(""), &names(&["acme/jira#value"])).await);
    assert_eq!("Jira of Acme, reads only, 5 €", owner.question().about["acme/jira"]);

    // the site is beside it, and in the question too
    let site_of = async |record: &str| door.list(&order("")).await.unwrap().into_iter().find(|r| r.name == record).unwrap().site;
    assert_eq!(done(&["acme/jira"]), change(&[site("acme/jira", " Jira.example.com/ ", false)]).await);
    assert_eq!(vec!["site of acme/jira: https://jira.example.com"], owner.change_question());
    assert_eq!(("https://jira.example.com", "Jira of Acme, reads only, 5 €"), (&*site_of("acme/jira").await, &*about("acme/jira").await));
    assert!(all_lines(&host).iter().any(|l| l.kind == AccessKind::Write && l.secret == "acme/jira (site)"));
    owner.say(Answer::Once);
    same(values(&[("acme/jira#value", "fake-jira-2")]), door.read(&order(""), &names(&["acme/jira#value"])).await);
    assert_eq!("https://jira.example.com", owner.question().sites["acme/jira"]);
    assert_eq!(done(&[]), change(&[site("acme/jira", "https://other.example.com", true)]).await);
    for wrong in ["https://me:secret@jira.example.com", "https://jira.example.com/?token=secret", "https://jira.example.com/#secret", "ftp://jira.example.com", "file:///secret", "not a secret"] {
        let Err(Error::BadInput(message)) = change(&[site("acme/jira", wrong, false)]).await else { panic!("{wrong}") };
        assert!(message.starts_with("a site is an address") && !message.contains("secret"), "{message}");
    }
    // anything can be written on the page of OpenBao
    page.must(Method::PATCH, "secrets/metadata/acme/jira", Some(&json!({ "custom_metadata": { "site": "javascript:alert(1)" } }))).await.unwrap();
    assert_eq!("", site_of("acme/jira").await);
    assert_eq!(done(&["acme/jira", "acme/jira"]), change(&[site("acme/jira", "http://10.0.0.5:8080", false), describe("acme/jira", "Jira", false)]).await);
    owner.change_question();
    assert_eq!(done(&["acme/jira"]), change(&[site("acme/jira", "", false)]).await);
    assert_eq!(vec!["no more the site of acme/jira: http://10.0.0.5:8080"], owner.change_question());

    // what it gives, too; and hiding that it gives everything is a line that weakens
    let access = |record: &str, text: &str| Change::Access { record: record.into(), access: text.into() };
    let access_of = async |record: &str| door.list(&order("")).await.unwrap().into_iter().find(|r| r.name == record).unwrap().access;
    assert_eq!(done(&["acme/jira"]), change(&[access("acme/jira", " Full control: all\n projects ")]).await);
    assert_eq!(vec!["access of acme/jira: Full control: all projects"], owner.change_question());
    assert_eq!("Full control: all projects", access_of("acme/jira").await);
    assert!(all_lines(&host).iter().any(|l| l.kind == AccessKind::Write && l.secret == "acme/jira (access)"));
    owner.say(Answer::Once);
    same(values(&[("acme/jira#value", "fake-jira-2")]), door.read(&order(""), &names(&["acme/jira#value"])).await);
    assert_eq!("Full control: all projects", owner.question().access["acme/jira"]);
    assert_eq!(done(&["acme/jira"]), change(&[access("acme/jira", "Read the issues")]).await);
    assert_eq!(vec!["!no more the access of acme/jira: Full control: all projects", "access of acme/jira: Read the issues"], owner.change_question());
    assert_eq!(done(&[]), change(&[access("acme/jira", "Read the issues")]).await);
    assert_eq!(done(&["acme/jira"]), change(&[access("acme/jira", "")]).await);
    assert_eq!(vec!["no more the access of acme/jira: Read the issues"], owner.change_question());
    for (wrong, why) in [(access("acme/jira", &"é".repeat(101)), "the access is too long: 101 letters"), (access("acme/none", "x"), "there is no record acme/none")] {
        let Err(Error::BadInput(message)) = change(&[wrong]).await else { panic!("{why}") };
        assert!(message.starts_with(why), "{message}");
    }
    assert!(matches!(change(&[set("acme/new", "fake-new"), access("acme/new", "with fake-new")]).await, Err(Error::BadInput(message)) if message.contains("has a secret value in it")));

    // the comments of a project fill only what is empty; a new record gets its own with the value
    let order_of_project = [set("acme/wiki", "fake-wiki"), describe("acme/wiki", "Wiki", true), describe("acme/jira", "other words", true), describe("acme/none", "nothing there", true)];
    assert_eq!(done(&["acme/wiki", "acme/wiki"]), change(&order_of_project).await);
    assert_eq!(vec!["new record: acme/wiki#value", "description of acme/wiki: Wiki"], owner.change_question());
    assert_eq!(done(&[]), change(&order_of_project[1..]).await);
    assert!(owner.changes.lock().unwrap().is_empty());

    // both texts are shown when one takes the place of the other, and an empty one removes it
    assert_eq!(done(&["acme/wiki"]), change(&[describe("acme/wiki", "Wiki, admin", false)]).await);
    assert_eq!(vec!["no more the description of acme/wiki: Wiki", "description of acme/wiki: Wiki, admin"], owner.change_question());
    assert_eq!(done(&["acme/jira"]), change(&[describe("acme/jira", "", false)]).await);
    owner.change_question();
    assert_eq!("", about("acme/jira").await);
    assert_eq!("2027", page.get("secrets/metadata/acme/jira").await.unwrap()["data"]["custom_metadata"]["until"]);

    // what the owner writes on the page while the question is open stays
    let on_page = async |text: &str| drop(page.post("secrets/metadata/acme/jira", json!({ "custom_metadata": { "description": text } })).await.unwrap());
    let changed = while_open(owner, &door, describe("acme/jira", "of a project", true), on_page("of the owner")).await;
    assert_eq!(done(&[]), changed);
    let changed = while_open(owner, &door, describe("acme/jira", "x", false), on_page("newer")).await;
    assert!(matches!(changed, Err(Error::State(text)) if text.contains("meanwhile")));
    assert_eq!("newer", about("acme/jira").await);
    owner.changes.lock().unwrap().clear();
    // other settings of a record are not called a description, not even when the page sends it with them
    for settings in [json!({ "max_versions": 7 }), json!({ "max_versions": 8, "custom_metadata": { "description": "newer" } }), json!({ "custom_metadata": { "description": "newer", "until": "2028" } })] {
        page.post("secrets/metadata/acme/jira", settings).await.unwrap();
        assert_eq!("acme/jira (metadata)", all_lines(&host).into_iter().find(|l| l.kind == AccessKind::Write).unwrap().secret);
    }

    // nothing of this can be meant, so nobody is asked
    let long = "é".repeat(257);
    for bad in [
        vec![describe("acme/none", "x", false)],
        vec![describe("acme", "x", false)],
        vec![describe("acme/jira", &long, false)],
        vec![describe("acme/jira", "a", false), describe("acme/jira", "b", false)],
        vec![set("acme/new", "fake-secret"), describe("acme/new", "the value is fake-secret", false)],
    ] {
        let text = change(&bad).await.unwrap_err().to_string();
        assert!(!text.contains("fake-secret"), "{text}");
    }
    assert!(owner.changes.lock().unwrap().is_empty());
    // the longest one that fits
    assert!(change(&[describe("acme/jira", &long[2..], false)]).await.is_ok());

    // no program can write one by itself
    let body = json!({ "custom_metadata": { "description": "x" } });
    for bao in [store.login("default").await, store.tray().await] {
        assert!(bao.must(Method::PATCH, "secrets/metadata/acme/wiki", Some(&body)).await.is_err());
    }
    assert_eq!("Wiki, admin", about("acme/wiki").await);
    host.stop().await;
}

#[test]
fn a_change_never_prints_its_value() {
    let change = Change::Set { secret: "acme/jira#password".into(), value: Zeroizing::new("fake-value".into()) };
    assert_eq!("[Set acme/jira#password]", format!("{:?}", [change]));
}
