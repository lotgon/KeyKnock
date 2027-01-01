//! Who asks, the questions and the permissions, with a real OpenBao. Other programs are copies of this one.

mod common;

use common::*;
use keyknock_core::*;
use reqwest::Method;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Not a test: what a copy of this program does, see [`Program::get`].
#[test]
fn a_program_that_reads() {
    use std::io::{Read, Write};
    let Ok(address) = std::env::var("KEYKNOCK_TEST_ADDRESS") else { return };
    let var = |name| std::env::var(name).unwrap();
    let mut stream = std::net::TcpStream::connect(&address).unwrap();
    let request = format!(
        "GET /v1/secrets/data/{} HTTP/1.1\r\nHost: x\r\nX-Vault-Token: {}\r\nX-KeyKnock-Program: Codex\r\nConnection: close\r\n\r\n",
        var("KEYKNOCK_TEST_RECORD"), var("KEYKNOCK_TEST_TOKEN"));
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    println!("STATUS={}=", answer.split(' ').nth(1).unwrap());
}

struct Program {
    exe: PathBuf,
    address: String,
    token: String,
}

impl Program {
    fn copy(folder: &Path, name: &str, store: &Store, token: &str) -> Program {
        std::fs::create_dir_all(folder).unwrap();
        let exe = folder.join(if cfg!(windows) { format!("{name}.exe") } else { name.into() });
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        Program { exe, address: format!("127.0.0.1:{}", store.settings.port), token: token.into() }
    }

    fn app(&self) -> String {
        self.exe.display().to_string()
    }

    /// The HTTP status. `shell`: started by a shell.
    async fn get_through(&self, record: &str, shell: bool) -> String {
        let mut command = match (shell, cfg!(windows)) {
            (false, _) => Command::new(&self.exe),
            (true, true) => {
                let mut c = Command::new("cmd");
                c.arg("/c").arg(&self.exe);
                c
            }
            (true, false) => {
                let mut c = Command::new("sh");
                c.args(["-c", "\"$0\" \"$@\"; exit $?"]).arg(&self.exe); // the second command keeps the shell there
                c
            }
        };
        command.args(["a_program_that_reads", "--exact", "--nocapture"]);
        command.env("KEYKNOCK_TEST_ADDRESS", &self.address).env("KEYKNOCK_TEST_RECORD", record).env("KEYKNOCK_TEST_TOKEN", &self.token);
        let output = tokio::task::spawn_blocking(move || command.output()).await.unwrap().unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        text.split('=').nth(1).unwrap_or(&text).into()
    }

    async fn get(&self, record: &str) -> String {
        self.get_through(record, false).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_read_asks_and_the_answer_is_remembered() {
    if no_bao() {
        return;
    }
    let store = Store::new(5).await;
    let owner = &store.owner;
    let host = store.start().await;
    let page = store.page(&host).await;
    for record in ["acme/jira", "acme/gitlab", "acme/mail"] {
        write(&page, record, &format!("fake-{record}")).await;
    }
    let client = store.login("default").await;
    let token = client.token.clone().unwrap();
    let one = Program::copy(&store.root.join("a"), "agentone", &store, &token);
    let two = Program::copy(&store.root.join("a"), "agenttwo", &store, &token);
    let namesake = Program::copy(&store.root.join("b"), "agentone", &store, &token);

    // no: nothing is given. The name it gives itself is only what it says; question, answer and read share an id
    owner.say(Answer::Deny);
    assert_eq!("500", one.get("acme/jira").await);
    let q = owner.question();
    assert_eq!((one.app(), "Codex", false, true), (q.app.clone(), &*q.program, q.every_time, q.may_remember));
    assert!(q.chain.starts_with("agentone < "), "{}", q.chain);
    assert_eq!(["acme/jira"], *q.records);
    assert_eq!([AccessKind::Denied, AccessKind::Ask], *kinds(&host, 2));
    owner.say(Answer::Once);
    assert_eq!("200", one.get("acme/jira").await);
    owner.question();
    let lines = host.history.last(3).unwrap();
    assert_eq!([AccessKind::Read, AccessKind::Allowed, AccessKind::Ask], *kinds(&host, 3));
    assert!(lines[0].request_id.is_some());
    assert_eq!((true, false, None), (lines[0].asked, lines[0].always, lines[0].until));
    assert!(!host.is_covered(&lines[0]));
    assert!(lines.iter().all(|e| (&e.request_id, &e.app, &*e.program) == (&lines[0].request_id, &one.app(), "Codex")), "{lines:?}");

    // once is once; always is always, for this program and this record
    owner.say(Answer::Always);
    assert_eq!("200", one.get("acme/jira").await);
    owner.question();
    assert!(host.history.last(2).unwrap()[1].always);
    owner.say(Answer::Deny);
    assert_eq!("200", one.get("acme/jira").await);
    assert_eq!("200", one.get_through("acme/jira", true).await);
    let by_permission = host.history.last(1).unwrap().remove(0);
    assert_eq!((AccessKind::Read, false, true, None), (by_permission.kind, by_permission.asked, by_permission.always, by_permission.until));
    assert!(host.is_covered(&by_permission));
    let chain = by_permission.chain.clone();
    assert!(chain.starts_with(if cfg!(windows) { "agentone < cmd < " } else { "agentone < " }), "{chain}");
    owner.no_question();
    for (program, record) in [(&two, "acme/jira"), (&namesake, "acme/jira"), (&one, "acme/gitlab")] {
        assert_eq!("500", program.get(record).await);
        let q = owner.question();
        assert_eq!((program.app(), vec![record.to_owned()]), (q.app, q.records));
    }

    // a name that would be a pattern is refused, and nobody is asked
    owner.say(Answer::Always);
    for pattern in ["acme/*", "*", "acme/j*"] {
        assert_eq!("500", one.get(pattern).await);
    }
    owner.no_question();
    assert_eq!(1, host.permissions().len());

    // an hour: for this program too, and not kept
    owner.say(Answer::SecretForAnHour);
    assert_eq!("200", two.get("acme/gitlab").await);
    owner.question();
    owner.say(Answer::Deny);
    assert_eq!("200", two.get("acme/gitlab").await);
    owner.no_question();
    let by_hour = host.history.last(1).unwrap().remove(0);
    assert_eq!((AccessKind::Read, false, false, true), (by_hour.kind, by_hour.asked, by_hour.always, by_hour.until.is_some()));
    assert_eq!("500", one.get("acme/gitlab").await);
    owner.question();
    owner.say(Answer::Always);
    assert_eq!("200", one.get("acme/gitlab").await);
    owner.question();

    // an ask rule is stronger, and there is no "always" for it
    setup::write_ask_rules(&page, &["acme/jira".into()]).await.unwrap();
    for _ in 0..2 {
        assert_eq!("200", one.get("acme/jira").await);
        assert!(owner.question().every_time);
        let e = host.history.last(1).unwrap().remove(0);
        assert_eq!((true, false, false), (e.asked, e.always, host.is_covered(&e)));
    }
    setup::write_ask_rules(&page, &[]).await.unwrap();
    owner.say(Answer::Deny);
    assert_eq!("200", one.get("acme/jira").await);
    owner.no_question();
    assert_eq!(3, host.permissions().len());

    // no program may read or write the permissions
    let tray = store.tray().await;
    let nothing = json!({ "data": {} });
    assert_eq!(403, client.send(Method::GET, setup::PERMISSIONS_PATH, None).await.unwrap().0);
    assert_eq!(403, client.send(Method::POST, setup::PERMISSIONS_PATH, Some(&nothing)).await.unwrap().0);
    assert_eq!(500, tray.send(Method::POST, setup::PERMISSIONS_PATH, Some(&nothing)).await.unwrap().0);
    host.stop().await;

    // after a restart the lasting ones are there, the hour is over
    let host = store.start().await;
    let lasting: Vec<_> = host.permissions().into_iter().map(|p| (p.app, p.record)).collect();
    assert_eq!(vec![(one.app(), "acme/gitlab".into()), (one.app(), "acme/jira".into())], lasting);
    assert_eq!("200", one.get("acme/jira").await);
    owner.no_question();

    // one is taken back: the next read of the same login asks, the other permission stays
    host.take_back_for(&by_permission).await.unwrap();
    assert!(!host.is_covered(&by_permission));
    let last = host.history.last(1).unwrap().remove(0);
    assert_eq!((AccessKind::TakenBack, "acme/jira", one.app()), (last.kind, &*last.secret, last.app));
    assert_eq!("500", one.get("acme/jira").await);
    owner.question();
    assert_eq!("200", one.get("acme/gitlab").await);
    owner.no_question();

    // the owner removes the rest on the OpenBao page: it holds for the very next read
    let page = store.page(&host).await;
    setup::write_permissions(&page, &[], &Default::default()).await.unwrap();
    assert_eq!("500", one.get("acme/gitlab").await);
    owner.question();

    // the same program asks twice: the answer to one question closes the other
    *owner.answer.lock().unwrap() = None;
    let both = async { tokio::join!(one.get("acme/mail"), one.get("acme/mail")) };
    let answered = async {
        while owner.open.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let first = owner.open.lock().unwrap().remove(0);
        first.reply.send(Answer::Always);
    };
    let (both, ()) = tokio::join!(both, answered);
    assert_eq!(("200".into(), "200".into()), both);
    // only one of them was answered
    let mut reads: Vec<_> = host.history.last(6).unwrap().into_iter().filter(|e| e.kind == AccessKind::Read).map(|e| (e.asked, e.always)).collect();
    reads.sort();
    assert_eq!([(false, true), (true, false)], *reads);
    assert!(owner.open.lock().unwrap().remove(0).reply.is_closed());
    assert_eq!(vec!["acme/mail"], host.permissions().iter().map(|p| &*p.record).collect::<Vec<_>>());
    owner.asked.lock().unwrap().clear();

    // several records of one process: one question
    let client = store.login("default").await;
    owner.say(Answer::Once);
    let values = tokio::join!(read(&client, "acme/gitlab"), read(&client, "acme/jira"));
    assert_eq!(("fake-acme/gitlab".into(), "fake-acme/jira".into()), values);
    assert_eq!(["acme/gitlab", "acme/jira"], *owner.question().records);
    // also when they come one after the other
    let later = async |after, record| {
        tokio::time::sleep(Duration::from_millis(after)).await;
        read(&client, record).await
    };
    let values = tokio::join!(later(0, "acme/gitlab"), later(200, "acme/jira"), later(400, "acme/none"));
    assert_eq!(("fake-acme/gitlab".into(), "fake-acme/jira".into(), "404".into()), values);
    assert_eq!(["acme/gitlab", "acme/jira", "acme/none"], *owner.question().records);

    // more records than the owner can look through: only some are asked about, the rest is refused at once
    let many: Vec<_> = (0..90).map(|i| format!("acme/many-{i}")).collect();
    let statuses = futures_util::future::join_all(many.iter().map(|record| read(&client, record))).await;
    assert!(owner.asked.lock().unwrap().drain(..).all(|q| q.records.len() <= 50));
    assert!(statuses.iter().any(|s| *s == "500"), "{statuses:?}");

    // OpenBao does not take the list: the answer holds once and the owner is told
    let policy = async |permissions: &str| {
        let text = format!(r#"path "keyknock/data/ask" {{ capabilities = ["create", "read", "update"] }}
            path "keyknock/data/permissions" {{ capabilities = [{permissions}] }}
            path "secrets/subkeys/*" {{ capabilities = ["read"] }}"#);
        page.must(Method::PUT, "sys/policies/acl/keyknock-tray", Some(&json!({ "policy": text }))).await.unwrap();
    };
    policy(r#""read""#).await;
    owner.say(Answer::Always);
    assert_eq!("200", two.get("acme/jira").await);
    assert!(owner.problems.lock().unwrap().remove(0).contains("holds only once"));
    // taken back meanwhile: it holds at once, and does not come back with the old list
    assert!(host.take_back(&host.permissions()[0]).await.is_err());
    assert!(host.permissions().is_empty());
    host.reload_rules().await.unwrap();
    assert!(host.permissions().is_empty());
    assert_eq!(1, setup::read_permissions(&page).await.unwrap().len());
    policy(r#""create", "read", "update""#).await;
    host.reload_rules().await.unwrap();
    assert!(setup::read_permissions(&page).await.unwrap().is_empty());
    // a store of an older KeyKnock: its account may not keep permissions
    policy(r#""deny""#).await;
    host.stop().await;

    // the next start gives the account the right by itself
    let host = store.start().await;
    owner.asked.lock().unwrap().clear();
    assert_eq!("200", two.get("acme/jira").await);
    assert!(owner.question().may_remember);
    assert_eq!(1, host.permissions().len());
    assert!(!std::fs::read_to_string(store.data.history_file()).unwrap().contains("fake-"));
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_openbao_that_does_not_answer_is_started_again() {
    if no_bao() {
        return;
    }
    let store = Store::new(60).await;
    let owner = &store.owner;
    let host = store.start().await;
    let page = store.page(&host).await;
    write(&page, "acme/prod-db", "fake-prod-pass").await;
    setup::write_ask_rules(&page, &["*/prod-*".into()]).await.unwrap();
    let client = store.login("default").await;

    // a question that waits for the owner is not a hang
    let answered = async {
        while owner.open.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(client.answers(Duration::from_secs(2)).await);
        // also not for the login that KeyKnock tries itself, 5 seconds after the start
        let (password, limit) = (json!({ "password": "x" }), Duration::from_secs(2));
        let login = client.send(Method::POST, "auth/userpass/login/somebody", Some(&password));
        assert_eq!(400, tokio::time::timeout(limit, login).await.unwrap().unwrap().0);
        tokio::time::sleep(Duration::from_secs(6)).await;
        let question = owner.open.lock().unwrap().remove(0);
        question.reply.send(Answer::Once);
    };
    assert_eq!("fake-prod-pass", tokio::join!(read(&client, "acme/prod-db"), answered).0);
    assert!(owner.problems.lock().unwrap().is_empty());
    let logins: Vec<_> = all_lines(&host).into_iter().filter(|e| e.kind == AccessKind::LoginFailed).map(|e| e.who).collect();
    assert_eq!(["somebody"], *logins, "KeyKnock's own try is not in the history");

    // it hangs: started again, with the same store, and said once
    let before = host.bao_pid();
    freeze(before);
    assert!(!client.answers(Duration::from_secs(1)).await);
    let order = Order { client: "default".into(), ..Default::default() };
    let door = Door::new(&store.data).unwrap();
    let read_meanwhile = tokio::spawn(async move { door.read(&order, &["acme/prod-db".into()]).await });
    for _ in 0..600 {
        if !owner.problems.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(owner.problems.lock().unwrap()[0].contains("does not answer"));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    client.wait_for(&[200]).await.unwrap();
    assert_ne!(before, host.bao_pid());
    // the read that got nothing meanwhile has its line
    assert!(read_meanwhile.await.unwrap().is_err());
    let line = &all_lines(&host)[0];
    assert_eq!((AccessKind::Failed, "acme/prod-db", "default"), (line.kind, &*line.secret, &*line.who));
    owner.say(Answer::Once);
    assert_eq!("fake-prod-pass", read(&client, "acme/prod-db").await);
    assert_eq!(1, owner.problems.lock().unwrap().len());
    host.stop().await;
}

/// Until so many questions are open.
async fn open_questions(owner: &Owner, count: usize) {
    for _ in 0..200 {
        if owner.open.lock().unwrap().len() == count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("not {count} open questions: {:?}", owner.open.lock().unwrap());
}

/// Until it is so, for 10 seconds.
async fn soon(what: impl Fn() -> bool) {
    for _ in 0..200 {
        if what() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("it never came");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_question_stays_when_the_program_gives_up() {
    if no_bao() {
        return;
    }
    let store = Store::new(0).await; // no time limit
    let owner = &store.owner;
    let host = store.start().await;
    let page = store.page(&host).await;
    for record in ["acme/jira", "acme/gitlab"] {
        write(&page, record, "fake-1").await;
    }
    let order = || Order { client: "default".into(), ..Default::default() };
    let door = std::sync::Arc::new(Door::new(&store.data).unwrap());
    let ask = |record: &str| {
        let (door, order, record) = (door.clone(), order(), record.to_owned());
        tokio::spawn(async move { door.read(&order, &[record]).await })
    };

    // the program ends: the question stays, and says that nobody waits
    let first = ask("acme/jira");
    open_questions(owner, 1).await;
    assert!(!owner.open.lock().unwrap()[0].waits.is_over());
    first.abort();
    soon(|| owner.open.lock().unwrap()[0].waits.is_over()).await;
    assert!(!owner.open.lock().unwrap()[0].reply.is_closed());

    // about something else: both stay. The same again: the new question takes the place of the old one
    let other = ask("acme/gitlab");
    open_questions(owner, 2).await;
    let again = ask("acme/jira");
    open_questions(owner, 3).await;
    let is_closed: Vec<_> = owner.open.lock().unwrap().iter().map(|q| q.reply.is_closed()).collect();
    assert_eq!([true, false, false], *is_closed);
    let last = owner.open.lock().unwrap().pop().unwrap();
    last.reply.send(Answer::Always);
    assert!(matches!(again.await.unwrap(), Ok(ReadOutcome::Values(_))));

    // an answer that comes too late for the program still counts for the next read
    other.abort();
    soon(|| owner.open.lock().unwrap()[1].waits.is_over()).await;
    let late = owner.open.lock().unwrap().pop().unwrap();
    late.reply.send(Answer::Always);
    soon(|| host.permissions().len() == 2).await;
    owner.open.lock().unwrap().clear();
    owner.asked.lock().unwrap().clear();
    assert!(matches!(ask("acme/gitlab").await.unwrap(), Ok(ReadOutcome::Values(_))));
    owner.no_question();

    // while the owner thinks about one record, the permission for the other is taken back: it is asked about too
    host.take_back(&host.permissions()[0]).await.unwrap(); // acme/gitlab
    let both = tokio::spawn({
        let (door, order) = (door.clone(), order());
        async move { door.read(&order, &["acme/gitlab".into(), "acme/jira".into()]).await }
    });
    open_questions(owner, 1).await;
    host.take_back(&host.permissions()[0]).await.unwrap(); // acme/jira
    let question = owner.open.lock().unwrap().pop().unwrap();
    assert_eq!(["acme/gitlab"], *question.records);
    question.reply.send(Answer::Once);
    open_questions(owner, 1).await;
    let question = owner.open.lock().unwrap().pop().unwrap();
    assert_eq!(["acme/jira"], *question.records);
    question.reply.send(Answer::Deny);
    assert!(matches!(both.await.unwrap(), Ok(ReadOutcome::Refused(refused)) if refused == [("acme/jira".into(), AccessKind::Denied)]));

    // a change that nobody waits for makes room for the next one
    *owner.keep_changes.lock().unwrap() = true;
    let change = |pattern: &str| {
        let (door, order, change) = (door.clone(), order(), Change::AskAdd(pattern.into()));
        tokio::spawn(async move { door.change(&order, &[change]).await })
    };
    let first = change("acme/a*");
    soon(|| owner.open_changes.lock().unwrap().len() == 1).await;
    first.abort();
    soon(|| owner.open_changes.lock().unwrap()[0].waits.is_over()).await;
    assert!(!owner.open_changes.lock().unwrap()[0].reply.is_closed());
    let second = change("acme/b*");
    soon(|| owner.open_changes.lock().unwrap().len() == 2).await;
    assert!(owner.open_changes.lock().unwrap()[0].reply.is_closed());
    let question = owner.open_changes.lock().unwrap().pop().unwrap();
    question.reply.send(true);
    assert!(matches!(second.await.unwrap(), Ok(ChangeOutcome::Done(_))));
    soon(|| host.ask_rules() == ["acme/b*"]).await; // read again in the background; a read of a record waits for that
    host.stop().await;
}

/// OpenBao itself gives up after 90 seconds when nobody tells it not to.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes eleven minutes"]
async fn an_answer_may_take_long() {
    if no_bao() {
        return;
    }
    let store = Store::new(0).await;
    let host = store.start().await;
    write(&store.page(&host).await, "acme/jira", "fake-1").await;
    let client = store.login("default").await;
    let door = Door::new(&store.data).unwrap();
    let order = Order { client: "default".into(), folder: "C:/elsewhere".into(), ..Default::default() };
    let secrets = ["acme/jira#value".to_owned()];
    // a client without a time limit of its own; ours has 300 seconds
    let (port, token) = (store.settings.port, client.token.clone().unwrap());
    let direct = tokio::task::spawn_blocking(move || raw(port, "GET", "/v1/secrets/data/acme/jira", &[("X-Vault-Token", &token)], ""));
    let answered = async {
        open_questions(&store.owner, 1).await; // both reads are of one process
        tokio::time::sleep(Duration::from_secs(660)).await;
        store.owner.open.lock().unwrap().drain(..).for_each(|q| q.reply.send(Answer::Once));
    };
    let (direct, through_door, ()) = tokio::join!(direct, door.read(&order, &secrets), answered);
    let (status, body) = direct.unwrap();
    assert!(status == 200 && body.contains("fake-1"), "{status} {body}");
    assert!(matches!(through_door, Ok(ReadOutcome::Values(_))));
    host.stop().await;
}

/// The real hang can not be made at will: here the process stands still, so it takes connections and never answers.
#[cfg(windows)]
fn freeze(pid: u32) {
    // NtSuspendProcess, without `unsafe` here
    let script = format!(
        "$f = Add-Type -PassThru -Name N -Namespace T -MemberDefinition '[DllImport(\"ntdll.dll\")] public static extern int NtSuspendProcess(IntPtr p);'; \
         exit $f::NtSuspendProcess((Get-Process -Id {pid}).Handle)");
    assert!(Command::new("powershell").args(["-NoProfile", "-Command", &script]).status().unwrap().success());
}

#[cfg(unix)]
fn freeze(pid: u32) {
    let pid = pid.to_string();
    assert!(Command::new("kill").args(["-STOP", &pid]).status().unwrap().success());
    // the signal needs a moment until every thread stands still
    let is_stopped = || Command::new("ps").args(["-o", "state=", "-p", &pid]).output().unwrap().stdout.trim_ascii().starts_with(b"T");
    assert!((0..100).any(|_| is_stopped() || { std::thread::sleep(Duration::from_millis(20)); false }));
}
