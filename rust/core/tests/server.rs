//! The client for an OpenBao that somebody else runs, against a second real one: the table in `aidoc/external.md`.

mod common;

use common::{Store, all_lines, impostor, no_bao, write};
use keyknock_core::server::{Kv, Login, Place, Problem, Server, Session, ca_certificates};
use keyknock_core::{AccessKind, Answer, BaoClient, Change, Door, Error, Host, Order, Permission, ReadOutcome, ServerInfo, VarState, setup};
use reqwest::Method;
use serde_json::{Value, json};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use zeroize::Zeroizing;

const ROOT: &str = "made-up-root";
const PASSWORD: &str = "made-up-password";

/// Another OpenBao, with nothing in common with KeyKnock's own.
struct Foreign {
    process: Child,
    port: u16,
    _folder: tempfile::TempDir,
}

impl Drop for Foreign {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Foreign {
    fn start(args: impl Fn(&Path, u16) -> Vec<String>) -> Foreign {
        let folder = tempfile::tempdir().unwrap();
        let port = setup::free_port();
        let mut command = Command::new(setup::find_bao(None).unwrap());
        command.arg("server").args(args(folder.path(), port)).current_dir(folder.path()).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        // nothing of the person who runs the tests may get in, or be written to
        for (name, _) in std::env::vars_os().filter(|(name, _)| ["BAO_", "VAULT_"].iter().any(|p| name.to_string_lossy().starts_with(p))) {
            command.env_remove(name);
        }
        command.env("HOME", folder.path()).env("USERPROFILE", folder.path());
        Foreign { process: command.spawn().unwrap(), port, _folder: folder }
    }

    /// Open and with a root token, in memory only.
    fn dev(more: &[&str]) -> Foreign {
        Foreign::start(|_, port| {
            let mut args = vec!["-dev".into(), "-dev-no-store-token".into(), format!("-dev-root-token-id={ROOT}"), format!("-dev-listen-address=127.0.0.1:{port}")];
            args.extend(more.iter().map(|a| a.to_string()));
            args
        })
    }

    /// As it comes: nobody has set it up.
    fn new() -> Foreign {
        Foreign::start(|folder, port| {
            let config = folder.join("bao.hcl");
            std::fs::write(&config, format!("storage \"inmem\" {{}}\nlistener \"tcp\" {{\n address = \"127.0.0.1:{port}\"\n tls_disable = true\n}}\n")).unwrap();
            vec![format!("-config={}", config.display())]
        })
    }

    /// With two mounts, "team" (version 2) and "old" (version 1), the same record in both, and the user "me" who may only read acme/*.
    async fn with_records() -> (Foreign, BaoClient) {
        let foreign = Foreign::dev(&[]);
        let mut owner = BaoClient::new(format!("http://127.0.0.1:{}", foreign.port));
        owner.token = Some(Zeroizing::new(ROOT.into()));
        owner.wait_for(&[200]).await.unwrap();
        for (mount, version) in [("team", "2"), ("old", "1")] {
            owner.post(&format!("sys/mounts/{mount}"), json!({ "type": "kv", "options": { "version": version } })).await.unwrap();
        }
        let record = json!({ "token": "made-up-1", "port": 5 });
        // a new mount needs a moment before it takes writes
        for attempt in 0.. {
            match owner.post("team/data/acme/jira", json!({ "data": record })).await {
                Ok(_) => break,
                Err(x) => assert!(attempt < 50, "{x}"),
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        owner.post("old/acme/jira", record).await.unwrap();
        let read = r#"path "team/data/acme/*" { capabilities = ["read"] } path "old/acme/*" { capabilities = ["read"] }"#;
        let look = format!(r#"{read} path "team/subkeys/acme/*" {{ capabilities = ["read"] }}"#);
        for (name, policy) in [("reads", read), ("looks", &look)] {
            owner.post(&format!("sys/policies/acl/{name}"), json!({ "policy": policy })).await.unwrap();
        }
        owner.post("sys/auth/userpass", json!({ "type": "userpass" })).await.unwrap();
        owner.post("auth/userpass/users/me", json!({ "password": PASSWORD, "token_policies": "reads" })).await.unwrap();
        (foreign, owner)
    }

    fn place(&self) -> Place {
        Place { address: format!("http://127.0.0.1:{}", self.port), mount: "team".into(), folder: "acme".into(), ..Place::default() }
    }

    fn server(&self) -> Server {
        Server::new(self.place()).unwrap()
    }
}

fn token(text: &str) -> Login {
    Login::Token(Zeroizing::new(text.into()))
}

fn password(user: &str, password: &str) -> Login {
    Login::Password { user: user.into(), password: Zeroizing::new(password.into()) }
}

/// Another login of the server, made by its owner.
async fn new_token(owner: &BaoClient, options: Value) -> String {
    owner.post("auth/token/create", options).await.unwrap()["auth"]["client_token"].as_str().unwrap().into()
}

async fn problem(server: &Server, login: &Login) -> Problem {
    server.login(login).await.err().expect("no login")
}

async fn value(session: &Session, record: &str) -> Result<String, Problem> {
    session.read(record).await.map(|fields| fields["token"].to_string())
}

#[tokio::test]
async fn reads_with_a_password_and_with_a_token() {
    if no_bao() {
        return;
    }
    let (foreign, owner) = Foreign::with_records().await;
    let server = foreign.server();
    assert_eq!(Ok(()), server.state().await);

    let me = server.login(&password("me", PASSWORD)).await.unwrap();
    assert_eq!("me", me.who);
    let fields = me.read("jira").await.unwrap();
    assert_eq!(("made-up-1", "5"), (fields["token"].as_str(), fields["port"].as_str()));
    assert_eq!(Err(Problem::Missing), value(&me, "nothing").await);
    owner.must(Method::DELETE, "team/data/acme/jira", None).await.unwrap();
    // OpenBao compares the time of the deletion with its clock, and in Windows this stands still for up to 16 ms
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(Err(Problem::Missing), value(&me, "jira").await, "deleted");

    // a name must not lead out of its folder, here to a path that every login may read
    for name in ["../../../auth/token/lookup-self", "..", ".", "", "/jira", "x/../jira"] {
        assert_eq!(Err(Problem::Missing), me.read(name).await.map(|_| ()), "{name:?}");
        assert_eq!(Err(Problem::Missing), me.may_read(name).await, "{name:?}");
        assert_eq!(Err(Problem::Missing), me.fields(name).await, "{name:?}");
        assert_eq!(Err(Problem::Missing), me.kv(name).await, "{name:?}");
    }

    // the same record in an old store
    let old = Server::new(Place { mount: "/old/".into(), kv: Kv::V1, ..foreign.place() }).unwrap();
    let given = new_token(&owner, json!({ "policies": ["reads"], "display_name": "laptop" })).await;
    let session = old.login(&token(&given)).await.unwrap();
    assert_eq!("token-laptop", session.who);
    assert_eq!(Ok("made-up-1".into()), value(&session, "jira").await);
    assert_eq!(Err(Problem::Missing), value(&session, "nothing").await);

    // the owner's token stays when KeyKnock is done with it, its own login does not
    session.end().await;
    assert!(server.login(&token(&given)).await.is_ok());
    let accessors = async || owner.must(Method::from_bytes(b"LIST").unwrap(), "auth/token/accessors", None).await.unwrap()["data"]["keys"].as_array().unwrap().len();
    let before = accessors().await;
    me.end().await;
    assert_eq!(before - 1, accessors().await);
}

#[tokio::test]
async fn says_what_it_knows_before_a_read() {
    if no_bao() {
        return;
    }
    let (foreign, owner) = Foreign::with_records().await;
    let server = foreign.server();
    let reads = server.login(&password("me", PASSWORD)).await.unwrap();
    assert_eq!(Ok(Some(true)), reads.may_read("jira").await);
    assert_eq!(Ok(Some(Kv::V2)), reads.kv("jira").await);
    assert_eq!(Ok(None), reads.fields("jira").await, "that needs a right of its own");

    let looks = server.login(&token(&new_token(&owner, json!({ "policies": ["looks"] })).await)).await.unwrap();
    assert_eq!(Ok(Some(vec!["port".into(), "token".into()])), looks.fields("jira").await);
    assert_eq!(Err(Problem::Missing), looks.fields("nothing").await);

    // names that look different in a URL
    owner.post("team/data/Caf%C3%A9%20%2B1/jira", json!({ "data": { "token": "made-up-2" } })).await.unwrap();
    owner.post("sys/policies/acl/office", json!({ "policy": "path \"team/data/Café +1/*\" { capabilities = [\"read\"] }" })).await.unwrap();
    let office = Server::new(Place { folder: "Café +1".into(), ..foreign.place() }).unwrap();
    let office = office.login(&token(&new_token(&owner, json!({ "policies": ["office"] })).await)).await.unwrap();
    assert_eq!(Ok(Some(true)), office.may_read("jira").await);
    assert_eq!(Ok(Some(Kv::V2)), office.kv("jira").await);
    assert_eq!(Ok("made-up-2".into()), value(&office, "jira").await);

    // the version is found out also when the wrong one is set
    let old = Server::new(Place { mount: "old".into(), ..foreign.place() }).unwrap().login(&password("me", PASSWORD)).await.unwrap();
    assert_eq!(Ok(Some(Kv::V1)), old.kv("jira").await);

    let other = Server::new(Place { folder: "other".into(), ..foreign.place() }).unwrap();
    assert_eq!(Ok(Some(false)), other.login(&password("me", PASSWORD)).await.unwrap().may_read("jira").await);

    // a login that may not even ask about itself
    let bare = new_token(&owner, json!({ "policies": ["reads"], "no_default_policy": true })).await;
    let bare_there = other.login(&token(&bare)).await.unwrap();
    let bare = server.login(&token(&bare)).await.unwrap();
    assert_eq!("", bare.who);
    assert_eq!(Ok(None), bare.may_read("jira").await);
    assert_eq!(Ok(Some(Kv::V2)), bare.kv("jira").await);
    assert_eq!(Ok("made-up-1".into()), value(&bare, "jira").await);
    assert_eq!(Err(Problem::EndedOrNotAllowed), value(&bare_there, "jira").await);
}

#[tokio::test]
async fn lists_what_the_server_tells() {
    if no_bao() {
        return;
    }
    let (foreign, owner) = Foreign::with_records().await;
    let server = foreign.server();
    let list = async |server: &Server, login: &Login| server.login(login).await.unwrap().list().await;
    assert_eq!(Err(Problem::NotAllowed), list(&server, &password("me", PASSWORD)).await, "that needs a right of its own");

    for path in ["team/data/acme/deep/er/mail", "team/data/acme/closed/x", "team/data/other/y"] {
        owner.post(path, json!({ "data": { "token": "made-up-2" } })).await.unwrap();
    }
    owner.post("old/acme/deep/mail", json!({ "token": "made-up-2" })).await.unwrap();
    let policy = r#"path "+/metadata/acme/*" { capabilities = ["list"] } path "old/acme/*" { capabilities = ["list"] } path "team/metadata/acme/closed/*" { capabilities = ["deny"] }"#;
    owner.post("sys/policies/acl/lists", json!({ "policy": policy })).await.unwrap();
    let lists = token(&new_token(&owner, json!({ "policies": ["lists"] })).await);
    let listed = list(&server, &lists).await.unwrap();
    assert_eq!((&["deep/er/mail", "jira"][..], true), (&listed.names.iter().map(|n| &**n).collect::<Vec<_>>()[..], listed.is_more));

    let old = Server::new(Place { mount: "old".into(), kv: Kv::V1, ..foreign.place() }).unwrap();
    let listed = list(&old, &lists).await.unwrap();
    assert_eq!((&["deep/mail", "jira"][..], false), (&listed.names.iter().map(|n| &**n).collect::<Vec<_>>()[..], listed.is_more));
    let empty = Server::new(Place { folder: "acme/nothing".into(), ..foreign.place() }).unwrap();
    assert_eq!(Ok((0, false)), list(&empty, &lists).await.map(|l| (l.names.len(), l.is_more)));
}

#[tokio::test]
async fn tells_the_refusals_apart() {
    if no_bao() {
        return;
    }
    let (foreign, owner) = Foreign::with_records().await;
    let server = foreign.server();
    let given = new_token(&owner, json!({ "policies": ["reads"] })).await;
    let session = server.login(&token(&given)).await.unwrap();
    let other = Server::new(Place { folder: "other".into(), ..foreign.place() }).unwrap().login(&token(&given)).await.unwrap();
    assert_eq!(Err(Problem::NotAllowed), value(&other, "jira").await);

    owner.post("auth/token/revoke", json!({ "token": given })).await.unwrap();
    assert_eq!(Err(Problem::LoginEnded), value(&session, "jira").await);
    assert_eq!(Err(Problem::LoginEnded), session.may_read("jira").await);
    assert_eq!(Err(Problem::LoginEnded), session.fields("jira").await);
    assert_eq!(Err(Problem::LoginEnded), session.kv("jira").await);
    for made_up in ["s.nothing", "", "two\nlines"] {
        assert_eq!(Problem::LoginEnded, problem(&server, &token(made_up)).await, "{made_up:?}");
    }

    // the server wants a code too
    owner.post("auth/userpass/users/two", json!({ "password": PASSWORD, "token_policies": "reads" })).await.unwrap();
    let method = owner.post("identity/mfa/method/totp", json!({ "issuer": "test", "period": 30 })).await.unwrap()["data"]["method_id"].clone();
    let entity = owner.post("identity/entity", json!({ "name": "two" })).await.unwrap()["data"]["id"].clone();
    let accessor = owner.get("sys/auth").await.unwrap()["data"]["userpass/"]["accessor"].clone();
    owner.post("identity/entity-alias", json!({ "name": "two", "canonical_id": entity, "mount_accessor": accessor })).await.unwrap();
    owner.post("identity/mfa/login-enforcement/two", json!({ "mfa_method_ids": [method], "identity_entity_ids": [entity] })).await.unwrap();
    assert_eq!(Problem::SecondFactor, problem(&server, &password("two", PASSWORD)).await);
    assert!(server.login(&password("me", PASSWORD)).await.is_ok(), "it holds for the other one only");

    assert_eq!(Problem::LoginRefused, problem(&server, &password("nobody", "wrong")).await);
    for _ in 0..5 {
        assert_eq!(Problem::LoginRefused, problem(&server, &password("me", "wrong")).await);
    }
    assert_eq!(Problem::MaybeLocked, problem(&server, &password("me", PASSWORD)).await);
}

#[tokio::test]
async fn a_server_that_is_not_ready_is_named_and_left_as_it_is() {
    if no_bao() {
        return;
    }
    let foreign = Foreign::new();
    let server = foreign.server();
    let mut owner = BaoClient::new(format!("http://127.0.0.1:{}", foreign.port));
    owner.wait_for(&[501]).await.unwrap();
    for login in [token("made-up"), password("me", PASSWORD)] {
        assert_eq!(Problem::NotSetUp, problem(&server, &login).await);
    }
    assert_eq!(Err(Problem::NotSetUp), server.state().await);
    assert_eq!(501, owner.health().await, "KeyKnock did not set it up");

    let keys = owner.must(Method::PUT, "sys/init", Some(&json!({ "secret_shares": 1, "secret_threshold": 1 }))).await.unwrap();
    for login in [token("made-up"), password("me", PASSWORD)] {
        assert_eq!(Problem::Sealed, problem(&server, &login).await);
    }
    assert_eq!(Err(Problem::Sealed), server.state().await);

    // sealed again while somebody is logged in
    owner.token = Some(Zeroizing::new(keys["root_token"].as_str().unwrap().into()));
    owner.must(Method::PUT, "sys/unseal", Some(&json!({ "key": keys["keys"][0] }))).await.unwrap();
    owner.wait_for(&[200]).await.unwrap();
    let session = server.login(&token(owner.token.as_ref().unwrap())).await.unwrap();
    owner.must(Method::PUT, "sys/seal", None).await.unwrap();
    assert_eq!(Err(Problem::Sealed), value(&session, "jira").await);
    assert_eq!(Err(Problem::Sealed), session.may_read("jira").await);
}

#[tokio::test]
async fn only_a_trusted_certificate_will_do() {
    if no_bao() {
        return;
    }
    let certificates = tempfile::tempdir().unwrap();
    let foreign = Foreign::dev(&["-dev-tls", &format!("-dev-tls-cert-dir={}", certificates.path().display())]);
    let ca_file = certificates.path().join("vault-ca.pem");
    let place = |scheme: &str, ca: Option<String>| Place { address: format!("{scheme}://127.0.0.1:{}", foreign.port), ca, mount: "secret".into(), ..Place::default() };
    let mut ready = Err(Problem::Other(0));
    for _ in 0..150 {
        if let Ok(ca) = std::fs::read_to_string(&ca_file) {
            ready = Server::new(place("https", Some(ca))).unwrap().state().await;
        }
        if ready.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(Ok(()), ready, "{:?}", std::fs::read_dir(certificates.path()).unwrap().collect::<Vec<_>>());
    let ca = std::fs::read_to_string(&ca_file).unwrap();
    let [shown] = &ca_certificates(&ca).unwrap()[..] else { panic!("one certificate") };
    assert!(!shown.name.is_empty() && shown.until > chrono::Utc::now() && shown.fingerprint.len() == 95, "{shown:?}");
    assert!(ca_certificates("no certificate").is_err());
    let server = Server::new(place("https", Some(ca))).unwrap();
    assert!(server.login(&token(ROOT)).await.is_ok());
    assert_eq!(Problem::MaybeLocked, problem(&server, &password("me", PASSWORD)).await, "it has no such logins at all");

    let refused = |place| async move { Server::new(place).unwrap().login(&token(ROOT)).await.err().unwrap() };
    let unknown = refused(place("https", None)).await;
    assert!(matches!(unknown, Problem::NotTrusted(_)), "{unknown:?}");
    assert_eq!(Problem::NotOpenBao(400), refused(place("http", None)).await);
}

#[tokio::test]
async fn nobody_there_or_somebody_else() {
    let port = setup::free_port();
    let server = Server::new(Place { address: format!("http://127.0.0.1:{port}"), mount: "team".into(), ..Place::default() }).unwrap();
    let nobody = problem(&server, &token("made-up")).await;
    assert!(matches!(nobody, Problem::NotReachable(_)), "{nobody:?}");

    // another program that says yes to everything gives no login
    impostor(port);
    let yes = problem(&server, &password("me", PASSWORD)).await;
    assert_eq!(Problem::Other(200), yes);
    assert_eq!(Problem::NotOpenBao(200), problem(&server, &token("made-up")).await);
}

#[tokio::test]
async fn a_login_does_not_follow_to_another_address() {
    use std::io::{Read, Write};
    let elsewhere = setup::free_port();
    let heard = impostor(elsewhere);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0; 65536]);
            let _ = write!(stream, "HTTP/1.1 307 Moved\r\nLocation: http://127.0.0.1:{elsewhere}/v1/x?secret=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let server = Server::new(Place { address: format!("http://127.0.0.1:{port}"), mount: "team".into(), ..Place::default() }).unwrap();
    for login in [token("made-up"), password("me", PASSWORD)] {
        assert_eq!(Problem::Moved(format!("http://127.0.0.1:{elsewhere}")), problem(&server, &login).await);
    }
    assert_eq!("", *heard.lock().unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_without_an_end_is_cut_off() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sent, all) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.read(&mut [0; 65536]);
        let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000000000\r\n\r\n");
        let part = [b' '; 65536];
        let mut count = 0;
        while count < 1_000_000_000 && stream.write_all(&part).is_ok() {
            count += part.len();
        }
        sent.send(count).unwrap();
    });
    let server = Server::new(Place { address: format!("http://127.0.0.1:{port}"), mount: "team".into(), ..Place::default() }).unwrap();
    assert_eq!(Err(Problem::NotOpenBao(200)), server.state().await);
    let count = all.recv_timeout(Duration::from_secs(20)).unwrap();
    assert!(count < 100_000_000, "{count}");
}

#[test]
fn only_places_that_make_sense() {
    let new = |address: &str, mount: &str, folder: &str, ca: Option<&str>| {
        Server::new(Place { address: address.into(), mount: mount.into(), folder: folder.into(), ca: ca.map(Into::into), ..Place::default() }).map(|s| s.place().clone())
    };
    let good = new(" https://Bao.example.com:8200/ ", "/team/kv/", "a/b/", None).unwrap();
    assert_eq!(("https://bao.example.com:8200", "team/kv", "a/b"), (good.address.as_str(), good.mount.as_str(), good.folder.as_str()));
    let address = "https://bao.example.com";
    let bad = [
        ("http://bao.example.com", "team", "", None),
        ("http://localhost:8200", "team", "", None),
        ("http://127.0.0.1.example.com", "team", "", None),
        ("bao.example.com", "team", "", None),
        ("ftp://bao.example.com", "team", "", None),
        ("https://me:made-up@bao.example.com", "team", "", None),
        ("https://bao.example.com/v1", "team", "", None),
        ("https://bao.example.com/?x=1", "team", "", None),
        (address, "", "", None),
        (address, "team/../sys", "", None),
        (address, "team", "..", None),
        (address, "team", "a//b", None),
        (address, "team", "", Some("no certificate")),
    ];
    for (address, mount, folder, ca) in bad {
        assert!(matches!(new(address, mount, folder, ca), Err(Error::BadInput(_))), "{address} {mount} {folder} {ca:?}");
    }
}

// ---- the servers in KeyKnock's own store ----------------------------------------------------------

async fn only_server(host: &Host) -> ServerInfo {
    let mut all = host.servers().await.unwrap();
    assert_eq!(1, all.len(), "{all:?}");
    all.remove(0).expect("not damaged")
}

/// Who the login is there, or why there is none.
async fn log_in(host: &Host, name: &str) -> Result<String, Problem> {
    host.log_in_at(name).await.unwrap().expect("the server is known").1.map(|session| session.who.clone())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_is_kept_with_its_login_and_no_program_gets_it() {
    if no_bao() {
        return;
    }
    let (foreign, _) = Foreign::with_records().await;
    let store = Store::new(0).await;
    let host = store.start().await;
    assert_eq!(Ok(vec![]), host.servers().await);
    assert!(host.log_in_at("acme").await.unwrap().is_none());
    let before = all_lines(&host).len(); // of the setup

    host.add_server("acme", foreign.place(), password(" me ", PASSWORD)).await.unwrap();
    let known = only_server(&host).await;
    assert_eq!(("acme", Some("me"), false, &foreign.place()), (&*known.name, known.user.as_deref(), known.login_refused, &known.place));
    let (info, session) = host.log_in_at("acme").await.unwrap().unwrap();
    assert_eq!(known, info);
    assert_eq!(Ok("made-up-1".into()), value(&session.ok().unwrap(), "jira").await);

    for (name, place, login) in [
        ("Acme", foreign.place(), token("made-up")), // there already, for the eye
        ("", foreign.place(), token("made-up")),
        ("a/b", foreign.place(), token("made-up")),
        ("..", foreign.place(), token("made-up")),
        ("kk:a", foreign.place(), token("made-up")),
        ("other", foreign.place(), token(" ")),
        ("other", foreign.place(), password("me", "")),
        ("other", Place::default(), token("made-up")),
    ] {
        assert!(matches!(host.add_server(name, place, login).await, Err(Error::BadInput(_))), "{name}");
    }
    assert_eq!(known, only_server(&host).await);

    // KeyKnock's own work here is one line, and nobody was asked
    let mut lines: Vec<_> = all_lines(&host).into_iter().map(|e| (e.kind, e.who, e.secret)).collect();
    lines.truncate(lines.len() - before);
    assert_eq!(vec![(AccessKind::Admin, "servers".into(), "added acme".into())], lines);

    // a program that took the password of KeyKnock's own account out of the data folder, and a usual one
    let path = "keyknock/data/servers/acme";
    for bao in [store.tray().await, store.login("default").await] {
        for (method, path, body) in [
            ("GET", path, None),
            ("GET", "keyknock/data/servers/acme?version=1", None),
            ("LIST", "keyknock/metadata/servers/", None),
            ("LIST", "keyknock/metadata/servers", None),
            ("GET", "keyknock/subkeys/servers/acme", None),
            ("GET", "keyknock/metadata/servers/acme", None),
            ("DELETE", "keyknock/metadata/servers/acme", None),
            ("POST", path, Some(json!({ "data": { "address": "http://127.0.0.1:1" } }))),
        ] {
            let (status, body) = bao.send(Method::from_bytes(method.as_bytes()).unwrap(), path, body.as_ref()).await.unwrap();
            assert!([403, 500].contains(&status) && !body.to_string().contains("made-up"), "{method} {path}: {status}");
        }
    }
    assert!(all_lines(&host).iter().any(|e| (e.kind, &*e.who, &*e.secret) == (AccessKind::Refused, "keyknock", path)));

    // the owner may look, and that is a line: a login is in it
    let page = store.page(&host).await;
    assert_eq!(PASSWORD, page.get(path).await.unwrap()["data"]["data"]["password"]);
    assert!(all_lines(&host).iter().any(|e| (e.kind, &*e.who, &*e.secret) == (AccessKind::Read, "owner", "keyknock/servers/acme")));

    // what the owner has spoiled there is not guessed, and can be removed
    page.post(path, json!({ "data": { "id": known.id, "address": "https://bao.example.com" } })).await.unwrap();
    assert!(matches!(host.log_in_at("acme").await, Err(Error::State(text)) if text.contains("damaged")));
    host.add_server("beta", foreign.place(), token("made-up")).await.unwrap();
    let all = host.servers().await.unwrap();
    assert_eq!((2, &Err("acme".into())), (all.len(), &all[0]));
    assert!(matches!(&all[1], Ok(beta) if beta.name == "beta"), "it does not hide the others");
    host.remove_server("acme").await.unwrap();
    assert_eq!("beta", only_server(&host).await.name);

    let written = std::fs::read_to_string(store.data.history_file()).unwrap();
    assert!(!written.contains(PASSWORD), "no login in the history");
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_password_is_sent_once() {
    if no_bao() {
        return;
    }
    let (foreign, _) = Foreign::with_records().await;
    let store = Store::new(0).await;
    let host = store.start().await;
    host.add_server("acme", foreign.place(), password("me", "wrong")).await.unwrap();
    // five wrong ones would lock the account
    let tries = futures_util::future::join_all((0..8).map(|_| log_in(&host, "acme"))).await;
    assert_eq!(1, tries.iter().filter(|t| **t == Err(Problem::LoginRefused)).count(), "{tries:?}");
    assert_eq!(7, tries.iter().filter(|t| **t == Err(Problem::RefusedBefore)).count(), "{tries:?}");

    // a store of an older KeyKnock: the right to the servers is missing, and comes with the next start
    let page = store.page(&host).await;
    let policy = page.get("sys/policies/acl/keyknock-tray").await.unwrap()["data"]["policy"].as_str().unwrap().to_owned();
    let older: Vec<_> = policy.lines().filter(|l| !l.contains("/servers/")).collect();
    assert_eq!(policy.lines().count() - 2, older.len());
    page.must(Method::PUT, "sys/policies/acl/keyknock-tray", Some(&json!({ "policy": older.join("\n") }))).await.unwrap();
    assert!(host.servers().await.is_err());
    host.stop().await;

    let host = store.start().await;
    assert!(only_server(&host).await.login_refused);
    assert_eq!(Err(Problem::RefusedBefore), log_in(&host, "acme").await, "also after a restart");
    host.try_login_again("acme").await.unwrap();
    assert_eq!(Err(Problem::LoginRefused), log_in(&host, "acme").await);
    // another folder with the same login does not make it right
    host.change_server("acme", Place { folder: String::new(), ..foreign.place() }, None).await.unwrap();
    assert_eq!(Err(Problem::RefusedBefore), log_in(&host, "acme").await);
    host.change_server("acme", foreign.place(), Some(password("me", PASSWORD))).await.unwrap();
    assert_eq!(Ok("me".into()), log_in(&host, "acme").await);

    // a refusal that can not be saved counts all the same
    let page = store.page(&host).await;
    let policy = page.get("sys/policies/acl/keyknock-tray").await.unwrap()["data"]["policy"].as_str().unwrap().to_owned();
    let set_policy = async |text: &str| page.must(Method::PUT, "sys/policies/acl/keyknock-tray", Some(&json!({ "policy": text }))).await.map(drop).unwrap();
    let reads_only = policy.replace(r#"path "keyknock/data/servers/*" { capabilities = ["create", "read", "update"] }"#, r#"path "keyknock/data/servers/*" { capabilities = ["read"] }"#);
    assert_ne!(policy, reads_only);
    host.change_server("acme", foreign.place(), Some(password("me", "wrong-2"))).await.unwrap();
    set_policy(&reads_only).await;
    assert_eq!(Err(Problem::LoginRefused), log_in(&host, "acme").await);
    assert_eq!(Err(Problem::RefusedBefore), log_in(&host, "acme").await);
    assert!(only_server(&host).await.login_refused);
    set_policy(&policy).await;
    let line = |e: &keyknock_core::AccessEvent| e.secret == "allowed to send the refused login once more: acme";
    let count = all_lines(&host).iter().filter(|e| line(e)).count();
    host.try_login_again("acme").await.unwrap();
    assert!(!only_server(&host).await.login_refused);
    assert_eq!(count + 1, all_lines(&host).iter().filter(|e| line(e)).count());
    // typed once more for a new server of this name, it is tried once more
    assert_eq!(Err(Problem::LoginRefused), log_in(&host, "acme").await);
    host.remove_server("acme").await.unwrap();
    host.add_server("acme", foreign.place(), password("me", "wrong-2")).await.unwrap();
    assert!(!only_server(&host).await.login_refused);

    // nothing is known about a login that could not be sent
    let nobody = Place { address: format!("http://127.0.0.1:{}", setup::free_port()), ..foreign.place() };
    assert!(matches!(host.change_server("acme", nobody.clone(), None).await, Err(Error::BadInput(_))), "a login goes only where it was made for");
    host.change_server("acme", nobody, Some(password("me", PASSWORD))).await.unwrap();
    for _ in 0..2 {
        assert!(matches!(log_in(&host, "acme").await, Err(Problem::NotReachable(_))));
    }
    // a token locks nothing: it is tried every time
    host.change_server("acme", foreign.place(), Some(token("made-up"))).await.unwrap();
    for _ in 0..2 {
        assert_eq!(Err(Problem::LoginEnded), log_in(&host, "acme").await);
    }
    host.stop().await;
}

/// Refuses every login, slowly. How many came.
fn slow_refusals() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = std::sync::Arc::<std::sync::atomic::AtomicUsize>::default();
    let all = count.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let all = all.clone();
            std::thread::spawn(move || {
                let _ = stream.read(&mut [0; 65536]);
                all.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::thread::sleep(Duration::from_secs(2));
                let _ = write!(stream, "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{{\"errors\":[]}}");
            });
        }
    });
    (port, count)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_changed_during_a_login_gets_no_password_twice() {
    if no_bao() {
        return;
    }
    let store = Store::new(0).await;
    let host = store.start().await;
    let (port, count) = slow_refusals();
    let count = || count.load(std::sync::atomic::Ordering::SeqCst);
    let place = Place { address: format!("http://127.0.0.1:{port}"), mount: "team".into(), ..Place::default() };
    host.add_server("acme", place.clone(), password("me", "wrong-1")).await.unwrap();
    let started = async |expected: usize| {
        for _ in 0..100 {
            if count() == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{} logins", count());
    };

    // only something else than the login is changed: the refusal is still about it
    let change = async {
        started(1).await;
        host.change_server("acme", Place { kv: Kv::V1, ..place.clone() }, None).await.unwrap();
    };
    assert_eq!(Err(Problem::LoginRefused), tokio::join!(log_in(&host, "acme"), change).0);
    assert!(only_server(&host).await.login_refused);

    // another user while some wait for the first: the new password is sent once too, and the old refusal is not about it
    host.change_server("acme", place.clone(), Some(password("me", "wrong-2"))).await.unwrap();
    let change = async {
        started(2).await;
        tokio::time::sleep(Duration::from_millis(500)).await; // the others wait in line now
        host.change_server("acme", place.clone(), Some(password("you", "wrong-3"))).await.unwrap();
        assert!(!only_server(&host).await.login_refused);
        log_in(&host, "acme").await
    };
    let first = futures_util::future::join_all((0..4).map(|_| log_in(&host, "acme")));
    let (first, last) = tokio::join!(first, change);
    let refused = first.iter().chain([&last]).filter(|t| **t == Err(Problem::LoginRefused)).count();
    assert_eq!((3, 2), (count(), refused), "{first:?} {last:?}");
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn permissions_go_with_the_secrets_behind_the_name() {
    if no_bao() {
        return;
    }
    let store = Store::new(0).await;
    let host = store.start().await;
    let page = store.page(&host).await;
    let place = Place { address: "https://bao.example.com".into(), mount: "team".into(), ..Place::default() };
    host.add_server("acme", place.clone(), password("me", PASSWORD)).await.unwrap();
    let id = async || only_server(&host).await.id;
    let here = |server: &str| Permission { who: "me".into(), app: "/x/tool".into(), server: server.into(), record: if server.is_empty() { "acme/jira" } else { "acme@acme/jira" }.into(), signs: None, since: Default::default(), until: None };
    let allow = async |server: &str| {
        setup::write_permissions(&page, &[here(""), here(server)], &Default::default()).await.unwrap();
        host.reload_rules().await.unwrap();
        assert_eq!(2, host.permissions().len());
    };
    // an older KeyKnock knows only the first list, and must not take the other for a record here
    allow("id-x").await;
    let saved = page.get("keyknock/data/permissions").await.unwrap()["data"]["data"].clone();
    assert_eq!((1, "id-x"), (saved["permissions"].as_array().unwrap().len(), saved["server_permissions"][0]["server"].as_str().unwrap()));
    let servers = || host.permissions().into_iter().map(|p| p.server).collect::<Vec<_>>();

    // the same secrets: another password, another CA
    let first = id().await;
    allow(&first).await;
    host.change_server("acme", place.clone(), Some(password("me", "made-up-2"))).await.unwrap();
    host.change_server("acme", Place { kv: Kv::V1, ..place.clone() }, None).await.unwrap();
    assert_eq!((first.clone(), 2), (id().await, host.permissions().len()));

    // others: the one for our own store stays
    let mut before = first;
    for (place, login) in [
        (Place { mount: "other".into(), ..place.clone() }, None),
        (Place { folder: "sub".into(), ..place.clone() }, None),
        (place.clone(), Some(password("you", PASSWORD))),
        (place.clone(), Some(token("made-up"))),
        (Place { address: "https://bao2.example.com".into(), ..place.clone() }, Some(token("made-up"))),
    ] {
        allow(&before).await;
        host.change_server("acme", place, login).await.unwrap();
        assert_ne!(before, id().await);
        assert_eq!(vec![""], servers());
        let line = all_lines(&host).into_iter().find(|e| e.kind == AccessKind::TakenBack && e.server == before).unwrap();
        assert_eq!(("/x/tool", "acme/jira on the server acme"), (&*line.app, &*line.what()));
        before = id().await;
    }
    // a renewed token opens the same records
    allow(&before).await;
    host.change_server("acme", Place { address: "https://bao2.example.com".into(), ..place.clone() }, Some(token("made-up-3"))).await.unwrap();
    assert_eq!((before.clone(), 2), (id().await, host.permissions().len()));
    host.remove_server("acme").await.unwrap();
    assert_eq!(vec![""], servers());
    host.reload_rules().await.unwrap();
    assert_eq!(vec![""], servers(), "in OpenBao too");
    // nothing of it is left, also no older version with a login
    assert_eq!(404, page.send(Method::GET, "keyknock/metadata/servers/acme", None).await.unwrap().0);
    // the next one of this name is another one
    host.add_server("acme", place.clone(), token("made-up")).await.unwrap();
    let last = id().await;
    assert_ne!(before, last);

    page.post("keyknock/data/servers/sub/note", json!({ "data": { "x": "of the owner" } })).await.unwrap();
    assert_eq!(last, id().await, "that is no server");

    // the owner sees which of the two secrets of one name it is about
    allow(&last).await;
    assert_eq!(1, all_lines(&host).iter().filter(|e| e.secret == "added acme/jira for /x/tool").count());
    assert!(all_lines(&host).iter().any(|e| e.secret == "added acme/jira on the server acme for /x/tool"));

    // while one is damaged, the permissions for it stay, and those for another one still go
    let allow_both = async |beta: &str| {
        setup::write_permissions(&page, &[here(""), here(&last), here(beta)], &Default::default()).await.unwrap();
        host.reload_rules().await.unwrap();
        assert_eq!(3, host.permissions().len());
    };
    let beta = async || host.servers().await.unwrap().into_iter().flatten().find(|s| s.name == "beta").unwrap().id;
    for damaged in [json!({ "id": last, "kv": "2" }), json!({ "kv": "2" })] {
        page.post("keyknock/data/servers/acme", json!({ "data": damaged })).await.unwrap();
        host.add_server("beta", place.clone(), token("made-up")).await.unwrap();
        allow_both(&beta().await).await;
        host.change_server("beta", Place { mount: "other".into(), ..place.clone() }, None).await.unwrap();
        assert_eq!(vec!["", &*last], servers());
        allow_both(&beta().await).await;
        host.remove_server("beta").await.unwrap();
        assert_eq!(vec!["", &*last], servers());
    }

    // deleted on the OpenBao page, which keeps the older versions: still to be seen, not to be covered up, and removed for good
    page.must(Method::DELETE, "keyknock/data/servers/acme", None).await.unwrap();
    assert_eq!(Ok(vec![Err("acme".into())]), host.servers().await);
    assert!(host.log_in_at("acme").await.unwrap().is_none());
    assert!(matches!(host.add_server("acme", place, token("made-up")).await, Err(Error::BadInput(_))));
    let removed = || all_lines(&host).iter().filter(|e| e.secret == "removed acme").count();
    let count = removed();
    host.remove_server("acme").await.unwrap();
    assert_eq!((count + 1, vec![String::new()]), (removed(), servers()));
    assert_eq!(404, page.send(Method::GET, "keyknock/metadata/servers/acme", None).await.unwrap().0);
    host.remove_server("acme").await.unwrap();
    assert_eq!(count + 1, removed(), "nothing was there any more");
    host.stop().await;
}

// ---- a program reads ------------------------------------------------------------------------------

async fn get(store: &Store, records: &[&str]) -> Result<ReadOutcome, Error> {
    let order = Order { client: "default".into(), why: "tests".into(), ..Default::default() };
    Door::new(&store.data).unwrap().read(&order, &records.iter().map(|r| r.to_string()).collect::<Vec<_>>()).await
}

/// The values, or what came instead; they are made up.
async fn got(store: &Store, records: &[&str]) -> Vec<String> {
    match get(store, records).await.unwrap() {
        ReadOutcome::Values(values) => values.into_iter().map(|(name, value)| format!("{name}={}", *value)).collect(),
        ReadOutcome::Missing { names, .. } => names.into_iter().map(|name| format!("missing {name}")).collect(),
        ReadOutcome::ServerFailed { server, records, kind, .. } => vec![format!("{server} {kind:?}: {}", records.join(", "))],
        _ => panic!("another outcome"),
    }
}

/// One program, records here and on servers (E01-E05 of issue 37).
#[tokio::test(flavor = "multi_thread")]
async fn a_program_reads_from_both() {
    if no_bao() {
        return;
    }
    let (foreign, there) = Foreign::with_records().await;
    let store = Store::new(0).await;
    let (host, owner) = (store.start().await, &store.owner);
    let page = store.page(&host).await;
    write(&page, "acme/mail", "made-up-mail").await;
    let last = |kind: AccessKind| all_lines(&host).into_iter().find(|e| e.kind == kind).unwrap();
    owner.say(Answer::Once);

    assert_eq!(["acme Failed: acme@jira"], *got(&store, &["acme@jira#token", "acme/mail"]).await);
    host.add_server("acme", foreign.place(), password("me", PASSWORD)).await.unwrap();
    let id = only_server(&host).await.id;
    owner.no_question();

    // one question for both, and a line for each
    assert_eq!(["acme/mail#value=made-up-mail", "acme@jira#port=5", "acme@jira#token=made-up-1"], *got(&store, &["acme/mail", "acme@jira#token", "acme@jira#port"]).await);
    let question = owner.question();
    assert_eq!(["acme/mail", "jira on the server acme"], *question.records);
    let read = all_lines(&host).into_iter().find(|e| e.kind == AccessKind::Read && e.server == id).unwrap();
    assert_eq!(("acme@jira", "me", "tests", true), (&*read.secret, &*read.who, &*read.why, read.asked));

    // always: for this record of this server
    owner.say(Answer::Always);
    got(&store, &["acme@jira#token"]).await;
    owner.question();
    assert_eq!(["acme@jira#token=made-up-1"], *got(&store, &["acme@jira#token"]).await);
    owner.no_question();
    assert!(last(AccessKind::Read).always);

    // no line in the history, no value
    let (history, away) = (store.data.history_file(), store.root.join("away"));
    std::fs::rename(&history, &away).unwrap();
    std::fs::create_dir(&history).unwrap();
    assert!(get(&store, &["acme@jira#token"]).await.is_err());
    std::fs::remove_dir(&history).unwrap();
    std::fs::rename(&away, &history).unwrap();

    // only the read tells this login that there is no such record or field
    assert_eq!(["acme NotFound: acme@none#value"], *got(&store, &["acme@none"]).await);
    owner.question();
    assert_eq!(("acme@none", AccessKind::NotFound), (&*last(AccessKind::NotFound).secret, last(AccessKind::NotFound).kind));
    assert_eq!(["acme NotFound: acme@jira#none"], *got(&store, &["acme@jira#none"]).await);
    let checks = Door::new(&store.data).unwrap().check(&Order { client: "default".into(), ..Default::default() }, &["acme@jira#token".into(), "acme/mail".into(), "none/x".into()]).await.unwrap();
    assert_eq!([VarState::OnServer, VarState::Present, VarState::MissingRecord], *checks.iter().map(|c| c.state).collect::<Vec<_>>());

    // a login that may look: what is there is known without a question
    let policy = r#"path "team/subkeys/acme/*" { capabilities = ["read"] } path "team/data/acme/*" { capabilities = ["read"] } path "team/data/acme/closed" { capabilities = ["deny"] } path "team/metadata/acme/" { capabilities = ["list"] }"#;
    there.post("sys/policies/acl/knows", json!({ "policy": policy })).await.unwrap();
    host.add_server("office", foreign.place(), token(&new_token(&there, json!({ "policies": ["knows"] })).await)).await.unwrap();
    let (door, order) = (Door::new(&store.data).unwrap(), Order { client: "default".into(), ..Default::default() });
    let checks = door.check(&order, &["office@jira#token", "office@jira#none", "office@none", "office@closed"].map(String::from)).await.unwrap();
    assert_eq!([VarState::Present, VarState::MissingField, VarState::MissingRecord, VarState::NotAllowed], *checks.iter().map(|c| c.state).collect::<Vec<_>>());
    assert!(checks.iter().all(|c| c.server == "office" && c.problem.is_empty()));
    let [acme, office] = &door.list_servers(&order).await.unwrap()[..] else { panic!("two servers") };
    assert_eq!(("acme", 0, "it does not tell this login which records it has"), (&*acme.server, acme.names.len(), &*acme.problem));
    assert_eq!(("office", &["office@jira".to_owned()][..], ""), (&*office.server, &office.names[..], &*office.problem));
    owner.no_question();
    host.remove_server("office").await.unwrap();

    // the server says no: nobody is asked for nothing
    host.add_server("whole", Place { folder: String::new(), ..foreign.place() }, password("me", PASSWORD)).await.unwrap();
    assert_eq!(["whole RefusedByServer: whole@private/x"], *got(&store, &["whole@private/x", "acme/mail"]).await);
    owner.no_question();
    assert_eq!("whole@private/x", last(AccessKind::RefusedByServer).secret);
    // version 1 of the store, which nobody has told KeyKnock, and a deeper name
    host.change_server("whole", Place { folder: String::new(), mount: "old".into(), ..foreign.place() }, None).await.unwrap();
    assert_eq!(["whole@acme/jira#token=made-up-1"], *got(&store, &["whole@acme/jira#token"]).await);
    owner.question();

    // the owner changes the server while the question is open: the answer is about nothing any more
    *owner.answer.lock().unwrap() = None;
    let changed = async {
        while owner.open.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        host.change_server("whole", Place { folder: String::new(), ..foreign.place() }, None).await.unwrap();
        owner.open.lock().unwrap().pop().unwrap().reply.send(Answer::Once);
    };
    let (outcome, ()) = tokio::join!(get(&store, &["whole@acme/other"]), changed);
    assert!(matches!(outcome, Err(Error::State(text)) if text.contains("changed meanwhile")));
    owner.question();

    // a wrong password: said once by the server, then by KeyKnock
    host.change_server("whole", foreign.place(), Some(password("me", "wrong"))).await.unwrap();
    for _ in 0..2 {
        assert_eq!(["whole RefusedByServer: whole@a, whole@b"], *got(&store, &["whole@a", "whole@b"]).await);
    }

    // one of the same name on this computer is another one: the permission is not for it
    write(&page, "jira", "made-up-here").await;
    owner.say(Answer::Once);
    assert_eq!(["jira#value=made-up-here"], *got(&store, &["jira"]).await);
    assert_eq!(["jira"], *owner.question().records);
    drop(foreign);

    // the server is down: a line, and no question
    assert_eq!(["acme Failed: acme@other"], *got(&store, &["acme@other", "acme/mail"]).await);
    owner.no_question();
    let checks = Door::new(&store.data).unwrap().check(&Order { client: "default".into(), ..Default::default() }, &["acme@other".into(), "acme/mail".into()]).await.unwrap();
    assert!(checks[0].state == VarState::OnServer && checks[0].problem.contains("not reachable") && checks[1].state == VarState::Present, "{checks:?}");
    assert_eq!(("acme@other", "me", &id), (&*last(AccessKind::Failed).secret, &*last(AccessKind::Failed).who, &last(AccessKind::Failed).server));

    let written = std::fs::read_to_string(&history).unwrap();
    assert!(!written.contains("made-up-1") && !written.contains(PASSWORD));
    host.stop().await;
}

/// A name without a place means another record for every owner, and nothing is ever taken from a place that was not meant.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_without_a_place_goes_to_the_one_by_default() {
    if no_bao() {
        return;
    }
    let (foreign, there) = Foreign::with_records().await;
    let policy = r#"path "team/subkeys/acme/*" { capabilities = ["read"] } path "team/data/acme/*" { capabilities = ["read"] } path "team/metadata/" { capabilities = ["list"] } path "team/metadata/acme/" { capabilities = ["list"] }"#;
    there.post("sys/policies/acl/knows", json!({ "policy": policy })).await.unwrap();
    let store = Store::new(0).await;
    let (host, owner) = (store.start().await, &store.owner);
    let page = store.page(&host).await;
    write(&page, "acme/mail", "made-up-mail").await;
    let place = Place { folder: String::new(), ..foreign.place() };
    for name in ["my", "My", "a@b", "a/b", ""] {
        assert!(matches!(host.add_server(name, place.clone(), token("made-up")).await, Err(Error::BadInput(_))), "{name}");
    }
    host.add_server("work", place, token(&new_token(&there, json!({ "policies": ["knows"] })).await)).await.unwrap();
    let (door, order) = (Door::new(&store.data).unwrap(), Order { client: "default".into(), ..Default::default() });
    let states = async |names: &[&str]| {
        let checks = door.check(&order, &names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).await.unwrap();
        checks.into_iter().map(|c| (c.state, c.server, c.elsewhere.join(" "))).collect::<Vec<_>>()
    };
    let (none, work) = (String::new(), "work".to_owned());
    owner.say(Answer::Once);

    // this computer, until the owner chooses: the one on the server is only named
    assert_eq!([(VarState::Present, none.clone(), none.clone()), (VarState::MissingRecord, none.clone(), "work@acme/jira".into())], *states(&["acme/mail", "acme/jira#token"]).await);
    let missing = ReadOutcome::Missing { names: vec!["acme/jira#token".into()], elsewhere: vec!["work@acme/jira".into()] };
    assert!(get(&store, &["acme/jira#token", "acme/mail"]).await.unwrap() == missing);
    owner.no_question();

    assert!(host.set_default_place("office").await.is_err());
    host.set_default_place("work").await.unwrap();
    assert_eq!([(VarState::MissingRecord, work.clone(), "my@acme/mail".into()), (VarState::Present, work, none.clone())], *states(&["acme/mail", "acme/jira#token"]).await);
    assert_eq!(["work NotFound: work@acme/mail#value"], *got(&store, &["acme/mail"]).await);
    owner.no_question();
    // two names of one record are one question, and each gets its value
    let all = ["acme/jira#token", "work@acme/jira#token", "my@acme/mail"];
    assert_eq!(["acme/jira#token=made-up-1", "my@acme/mail#value=made-up-mail", "work@acme/jira#token=made-up-1"], *got(&store, &all).await);
    assert_eq!(["acme/jira on the server work", "acme/mail"], *owner.question().records);

    // an ask rule holds there too
    setup::write_ask_rules(&page, &["acme/jira".into()]).await.unwrap();
    host.reload_rules().await.unwrap();
    got(&store, &["acme/jira#token"]).await;
    assert!(owner.question().every_time);

    // only this computer is written to, and only when that is said
    *owner.change.lock().unwrap() = Some(true);
    let set = |secret: &str| [Change::Set { secret: secret.into(), value: Zeroizing::new("made-up-new".into()) }];
    for name in ["acme/new", "work@acme/new"] {
        assert!(matches!(door.change(&order, &set(name)).await, Err(Error::BadInput(text)) if text.contains("my@acme/new")), "{name}");
    }
    let about = |only_new| [Change::Describe { record: "acme/jira".into(), text: "made up".into(), only_new }];
    assert!(door.change(&order, &about(false)).await.is_err());
    assert_eq!(Ok(keyknock_core::ChangeOutcome::Done(vec![])), door.change(&order, &about(true)).await);
    owner.no_question();
    // two names of one record in a project: its comments do not hold up the value
    let about = |record: &str, text: &str| Change::Describe { record: record.into(), text: text.into(), only_new: true };
    host.set_default_place("").await.unwrap();
    let [value] = set("my@acme/new");
    door.change(&order, &[value, about("my@acme/new", "is made-up-new"), about("acme/new", "made up"), about("acme/new", "another")]).await.unwrap();
    assert_eq!(["new record: acme/new#value", "description of acme/new: made up"], *owner.change_question());
    host.set_default_place("work").await.unwrap();

    // without the server names mean this computer again
    host.remove_server("work").await.unwrap();
    assert_eq!(Ok(none), host.default_place());
    assert_eq!(["acme/mail#value=made-up-mail"], *got(&store, &["acme/mail"]).await);

    // a server that takes the connection and never answers does not hold up a program that does not need it
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let place = Place { address: format!("http://{}", silent.local_addr().unwrap()), ..foreign.place() };
    host.add_server("silent", place, token("made-up")).await.unwrap();
    let start = std::time::Instant::now();
    assert_eq!(["missing acme/none#value"], *got(&store, &["acme/none"]).await);
    assert!(start.elapsed() < Duration::from_secs(8), "{:?}", start.elapsed());
    host.stop().await;
}
