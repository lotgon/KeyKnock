//! KeyKnock as an SSH agent, with a real OpenBao. The program that asks is this one, and all keys are made up.

mod common;

use common::*;
use keyknock_core::*;
use rsa::signature::{Signer, Verifier};
use ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey, Signature, rand_core::OsRng};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;

trait Both: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Both for T {}

/// What ssh does with an agent.
struct Ssh(Box<dyn Both>);

fn text(of: impl AsRef<[u8]>) -> Vec<u8> {
    [&(of.as_ref().len() as u32).to_be_bytes()[..], of.as_ref()].concat()
}

fn new_key() -> PrivateKey {
    PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()
}

fn blob(key: &PublicKey) -> Vec<u8> {
    key.to_bytes().unwrap()
}

/// What a server lets sign for a login.
fn login(session: &str, user: &str, key: &PublicKey) -> Vec<u8> {
    [text(session), vec![50], text(user), text("ssh-connection"), text("publickey"), vec![1], text("ssh-ed25519"), text(blob(key))].concat()
}

impl Ssh {
    async fn connect(store: &Store) -> Ssh {
        let name = store.data.ssh_agent(&store.settings);
        for _ in 0..100 {
            #[cfg(windows)]
            let stream = tokio::net::windows::named_pipe::ClientOptions::new().open(name.replace('/', r"\"));
            #[cfg(unix)]
            let stream = tokio::net::UnixStream::connect(&name).await;
            if let Ok(stream) = stream {
                return Ssh(Box::new(stream));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no agent at {name}");
    }

    async fn send(&mut self, message: &[u8]) {
        self.0.write_all(&text(message)).await.unwrap();
    }

    async fn call(&mut self, message: &[u8]) -> Vec<u8> {
        self.send(message).await;
        let mut answer = vec![0; self.0.read_u32().await.unwrap() as usize];
        self.0.read_exact(&mut answer).await.unwrap();
        answer
    }

    async fn keys(&mut self) -> Vec<u8> {
        self.call(&[11]).await
    }

    /// Says which server the session is with, as the server has proven it.
    async fn bind(&mut self, session: &str, server: &PrivateKey, is_forwarding: bool) -> u8 {
        let proof: Vec<u8> = server.try_sign(session.as_bytes()).unwrap().try_into().unwrap();
        let message = [vec![27], text("session-bind@openssh.com"), text(blob(server.public_key())), text(session), text(proof), vec![is_forwarding.into()]].concat();
        self.call(&message).await[0]
    }

    /// `None`: the agent does not sign it.
    async fn sign(&mut self, data: &[u8], key: &PublicKey) -> Option<Signature> {
        let answer = self.call(&ask(data, key)).await;
        if answer == [FAILURE] {
            return None;
        }
        assert_eq!(14, answer[0]);
        let signature = Signature::try_from(&answer[5..]).unwrap();
        Verifier::verify(key, data, &signature).unwrap();
        Some(signature)
    }
}

fn ask(data: &[u8], key: &PublicKey) -> Vec<u8> {
    [vec![13], text(blob(key)), text(data), vec![0; 4]].concat()
}

fn order() -> Order {
    Order { client: "default".into(), ..Order::default() }
}

async fn add(store: &Store, record: &str, key: &PrivateKey) -> Vec<String> {
    let change = Change::SetSshKey { record: record.into(), key: key.to_openssh(LineEnding::LF).unwrap() };
    *store.owner.change.lock().unwrap() = Some(true);
    let done = Door::new(&store.data).unwrap().change(&order(), &[change]).await.unwrap();
    assert_eq!(ChangeOutcome::Done(vec![record.into()]), done);
    store.owner.change_question()
}

fn fingerprint(key: &PrivateKey) -> String {
    key.public_key().fingerprint(Default::default()).to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_logs_in_with_a_key_that_no_program_gets() {
    if no_bao() {
        return;
    }
    let store = Store::new(0).await;
    let owner = &store.owner;
    let host = store.start().await;
    let door = Door::new(&store.data).unwrap();
    let (key, web, db) = (new_key(), new_key(), new_key());
    let public = key.public_key();
    assert_eq!([format!("new record, SSH key: acme/web-ssh ({})", fingerprint(&key))], *add(&store, "acme/web-ssh", &key).await);

    // the public part is for everybody, the private one for nobody
    let record = door.list(&order()).await.unwrap().remove(0);
    assert_eq!(("acme/web-ssh", public.to_openssh().unwrap().trim()), (&*record.name, &*record.ssh_key));
    let private = format!("acme/web-ssh#{}", ssh::SSH_FIELD);
    for name in [private.clone(), format!("my@{private}")] {
        assert!(matches!(door.read(&order(), &[name]).await, Err(Error::BadInput(text)) if text.contains("which no program gets")));
    }
    assert_eq!("500", read(&store.login("default").await, &private).await);
    assert_eq!([AccessKind::Refused], *kinds(&host, 1));
    let set = Change::Set { secret: private, value: Zeroizing::new("made up".into()) };
    assert!(matches!(door.change(&order(), &[set]).await, Err(Error::BadInput(_))));

    // which keys there are is no question and no news
    let before = all_lines(&host).len();
    let mut ssh = Ssh::connect(&store).await;
    assert_eq!([vec![12, 0, 0, 0, 1], text(blob(public)), text("acme/web-ssh")].concat(), ssh.keys().await);
    assert_eq!(before, all_lines(&host).len());
    owner.no_question();

    // a login: the owner sees the user and the server, and decides
    assert_eq!(SUCCESS, ssh.bind("one", &web, false).await);
    let of_deploy = format!("{} (user deploy), key acme/web-ssh", fingerprint(&web));
    let data = login("one", "deploy", public);
    owner.say(Answer::Deny);
    assert!(ssh.sign(&data, public).await.is_none());
    let q = owner.question();
    assert_eq!((&[of_deploy.clone()][..], true, false), (&*q.records, q.may_remember, q.app.is_empty()));
    assert_eq!([AccessKind::Denied, AccessKind::Ask], *kinds(&host, 2));
    owner.say(Answer::Always);
    assert!(ssh.sign(&data, public).await.is_some());
    owner.question();
    let line = host.history.last(1).unwrap().remove(0);
    assert_eq!((AccessKind::Read, of_deploy.clone(), true), (line.kind, line.what(), line.asked));
    assert_eq!([of_deploy], *host.permissions().iter().map(Permission::what).collect::<Vec<_>>());

    // the owner's own name for this server: in the questions, the history and the permissions, without a question to the owner
    let named = "The web shop (user deploy), key acme/web-ssh";
    host.name_server(&[fingerprint(&web)], " The web\nshop ", false).await.unwrap();
    owner.no_question();
    assert_eq!([(AccessKind::Write, "keyknock/names of servers")], host.history.last(1).unwrap().iter().map(|e| (e.kind, &*e.secret)).collect::<Vec<_>>()[..]);
    assert_eq!([named], *host.permissions().iter().map(Permission::what).collect::<Vec<_>>());
    assert!(ssh.sign(&data, public).await.is_some());
    assert_eq!(named, host.history.last(1).unwrap()[0].what());
    assert!(host.name_server(&[fingerprint(&web)], &"x".repeat(41), false).await.is_err());
    assert!(!host.name_server(&["SHA256:other".into()], "Тhe wеb shop", false).await.unwrap(), "Cyrillic letters");
    let saved = store.page(&host).await.get("keyknock/data/permissions").await.unwrap()["data"]["data"].to_string();
    assert_eq!(1, saved.matches("The web shop").count(), "only in the place of the names: {saved}");

    // always is for this user and this server, and not for reading
    owner.say(Answer::Deny);
    assert!(ssh.sign(&data, public).await.is_some());
    owner.no_question();
    assert!(ssh.sign(&login("one", "root", public), public).await.is_none());
    owner.question();
    assert_eq!(SUCCESS, ssh.bind("two", &db, false).await);
    assert!(ssh.sign(&login("two", "deploy", public), public).await.is_none());
    owner.question();
    assert!(ssh.sign(&[&b"SSHSIG"[..], &text("git"), &text("")].concat(), public).await.is_none());
    assert_eq!(["signatures for git, key acme/web-ssh"], *owner.question().records);

    // a server that is not proven: only once, whatever the answer. Another session is another server
    owner.say(Answer::Always);
    for session in ["three", "one"] {
        assert!(ssh.sign(&login(session, "deploy", public), public).await.is_some());
        let q = owner.question();
        assert_eq!((&["unknown server (user deploy), key acme/web-ssh".to_owned()][..], false), (&*q.records, q.may_remember));
    }
    assert_eq!(1, host.permissions().len());

    // a login that names another server than the one that has proven itself
    let to_db = [text("one"), vec![50], text("deploy"), text("ssh-connection"), text("publickey-hostbound-v00@openssh.com"), vec![1], text("ssh-ed25519"), text(blob(public)), text(blob(db.public_key()))].concat();
    assert_eq!(SUCCESS, ssh.bind("one", &web, false).await);
    assert!(ssh.sign(&to_db, public).await.is_none());
    owner.no_question();

    // a server that shows its key in a certificate is known by the key
    let maker = new_key();
    let mut certificate = ssh_key::certificate::Builder::new_with_random_nonce(&mut OsRng, web.public_key(), 0, u32::MAX.into()).unwrap();
    certificate.cert_type(ssh_key::certificate::CertType::Host).unwrap().valid_principal("web").unwrap();
    let certificate = certificate.sign(&maker).unwrap().to_bytes().unwrap();
    let proof: Vec<u8> = web.try_sign(b"cert").unwrap().try_into().unwrap();
    let message = [vec![27], text("session-bind@openssh.com"), text(&certificate), text("cert"), text(proof), vec![0]].concat();
    assert_eq!([SUCCESS], *ssh.call(&message).await);
    let hostbound = [text("cert"), vec![50], text("deploy"), text("ssh-connection"), text("publickey-hostbound-v00@openssh.com"), vec![1], text("ssh-ed25519"), text(blob(public)), text(&certificate)].concat();
    assert!(ssh.sign(&hostbound, public).await.is_some());
    owner.no_question();

    // neither a login nor a file, another key in the login, a key that is not here
    let other = new_key();
    let mut longer = data.clone();
    longer.push(0);
    for wrong in [&b"anything"[..], b"", &login("one", "deploy", other.public_key()), &longer, b"SSHSIG"] {
        assert!(ssh.sign(wrong, public).await.is_none());
    }
    assert!(ssh.sign(&login("one", "deploy", other.public_key()), other.public_key()).await.is_none());
    owner.no_question();

    // through an ssh that lends its agent somebody on another computer asks, and nothing makes that good again
    let mut lent = Ssh::connect(&store).await;
    assert_eq!(SUCCESS, lent.bind("one", &web, true).await);
    assert_eq!(SUCCESS, lent.bind("one", &web, false).await);
    assert_eq!([12, 0, 0, 0, 0], *lent.keys().await);
    assert!(lent.sign(&data, public).await.is_none());
    assert_eq!([AccessKind::Refused], *kinds(&host, 1));
    owner.no_question();

    // a program that gives up: the question says so, and nothing is signed for it
    *owner.answer.lock().unwrap() = None;
    let mut late = Ssh::connect(&store).await;
    late.bind("four", &db, false).await;
    late.send(&ask(&login("four", "deploy", public), public)).await;
    let question = loop {
        if let Some(question) = owner.open.lock().unwrap().pop() {
            break question;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(!question.waits.is_over());
    drop(late);
    tokio::time::timeout(Duration::from_secs(10), question.waits.0[0].cancelled()).await.unwrap();
    question.reply.send(Answer::Once);
    owner.question();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!([AccessKind::Allowed, AccessKind::Ask], *kinds(&host, 2));

    // the permission is still there after a restart, and gone when the owner takes it back
    drop((ssh, lent));
    host.stop().await;
    let host = store.start().await;
    owner.say(Answer::Deny);
    let mut ssh = Ssh::connect(&store).await;
    ssh.bind("one", &web, false).await;
    assert!(ssh.sign(&data, public).await.is_some());
    owner.no_question();
    // the name too, and it stays when the permissions are written
    assert_eq!(named, host.permissions()[0].what());
    host.take_back(&host.permissions()[0]).await.unwrap();
    assert!(ssh.sign(&data, public).await.is_none());
    assert_eq!([named], *owner.question().records);
    host.reload_rules().await.unwrap();
    assert!(ssh.sign(&data, public).await.is_none());
    assert_eq!([named], *owner.question().records);

    // SHA-1: nobody is asked, and no line says that it was signed
    let old = PrivateKey::random(&mut OsRng, Algorithm::Rsa { hash: None }).unwrap();
    add(&store, "acme/old-ssh", &old).await;
    let before = all_lines(&host).len();
    let old_login = [text("one"), vec![50], text("deploy"), text("ssh-connection"), text("publickey"), vec![1], text("ssh-rsa"), text(blob(old.public_key()))].concat();
    assert_eq!([FAILURE], *ssh.call(&ask(&old_login, old.public_key())).await);
    owner.no_question();
    assert_eq!(before, all_lines(&host).len());

    // another key in its place
    let new = new_key();
    assert_eq!([format!("replace, SSH key: acme/web-ssh ({})", fingerprint(&new))], *add(&store, "acme/web-ssh", &new).await);
    owner.say(Answer::Once);
    assert!(ssh.sign(&data, public).await.is_none());
    owner.no_question();
    assert!(ssh.sign(&login("one", "deploy", new.public_key()), new.public_key()).await.is_some());
    owner.question();

    // deleted on the OpenBao page: ssh does not see it any more, and its older versions are still for nobody
    store.page(&host).await.must(reqwest::Method::DELETE, "secrets/data/acme/web-ssh", None).await.unwrap();
    assert!(!ssh.keys().await.windows(12).any(|part| part == b"acme/web-ssh"));
    owner.say(Answer::Always);
    let (status, _) = store.login("default").await.send(reqwest::Method::GET, "secrets/data/acme/web-ssh?version=1", None).await.unwrap();
    assert_eq!(500, status);
    owner.no_question();
    host.stop().await;
}

/// An agent as OpenSSH has one, with this key. What it was asked comes out of the channel, each connection with its number.
fn other_agent(name: std::path::PathBuf, key: PrivateKey) -> tokio::sync::mpsc::UnboundedReceiver<(usize, Vec<u8>)> {
    let (tell, asked) = tokio::sync::mpsc::unbounded_channel();
    #[cfg(windows)]
    let mut next = tokio::net::windows::named_pipe::ServerOptions::new().create(&name).unwrap();
    #[cfg(unix)]
    let listener = tokio::net::UnixListener::bind(&name).unwrap();
    tokio::spawn(async move {
        let mut connections = 0;
        loop {
            let connection = connections;
            connections += 1;
            #[cfg(windows)]
            let mut stream = {
                next.connect().await.unwrap();
                std::mem::replace(&mut next, tokio::net::windows::named_pipe::ServerOptions::new().create(&name).unwrap())
            };
            #[cfg(unix)]
            let mut stream = listener.accept().await.unwrap().0;
            let (tell, key) = (tell.clone(), key.clone());
            tokio::spawn(async move {
                while let Ok(length) = stream.read_u32().await {
                    let mut message = vec![0; length as usize];
                    stream.read_exact(&mut message).await.unwrap();
                    let public = text(blob(key.public_key()));
                    let answer = match message[0] {
                        11 => [vec![12, 0, 0, 0, 1], public, text("me@old")].concat(),
                        13 if message[1..].starts_with(&public) => {
                            let data = &message[1 + public.len() + 4..message.len() - 4];
                            let signature: Vec<u8> = key.try_sign(data).unwrap().try_into().unwrap();
                            [vec![14], text(signature)].concat()
                        }
                        13 => vec![FAILURE],
                        _ => vec![SUCCESS],
                    };
                    tell.send((connection, message)).unwrap();
                    stream.write_all(&text(answer)).await.unwrap();
                }
            });
        }
    });
    asked
}

/// Who led ssh to KeyKnock still logs in with the keys that are in the agent of before only.
#[tokio::test(flavor = "multi_thread")]
async fn keys_of_the_other_agent_work_on() {
    if no_bao() {
        return;
    }
    let mut store = Store::new(0).await;
    let name = if cfg!(windows) { format!(r"\\.\pipe\keyknock-test-{}", store.settings.port).into() } else { store.root.join("other.sock") };
    store.settings.other_ssh_agent = Some(name.clone());
    let host = store.start().await;
    let (ours, theirs, server) = (new_key(), new_key(), new_key());
    add(&store, "acme/web-ssh", &ours).await;
    let both = [vec![12, 0, 0, 0, 2], text(blob(ours.public_key())), text("acme/web-ssh"), text(blob(theirs.public_key())), text("me@old")].concat();
    let only_ours = [vec![12, 0, 0, 0, 1], text(blob(ours.public_key())), text("acme/web-ssh")].concat();

    // it does not run
    let mut ssh = Ssh::connect(&store).await;
    assert_eq!(only_ours, ssh.keys().await);
    let data = login("one", "deploy", theirs.public_key());
    assert!(ssh.sign(&data, theirs.public_key()).await.is_none());

    // it runs: a login with its key asks nobody here, and it hears which server it is for
    let mut asked = other_agent(name, theirs.clone());
    let before = all_lines(&host).len();
    let mut ssh = Ssh::connect(&store).await;
    assert_eq!(SUCCESS, ssh.bind("one", &server, false).await);
    assert_eq!(both, ssh.keys().await);
    assert!(ssh.sign(&data, theirs.public_key()).await.is_some());
    store.owner.no_question();
    assert_eq!(before, all_lines(&host).len());
    let mut heard = vec![];
    while let Ok((connection, message)) = asked.try_recv() {
        assert_eq!(0, connection, "all on one connection");
        heard.push(message[0]);
    }
    assert_eq!([27, 11, 13], *heard);

    // a key of KeyKnock is for its rules, whatever the other one would do
    store.owner.say(Answer::Deny);
    assert!(ssh.sign(&login("one", "deploy", ours.public_key()), ours.public_key()).await.is_none());
    store.owner.question();
    assert!(asked.try_recv().is_err());

    // what KeyKnock does not do itself: a key that ssh adds after its passphrase was typed
    assert_eq!([SUCCESS], *ssh.call(&[17, 1, 2, 3]).await);
    assert_eq!(vec![17, 1, 2, 3], asked.try_recv().unwrap().1);

    // through an ssh that lends its agent: the other one hears it and decides for its own keys, those here stay closed
    let mut lent = Ssh::connect(&store).await;
    assert_eq!(SUCCESS, lent.bind("one", &server, true).await);
    assert_eq!(Some(&1), asked.try_recv().unwrap().1.last());
    assert_eq!([vec![12, 0, 0, 0, 1], text(blob(theirs.public_key())), text("me@old")].concat(), lent.keys().await);

    // the same key in both is listed once, and KeyKnock asks for it
    add(&store, "acme/old-ssh", &theirs).await;
    let listed = ssh.keys().await;
    assert_eq!(2, listed[4]);
    assert!(!listed.windows(6).any(|part| part == b"me@old"));
    while asked.try_recv().is_ok() {}
    assert!(ssh.sign(&data, theirs.public_key()).await.is_none());
    store.owner.question();

    // nobody can say which keys are here: the other one does not get to sign with a key that may be
    store.data.save_secret(&setup::client_secret("default"), "wrong").unwrap();
    store.page(&host).await.must(reqwest::Method::DELETE, "secrets/data/acme/nothing", None).await.unwrap();
    assert!(ssh.sign(&data, theirs.public_key()).await.is_none());
    assert!(asked.try_recv().is_err());
    store.owner.no_question();
    host.stop().await;
}

/// The ssh of Git Bash knows no pipes.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
async fn git_bash_comes_through_a_socket_file() {
    if no_bao() {
        return;
    }
    let store = Store::new(0).await;
    let host = store.start().await;
    let key = new_key();
    add(&store, "acme/web-ssh", &key).await;
    drop(Ssh::connect(&store).await); // it listens
    let file = (0..100).find_map(|_| {
        std::thread::sleep(Duration::from_millis(50));
        std::fs::read_to_string(store.data.ssh_socket()).ok().filter(|text| text.ends_with('\0'))
    });
    let file = file.unwrap();
    let (port, secret) = file.strip_prefix("!<socket >").unwrap().trim_end_matches('\0').split_once(" s ").unwrap();
    let secret: Vec<u8> = secret.split('-').flat_map(|word| u32::from_str_radix(word, 16).unwrap().to_le_bytes()).collect();
    let connect = async || tokio::net::TcpStream::connect(("127.0.0.1", port.parse::<u16>().unwrap())).await.unwrap();

    // the settings that lead it there, under a name that Windows can not have
    assert!(std::fs::read_to_string(store.data.ssh_socket().with_file_name("git\u{f07c}bash.conf")).unwrap().contains("agent.sock"));

    let mut stranger = connect().await;
    stranger.write_all(&[7; 16]).await.unwrap();
    assert!(stranger.read_u8().await.is_err(), "only who has read the file is let in");

    let mut stream = connect().await;
    stream.write_all(&[&secret[..], &[1; 12]].concat()).await.unwrap();
    let mut greeting = [0; 28];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!((&secret[..], &std::process::id().to_le_bytes()[..]), (&greeting[..16], &greeting[16..20]));
    let mut ssh = Ssh(Box::new(stream));
    let server = new_key();
    assert_eq!(SUCCESS, ssh.bind("one", &server, false).await);
    store.owner.say(Answer::Once);
    assert!(ssh.sign(&login("one", "deploy", key.public_key()), key.public_key()).await.is_some());
    assert!(!store.owner.question().app.is_empty(), "the program is known");
    host.stop().await;
}
