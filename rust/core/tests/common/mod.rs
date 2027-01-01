//! A store in a temporary folder with a real OpenBao, and an owner who answers.
#![allow(dead_code)] // every test file uses its own part

use keyknock_core::*;
use reqwest::Method;
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, atomic::AtomicBool};
use std::time::Duration;
use zeroize::Zeroizing;

/// Without an OpenBao these tests prove nothing, so on GitHub (CI is set there) it must be found.
pub fn no_bao() -> bool {
    match setup::find_bao(None) {
        Ok(_) => false,
        Err(x) if std::env::var_os("CI").is_some() => panic!("{x}"),
        Err(x) => {
            eprintln!("SKIPPED, set KEYKNOCK_BAO: {x}");
            true
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Asked {
    pub app: String,
    pub chain: String,
    pub program: String,
    pub records: Vec<String>,
    pub about: BTreeMap<String, String>,
    pub sites: BTreeMap<String, String>,
    pub access: BTreeMap<String, String>,
    pub every_time: bool,
    pub may_remember: bool,
}

/// Answers every question at once, or keeps it for the test.
#[derive(Default)]
pub struct Owner {
    pub answer: Mutex<Option<Answer>>,
    /// Say "always" to a program's first read without keeping the question: the test is about the ask rules.
    pub first_is_fine: std::sync::atomic::AtomicBool,
    /// First these, then `answer`.
    pub next: Mutex<VecDeque<Answer>>,
    pub asked: Mutex<Vec<Asked>>,
    /// Questions wait here while `answer` is `None`.
    pub open: Mutex<Vec<ReadQuestion>>,
    pub change: Mutex<Option<bool>>,
    pub changes: Mutex<Vec<Vec<String>>>,
    /// Questions about changes wait here instead of an answer.
    pub keep_changes: Mutex<bool>,
    pub open_changes: Mutex<Vec<ChangeQuestion>>,
    pub problems: Mutex<Vec<String>>,
    /// The record and the pasted value for every new token, or "no".
    pub token: Mutex<Option<(String, String)>>,
    /// The answers to new tokens come later: the questions stay in `open_tokens`.
    pub keep_tokens: Mutex<bool>,
    pub open_tokens: Mutex<Vec<OpenToken>>,
    /// The questions about new tokens, after the answer.
    pub tokens: Mutex<Vec<TokenAsked>>,
}

#[derive(Debug, Clone)]
pub struct TokenAsked {
    pub maker: String,
    pub copier: String,
    pub records: Vec<String>,
    pub replaces_copy: bool,
    pub stage: tokio::sync::watch::Receiver<Stage>,
    pub stop: tokio_util::sync::CancellationToken,
}

/// A question about a new token without its answer yet, and whether the owner is in the middle of it.
pub type OpenToken = (Reply<Option<TokenAnswer>>, Arc<AtomicBool>);

impl Ui for Owner {
    fn problem(&self, text: &str) {
        self.problems.lock().unwrap().push(text.into());
    }

    fn ask(&self, q: ReadQuestion) {
        if !q.every_time && self.first_is_fine.load(std::sync::atomic::Ordering::SeqCst) {
            return q.reply.send(Answer::Always);
        }
        self.asked.lock().unwrap().push(Asked {
            app: q.event.app.clone(),
            chain: q.event.chain.clone(),
            program: q.event.program.clone(),
            records: q.records.clone(),
            about: q.about.clone(),
            sites: q.sites.clone(),
            access: q.access.clone(),
            every_time: q.every_time,
            may_remember: q.may_remember,
        });
        let answer = self.next.lock().unwrap().pop_front().or(*self.answer.lock().unwrap());
        match answer {
            Some(answer) => q.reply.send(answer),
            None => self.open.lock().unwrap().push(q),
        }
    }

    fn ask_token(&self, q: TokenQuestion) {
        self.tokens.lock().unwrap().push(TokenAsked { maker: q.maker, copier: q.copier, records: q.records, replaces_copy: q.replaces_copy, stage: q.stage, stop: q.stop });
        if *self.keep_tokens.lock().unwrap() {
            return self.open_tokens.lock().unwrap().push((q.reply, q.is_begun));
        }
        let answer = self.token.lock().unwrap().clone();
        q.reply.send(answer.map(|(record, value)| TokenAnswer { record, value: Zeroizing::new(value) }));
    }

    fn ask_change(&self, q: ChangeQuestion) {
        let lines = q.lines.iter().map(|l| format!("{}{}: {}", if l.weakens { "!" } else { "" }, l.action, l.what)).collect();
        self.changes.lock().unwrap().push(lines);
        if *self.keep_changes.lock().unwrap() {
            return self.open_changes.lock().unwrap().push(q);
        }
        if let Some(answer) = *self.change.lock().unwrap() {
            q.reply.send(answer);
        }
    }
}

impl Owner {
    pub fn say(&self, answer: Answer) {
        *self.answer.lock().unwrap() = Some(answer);
    }

    /// The only question since the last call.
    #[track_caller]
    pub fn question(&self) -> Asked {
        let mut asked = std::mem::take(&mut *self.asked.lock().unwrap());
        assert_eq!(1, asked.len(), "{asked:?}");
        asked.remove(0)
    }

    #[track_caller]
    pub fn no_question(&self) {
        let asked = self.asked.lock().unwrap();
        assert!(asked.is_empty(), "{asked:?}");
    }

    #[track_caller]
    pub fn change_question(&self) -> Vec<String> {
        let mut asked = std::mem::take(&mut *self.changes.lock().unwrap());
        assert_eq!(1, asked.len(), "{asked:?}");
        asked.remove(0)
    }
}

pub struct Store {
    pub folder: tempfile::TempDir,
    pub root: PathBuf,
    pub data: DataFolder,
    pub settings: Settings,
    pub phrase: Zeroizing<String>,
    pub owner: Arc<Owner>,
}

/// The Keychain of macOS gives a key only to the program that made it, and asks the user about every other one. In a test nobody
/// answers. So where kk and the test use one store, the key is there before, made up and open to every program. That was enough only in a
/// Keychain made for the tests, see rust.yml.
pub fn share_key(data: &Path) {
    if cfg!(target_os = "macos") {
        let args = ["add-generic-password", "-A", "-s", "KeyKnock", "-X", &"7a".repeat(32), "-a"];
        assert!(std::process::Command::new("security").args(args).arg(data).status().unwrap().success());
    }
}

impl Store {
    pub async fn new(answer_seconds: u64) -> Store {
        Store::made(answer_seconds, |_| {}).await
    }

    /// For kk too, which is another program.
    pub async fn shared(answer_seconds: u64) -> Store {
        Store::made(answer_seconds, share_key).await
    }

    async fn made(answer_seconds: u64, before: fn(&Path)) -> Store {
        let folder = tempfile::tempdir().unwrap();
        // on macOS the temporary folder is reached through a link, and programs are known by their real path
        let root = if cfg!(unix) { folder.path().canonicalize().unwrap() } else { folder.path().to_owned() };
        let port = setup::free_port();
        let settings = Settings { port, hook_port: port + 2, answer_seconds, other_ssh_agent: Some("".into()), ..Settings::default() };
        let data = DataFolder::new(root.join("store")).unwrap();
        before(data.root());
        let phrase = phrase::generate();
        setup::run(&data, &settings, &phrase).await.unwrap();
        let settings = data.load_settings().unwrap();
        Store { folder, root, data, settings, phrase, owner: Arc::default() }
    }

    pub async fn start(&self) -> Arc<Host> {
        let key = self.data.open().unwrap().expect("the store opens by itself");
        Host::start(&self.data, &self.settings, key, self.owner.clone()).await.unwrap()
    }

    pub fn client(&self) -> BaoClient {
        BaoClient::new(self.settings.address())
    }

    pub async fn login(&self, client: &str) -> BaoClient {
        let mut bao = self.client();
        bao.login(client, &self.data.load_secret(&setup::client_secret(client)).unwrap()).await.unwrap();
        bao
    }

    pub async fn tray(&self) -> BaoClient {
        let mut bao = self.client();
        bao.login("keyknock", &self.data.load_secret("tray").unwrap()).await.unwrap();
        bao
    }

    /// What the browser does with the link. `None`: OpenBao does not take it.
    pub async fn follow(&self, link: &str) -> Option<BaoClient> {
        let token = Zeroizing::new(link.split_once("wrapped_token=").unwrap().1.to_owned());
        let mut page = self.client();
        page.token = Some(token);
        let (status, body) = page.send(Method::POST, "sys/wrapping/unwrap", None).await.unwrap();
        page.token = body["auth"]["client_token"].as_str().map(|t| Zeroizing::new(t.into()));
        (status == 200).then_some(page)
    }

    /// The owner on the OpenBao page.
    pub async fn page(&self, host: &Host) -> BaoClient {
        self.follow(&host.page_link().await.unwrap()).await.expect("the link logs in")
    }
}

pub async fn write(bao: &BaoClient, secret: &str, value: &str) {
    let secret: SecretRef = secret.parse().unwrap();
    let fields = BTreeMap::from([(secret.field.clone(), Zeroizing::new(value.to_owned()))]);
    // a new mount needs a moment before it takes writes
    for attempt in 0.. {
        let is_new = setup::fields(bao, &secret.name).await == Ok(setup::Fields::Missing);
        match setup::write_fields(bao, &secret.name, &fields, is_new).await {
            Ok(()) => return,
            Err(x) => assert!(attempt < 50, "{x}"),
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The value of the field, or the HTTP status when nothing was given.
pub async fn read(bao: &BaoClient, secret: &str) -> String {
    let secret: SecretRef = secret.parse().unwrap();
    let (status, body) = bao.send(Method::GET, &secret.data_path(), None).await.unwrap();
    if status == 200 { body["data"]["data"][&secret.field].as_str().unwrap_or("no value").into() } else { status.to_string() }
}

/// A request exactly as given, also with a path that a well-behaved client would clean up. The status and the body.
pub fn raw(port: u16, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, String) {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let headers: String = headers.iter().map(|(name, value)| format!("{name}: {value}\r\n")).collect();
    let length = body.len();
    let request = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n{headers}\r\n{body}");
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    (answer.split(' ').nth(1).unwrap().parse().unwrap(), answer)
}

/// Another program at a port of KeyKnock: it says yes to everything, and keeps what it was sent.
pub fn impostor(port: u16) -> Arc<Mutex<String>> {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let heard = Arc::new(Mutex::new(String::new()));
    let all = heard.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buffer = [0; 65536];
            stream.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
            while let Ok(count @ 1..) = stream.read(&mut buffer) {
                all.lock().unwrap().push_str(&String::from_utf8_lossy(&buffer[..count]));
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
        }
    });
    heard
}

pub fn all_lines(host: &Host) -> Vec<AccessEvent> {
    host.history.last(100_000).unwrap()
}

pub fn kinds(host: &Host, count: usize) -> Vec<AccessKind> {
    host.history.last(count).unwrap().iter().map(|e| e.kind).collect()
}

pub fn files_in(folder: &Path, part: &str) -> Vec<PathBuf> {
    let mut files: Vec<_> = std::fs::read_dir(folder).unwrap().map(|f| f.unwrap().path()).filter(|f| f.to_string_lossy().contains(part)).collect();
    files.sort();
    files
}
