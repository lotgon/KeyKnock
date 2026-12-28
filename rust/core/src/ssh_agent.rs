//! KeyKnock as an SSH agent: ssh, git and scp log in with a key that they never get. The program asks for a signature, KeyKnock
//! decides like at the door, and the owner sees for which user and which server it is.
//!
//! Keys that are only in the agent of before work on: KeyKnock passes on to it what it has no key for.
//!
//! The programs come through a pipe (ssh of Windows), a "socket file" of Cygwin (ssh of Git Bash) or a real socket (elsewhere).

use crate::host::may_pass;
use crate::setup::{self, DEFAULT_CLIENT, Fields};
use crate::ssh::{self, SSH_FIELD};
use crate::{AccessEvent, AccessKind, Caller, DataFolder, Error, Host, Order, Result, Settings, Signs, log, one_line};
use ssh_key::{HashAlg, PublicKey, Signature};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

// the numbers of draft-ietf-sshm-ssh-agent
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const LIST: u8 = 11;
const LISTED: u8 = 12;
const SIGN: u8 = 13;
const SIGNED: u8 = 14;
const EXTENSION: u8 = 27;
/// OpenSSH tells the agent which server the login is for, with a signature of that server.
const SESSION_BIND: &[u8] = b"session-bind@openssh.com";
/// OpenSSH's own agent takes no more either.
const LONGEST: usize = 256 * 1024;
/// An agent of before that hangs must not keep the keys of KeyKnock from working.
const OTHER_LISTS: Duration = Duration::from_secs(10);

impl DataFolder {
    /// Where ssh finds KeyKnock, for `IdentityAgent` in its settings. The names stay the same as long as the store does.
    pub fn ssh_agent(&self, settings: &Settings) -> String {
        if cfg!(windows) { format!("//./pipe/keyknock-ssh-{}", settings.port) } else { self.ssh_socket().display().to_string() }
    }

    /// The same for the ssh of Git Bash on Windows, which knows no pipes.
    pub fn ssh_socket(&self) -> PathBuf {
        self.root().join("ssh").join("agent.sock")
    }

    /// The agent that ssh would ask without KeyKnock.
    pub(crate) fn other_ssh_agent(&self, settings: &Settings) -> Option<PathBuf> {
        let usual = || if cfg!(windows) { Some(r"\\.\pipe\openssh-ssh-agent".into()) } else { std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from) };
        let other = settings.other_ssh_agent.clone().or_else(usual).filter(|other| !other.as_os_str().is_empty())?;
        // never itself. On Windows nothing is looked up: that would already open the pipe
        let real = |file: &Path| match cfg!(unix) {
            true => file.canonicalize().unwrap_or(file.into()),
            false => file.to_string_lossy().replace('/', r"\").to_lowercase().into(),
        };
        let own = PathBuf::from(self.ssh_agent(settings));
        (real(&other) != real(&own)).then_some(other)
    }

    /// The lines for ~/.ssh/config. Every ssh of this computer reads the same file, and the first value counts.
    fn ssh_config(&self, settings: &Settings) -> Vec<String> {
        let mut lines = vec![];
        #[cfg(windows)]
        lines.extend(cygwin::path(&self.ssh_socket().with_file_name(cygwin::CONFIG_THERE)).map(|file| format!("Include \"{file}\"")));
        lines.push(format!("IdentityAgent \"{}\"", self.ssh_agent(settings)));
        lines
    }

    /// Leads ssh to KeyKnock, with lines at the beginning of this settings file of ssh. Nobody is asked: every program of this user can
    /// write that file anyway, and it gives nobody a key. Returns the lines, none when they were there already.
    pub fn lead_ssh_here(&self, file: &Path) -> Result<Vec<String>> {
        if !self.is_set_up() {
            return Err(Error::State("KeyKnock is not set up yet, so ssh can not ask it".into()));
        }
        let before = read_config(file)?;
        let lines = self.ssh_config(&self.load_settings()?);
        let text = with_lines(&before, &lines);
        if text == before {
            return Ok(vec![]);
        }
        write_config(file, &text)?;
        Ok(lines)
    }
}

const BEGIN: &str = "# KeyKnock: ssh logs in with the keys in it. These lines stay before all others, because the first value counts.";
const END: &str = "# KeyKnock ends here.";

/// The text of ~/.ssh/config with these lines at its beginning, in place of those of before.
fn with_lines(config: &str, lines: &[String]) -> String {
    let config = config.trim_start_matches('\u{feff}');
    let rest = match (config.find(BEGIN), config.find(END)) {
        (Some(from), Some(to)) if from < to => format!("{}{}", &config[..from], config[to + END.len()..].trim_start()),
        _ => config.into(),
    };
    let end = if config.contains("\r\n") { "\r\n" } else { "\n" };
    let mut text: String = [BEGIN].into_iter().chain(lines.iter().map(String::as_str)).chain([END, ""]).map(|line| format!("{line}{end}")).collect();
    text += &rest;
    text
}

/// Beside the file, for the owner. The first one stays: it is the one without KeyKnock.
pub fn old_config(file: &Path) -> PathBuf {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    file.with_file_name(format!("{name}.before-keyknock"))
}

fn read_config(file: &Path) -> Result<String> {
    match fs_err::read_to_string(file) {
        Err(x) if x.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        text => Ok(text?),
    }
}

/// Written into the file that is there, so that its access rights stay: ssh does not take one that others may change.
fn write_config(file: &Path, text: &str) -> Result<()> {
    fs_err::create_dir_all(file.parent().unwrap_or(file))?;
    let old = old_config(file);
    if file.exists() && !old.exists() {
        fs_err::copy(file, old)?;
    }
    Ok(fs_err::write(file, text)?)
}

/// Reads what others sent: every part may be missing.
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(part)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn number(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn text(&mut self) -> Option<&'a [u8]> {
        let count = self.number()?;
        self.take(count as usize)
    }
}

fn put(to: &mut Vec<u8>, text: &[u8]) {
    to.extend((text.len() as u32).to_be_bytes());
    to.extend(text);
}

/// The server that a connection is about.
#[derive(Clone, Default)]
struct Bound {
    session: Vec<u8>,
    /// The host key as it travels. Empty: not proven.
    host_key: Vec<u8>,
    /// Somebody on another computer asks, through an ssh that lends its agent.
    is_forwarded: bool,
}

/// `None`: this proves no server.
fn bind(message: &[u8]) -> Option<Bound> {
    let mut wire = Wire(message);
    let (host_key, session, signature, forwarded) = (wire.text()?, wire.text()?, wire.text()?, wire.byte()?);
    let is_proof = |key: &PublicKey| Signature::try_from(signature).is_ok_and(|signature| rsa::signature::Verifier::verify(key, session, &signature).is_ok());
    let proven = ssh::plain_host_key(host_key).filter(is_proof).and_then(|key| key.to_bytes().ok());
    Some(Bound { session: session.into(), host_key: proven.unwrap_or_default(), is_forwarded: forwarded != 0 })
}

#[cfg(windows)]
type OtherStream = tokio::net::windows::named_pipe::NamedPipeClient;
#[cfg(unix)]
type OtherStream = tokio::net::UnixStream;

/// The agent of before, for one connection of a program: it hears the same as if the program had come to it.
#[derive(Default)]
struct OtherAgent {
    /// `None` after the first try: a second connection would not know what was said on the first, as that somebody on another computer asks.
    name: Option<PathBuf>,
    stream: Option<OtherStream>,
}

impl OtherAgent {
    /// `None`: there is none, or it does not answer.
    async fn call(&mut self, message: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let mut stream = match self.stream.take() {
            Some(stream) => stream,
            None => OtherAgent::connect(&self.name.take()?).await.ok()?,
        };
        write_message(&mut stream, message).await.ok()?;
        let answer = read_message(&mut stream).await.ok()?;
        self.stream = Some(stream);
        Some(answer)
    }

    #[cfg(windows)]
    async fn connect(name: &Path) -> io::Result<OtherStream> {
        const PIPE_BUSY: i32 = 231;
        let mut tries = 0;
        loop {
            match tokio::net::windows::named_pipe::ClientOptions::new().open(name) {
                Err(x) if x.raw_os_error() == Some(PIPE_BUSY) && tries < 20 => tries += 1,
                done => return done,
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[cfg(unix)]
    async fn connect(name: &Path) -> io::Result<OtherStream> {
        OtherStream::connect(name).await
    }
}

async fn read_message(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Zeroizing<Vec<u8>>> {
    let length = stream.read_u32().await? as usize;
    if length == 0 || length > LONGEST {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut message = Zeroizing::new(vec![0; length]);
    stream.read_exact(&mut message).await?;
    Ok(message)
}

async fn write_message(stream: &mut (impl AsyncWrite + Unpin), message: &[u8]) -> io::Result<()> {
    stream.write_all(&Zeroizing::new([&(message.len() as u32).to_be_bytes()[..], message].concat())).await?;
    stream.flush().await
}

/// The keys in the answer of an agent, each with its comment.
fn keys_in(answer: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut wire = Wire(answer.strip_prefix(&[LISTED])?);
    (0..wire.number()?).map(|_| wire.text().zip(wire.text()).map(|(key, comment)| (comment.into(), key.into()))).collect()
}

/// What this is that a program wants signed. `None`: neither a login with this key nor a signature of a file. That is never signed.
fn meaning(data: &[u8], key: &[u8], bound: &Bound, known_hosts: impl Fn() -> String) -> Option<Signs> {
    let line = |text: &[u8]| one_line(&String::from_utf8_lossy(text));
    if let Some(file) = data.strip_prefix(b"SSHSIG") {
        return Some(Signs::File { namespace: line(Wire(file).text()?) }).filter(|signs| !matches!(signs, Signs::File { namespace } if namespace.is_empty()));
    }
    const USERAUTH_REQUEST: u8 = 50;
    let mut wire = Wire(data);
    let session = wire.text()?;
    if wire.byte()? != USERAUTH_REQUEST {
        return None;
    }
    let (user, service, method) = (wire.text()?, wire.text()?, wire.text()?);
    let (has_signature, _algorithm, used) = (wire.byte()?, wire.text()?, wire.text()?);
    if service != b"ssh-connection" || has_signature != 1 || used != key {
        return None;
    }
    let is_bound = !bound.host_key.is_empty() && bound.session == session;
    match method {
        b"publickey" => {}
        // the signature holds for a server with this key only
        b"publickey-hostbound-v00@openssh.com" => {
            let host_key = ssh::plain_host_key(wire.text()?).and_then(|key| key.to_bytes().ok());
            if is_bound && host_key.as_ref() != Some(&bound.host_key) {
                return None;
            }
        }
        _ => return None,
    }
    if !wire.0.is_empty() {
        return None;
    }
    let (host_key, host) = match is_bound {
        true => (PublicKey::from_bytes(&bound.host_key).ok()?.fingerprint(HashAlg::Sha256).to_string(), ssh::names_in(&known_hosts(), &bound.host_key)),
        false => Default::default(),
    };
    Some(Signs::Login { user: line(user), host_key, host })
}

fn known_hosts() -> String {
    let file = std::env::home_dir().map(|home| home.join(".ssh").join("known_hosts"));
    file.and_then(|file| std::fs::read(file).ok()).map_or(String::new(), |text| String::from_utf8_lossy(&text).into_owned())
}

/// Ends when the program closes its end.
async fn is_gone(stream: &mut (impl AsyncBufReadExt + Unpin)) {
    if stream.fill_buf().await.is_ok_and(|more| !more.is_empty()) {
        std::future::pending().await // it does not wait for the answer to ask for more
    }
}

/// A record and the public key as it travels.
type Key = (String, Vec<u8>);

/// ssh asks for the keys at every login, and OpenBao takes some milliseconds for each record. Every write to OpenBao, also of
/// rights, comes by the audit hook, so the list is never older than the last one.
#[derive(Default)]
pub(crate) struct KnownKeys {
    keys: Option<Vec<Key>>,
    /// The number of writes: a list that was begun before the last one is not kept.
    writes: u64,
}

impl KnownKeys {
    pub(crate) fn forget(&mut self) {
        self.keys = None;
        self.writes += 1;
    }
}

impl Host {
    /// Without it nobody logs in with these keys, but everything else goes on.
    pub(crate) fn start_ssh_agent(self: &Arc<Self>) {
        #[cfg(windows)]
        self.watch(Self::serve_pipe);
        self.watch(Self::serve_socket);
    }

    /// Another program has the pipe, or the one before us still ends: it may be free later.
    async fn wait_after(&self, tries: &mut u32, what: &str, x: &io::Error) {
        *tries += 1;
        if *tries == 10 {
            let text = format!("KeyKnock can not be reached as an SSH agent, {what}: {x}");
            log::warn(&text);
            self.ui.problem(&text);
        }
        tokio::time::sleep(Duration::from_millis(if *tries < 10 { 300 } else { 10_000 })).await;
    }

    #[cfg(windows)]
    async fn serve_pipe(self: Arc<Self>) {
        use crate::system::{agent_pipe, pid_of_pipe};
        let name = self.data.ssh_agent(&self.settings).replace('/', r"\");
        let mut tries = 0;
        let mut next = None;
        loop {
            // the first one must be ours: otherwise somebody else would get a part of the programs
            let pipe = match next.take() {
                Some(pipe) => pipe,
                None => match agent_pipe(&name, true) {
                    Ok(pipe) => pipe,
                    Err(x) => {
                        self.wait_after(&mut tries, &name, &x).await;
                        continue;
                    }
                },
            };
            tries = 0;
            let connected = pipe.connect().await;
            next = agent_pipe(&name, false).inspect_err(|x| log::error("No next end of the pipe for ssh", x)).ok();
            if connected.is_ok() {
                let pid = pid_of_pipe(&pipe);
                self.serve(pipe, pid);
            }
        }
    }

    #[cfg(windows)]
    async fn serve_socket(self: Arc<Self>) {
        let file = self.data.ssh_socket();
        let mut tries = 0;
        loop {
            let (listener, port, secret) = match cygwin::listen(&file).await {
                Ok(listener) => listener,
                Err(x) => {
                    self.wait_after(&mut tries, "for Git Bash", &x).await;
                    continue;
                }
            };
            while let Ok((mut stream, from)) = listener.accept().await {
                self.watch(move |host| async move {
                    if matches!(tokio::time::timeout(Duration::from_secs(10), cygwin::greet(&mut stream, &secret)).await, Ok(Ok(()))) {
                        let client = if let std::net::SocketAddr::V4(client) = from { Some(client) } else { None };
                        let pid = tokio::task::spawn_blocking(move || crate::caller::pid_of(client, port)).await.ok().flatten();
                        let _ = host.talk(stream, pid).await;
                    }
                });
            }
        }
    }

    #[cfg(unix)]
    async fn serve_socket(self: Arc<Self>) {
        let file = self.data.ssh_socket();
        let mut tries = 0;
        loop {
            let listener = match make_room(&file).and_then(|()| tokio::net::UnixListener::bind(&file)) {
                Ok(listener) => listener,
                Err(x) => {
                    self.wait_after(&mut tries, &file.display().to_string(), &x).await;
                    continue;
                }
            };
            while let Ok((stream, _)) = listener.accept().await {
                let pid = stream.peer_cred().ok().and_then(|who| who.pid()).and_then(|pid| pid.try_into().ok());
                self.serve(stream, pid);
            }
        }
    }

    fn serve(self: &Arc<Self>, stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static, pid: Option<u32>) {
        // an error: the program went away or sent nonsense, and nobody is there to tell
        self.watch(move |host| async move { _ = host.talk(stream, pid).await });
    }

    /// `pid`: the program at the other end.
    async fn talk(self: Arc<Self>, stream: impl AsyncRead + AsyncWrite + Unpin, pid: Option<u32>) -> io::Result<()> {
        let mut stream = BufReader::new(stream);
        let mut bound = Bound::default();
        let mut other = OtherAgent { name: self.data.other_ssh_agent(&self.settings), stream: None };
        loop {
            let message = read_message(&mut stream).await?;
            let mut wire = Wire(&message[1..]);
            let answer = match message[0] {
                LIST => {
                    let others = tokio::time::timeout(OTHER_LISTS, other.call(&message)).await.ok().flatten();
                    self.list_keys(&bound, others.and_then(|answer| keys_in(&answer))).await
                }
                SIGN if self.may_have_key(wire.text()).await => {
                    let gone = CancellationToken::new();
                    let _here = gone.clone().drop_guard();
                    // a task of its own: when the program ends meanwhile, the question and its line in the history still come to an end
                    let signing = tokio::spawn(self.clone().sign(message[1..].into(), bound.clone(), pid, gone));
                    tokio::select! {
                        signed = signing => signed.ok().flatten(),
                        () = is_gone(&mut stream) => return Ok(()),
                    }
                }
                EXTENSION if wire.text() == Some(SESSION_BIND) => {
                    // it may let a key be used for some servers only
                    _ = tokio::time::timeout(OTHER_LISTS, other.call(&message)).await;
                    bind(wire.0).and_then(|new| {
                        bound = Bound { is_forwarded: bound.is_forwarded || new.is_forwarded, ..new };
                        (!bound.host_key.is_empty()).then_some(vec![SUCCESS])
                    })
                }
                // KeyKnock itself takes keys with kk only, and nobody locks it
                _ => tokio::select! {
                    answer = other.call(&message) => answer.map(|answer| answer.to_vec()),
                    () = is_gone(&mut stream) => return Ok(()),
                },
            };
            write_message(&mut stream, &answer.unwrap_or(vec![FAILURE])).await?;
        }
    }

    async fn known_keys(&self) -> Result<Vec<Key>> {
        let writes = {
            let known = self.ssh_keys.lock().unwrap();
            if let Some(keys) = &known.keys {
                return Ok(keys.clone());
            }
            known.writes
        };
        let records = self.records_of(&Order { client: DEFAULT_CLIENT.into(), ..Order::default() }).await?;
        let keys: Vec<_> = records.into_iter().filter_map(|r| Some((r.name, ssh::blob(&r.ssh_key)?))).collect();
        let mut known = self.ssh_keys.lock().unwrap();
        if known.writes == writes {
            known.keys = Some(keys.clone());
        }
        Ok(keys)
    }

    /// When nobody can say it, it may: the other agent could have the same key, and would sign without a question.
    async fn may_have_key(&self, key: Option<&[u8]>) -> bool {
        self.known_keys().await.map_or(true, |keys| keys.iter().any(|(_, one)| Some(&**one) == key))
    }

    /// The public keys, with the names of their records, and then those of the other agent. Nobody is asked: they are no secret.
    async fn list_keys(&self, bound: &Bound, others: Option<Vec<(Vec<u8>, Vec<u8>)>>) -> Option<Vec<u8>> {
        let keys = if bound.is_forwarded { Ok(vec![]) } else { self.known_keys().await };
        let keys = keys.inspect_err(|x| log::error("ssh got no list of the keys in KeyKnock", x)).ok();
        if keys.is_none() && others.is_none() {
            return None;
        }
        let mut all: Vec<_> = keys.unwrap_or_default().into_iter().map(|(record, key)| (record.into_bytes(), key)).collect();
        for (comment, key) in others.unwrap_or_default() {
            if !all.iter().any(|(_, one)| *one == key) {
                all.push((comment, key));
            }
        }
        let mut answer = vec![LISTED];
        answer.extend((all.len() as u32).to_be_bytes());
        for (name, key) in all {
            put(&mut answer, &key);
            put(&mut answer, &name);
        }
        Some(answer)
    }

    async fn sign(self: Arc<Self>, message: Vec<u8>, bound: Bound, pid: Option<u32>, gone: CancellationToken) -> Option<Vec<u8>> {
        let signature = self.try_sign(&message, &bound, pid, gone).await.unwrap_or_else(|x| {
            log::error("No signature for ssh", &x);
            self.ui.problem(&format!("No signature for ssh: {x}"));
            None
        })?;
        let mut answer = vec![SIGNED];
        put(&mut answer, &signature);
        Some(answer)
    }

    /// `None`: there is no such key, or it may not sign this.
    async fn try_sign(self: &Arc<Self>, message: &[u8], bound: &Bound, pid: Option<u32>, gone: CancellationToken) -> Result<Option<Vec<u8>>> {
        let mut wire = Wire(message);
        let (Some(key), Some(data), Some(flags)) = (wire.text(), wire.text(), wire.number()) else { return Ok(None) };
        let Some((record, _)) = self.known_keys().await?.into_iter().find(|(_, one)| one == key) else { return Ok(None) };
        let Some(signs) = meaning(data, key, bound, known_hosts) else {
            log::warn(&format!("A program wants {record} to sign something that is neither a login nor a file: refused"));
            return Ok(None);
        };
        if ssh::is_sha_1(key, flags) {
            return Err(Error::BadInput(format!("the program or the server wants {record} to sign with SHA-1, which is not safe any more")));
        }
        let caller = match pid {
            Some(pid) => tokio::task::spawn_blocking(move || Caller::of(pid)).await?,
            None => Caller::default(),
        };
        let order = Order { client: DEFAULT_CLIENT.into(), ..Order::default() };
        let e = AccessEvent { signs: Some(signs), ..order.event(AccessKind::Ask, &record).by(&caller) };
        if bound.is_forwarded {
            log::warn(&format!("Refused: {} for somebody on another computer, through an ssh that lends its agent", e.what()));
            self.record(e.now(AccessKind::Refused))?;
            return Ok(None);
        }
        let asker = pid.map_or(e.request_id.clone().unwrap_or_default(), |pid| pid.to_string());
        let (e, kind, _) = self.decide_or_go_by_permission(e, &asker, gone.clone()).await?;
        if !may_pass(kind) || gone.is_cancelled() {
            return Ok(None);
        }
        let private = ssh::parse(&self.read_ssh_key(&e).await?)?;
        if ssh::blob(&ssh::public_line(&private)?).as_deref() != Some(key) {
            return Err(Error::State(format!("the private key of {record} does not fit its public part, store it again with 'kk ssh add'")));
        }
        ssh::sign(&private, data, flags).map(Some)
    }

    async fn read_ssh_key(&self, e: &AccessEvent) -> Result<Zeroizing<String>> {
        let mut bao = self.login_of(DEFAULT_CLIENT, e).await?;
        let run = self.mark(&mut bao, e, [format!("secrets/data/{}", e.secret)]);
        let read = setup::read_secret(&bao, &e.secret).await;
        drop(run);
        bao.logout().await;
        read?.and_then(|mut fields| fields.remove(SSH_FIELD)).ok_or_else(|| Error::State(format!("{} has no SSH key any more", e.secret)))
    }

    /// Its private key is not even read by a program that goes around the door. When nobody can say what it is, it may be one.
    /// A deleted key is still one: OpenBao gives older versions to who asks for them.
    pub(crate) async fn may_be_ssh_key(&self, record: &str) -> bool {
        let look = self.tray(|bao| async move { setup::look(&bao, record).await }).await;
        let Ok(look) = look else { return true };
        !look.ssh_key.is_empty()
            || match look.fields {
                Fields::Names(names) => names.iter().any(|name| name == SSH_FIELD),
                Fields::Missing => false,
                Fields::NotAllowed => true,
            }
    }
}

/// The folder for the socket, and no old one in it.
fn make_room(file: &Path) -> io::Result<()> {
    std::fs::create_dir_all(file.parent().unwrap_or(file))?;
    match std::fs::remove_file(file) {
        Err(x) if x.kind() != io::ErrorKind::NotFound => Err(x),
        _ => Ok(()),
    }
}

/// The sockets of Cygwin, which Git Bash is made of: a file with a port of 127.0.0.1 and a secret that both sides have to know.
#[cfg(windows)]
mod cygwin {
    use std::io::{self, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const SYSTEM_FILE: u32 = 4; // Cygwin takes no other one for a socket

    /// Settings that only the ssh of Git Bash finds. For the ssh of Windows a path like /c/Users is C:\c\Users, where any account of the
    /// computer could put a file. But Windows has no names with "|", and Cygwin writes another character for it.
    pub const CONFIG_THERE: &str = "git|bash.conf";
    const CONFIG: &str = "git\u{f07c}bash.conf";

    /// "/c/Users/me/x" for C:\Users\me\x.
    pub fn path(file: &Path) -> Option<String> {
        let text = file.display().to_string().replace('\\', "/");
        let (drive, rest) = text.split_once(':').filter(|(drive, _)| drive.len() == 1)?;
        Some(format!("/{}{rest}", drive.to_lowercase()))
    }

    pub async fn listen(file: &Path) -> io::Result<(TcpListener, u16, [u8; 16])> {
        super::make_room(file)?;
        std::fs::write(file.with_file_name(CONFIG), format!("IdentityAgent \"{}\"\n", file.display().to_string().replace('\\', "/")))?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let secret: [u8; 16] = crate::crypto::random();
        let words: Vec<_> = secret.chunks(4).map(|c| format!("{:08X}", u32::from_le_bytes([c[0], c[1], c[2], c[3]]))).collect();
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).attributes(SYSTEM_FILE).open(file)?;
        file.write_all(format!("!<socket >{port} s {}\0", words.join("-")).as_bytes())?;
        Ok((listener, port, secret))
    }

    /// Both show that they have read the file, and tell their process, user and group.
    pub async fn greet(stream: &mut TcpStream, secret: &[u8; 16]) -> io::Result<()> {
        let mut said = [0; 16];
        stream.read_exact(&mut said).await?;
        if !crate::host::same(&said, secret) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        stream.write_all(&said).await?;
        let mut who = [0; 12];
        stream.read_exact(&mut who).await?;
        who[..4].copy_from_slice(&std::process::id().to_le_bytes());
        stream.write_all(&who).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lines_come_first_and_only_once() {
        let lines = |agent: &str| [format!("IdentityAgent {agent}")];
        let own = "\u{feff}Host web\r\n  User me\r\n";
        let first = with_lines(own, &lines("one"));
        assert_eq!(format!("{BEGIN}\r\nIdentityAgent one\r\n{END}\r\n\r\nHost web\r\n  User me\r\n"), first);
        assert_eq!(first, with_lines(&first, &lines("one")));
        assert_eq!(first.replace("one", "two"), with_lines(&first, &lines("two")));
        assert_eq!(format!("{BEGIN}\nIdentityAgent one\n{END}\n\n"), with_lines("", &lines("one")));
    }

    #[cfg(windows)]
    #[test]
    fn git_bash_has_paths_of_its_own() {
        assert_eq!(Some("/c/Users/First Last/x".into()), cygwin::path(Path::new(r"C:\Users\First Last\x")));
        assert_eq!(None, cygwin::path(Path::new(r"\\server\x")));
    }
}
