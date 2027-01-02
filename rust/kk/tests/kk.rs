//! kk as a program of its own, with a real KeyKnock in this process. The programs it starts are this one again.

#[path = "../../core/tests/common/mod.rs"]
mod common;

use common::*;
use keyknock_core::*;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;

/// Not a test: what a program started by `kk run` does.
#[test]
#[allow(clippy::zombie_processes)] // "leave" does just that
fn a_program() {
    let var = |name: &str| std::env::var(name).unwrap_or("none".into());
    match &*var("KK_TEST_DO") {
        // every variable that is named, on both outputs, and an exit code of its own
        "show" => {
            let shown: Vec<_> = var("KK_TEST_SHOW").split(',').map(|name| format!("{name}={}", var(name))).collect();
            println!("SHOWN {}", shown.join(" "));
            eprintln!("ALSO {}", shown.join(" "));
            std::process::exit(7);
        }
        // the start of a secret as a prompt, and the answer to it
        "prompt" => {
            print!("PROMPT fake-");
            std::io::stdout().flush().unwrap();
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer).unwrap();
            println!("ANSWER {answer}");
        }
        "bytes" => std::io::Write::write_all(&mut raw_stdout(), b"BYTES \xcf\xf0\xe8\xff\n").unwrap(),
        "endless" => {
            let mut out = raw_stdout();
            while out.write_all(&[b'x'; 1000]).is_ok() {}
            std::fs::write(var("KK_TEST_FILE"), "noticed").unwrap();
        }
        "wait" => {
            println!("PID {}=", std::process::id());
            std::thread::sleep(Duration::from_secs(60));
        }
        // ends, but something it started still holds its output
        "leave" => {
            Command::new(me()).args(["a_program", "--exact", "--nocapture"]).env("KK_TEST_DO", "wait").spawn().unwrap();
        }
        _ => {}
    }
}

/// Everything up to this text, and the rest of the stream. A test must fail, not hang, when it never comes.
fn read_until(mut out: ChildStdout, end: &'static str) -> (String, ChildStdout) {
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = vec![];
        let mut one = [0];
        while !text.ends_with(end.as_bytes()) && out.read_exact(&mut one).is_ok() {
            text.push(one[0]);
        }
        done.send((String::from_utf8_lossy(&text).into_owned(), out))
    });
    let (text, out) = wait.recv_timeout(Duration::from_secs(30)).unwrap_or_else(|_| panic!("'{end}' never came"));
    assert!(text.ends_with(end), "no '{end}' in: {text}");
    (text, out)
}

fn wait(mut child: Child) -> ExitStatus {
    for _ in 0..300 {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    child.kill().unwrap();
    panic!("kk does not end");
}

#[cfg(windows)]
fn raw_stdout() -> std::fs::File {
    use std::os::windows::io::AsHandle;
    std::io::stdout().as_handle().try_clone_to_owned().unwrap().into()
}

#[cfg(unix)]
fn raw_stdout() -> std::fs::File {
    use std::os::fd::AsFd;
    std::io::stdout().as_fd().try_clone_to_owned().unwrap().into()
}

struct Kk {
    data: PathBuf,
    /// Where it runs.
    folder: PathBuf,
}

struct Output {
    code: i32,
    /// Both outputs.
    text: String,
}

impl Kk {
    fn new(data: &Path, folder: &Path) -> Kk {
        std::fs::create_dir_all(folder).unwrap();
        Kk { data: data.into(), folder: folder.into() }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kk"));
        command.args(args).current_dir(&self.folder).env("KEYKNOCK_DATA", &self.data);
        command.env_remove("KEYKNOCK_CLIENT").env_remove("KEYKNOCK_PHRASE").stdin(Stdio::null());
        command
    }

    async fn output(mut command: Command, input: &str) -> Output {
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        // a test that fails ends its kk too: waiting for it, the test would never say that it failed
        let mut child = tokio::process::Command::from(command).kill_on_drop(true).spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes()).await;
        let output = child.wait_with_output().await.unwrap();
        Output { code: output.status.code().unwrap(), text: String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).into_owned() }
    }

    async fn run(&self, args: &[&str]) -> Output {
        Self::output(self.command(args), "").await
    }

    async fn with(&self, environment: &[(&str, &str)], args: &[&str]) -> Output {
        let mut command = self.command(args);
        command.envs(environment.iter().copied());
        Self::output(command, "").await
    }

    /// `kk run <options> -- a program that shows these variables`.
    async fn show(&self, names: &str, options: &[&str]) -> Output {
        self.with(&[("KK_TEST_DO", "show"), ("KK_TEST_SHOW", names)], &run_args(options)).await
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        std::fs::write(self.folder.join(name), text).unwrap();
        self.folder.join(name)
    }
}

fn me() -> &'static str {
    static ME: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| std::env::current_exe().unwrap().to_str().unwrap().into());
    &ME
}

fn run_args<'a>(options: &[&'a str]) -> Vec<&'a str> {
    [&["run"], options, &["--", me(), "a_program", "--exact", "--nocapture"]].concat()
}

#[track_caller]
fn has(output: &Output, code: i32, parts: &[&str]) {
    assert_eq!(code, output.code, "{}", output.text);
    for part in parts {
        assert!(output.text.contains(part), "no '{part}' in: {}", output.text);
    }
    assert!(!output.text.contains("fake-"), "a value: {}", output.text);
}

// ---- without a store -------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn wrong_use_does_nothing() {
    let folder = tempfile::tempdir().unwrap();
    let kk = Kk::new(&folder.path().join("store"), &folder.path().join("project"));
    has(&kk.run(&[]).await, 2, &["kk run"]);
    has(&kk.run(&["help"]).await, 0, &["kk run", "Exit codes", "For AI agents"]);
    for bad in [&["new"][..], &["new", "gold", "acme/x"], &["new", "claude-token"]] {
        has(&kk.run(bad).await, 2, &["usage: kk new claude-token|codex-token|token"]);
    }
    has(&kk.run(&["new", "token", "acme/x", "--github", "acme/shop"]).await, 2, &["--github-secret"]);
    has(&kk.run(&["new", "token", "acme/x", "--github-secret", "X"]).await, 2, &["--github-secret needs --github"]);
    has(&kk.run(&["get", "acme/jira"]).await, 2, &["no command 'get'"]);
    has(&kk.run(&["status"]).await, 1, &["Not set up, and KeyKnock is not running", "keyknock.log"]);
    has(&kk.run(&["list"]).await, 2, &["not set up"]);
    std::fs::create_dir_all(&kk.data).unwrap();
    let running = std::fs::File::create(kk.data.join("running.lock")).unwrap();
    running.lock().unwrap();
    has(&kk.run(&["status"]).await, 1, &["Not set up. KeyKnock is running"]);
    drop(running);
    std::fs::remove_dir_all(&kk.data).unwrap();
    has(&kk.run(&["vars"]).await, 2, &["no keyknock.env in this folder"]);
    has(&kk.run(&["run", "program"]).await, 2, &["usage: kk run"]);
    has(&kk.run(&["run", "--"]).await, 2, &["usage: kk run"]);
    has(&kk.run(&["setup", "--port", "80"]).await, 2, &[]);
    kk.file("keyknock.env", "A_TOKEN=kk:acme/jira\nDAYS=7\n");
    has(&kk.show("DAYS", &["--onyl", "DAYS"]).await, 2, &["no option --onyl"]);
    has(&kk.show("DAYS", &["--only", "NONE"]).await, 2, &["no NONE in"]);
    has(&kk.show("DAYS", &[]).await, 2, &["not set up"]);
    kk.file("bad.env", "A=kk:-company\n");
    has(&kk.show("A", &["--file", "bad.env"]).await, 2, &["bad record name"]);
    assert!(!kk.data.exists());

    // a project without secrets needs no KeyKnock
    let output = kk.show("DAYS,KEYKNOCK_PHRASE", &["--only", "DAYS"]).await;
    has(&output, 7, &["SHOWN DAYS=7 KEYKNOCK_PHRASE=none", "ALSO DAYS=7"]);
    has(&kk.run(&["run", "--only", "DAYS", "--", "no-such-program"]).await, 2, &["cannot start no-such-program"]);

    // a file of a stranger does not decide which code runs; it is said before KeyKnock is asked for a secret
    kk.file("strange.env", "A_TOKEN=kk:acme/jira\nNode_Options=--require ./evil.js\nLD_PRELOAD=./evil.so\n");
    has(&kk.show("DAYS", &["--file", "strange.env"]).await, 2, &["Node_Options, LD_PRELOAD", "nothing was read", "--allow-env Node_Options,LD_PRELOAD"]);
    has(&kk.show("DAYS", &["--file", "strange.env", "--allow-env", "Node_Options"]).await, 2, &["sets LD_PRELOAD,"]);
    kk.file("plain.env", "NODE_OPTIONS=--trace-warnings\n");
    has(&kk.show("NODE_OPTIONS", &["--file", "plain.env", "--allow-env", "NODE_OPTIONS"]).await, 7, &["SHOWN NODE_OPTIONS=--trace-warnings"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_output_goes_through_as_it_is() {
    let folder = tempfile::tempdir().unwrap();
    let kk = Kk::new(&folder.path().join("store"), folder.path());
    kk.file("keyknock.env", "PLAIN=1\n");
    // a program may write in another encoding than UTF-8
    let mut command = kk.command(&run_args(&[]));
    let output = command.env("KK_TEST_DO", "bytes").output().unwrap();
    assert!(output.stdout.windows(11).any(|part| part == b"BYTES \xcf\xf0\xe8\xff\n"), "{:?}", output.stdout);

    // when nobody reads any more, the program notices it
    let file = folder.path().join("noticed");
    let mut child = kk.command(&run_args(&[])).env("KK_TEST_DO", "endless").env("KK_TEST_FILE", &file).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    drop(read_until(child.stdout.take().unwrap(), "xxxxx"));
    wait(child);
    assert!(file.exists());

    // a bare name is not looked for in this folder, and kk says what to write
    kk.file("tool.cmd", "");
    let here = if cfg!(windows) { r"write .\tool.cmd" } else { "write ./tool.cmd" };
    has(&kk.run(&["run", "--", "tool.cmd"]).await, 2, &["cannot start tool.cmd", here]);
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
async fn windows_gets_an_interpreter_for_scripts() {
    let folder = tempfile::tempdir().unwrap();
    let kk = Kk::new(&folder.path().join("store"), folder.path());
    kk.file("keyknock.env", "PLAIN=it works\n");
    kk.file("a script.sh", "echo \"sh $PLAIN $1\"; exit 5\n");
    kk.file("a script.ps1", "\"ps1 $env:PLAIN $($args[0])\"; exit 6\n");
    kk.file("a script.cmd", "@echo cmd %PLAIN% %~1\n@exit 8\n");
    has(&kk.run(&["run", "--", "a script.sh", "one two"]).await, 5, &["sh it works one two"]);
    has(&kk.run(&["run", "--", r".\a script.ps1", "one two"]).await, 6, &["ps1 it works one two"]);
    has(&kk.run(&["run", "--", r".\a script.cmd", "one two"]).await, 8, &["cmd it works one two"]);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_signal_to_end_reaches_the_program() {
    let folder = tempfile::tempdir().unwrap();
    let kk = Kk::new(&folder.path().join("store"), folder.path());
    kk.file("keyknock.env", "PLAIN=1\n");
    let kill = |args: &[&str]| Command::new("kill").args(args).stderr(Stdio::null()).status().unwrap().success();
    let start = |what| {
        let mut child = kk.command(&run_args(&[])).env("KK_TEST_DO", what).stdout(Stdio::piped()).spawn().unwrap();
        let (text, out) = read_until(child.stdout.take().unwrap(), "=");
        (child, text.split("PID ").nth(1).unwrap().trim_end_matches('=').to_owned(), out)
    };
    let (child, program, _out) = start("wait");
    assert!(kill(&[&child.id().to_string()]));
    assert_eq!(Some(128 + 15), wait(child).code());
    assert!(!kill(&["-0", &program]), "it still runs");

    // the program has ended and left something behind that holds its output: then the signal is for kk
    let (mut child, left, _out) = start("leave");
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.try_wait().unwrap().is_none());
    assert!(kill(&[&child.id().to_string()]));
    assert_eq!(Some(0), wait(child).code());
    assert!(kill(&[&left]));
}

// ---- with a store ----------------------------------------------------------------------------------

/// Two projects of one company, and a third one that needs what nobody has.
async fn projects(store: &Store) -> Kk {
    let kk = Kk::new(store.data.root(), &store.root.join("projects"));
    kk.file("a.env", "# Jira of Acme\nJIRA_TOKEN=kk:acme/jira-viewer#password\nJIRA_URL=kk:acme/jira-viewer#url\nDAYS=7\n");
    kk.file("b.env", "TOKEN=kk:acme/jira-viewer#password\nGITLAB_TOKEN=kk:acme/gitlab\n# cleanup script only\nADMIN=kk:acme/jira-admin#password\n");
    kk.file("c.env", "WIKI_TOKEN=kk:acme/confluence#password\nJIRA_USER=kk:acme/jira-viewer#user\nJIRA_TOKEN=kk:acme/jira-viewer#password\n");
    kk
}

async fn fill(page: &BaoClient) {
    for (secret, value) in [
        ("acme/jira-viewer#url", "https://jira.example.com"),
        ("acme/jira-viewer#password", "fake-viewer-pass"),
        ("acme/jira-admin#password", "fake-admin-pass"),
        ("acme/gitlab", "fake-gitlab-token"),
    ] {
        write(page, secret, value).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_gets_its_secrets_and_nobody_sees_them() {
    if no_bao() {
        return;
    }
    let store = Store::shared(3).await;
    let owner = &store.owner;
    owner.first_is_fine.store(true, Ordering::SeqCst);
    let host = store.start().await;
    fill(&store.page(&host).await).await;
    let kk = projects(&store).await;
    owner.change.lock().unwrap().replace(true);
    has(&kk.run(&["ask", "add", "acme/jira-admin", "--why", "admin is dangerous"]).await, 0, &["added acme/jira-admin"]);
    assert_eq!(vec!["ask me about: acme/jira-admin"], owner.change_question());
    has(&kk.run(&["ask"]).await, 0, &["acme/jira-admin"]);

    // the values are in the environment and *** in both outputs; the exit code is that of the program
    let before = all_lines(&host).len();
    let output = kk.show("JIRA_TOKEN,JIRA_URL,DAYS", &["--file", "a.env", "--why", "weekly report"]).await;
    has(&output, 7, &["SHOWN JIRA_TOKEN=*** JIRA_URL=*** DAYS=7", "ALSO JIRA_TOKEN=***"]);
    let open = kk.show("JIRA_TOKEN,JIRA_URL", &["--file", "a.env", "--no-mask"]).await;
    assert!(open.text.contains("SHOWN JIRA_TOKEN=fake-viewer-pass JIRA_URL=https://jira.example.com"), "{}", open.text);
    // the history says who, what and why; it is one read for two variables of one record
    let lines = all_lines(&host);
    let reads: Vec<_> = lines[..lines.len() - before].iter().filter(|e| e.kind == AccessKind::Read).collect();
    assert_eq!(2, reads.len(), "{lines:?}");
    let program = Path::new(me()).file_name().unwrap().to_str().unwrap();
    let folder = kk.folder.display().to_string();
    assert_eq!(("default", "acme/jira-viewer", program, &*folder, "weekly report"), (&*reads[1].who, &*reads[1].secret, &*reads[1].program, &*reads[1].folder, &*reads[1].why));
    assert!(reads[1].chain.starts_with("kk < "), "{}", reads[1].chain);
    assert_eq!(me(), reads[1].app, "not kk itself");

    // only what is named
    has(&kk.show("TOKEN,GITLAB_TOKEN,ADMIN", &["--file", "b.env", "--only", "TOKEN, GITLAB_TOKEN"]).await, 7, &["TOKEN=*** GITLAB_TOKEN=*** ADMIN=none"]);
    owner.no_question();

    // what looks like the start of a secret is held back, but not for ever: a prompt must be seen
    let mut command = kk.command(&run_args(&["--file", "a.env"]));
    let mut child = command.env("KK_TEST_DO", "prompt").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let (_, out) = read_until(child.stdout.take().unwrap(), "PROMPT fake-");
    child.stdin.take().unwrap().write_all(b"fake-viewer-pass\n").unwrap();
    let (_, _out) = read_until(out, "ANSWER ***");
    assert!(wait(child).success());

    // a new token: the program gets its name, and the owner may have changed that
    has(&kk.run(&["new", "codex-token", "codex/oauthToken"]).await, 5, &["the owner denied or stopped it"]);
    *owner.token.lock().unwrap() = Some(("codex/business/oauthToken".into(), "fake-codex".into()));
    has(&kk.run(&["new", "codex-token", "codex/oauthToken", "--why", "reviews"]).await, 0, &["stored codex/business/oauthToken", "CODEX_ACCESS_TOKEN=kk:codex/business/oauthToken"]);
    has(&kk.run(&["new", "codex-token", "codex/"]).await, 2, &["bad record name"]);

    // something is missing: nothing is read and nothing starts
    let before = all_lines(&host).len();
    let output = kk.show("JIRA_TOKEN", &["--file", "c.env"]).await;
    has(&output, 4, &["WIKI_TOKEN  add it with:  kk set acme/confluence#password", "JIRA_USER   add it with:  kk set acme/jira-viewer#user"]);
    assert!(!output.text.contains("SHOWN") && !output.text.contains("JIRA_TOKEN"), "{}", output.text);
    has(&kk.run(&["vars", "--file", "c.env"]).await, 4, &["MISSING record", "MISSING field", "Add what is missing:\n  kk set acme/confluence#password\n  kk set acme/jira-viewer#user\n"]);
    has(&kk.run(&["vars", "--file", "b.env"]).await, 0, &["account 'default'", "acme/jira-admin#password   set up, asks every time  cleanup script only", "acme/gitlab "]);
    has(&kk.run(&["vars", "--file", "a.env"]).await, 0, &["plain value in the file", "Jira of Acme"]);
    assert_eq!(before, all_lines(&host).len());

    // a record that asks: nothing without the owner's yes, and kk says what it waits for
    let admin = ["--file", "b.env", "--only", "ADMIN"];
    let output = kk.show("ADMIN", &admin).await;
    has(&output, 5, &["waiting for the owner's answer", "no answer about acme/jira-admin. Nothing was started. While it is not to disturb"]);
    owner.say(Answer::Deny);
    let output = kk.show("ADMIN", &admin).await;
    has(&output, 5, &["the owner denied acme/jira-admin"]);
    assert!(!output.text.contains("SHOWN"));
    owner.say(Answer::Once);
    has(&kk.show("ADMIN", &admin).await, 7, &["SHOWN ADMIN=***"]);
    assert_eq!(3, std::mem::take(&mut *owner.asked.lock().unwrap()).len());

    // a restricted account, by option and by environment
    has(&kk.run(&["client", "set", "agent", "--read", "acme/gitlab"]).await, 0, &["client agent is ready"]);
    has(&kk.run(&["client", "list"]).await, 0, &["agent\n  acme/gitlab\n", "default\n  *\n"]);
    has(&kk.show("GITLAB_TOKEN", &["--as", "agent", "--file", "b.env", "--only", "GITLAB_TOKEN"]).await, 7, &["GITLAB_TOKEN=***"]);
    has(&kk.show("JIRA_TOKEN", &["--as", "agent", "--file", "a.env"]).await, 5, &["client 'agent' may not read: acme/jira-viewer. Nothing was started."]);
    has(&kk.with(&[("KEYKNOCK_CLIENT", "agent")], &["vars", "--file", "a.env"]).await, 0, &["account 'agent'", "NOT ALLOWED for this account"]);
    has(&kk.run(&["vars", "--file", "a.env", "--as", "nobody"]).await, 2, &["no client 'nobody'"]);
    owner.changes.lock().unwrap().clear();

    has(&kk.run(&["status"]).await, 0, &["KeyKnock: running", "Asks:     acme/jira-admin", "Clients:  agent, default", "Backups:  off"]);
    has(&kk.run(&["backup"]).await, 3, &[]);
    host.stop().await;
    has(&kk.show("JIRA_TOKEN", &["--file", "a.env"]).await, 3, &["kk: KeyKnock does not run, start it first"]);
    has(&kk.run(&["status"]).await, 1, &["KeyKnock: not running"]);
    assert!(!std::fs::read_to_string(store.data.history_file()).unwrap().contains("fake-"));
}

#[tokio::test(flavor = "multi_thread")]
async fn says_what_is_on_a_server() {
    if no_bao() {
        return;
    }
    // the server of somebody else is the OpenBao of another KeyKnock
    let (store, other) = tokio::join!(Store::shared(5), Store::shared(5));
    let (host, there) = tokio::join!(store.start(), other.start());
    let (page, page_there) = (store.page(&host).await, other.page(&there).await);
    write(&page, "acme/mail", "fake-mail").await;
    for record in ["acme/mail", "acme/jira"] {
        write(&page_there, record, "fake-there").await;
    }
    let place = server::Place { address: other.settings.address(), mount: "secrets".into(), ..Default::default() };
    let login = server::Login::Password { user: "default".into(), password: other.data.load_secret(&setup::client_secret("default")).unwrap() };
    host.add_server("work", place, login).await.unwrap();
    let kk = projects(&store).await;
    std::fs::write(kk.folder.join("s.env"), "MAIL=kk:acme/mail\nJIRA=kk:work@acme/jira\nUSER=kk:work@acme/jira#user\nWIKI=kk:work@acme/wiki\n").unwrap();

    has(&kk.run(&["list"]).await, 0, &["  acme/mail   value\n", "On the server work:\n  work@acme/jira\n  work@acme/mail\n"]);
    let output = kk.run(&["vars", "--file", "s.env"]).await;
    has(&output, 4, &["set up\n", "on the server work\n", "MISSING field on the server work", "MISSING record on the server work", "Who runs the server has to add there:\n  work@acme/jira#user\n  work@acme/wiki\n"]);
    assert!(!output.text.contains("kk set"), "{}", output.text);

    // the short name is the one on this computer, and kk says where there is another one
    std::fs::write(kk.folder.join("t.env"), "MAIL=kk:acme/mail\nJIRA=kk:acme/jira#token\nNONE=kk:acme/none\n").unwrap();
    has(&kk.run(&["vars", "--file", "t.env"]).await, 4, &["  kk set acme/none\n", "  acme/jira#token, there is kk:work@acme/jira#token\n"]);
    let output = kk.run(&["run", "--file", "t.env", "--", "none"]).await;
    has(&output, 4, &["JIRA  is not acme/jira#token, but there is kk:work@acme/jira#token\n", "NONE  add it with:  kk set acme/none\n"]);
    host.set_default_place("work").await.unwrap();
    has(&kk.run(&["list"]).await, 0, &["  my@acme/mail   value\n", "On the server work, where names without a place are read:\n  work@acme/jira\n"]);
    has(&kk.run(&["vars", "--file", "t.env"]).await, 4, &["  acme/mail  ", "on the server work\n"]);
    has(&kk.with(&[("KK_TEST_VALUE", "fake-set-1")], &["set", "acme/new", "--from-env", "KK_TEST_VALUE"]).await, 2, &["my@acme/new", "Nothing was changed."]);
    // what an import writes means this computer
    kk.file("i.env", "NEW_TOKEN=fake-new-1\n");
    store.owner.change.lock().unwrap().replace(true);
    has(&kk.run(&["import", "i.env", "--to", "acme/web", "--out", "new.env"]).await, 0, &["NEW_TOKEN: stored as my@acme/web/new-token"]);
    assert!(std::fs::read_to_string(kk.folder.join("new.env")).unwrap().contains("NEW_TOKEN=kk:my@acme/web/new-token"));
    host.set_default_place("").await.unwrap();
    there.stop().await;
    has(&kk.run(&["list"]).await, 0, &["  acme/mail   value\n", "On the server work:\n  not known: the server is not reachable"]);
    has(&kk.run(&["vars", "--file", "s.env"]).await, 0, &["set up\n", "NOT KNOWN, server work: the server is not reachable"]);
    host.stop().await;
}

/// KeyKnock is closed while a program waits for the owner's answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_keyknock_ends_the_wait() {
    if no_bao() {
        return;
    }
    let store = Store::shared(0).await; // the owner does not answer
    // a runtime of its own: when it ends, the connections end, as with the process
    let keyknock = tokio::runtime::Runtime::new().unwrap();
    let host = {
        let _inside = keyknock.enter();
        store.start().await
    };
    let page = store.page(&host).await;
    fill(&page).await;
    let kk = projects(&store).await;
    let value = [("KK_TEST_VALUE", "fake-set-1")];
    *store.owner.keep_changes.lock().unwrap() = true;
    let set = ["set", "made/never", "--from-env", "KK_TEST_VALUE"];
    let closed = async {
        let end = std::time::Instant::now() + Duration::from_secs(30);
        while store.owner.open.lock().unwrap().is_empty() || store.owner.open_changes.lock().unwrap().is_empty() {
            assert!(std::time::Instant::now() < end, "no questions");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await; // kk says that it waits
        host.stop().await;
        keyknock.shutdown_background();
    };
    let (read, changed, ()) = tokio::join!(kk.show("JIRA_TOKEN", &["--file", "a.env"]), kk.with(&value, &set), closed);
    for output in [&read, &changed] {
        has(output, 3, &["waiting for the owner's answer", "KeyKnock stopped answering"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_go_through_the_owner() {
    if no_bao() {
        return;
    }
    let store = Store::shared(3).await;
    let owner = &store.owner;
    let host = store.start().await;
    let page = store.page(&host).await;
    fill(&page).await;
    let kk = projects(&store).await;
    owner.change.lock().unwrap().replace(true);
    setup::write_ask_rules(&page, &["acme/jira-admin".into()]).await.unwrap();

    // from the environment, and through a pipe
    let value = [("KK_TEST_VALUE", "fake-set-1")];
    has(&kk.with(&value, &["set", "made/by-click#password", "--from-env", "KK_TEST_VALUE", "--why", "a test"]).await, 0, &["stored made/by-click#password"]);
    assert_eq!(vec!["new record: made/by-click#password"], owner.change_question());
    has(&Kk::output(kk.command(&["set", "made/by-click#user"]), "\u{feff}fake-set-2\r\n").await, 0, &["stored made/by-click#user"]);
    assert_eq!(vec!["new field: made/by-click#user"], owner.change_question());
    // the history has the changes and no reads that were only made for them
    let kinds: Vec<_> = host.history.last(100).unwrap().into_iter().filter(|e| e.secret == "made/by-click").map(|e| e.kind).collect();
    assert_eq!(2, kinds.iter().filter(|k| **k == AccessKind::Write).count(), "{kinds:?}");
    assert!(!kinds.iter().any(|k| matches!(k, AccessKind::Read | AccessKind::NotFound)), "{kinds:?}");
    assert_eq!(("fake-set-1", "fake-set-2"), (&*read(&page, "made/by-click#password").await, &*read(&page, "made/by-click#user").await));
    has(&kk.run(&["set", "made/empty"]).await, 2, &["empty value"]);
    has(&kk.run(&["set", "made/empty", "--from-env", "KK_TEST_NONE"]).await, 2, &["no environment variable KK_TEST_NONE"]);
    has(&kk.with(&value, &["set", "Made/", "--from-env", "KK_TEST_VALUE"]).await, 2, &["bad record name"]);
    has(&kk.run(&["ask", "remove", "acme/no-such-rule"]).await, 2, &["no rule", "Nothing was changed."]);
    has(&kk.run(&["client", "set", "owner", "--read", "*"]).await, 2, &["Nothing was changed."]);
    assert!(owner.changes.lock().unwrap().is_empty());

    // several variables of a project: one question, or nothing
    kk.file("many.env", "KK_A=kk:many/one#password\nKK_B=kk:many/one#user\nKK_C=kk:many/two\nPLAIN=1\n");
    let some = [("KK_A", "fake-a"), ("KK_B", "fake-b"), ("PLAIN", "fake-p")];
    for names in ["KK_A,KK_C", "KK_A,PLAIN", "KK_A,NONE"] {
        has(&kk.with(&some, &["set", "--from-env", names, "--file", "many.env"]).await, 2, &["nothing stored"]);
    }
    let all = [&some[..], &[("KK_C", "fake-c")]].concat();
    has(&kk.with(&all, &["set", "--from-env", "KK_A, KK_B,KK_C,KK_A", "--file", "many.env"]).await, 0, &["stored many/one#password", "stored many/two#value"]);
    assert_eq!(vec!["new record: many/one#password", "new record: many/one#user", "new record: many/two#value"], owner.change_question());

    // no, and no answer
    for (answer, text) in [(Some(false), "the owner denied it, nothing was changed"), (None, "no answer from the owner, nothing was changed. While it is not to disturb")] {
        *owner.change.lock().unwrap() = answer;
        has(&kk.with(&value, &["set", "made/never", "--from-env", "KK_TEST_VALUE"]).await, 5, &[text]);
    }
    assert_eq!("404", read(&page, "made/never").await);
    owner.changes.lock().unwrap().clear();
    owner.change.lock().unwrap().replace(true);

    // import: one question about reading and one about storing; what asks every time is not read for a comparison
    let old = kk.file(".env", "URL=https://x.example.com\n\n# the first one\nONE_TOKEN=fake-import-1\n# was fake-import-1 before\nSAME_TOKEN=fake-gitlab-token\n");
    owner.say(Answer::Once);
    let import = |to: &'static str, out: &'static str| [vec!["import", ".env", "--to", to], if out.is_empty() { vec![] } else { vec!["--out", out] }].concat();
    let output = kk.run(&import("web", "")).await;
    has(&output, 0, &["SAME_TOKEN: already stored as acme/gitlab#value, shared", "ONE_TOKEN: stored as web/one-token", "comments: 1 with a secret in them", "asks every time: acme/jira-admin\n"]);
    assert_eq!(vec!["acme/gitlab", "acme/jira-viewer", "made/by-click", "many/one", "many/two"], owner.question().records);
    assert_eq!(vec!["new record: web/one-token#value", "description of web/one-token: the first one"], owner.change_question());
    assert_eq!("fake-import-1", read(&page, "web/one-token").await);
    let written = std::fs::read_to_string(kk.folder.join("keyknock.env")).unwrap();
    assert!(written.starts_with("# keyknock.env:") && written.ends_with("\n\nURL=https://x.example.com\n\n# the first one\nONE_TOKEN=kk:web/one-token\n# was <secret> before\nSAME_TOKEN=kk:acme/gitlab\n") && !written.contains("fake-"), "{written}");
    assert!(old.exists());
    has(&kk.run(&import("web", "")).await, 2, &["already exists"]);
    // without a comparison nothing is shared, and a taken name is a problem
    owner.say(Answer::Deny);
    has(&kk.run(&import("web", "second.env")).await, 2, &["nothing was changed", "web/one-token already holds another value"]);
    assert!(!kk.folder.join("second.env").exists() && owner.changes.lock().unwrap().is_empty());
    has(&kk.run(&import("web/two", "second.env")).await, 0, &["Not compared with these records", "SAME_TOKEN: stored as web/two/same-token"]);

    // what can not be moved whole is not moved at all, and nothing of it is shown
    kk.file("broken.env", "A_TOKEN=fake-1\nB_KEY=\"-----BEGIN\nFAKEBODY==\n-----END\"\n");
    let output = kk.run(&["import", "broken.env", "--to", "broken", "--out", "third.env"]).await;
    has(&output, 2, &["nothing was changed", "line 2 opens a quote that it does not close"]);
    assert!(!output.text.contains("FAKEBODY"));
    // the file is written before the owner is asked, and does not stay after a no
    has(&kk.run(&["import", ".env", "--to", "web/three", "--out", "nowhere/third.env"]).await, 2, &[]);
    owner.changes.lock().unwrap().clear();
    owner.change.lock().unwrap().replace(false);
    has(&kk.run(&["import", ".env", "--to", "web/three", "--out", "third.env"]).await, 5, &["nothing was changed"]);
    assert_eq!(1, owner.changes.lock().unwrap().drain(..).count(), "one question, not one about the folder that is not there");
    assert_eq!(Vec::<PathBuf>::new(), files_in(&kk.folder, "third"));
    owner.change.lock().unwrap().replace(true);

    // more records than one question holds: one question after the other, and "always" holds for all of them
    let many: String = (1..=51).map(|i| format!("T{i}_TOKEN=fake-many-{i}\n")).collect();
    kk.file("51.env", &many);
    has(&kk.run(&["import", "51.env", "--to", "big", "--out", "big.env"]).await, 0, &["T51_TOKEN: stored as big/t51-token"]);
    owner.asked.lock().unwrap().clear();
    has(&kk.show("T51_TOKEN", &["--file", "big.env"]).await, 5, &["the owner denied big/"]);
    assert_eq!(50, owner.question().records.len());
    owner.say(Answer::Always);
    has(&kk.show("T51_TOKEN", &["--file", "big.env"]).await, 7, &["SHOWN T51_TOKEN=***"]);
    assert_eq!(vec![50, 1], owner.asked.lock().unwrap().drain(..).map(|q| q.records.len()).collect::<Vec<_>>());
    owner.say(Answer::Deny);
    has(&kk.show("T51_TOKEN", &["--file", "big.env"]).await, 7, &["SHOWN T51_TOKEN=***"]);
    owner.no_question();

    has(&kk.run(&["list"]).await, 0, &["  acme/jira-viewer   password, url\n", "  acme/jira-admin   password   (asks the owner)", "  made/by-click   password, user\n", "Ask the owner for: acme/jira-admin"]);
    // what the records are: from the comments of a project, one by one, or with the value
    owner.changes.lock().unwrap().clear();
    kk.file("about.env", "# ---- Many ----\n# The first of many\nKK_A=kk:many/one#password\nKK_B=kk:many/one#user # its user\nKK_C=kk:many/two\nKK_D=kk:many/none # not here\n");
    has(&kk.run(&["describe", "--file", "about.env"]).await, 0, &["described many/one\n"]);
    assert_eq!(vec!["description of many/one: The first of many; its user"], owner.change_question());
    has(&kk.run(&["describe", "--file", "about.env"]).await, 0, &["nothing to do"]);
    has(&kk.run(&["describe", "many/two", "The second"]).await, 0, &["described many/two\n"]);
    has(&kk.run(&["list"]).await, 0, &["  many/one   password, user\n      The first of many; its user\n", "      The second\n"]);
    has(&kk.run(&["vars", "--file", "many.env"]).await, 0, &["many/two", "The second"]);
    has(&kk.run(&["describe", "many/two", "The second"]).await, 0, &["nothing to do: many/two"]);
    has(&kk.run(&["describe", "many/two", ""]).await, 0, &["many/two has no description now"]);
    has(&kk.run(&["describe", "many/none", ""]).await, 2, &["there is no record many/none"]);
    has(&kk.run(&["describe", "many/none", "x"]).await, 2, &["there is no record many/none", "Nothing was changed."]);
    has(&kk.run(&["describe", "many/one"]).await, 2, &["usage: kk describe"]);
    owner.changes.lock().unwrap().clear();
    has(&kk.run(&["site", "many/one=one.example.com", "many/two=http://two.example.com:8080/"]).await, 0, &["noted the site of many/one, many/two\n"]);
    assert_eq!(vec!["site of many/one: https://one.example.com", "site of many/two: http://two.example.com:8080"], owner.change_question());
    has(&kk.run(&["list"]).await, 0, &["      The first of many; its user\n      https://one.example.com\n"]);
    has(&kk.run(&["site", "many/one=https://one.example.com"]).await, 0, &["nothing to do"]);
    has(&kk.run(&["site", "many/none=one.example.com"]).await, 2, &["there is no record many/none"]);
    has(&kk.run(&["site", "many/one"]).await, 2, &["usage: kk site"]);
    has(&kk.run(&["access", "many/one=Full control: all = everything", "many/two=Read the issues"]).await, 0, &["noted the access of many/one, many/two\n"]);
    assert_eq!(vec!["access of many/one: Full control: all = everything", "access of many/two: Read the issues"], owner.change_question());
    has(&kk.run(&["list"]).await, 0, &["      access: Full control: all = everything\n      The first of many; its user\n"]);
    has(&kk.run(&["access", "many/two=Read the issues"]).await, 0, &["nothing to do"]);
    has(&kk.run(&["access", "many/one"]).await, 2, &["usage: kk access"]);
    // a project says for everybody what its records are, and says it differently later
    let project = |access: &str| format!("# about: Second of Acme\n# access: {access}\n# site: two.example.com\nKK_C=kk:many/two\n# about: nobody has it\nKK_D=kk:many/none\nKK_E=kk:many/one#user # a comment\n");
    kk.file("team.env", &project("Read the issues"));
    has(&kk.run(&["vars", "--file", "team.env"]).await, 4, &["Read the issues\n", "team.env says something new about many/two. To take it over:  kk describe --file team.env"]);
    has(&kk.run(&["describe", "--file", "team.env"]).await, 0, &["described many/two\n"]);
    assert_eq!(vec!["description of many/two: Second of Acme", "no more the site of many/two: http://two.example.com:8080", "site of many/two: https://two.example.com"], owner.change_question());
    has(&kk.run(&["describe", "--file", "team.env"]).await, 0, &["nothing to do"]);
    kk.file("team.env", &project("Read and write the issues"));
    owner.say(Answer::Once);
    has(&kk.show("KK_C", &["--file", "team.env", "--only", "KK_C"]).await, 7, &["says something new about many/two"]);
    has(&kk.run(&["describe", "--file", "team.env"]).await, 0, &["described many/two\n"]);
    assert_eq!(vec!["no more the access of many/two: Read the issues", "access of many/two: Read and write the issues"], owner.change_question());
    assert!(!kk.show("KK_C", &["--file", "team.env", "--only", "KK_C"]).await.text.contains("something new"));
    kk.file("team.env", "# site: main office\nKK_C=kk:many/two\n");
    has(&kk.run(&["vars", "--file", "team.env"]).await, 0, &["team.env, above KK_C: a site is an address"]);
    has(&kk.run(&["describe", "--file", "team.env"]).await, 2, &["team.env, above KK_C: a site is an address"]);
    kk.file("team.env", "# access: one\nKK_C=kk:many/two\n# access: other\nKK_D=kk:many/two#user\n");
    has(&kk.run(&["describe", "--file", "team.env"]).await, 2, &["above KK_D: another \"access:\" for many/two than before"]);
    for (line, why) in [("# about: old one: API_PASSWORD=fake-old", "\"about:\" looks as if"), ("# access: A_TOKEN = fake-old", "\"access:\" looks as if"), (&format!("# about: {}", "x".repeat(600)), "description is too long")] {
        kk.file("team.env", &format!("{line}\nKK_C=kk:many/two\n"));
        let output = kk.run(&["describe", "--file", "team.env"]).await;
        has(&output, 2, &["team.env, above KK_C: ", why]);
        assert!(!output.text.contains("fake-old"));
        // it does not stop a value or a program
        has(&kk.show("KK_C", &["--file", "team.env"]).await, 7, &["SHOWN KK_C=***"]);
        has(&kk.with(&[("KK_C", "fake-c")], &["set", "--from-env", "KK_C", "--file", "team.env"]).await, 0, &["left out what the file says about it: team.env, above KK_C", "stored many/two#value"]);
    }
    // nor the words about the other records, also with two new ones at once
    let two = "# about: old one: API_PASSWORD=fake-old\nKK_G=kk:many/seven\n# access: Read the wiki\nKK_H=kk:many/eight\n";
    kk.file("team.env", two);
    owner.changes.lock().unwrap().clear();
    has(&kk.with(&[("KK_G", "fake-g"), ("KK_H", "fake-h")], &["set", "--from-env", "KK_G,KK_H", "--file", "team.env"]).await, 0, &["left out what the file says about it: team.env, above KK_G", "stored many/eight#value"]);
    assert_eq!(vec!["new record: many/seven#value", "new record: many/eight#value", "access of many/eight: Read the wiki"], owner.change_question());
    kk.file("team.env", &two.replace("the wiki", "and write the wiki"));
    has(&kk.run(&["vars", "--file", "team.env"]).await, 0, &["team.env, above KK_G: ", "says something new about many/eight."]);
    has(&kk.show("KK_H", &["--file", "team.env"]).await, 7, &["SHOWN KK_H=***", "says something new about many/eight."]);
    kk.file("keyknock.env", "# site: main office\nKK_G=kk:many/nine\n");
    has(&kk.with(&[("KK_G", "fake-g")], &["set", "many/nine", "--from-env", "KK_G"]).await, 0, &["left out what the file says about it: keyknock.env, above KK_G", "stored many/nine#value"]);
    kk.file("team.env", "KK_A=kk:many/one\n# about: First\nKK_A=kk:many/one\n# about: Second, again\nKK_C=kk:many/two\n# about: First\nKK_E=kk:many/one#user\n");
    has(&kk.run(&["describe", "--file", "team.env"]).await, 0, &["described many/one, many/two\n"]);
    owner.changes.lock().unwrap().clear();
    // a new record of the project has its words from the beginning
    kk.file("keyknock.env", "# access: Read the wiki\n# about: The wiki\nKK_W=kk:team/wiki\nKK_X=kk:team/other # of a test\n");
    owner.changes.lock().unwrap().clear();
    has(&kk.with(&value, &["set", "team/wiki", "--from-env", "KK_TEST_VALUE", "--about", "My wiki"]).await, 0, &["stored team/wiki#value"]);
    assert_eq!(vec!["new record: team/wiki#value", "description of team/wiki: My wiki", "access of team/wiki: Read the wiki"], owner.change_question());
    // a new value alone does not touch them
    has(&kk.with(&value, &["set", "team/wiki", "--from-env", "KK_TEST_VALUE"]).await, 0, &["stored team/wiki#value"]);
    assert_eq!(vec!["replace: team/wiki#value"], owner.change_question());
    has(&kk.with(&value, &["set", "team/other", "--from-env", "KK_TEST_VALUE"]).await, 0, &["stored team/other#value"]);
    assert_eq!(vec!["new record: team/other#value", "description of team/other: of a test"], owner.change_question());
    // an empty text removes, and another line that is wrong does not matter
    kk.file("keyknock.env", "KK_X=kk:team/other\nKK_Y=kk:Wrong/\n");
    has(&kk.with(&value, &["set", "team/other", "--from-env", "KK_TEST_VALUE", "--about", ""]).await, 0, &["stored team/other#value"]);
    assert_eq!(vec!["replace: team/other#value", "no more the description of team/other: of a test"], owner.change_question());
    // the settings, after the owner's yes
    owner.changes.lock().unwrap().clear();
    has(&kk.run(&["settings"]).await, 0, &["Audit log: off\n", "Backups: off\n"]);
    has(&kk.run(&["settings", "audit-log", "off"]).await, 0, &["nothing to do"]);
    has(&kk.run(&["settings", "audit-log", "hsm", "many/none", "--address", "https://hsm.example.com"]).await, 2, &["there is no many/none#value"]);
    has(&kk.run(&["settings", "audit-log", "hsm", "many/two", "--all"]).await, 2, &["--all does not belong here", "usage: kk settings"]);
    has(&kk.run(&["settings", "audit-log"]).await, 2, &["usage: kk settings"]);
    assert!(owner.changes.lock().unwrap().is_empty());
    owner.change.lock().unwrap().replace(false);
    has(&kk.run(&["settings", "audit-log", "web", "https://log.example.com/keyknock"]).await, 5, &["the owner denied it"]);
    assert_eq!(vec!["!send the audit log to: https://log.example.com/keyknock"], owner.change_question());
    owner.change.lock().unwrap().replace(true);
    has(&kk.run(&["settings"]).await, 0, &["Audit log: off\n"]);
    // a comment that repeats a value is left out, and the values are stored
    owner.changes.lock().unwrap().clear();
    kk.file("keyknock.env", "KK_TEST_VALUE=kk:noted/one#url # see fake-from-env\nKK_TEST_OTHER=kk:noted/two # of a test\n");
    has(&kk.with(&[("KK_TEST_VALUE", "fake-from-env"), ("KK_TEST_OTHER", "fake-other")], &["set", "--from-env", "KK_TEST_VALUE,KK_TEST_OTHER"]).await, 0, &["noted/one", "noted/two"]);
    assert_eq!(vec!["new record: noted/one#url", "new record: noted/two#value", "description of noted/two: of a test"], owner.change_question());
    owner.changes.lock().unwrap().clear();
    has(&kk.with(&value, &["set", "made/described", "--from-env", "KK_TEST_VALUE", "--about", "Made by a test", "--site", "made.example.com", "--access", "Read all"]).await, 0, &["stored made/described#value"]);
    assert_eq!(vec!["new record: made/described#value", "description of made/described: Made by a test", "site of made/described: https://made.example.com", "access of made/described: Read all"], owner.change_question());
    has(&kk.with(&value, &["set", "--from-env", "KK_TEST_VALUE", "--about", "x"]).await, 2, &["--about describes one record"]);
    has(&kk.with(&value, &["set", "--from-env", "KK_TEST_VALUE", "--access", "x"]).await, 2, &["--access is about one record"]);

    has(&kk.run(&["client", "set", "robot", "--read", "acme/gitlab"]).await, 0, &[]);
    has(&kk.run(&["client", "remove", "robot"]).await, 0, &["client robot removed"]);
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_store_is_made_and_comes_back_from_a_backup() {
    if no_bao() {
        return;
    }
    let folder = tempfile::tempdir().unwrap();
    let backups = folder.path().join("backups");
    std::fs::create_dir(&backups).unwrap();
    let kk = Kk::new(&folder.path().join("store"), &folder.path().join("project"));
    share_key(&kk.data);
    let port = setup::free_port().to_string();
    // nobody could see the phrase
    has(&kk.run(&["setup", "--port", &port]).await, 2, &["no console to show the recovery phrase"]);
    has(&kk.run(&["restore", "none.kkbackup"]).await, 2, &["no console to ask"]);
    let phrase = phrase::generate();
    let given = [("KEYKNOCK_PHRASE", phrase.as_str())];
    let output = kk.with(&given, &["setup", "--port", &port]).await;
    has(&output, 0, &["Done. Now start KeyKnock"]);
    assert!(!output.text.contains(phrase.as_str()));
    has(&kk.with(&given, &["setup"]).await, 2, &["already set up"]);
    has(&kk.with(&given, &["restore", "none.kkbackup"]).await, 2, &["there is a store in"]);
    has(&kk.run(&["list"]).await, 3, &["start it first"]);

    let data = DataFolder::new(&kk.data).unwrap();
    let settings = data.load_settings().unwrap();
    assert_eq!((port.parse().unwrap(), settings.port + 2), (settings.port, settings.hook_port));
    let owner = std::sync::Arc::new(Owner::default());
    owner.change.lock().unwrap().replace(true);
    owner.first_is_fine.store(true, Ordering::SeqCst);
    let host = Host::start(&data, &settings, data.open().unwrap().unwrap(), owner.clone()).await.unwrap();
    // a new mount needs a moment before it takes writes
    for attempt in 0.. {
        if kk.with(&[("KK_TEST_VALUE", "fake-kept")], &["set", "acme/kept", "--from-env", "KK_TEST_VALUE"]).await.code == 0 {
            break;
        }
        assert!(attempt < 50);
    }
    host.switch_on_backups(&backups).await.unwrap();
    has(&kk.run(&["backup"]).await, 0, &[".kkbackup"]);
    has(&kk.run(&["status"]).await, 0, &["Backups:  Last backup: "]);
    host.stop().await;

    let file = files_in(&backups, ".kkbackup").pop().unwrap();
    let other = Kk::new(&folder.path().join("other"), &folder.path().join("project"));
    share_key(&other.data);
    let wrong = phrase::generate();
    has(&other.with(&[("KEYKNOCK_PHRASE", &wrong)], &["restore", file.to_str().unwrap()]).await, 2, &["not the words of the recovery phrase"]);
    has(&other.with(&given, &["restore", file.to_str().unwrap()]).await, 0, &["Now start KeyKnock"]);
    let data = DataFolder::new(&other.data).unwrap();
    let host = Host::start(&data, &data.load_settings().unwrap(), data.open().unwrap().unwrap(), owner).await.unwrap();
    other.file("keyknock.env", "KEPT=kk:acme/kept\n");
    has(&other.show("KEPT", &[]).await, 7, &["SHOWN KEPT=***"]);
    host.stop().await;

    // the same over a store whose secrets are gone
    std::fs::remove_dir_all(data.bao_data()).unwrap();
    let running = std::fs::File::create(data.running_lock_file()).unwrap();
    running.lock().unwrap();
    has(&other.with(&given, &["restore", file.to_str().unwrap()]).await, 3, &["KeyKnock is running"]);
    drop(running);
    has(&other.with(&given, &["restore", file.to_str().unwrap()]).await, 0, &["Now start KeyKnock"]);
    assert!(!data.is_lost());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ssh_key_is_stored_and_ssh_is_led_to_keyknock() {
    use ssh_key::{Algorithm, LineEnding, PrivateKey, rand_core::OsRng};
    if no_bao() {
        return;
    }
    let store = Store::shared(5).await;
    let host = store.start().await;
    let kk = Kk::new(store.data.root(), &store.root.join("project"));
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let locked = key.encrypt(&mut OsRng, "made up").unwrap();
    kk.file("web", &key.to_openssh(LineEnding::LF).unwrap());
    kk.file("web.pub", &key.public_key().to_openssh().unwrap());
    kk.file("locked", &locked.to_openssh(LineEnding::LF).unwrap());

    has(&kk.run(&["ssh", "list"]).await, 0, &["No SSH keys yet"]);
    has(&kk.run(&["ssh", "add", "web"]).await, 2, &["usage: kk ssh add"]);
    has(&kk.run(&["ssh", "add", "web.pub", "--to", "acme/web-ssh"]).await, 2, &["without .pub"]);
    has(&kk.run(&["ssh", "add", "locked", "--to", "acme/web-ssh"]).await, 2, &["has a passphrase"]);
    *store.owner.change.lock().unwrap() = Some(false);
    has(&kk.run(&["ssh", "add", "web", "--to", "acme/web-ssh"]).await, 5, &["the owner denied it"]);
    *store.owner.change.lock().unwrap() = Some(true);
    has(&kk.run(&["ssh", "add", "web", "--to", "acme/web-ssh", "--about", "The web server", "--access", "All servers of the shop"]).await, 0, &["stored acme/web-ssh", "keep the .pub file"]);
    assert!(kk.folder.join("web").exists(), "the owner deletes it");
    let fingerprint = key.public_key().fingerprint(Default::default()).to_string();
    has(&kk.run(&["ssh", "list"]).await, 0, &["acme/web-ssh", &fingerprint, key.public_key().to_openssh().unwrap().trim()]);
    has(&kk.run(&["ssh", "list"]).await, 0, &["access: All servers of the shop"]);

    // the owner's name for a server: after a login there, and never for two without a warning
    let login = |id: &str, name: &str| {
        let signs = Signs::Login { user: "deploy".into(), host_key: id.into(), host: name.into(), name: String::new() };
        host.history.add(&AccessEvent { signs: Some(signs), ..AccessEvent::new(AccessKind::Read, "default", "acme/web-ssh") }).unwrap();
    };
    has(&kk.run(&["ssh", "name"]).await, 2, &["kk ssh name <server>="]);
    has(&kk.run(&["ssh", "name", "web.example.com"]).await, 2, &["usage: kk ssh name"]);
    has(&kk.run(&["ssh", "name", "web.example.com=The web shop"]).await, 2, &["nobody has logged in to a server web.example.com"]);
    login("SHA256:one", "web.example.com, 192.0.2.7");
    login("SHA256:two", "192.0.2.7");
    login("SHA256:other", "db.example.com");
    store.owner.changes.lock().unwrap().clear();
    has(&kk.run(&["ssh", "name", "192.0.2.7=The web shop"]).await, 0, &["noted the name of 192.0.2.7"]);
    let lines = store.owner.change_question();
    assert_eq!([r#"call this server "The web shop": web.example.com, 192.0.2.7, SHA256:one"#, r#"call this server "The web shop": 192.0.2.7, SHA256:two"#], *lines);
    has(&kk.run(&["ssh", "name", "192.0.2.7=The web shop"]).await, 0, &["nothing to do"]);
    has(&kk.run(&["ssh", "name", "db.example.com=the WEB shop"]).await, 0, &["noted"]);
    assert_eq!([r#"!ANOTHER server is called "the WEB shop" too: db.example.com, SHA256:other"#], *store.owner.change_question());
    // a key that nobody has logged in to says nothing to the owner
    has(&kk.run(&["ssh", "name", "SHA256:three=The office"]).await, 2, &["nobody has logged in to a server SHA256:three"]);
    for id in ["SHA256:three", "SHA256:four", "SHA256:five"] {
        login(id, "");
    }
    // also when both come at once, and when it is the address of another one
    has(&kk.run(&["ssh", "name", "SHA256:three=The office", "SHA256:four=The office", "SHA256:five=DB.example.com"]).await, 0, &["noted"]);
    assert_eq!([r#"!ANOTHER server is called "The office" too: SHA256:four"#, r#"!ANOTHER server is called "DB.example.com" too: SHA256:five"#, r#"call this server "The office": SHA256:three"#], *store.owner.change_question());
    // by its new name, and away again
    has(&kk.run(&["ssh", "name", "SHA256:other="]).await, 0, &["noted"]);
    assert_eq!([r#"no more called "the WEB shop": db.example.com, SHA256:other"#], *store.owner.change_question());
    *store.owner.change.lock().unwrap() = Some(false);
    has(&kk.run(&["ssh", "name", "the web shop=Evil"]).await, 5, &["the owner denied it"]);
    *store.owner.change.lock().unwrap() = Some(true);
    store.owner.changes.lock().unwrap().clear();
    kk.file("keyknock.env", "KEY=kk:acme/web-ssh#ssh-private-key\n");
    has(&kk.show("KEY", &[]).await, 2, &["which no program gets"]);

    // an import compares its values with all others, but not with a key
    kk.file(".env", "ONE_TOKEN=fake-import-1\n");
    has(&kk.run(&["import", ".env", "--to", "web", "--out", "new.env"]).await, 0, &["ONE_TOKEN: stored as web/one-token"]);

    // the lines come before those of the owner, who keeps the file as it was
    kk.file("config", "Host web\n  User deploy\n");
    store.owner.changes.lock().unwrap().clear();
    let agent = store.data.ssh_agent(&store.settings);
    let line = format!("IdentityAgent \"{agent}\"");
    has(&kk.run(&["ssh", "config", "--file", "config"]).await, 0, &["ssh asks KeyKnock now", &line, "config.before-keyknock", "ssh asks no other agent now"]);
    let read = |name: &str| std::fs::read_to_string(kk.folder.join(name)).unwrap();
    let text = read("config");
    assert!(text.starts_with("# KeyKnock") && text.contains(&agent) && text.ends_with("\n\nHost web\n  User deploy\n"), "{text}");
    assert_eq!(cfg!(windows), text.contains("/ssh/git|bash.conf\""), "{text}");
    assert_eq!("Host web\n  User deploy\n", read("config.before-keyknock"));
    has(&kk.run(&["ssh", "config", "--file", "config"]).await, 0, &["nothing to do"]);
    kk.file("config", "Host db\n");
    has(&kk.run(&["ssh", "config", "--file", "config"]).await, 0, &["ssh asks KeyKnock now"]);
    assert_eq!("Host web\n  User deploy\n", read("config.before-keyknock"));
    kk.file("other", "Host db\n");
    has(&kk.run(&["ssh", "config", "--file", "other"]).await, 0, &["ssh asks KeyKnock now"]);
    assert_eq!("Host db\n", read("other.before-keyknock"));
    let made = kk.run(&["ssh", "config", "--file", "new/config"]).await;
    has(&made, 0, &["ssh asks KeyKnock now"]);
    assert!(read("new/config").contains(&agent) && !kk.folder.join("new/config.before-keyknock").exists());
    assert!(store.owner.changes.lock().unwrap().is_empty(), "nobody is asked about this file");
    host.stop().await;

    // a closed KeyKnock would answer no ssh
    kk.file("late", "Host db\n");
    has(&kk.run(&["ssh", "config", "--file", "late"]).await, 3, &["does not run"]);
    assert_eq!("Host db\n", read("late"));
}
