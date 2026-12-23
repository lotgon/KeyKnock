//! kk as a program of its own, with a real KeyKnock in this process. The programs it starts are this one again.

#[path = "../../core/tests/common/mod.rs"]
mod common;

use common::*;
use keyknock_core::*;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;

/// Not a test: what a program started by `kk run` does.
#[test]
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
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
        _ => {}
    }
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

    async fn output(mut command: Command, input: &'static str) -> Output {
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let output = tokio::task::spawn_blocking(move || {
            let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
            child.wait_with_output().unwrap()
        });
        let output = output.await.unwrap();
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
    has(&kk.run(&["help"]).await, 0, &["kk run", "Exit codes"]);
    has(&kk.run(&["get", "acme/jira"]).await, 2, &["no command 'get'"]);
    has(&kk.run(&["status"]).await, 1, &["Not set up"]);
    has(&kk.run(&["list"]).await, 2, &["not set up"]);
    has(&kk.run(&["vars"]).await, 2, &["no keyknock.env in this folder"]);
    has(&kk.run(&["run", "program"]).await, 2, &["usage: kk run"]);
    has(&kk.run(&["run", "--"]).await, 2, &["usage: kk run"]);
    has(&kk.run(&["setup", "--port", "80"]).await, 2, &[]);
    kk.file("keyknock.env", "A_TOKEN=kk:acme/jira\nDAYS=7\n");
    has(&kk.show("DAYS", &["--onyl", "DAYS"]).await, 2, &["no option --onyl"]);
    has(&kk.show("DAYS", &["--only", "NONE"]).await, 2, &["no NONE in"]);
    has(&kk.show("DAYS", &[]).await, 2, &["not set up"]);
    kk.file("bad.env", "A=kk:no-company\n");
    has(&kk.show("A", &["--file", "bad.env"]).await, 2, &["bad record name"]);
    assert!(!kk.data.exists());

    // a project without secrets needs no KeyKnock
    let output = kk.show("DAYS,KEYKNOCK_PHRASE", &["--only", "DAYS"]).await;
    has(&output, 7, &["SHOWN DAYS=7 KEYKNOCK_PHRASE=none", "ALSO DAYS=7"]);
    has(&kk.run(&["run", "--only", "DAYS", "--", "no-such-program"]).await, 2, &["cannot start no-such-program"]);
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
    let mut out = child.stdout.take().unwrap();
    out.read_exact(&mut [0; 5000]).unwrap();
    drop(out);
    let ended = tokio::time::timeout(std::time::Duration::from_secs(20), tokio::task::spawn_blocking(move || child.wait())).await;
    ended.expect("kk ends too").unwrap().unwrap();
    assert!(file.exists());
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
    let mut child = kk.command(&run_args(&[])).env("KK_TEST_DO", "wait").stdout(Stdio::piped()).spawn().unwrap();
    let mut out = child.stdout.take().unwrap();
    let mut text = String::new();
    while !text.contains('=') {
        let mut one = [0];
        out.read_exact(&mut one).unwrap();
        text.push(one[0] as char);
    }
    let program = text.split("PID ").nth(1).unwrap().trim_end_matches('=').to_owned();
    assert!(Command::new("kill").arg(child.id().to_string()).status().unwrap().success());
    assert_eq!(Some(128 + 15), child.wait().unwrap().code());
    assert!(!Command::new("kill").args(["-0", &program]).status().unwrap().success(), "it still runs");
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
    let store = Store::new(3).await;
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
    let mut out = child.stdout.take().unwrap();
    let prompt = tokio::task::spawn_blocking(move || {
        let mut text = vec![];
        while !text.ends_with(b"PROMPT fake-") {
            let mut one = [0];
            out.read_exact(&mut one).unwrap();
            text.push(one[0]);
        }
        out
    });
    let mut out = prompt.await.unwrap();
    child.stdin.take().unwrap().write_all(b"fake-viewer-pass\n").unwrap();
    let mut rest = String::new();
    out.read_to_string(&mut rest).unwrap();
    assert!(rest.contains("ANSWER ***") && child.wait().unwrap().success(), "{rest}");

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
    has(&output, 5, &["waiting for the owner's answer", "no answer about acme/jira-admin. Nothing was started."]);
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
async fn changes_go_through_the_owner() {
    if no_bao() {
        return;
    }
    let store = Store::new(3).await;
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
    assert_eq!(("fake-set-1", "fake-set-2"), (&*read(&page, "made/by-click#password").await, &*read(&page, "made/by-click#user").await));
    has(&kk.run(&["set", "made/empty"]).await, 2, &["empty value"]);
    has(&kk.run(&["set", "made/empty", "--from-env", "KK_TEST_NONE"]).await, 2, &["no environment variable KK_TEST_NONE"]);
    has(&kk.with(&value, &["set", "Made", "--from-env", "KK_TEST_VALUE"]).await, 2, &["bad record name"]);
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
    for (answer, text) in [(Some(false), "the owner denied it, nothing was changed"), (None, "no answer from the owner, nothing was changed")] {
        *owner.change.lock().unwrap() = answer;
        has(&kk.with(&value, &["set", "made/never", "--from-env", "KK_TEST_VALUE"]).await, 5, &[text]);
    }
    assert_eq!("404", read(&page, "made/never").await);
    owner.changes.lock().unwrap().clear();
    owner.change.lock().unwrap().replace(true);

    // import: one question about reading and one about storing; what asks every time is not read for a comparison
    let old = kk.file(".env", "URL=https://x.example.com\nONE_TOKEN=fake-import-1\nSAME_TOKEN=fake-gitlab-token\n");
    owner.say(Answer::Once);
    let import = |to: &'static str, out: &'static str| [vec!["import", ".env", "--to", to], if out.is_empty() { vec![] } else { vec!["--out", out] }].concat();
    let output = kk.run(&import("web", "")).await;
    has(&output, 0, &["SAME_TOKEN: already stored as acme/gitlab#value, shared", "ONE_TOKEN: stored as web/one-token", "asks every time: acme/jira-admin\n"]);
    assert_eq!(vec!["acme/gitlab", "acme/jira-viewer", "made/by-click", "many/one", "many/two"], owner.question().records);
    assert_eq!(vec!["new record: web/one-token#value"], owner.change_question());
    assert_eq!("fake-import-1", read(&page, "web/one-token").await);
    let written = std::fs::read_to_string(kk.folder.join("keyknock.env")).unwrap();
    assert!(written.starts_with("# keyknock.env:") && written.ends_with("\n\nURL=https://x.example.com\nONE_TOKEN=kk:web/one-token\nSAME_TOKEN=kk:acme/gitlab\n"), "{written}");
    assert!(old.exists());
    has(&kk.run(&import("web", "")).await, 2, &["already exists"]);
    // without a comparison nothing is shared, and a taken name is a problem
    owner.say(Answer::Deny);
    has(&kk.run(&import("web", "second.env")).await, 2, &["nothing was changed", "web/one-token already holds another value"]);
    assert!(!kk.folder.join("second.env").exists() && owner.changes.lock().unwrap().is_empty());
    has(&kk.run(&import("web/two", "second.env")).await, 0, &["Not compared with these records", "SAME_TOKEN: stored as web/two/same-token"]);

    has(&kk.run(&["list"]).await, 0, &["  acme/jira-viewer   password, url\n", "  acme/jira-admin   password   (asks the owner)", "  made/by-click   password, user\n", "Ask the owner for: acme/jira-admin"]);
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
    let wrong = phrase::generate();
    has(&other.with(&[("KEYKNOCK_PHRASE", &wrong)], &["restore", file.to_str().unwrap()]).await, 2, &["not the words of the recovery phrase"]);
    has(&other.with(&given, &["restore", file.to_str().unwrap()]).await, 0, &["Now start KeyKnock"]);
    let data = DataFolder::new(&other.data).unwrap();
    let host = Host::start(&data, &data.load_settings().unwrap(), data.open().unwrap().unwrap(), owner).await.unwrap();
    other.file("keyknock.env", "KEPT=kk:acme/kept\n");
    has(&other.show("KEPT", &[]).await, 7, &["SHOWN KEPT=***"]);
    host.stop().await;
}
