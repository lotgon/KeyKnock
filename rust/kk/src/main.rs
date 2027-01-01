//! kk: the command line of KeyKnock. It asks a running KeyKnock through its door and never talks to OpenBao itself.

mod child;
mod import;
mod options;
mod typed;

use keyknock_core::*;
use options::Options;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt::Display;
use std::future::Future;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

const CLIENT_VARIABLE: &str = "KEYKNOCK_CLIENT";
/// For scripted setup and tests only. Do not keep the phrase in a file.
const PHRASE_VARIABLE: &str = "KEYKNOCK_PHRASE";
const PROJECT_FILE: &str = "keyknock.env";

const HELP: &str = r#"kk: the command line of KeyKnock

In a project folder (keyknock.env lists the variables the project may use):
  kk run [--why "<text>"] [--only NAME,NAME] [--as <client>] [--file keyknock.env] [--no-mask] [--allow-env NAME,NAME] -- <program> [args]
         Starts the program with the variables of keyknock.env. Secret values in its output become ***, also as base64, hex, in a URL and in JSON.
         A variable that decides which code runs (PATH, NODE_OPTIONS, LD_PRELOAD...) stops it: --allow-env lets those through that you name.
  kk vars [--as <client>] [--file keyknock.env]
         Every variable: the record it comes from, set up here, on a server or missing, asks every time or not, its comment. No values.

Names: kk:acme/jira is the field "value" of a record, kk:acme/jira#token another field. Shorter names work too: kk:jira.
  Before an "@" stands the place: kk:work@acme/jira is on the server "work" of the settings, kk:my@acme/jira on this computer.
  Without it the record is in the place by default, which the owner chooses in the settings: this computer or a server.

Records (every change waits for the owner's click in a KeyKnock window; --why "<text>" is shown there):
  kk set <company/service[#field]> [--from-env NAME] [--about "<text>"] [--site <address>] [--access "<text>"]
         Stores a value: typed hidden, read from a pipe, or taken from the environment variable NAME
         (to move a secret from another tool that puts it there). Field "value" when no #field.
         --about: the description of the record, see 'kk describe'. --site: see 'kk site'. --access: see 'kk access'.
  kk set --from-env NAME,NAME [--file keyknock.env]
         Stores these environment variables under the records keyknock.env names for them, with one question.
  kk new claude-token|codex-token|token <company/service> [--github <owner/repository> [--github-secret NAME]] [--about "<text>"]
         A new token that nobody has to see or copy. KeyKnock makes a Claude token with 'claude setup-token' and the owner
         authorizes in the browser; other tokens the owner pastes into the window. It is stored, and then copied to the
         GitHub Actions secret, if you name a repository. You get the name of the record, not the token.
  kk list                               All records with their field names and descriptions, no values. Then the names on servers of others.
  kk describe <company/service> "<text>"
         What the record is and what for: which service, which account, what it may do. Shown in "kk list", in the question to the
         owner and on the OpenBao page (Metadata). Up to 512 bytes, never a secret value. An empty text removes it.
  kk describe [--file keyknock.env]
         Takes over what keyknock.env says about its records, with one question. So everybody who has the project has the same words,
         also after somebody changed them. Lines above a variable, each of them can be left out:
           # about: Jira of Acme, token of the account robot
           # access: Read the issues of all projects
           # site: https://jira.example.com
           JIRA_TOKEN=kk:acme/jira
         Other comments are about the variable: they become the description of a record that has none.
         "kk set" takes them too, for a new record; "kk vars" and "kk run" say when there is something new.
  kk site <company/service>=<address> [<company/service>=<address>...]
         The site a secret is for: acme/jira=https://jira.example.com. Shown in "kk list", in the question to the owner and in the list
         of secrets. It is only a note: KeyKnock can not see where a program sends a secret. No secret, and an empty one removes it.
  kk access <company/service>="<text>" [<company/service>="<text>"...]
         What a program can do with the secret, in a few words: acme/jira="Read the issues of all projects". The owner decides by it, so it is
         the first thing in the question; the name comes after it. One that gives everything begins with "Full" and is shown in red:
         acme/jira-admin="Full control: all projects, users and settings". Up to 100 letters. It is only a note: say what the service
         itself shows, and do not guess. An empty text removes it.
  kk import <.env file> --to <company> [--out keyknock.env]
         Moves the secrets of a .env file into records <company>/<variable> and writes keyknock.env with the
         same lines and comments, which become the descriptions. A value that is already stored is reused, whatever record holds it.
  kk ask [add|remove <pattern>]         Records the owner must allow on every read: acme/jira-admin, */prod-*
                                        The rules are kept in OpenBao: the owner allows every change of them.

SSH keys: ssh, git, scp and sftp log in with a key that lies in KeyKnock, and no program gets it. KeyKnock is an SSH agent: it signs the
login itself, after the owner's rules, and the question shows the user and the server.
  kk ssh add <file of a private key> --to <company/service> [--access "<text>"] [--about "<text>"] [--why "<text>"]
         Stores the key, also one with a passphrase (typed hidden). The file stays: the owner deletes it when a login has worked without it.
         Its .pub file has to stay, ssh finds the key by it. --access: what the owner reads for the key, "Servers of the web shop"; see 'kk access'.
  kk ssh config                         Leads ssh to KeyKnock, with lines at the beginning of ~/.ssh/config. Once is enough.
         Keys that are only in the agent ssh asked before (ssh-agent of Windows, SSH_AUTH_SOCK) work on, without a question here.
  kk ssh list                           The keys with their public parts.
  kk ssh name <server>="<name>" [<server>="<name>"...]
         What the owner calls a server: web.example.com="The web shop". Shown in the questions and the history instead of the address. <server>: a name or an
         address that it had at a login through KeyKnock, or its key, SHA256:... The name belongs to that key. Up to 40 letters, an empty one removes it.

Settings of KeyKnock (every change waits for the owner's click too; --why "<text>" is shown there):
  kk settings                           Where the audit log and the backups go, and whether they get there.
  kk settings audit-log hsm <company/service> [--address <address>]
         Every line of the history to HSM, with the access key in this record. Without --address to the site of the record.
  kk settings audit-log telegram <company/service> [--chat <id>] [--all] [--heartbeat <address>]
         What needs a look to a chat of Telegram, with the token of the bot in this record. --all: every line.
  kk settings audit-log web <address> [--heartbeat <address>]
         Every line as JSON to an address that needs no password. One with a password is set in KeyKnock's own settings.
  kk settings audit-log off
  kk settings backups <folder>          The backups of every night go there. The first one is made and checked at once.
         The recovery phrase and passwords are only in KeyKnock's own windows.

Accounts: kk uses the account "default", which may read every record. A restricted client:
  kk client set <name> --read <company/service,company/*>    Creates it or replaces what it may read.
  kk client list | kk client remove <name>
  Use it with --as <name>, or set KEYKNOCK_CLIENT=<name> in the environment of an AI agent.

  kk backup                             A backup now. They run every night once they are switched on in KeyKnock's settings.
  kk restore <file.kkbackup> [--bao <path to OpenBao's program>]
         Makes the store of this computer from a backup. Asks for the recovery phrase. Never over an existing store, only over one whose
         secrets are gone; the history stays. KeyKnock itself must not be running.

  kk setup [--bao <path to OpenBao's program>] [--port 8200]    First setup. KeyKnock itself must not be running.
  kk status                             Ends with 0 when KeyKnock is ready, and with 1 when it is not set up or does not run.

Exit codes: 2 wrong use, 3 KeyKnock, OpenBao or a server can not do it now, 4 a variable or record has no value here or on its server, 5 refused or no answer.
"kk run" gives back the exit code of the program.
There is no command that prints a secret.

For AI agents, in any project:
  - Never read, print or copy a secret value, never ask the owner to paste one into the chat, and do not look for files of
    KeyKnock or OpenBao. What needs a secret runs through "kk run".
  - The owner answers in a KeyKnock window at the lower right of the screen, and it waits as long as it takes. Say in the chat
    that it waits. Run the command in the background or with a long time limit. Do not press anything in that window yourself.
  - Always give --why, in a few words: the owner decides by it.
  - When a server has no such record, tell the owner. "kk set" can not make it there: KeyKnock only reads from servers.
  - A name can say where the record is, before an "@": kk:work@acme/jira is on the server work, kk:my@acme/jira on this computer.
    Without it the record is in the place that this owner has chosen, usually this computer. Write names without a place in a
    keyknock.env that others use too. When kk says that a record is in another place, ask the owner which one is meant.
  - "ssh" that says "Permission denied" or "agent refused operation" can be a no of the owner too, or a question that waited too long: a server
    gives about two minutes. Tell the owner, do not try again and do not look for another key.
  - Exit code 5 is a no: stop and tell the owner. Do not try again and do not look for another way.
  - Name a record by service and account, such as claude/personal/oauthToken, and look with "kk list" whether it is there
    already. Use a token that is there: make a new one only when the owner asked for a new one.
  - Say what a new record is with --about: the service, the account, what it may do. The owner sees only names otherwise.
    And with --site for which address it is, when it is for one, and with --access what it lets a program do there.
  - Write the variables of a project into its keyknock.env, one line each, no values:
      CLAUDE_CODE_OAUTH_TOKEN=kk:claude/personal/oauthToken  # reviews of pull requests
  - The first time in a project, add two lines to its CLAUDE.md or AGENTS.md: that its secrets are in KeyKnock, and that
    "kk help" (with the full path of kk) says how to use them.

  A token for reviews of pull requests on GitHub:
    kk new claude-token claude/personal/oauthToken --github <owner/repository> --why "reviews of pull requests"
  The same with a token that is stored already, from a folder whose keyknock.env has the line above, in a POSIX shell:
    kk run --only CLAUDE_CODE_OAUTH_TOKEN --why "copy to GitHub" -- sh -c 'printf %s "$CLAUDE_CODE_OAUTH_TOKEN" | gh secret set CLAUDE_CODE_OAUTH_TOKEN -R <owner/repository>'
  The workflow takes it as ${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}. Let it run on "pull_request", never on
  "pull_request_target" with the code of the pull request: that would give the token to anybody who opens one.

The same text for a computer without KeyKnock: https://github.com/lotgon/KeyKnock/blob/main/docs/for-ai-agents.md"#;

/// Why kk ends without having done what was asked.
#[derive(Debug, PartialEq, Eq)]
struct Stop {
    code: i32,
    text: String,
}

type Result<T> = std::result::Result<T, Stop>;

/// Nothing was done, because this can not be meant.
fn usage(text: impl Display) -> Stop {
    Stop { code: 2, text: text.to_string() }
}

fn refused(text: impl Display) -> Stop {
    Stop { code: 5, text: text.to_string() }
}

impl From<Error> for Stop {
    fn from(x: Error) -> Stop {
        match x {
            Error::Connection(text) => Stop { code: 3, text },
            Error::State(_) | Error::Bao { .. } => Stop { code: 3, text: x.to_string() },
            _ => usage(x),
        }
    }
}

impl From<std::io::Error> for Stop {
    fn from(x: std::io::Error) -> Stop {
        usage(x)
    }
}

/// `println!` panics when the reader has gone, as in `kk list | head`.
fn say(text: impl Display) {
    let _ = writeln!(std::io::stdout(), "{text}");
}

fn note(text: impl Display) {
    let _ = writeln!(std::io::stderr(), "{text}");
}

fn note_without_line_end(text: &str) {
    let mut stderr = std::io::stderr();
    let _ = write!(stderr, "{text}").and_then(|()| stderr.flush());
}

fn main() {
    let runtime = tokio::runtime::Runtime::new().expect("threads");
    let code = runtime.block_on(command(std::env::args_os().skip(1).collect())).unwrap_or_else(|stop| {
        note(format!("kk: {}", stop.text));
        stop.code
    });
    // not by returning: that waits for a thread that still reads the keyboard
    std::process::exit(code)
}

async fn command(mut args: Vec<OsString>) -> Result<i32> {
    if args.is_empty() {
        note(HELP);
        return Ok(2);
    }
    let what = args.remove(0).to_string_lossy().into_owned();
    let options = |with_value: &[&str]| Options::parse(&args, with_value, &[]);
    match &*what {
        "run" => run(args).await,
        "vars" => vars(options(&["--as", "--file"])?).await,
        "import" => import::command(options(&["--to", "--out", "--why", "--as"])?).await,
        "new" => new_token(options(&["--github", "--github-secret", "--about", "--why", "--as"])?).await,
        "set" => set(options(&["--from-env", "--file", "--about", "--site", "--access", "--why", "--as"])?).await,
        "site" => site(options(&["--why", "--as"])?).await,
        "access" => access(options(&["--why", "--as"])?).await,
        "describe" => describe(options(&["--file", "--why", "--as"])?).await,
        "list" => list(options(&["--as"])?).await,
        "ssh" => ssh_keys(options(&["--to", "--file", "--about", "--access", "--why", "--as"])?).await,
        "ask" => ask(options(&["--why", "--as"])?).await,
        "client" => client(options(&["--read", "--why", "--as"])?).await,
        "setup" => first_setup(options(&["--bao", "--port"])?).await,
        "backup" => backup(options(&["--as"])?).await,
        "restore" => restore(options(&["--bao"])?).await,
        "settings" => settings(Options::parse(&args, &["--address", "--chat", "--heartbeat", "--why", "--as"], &["--all"])?).await,
        "status" => status(options(&[])?).await,
        "help" | "--help" | "-h" => {
            say(HELP);
            Ok(0)
        }
        _ => Err(usage(format!("no command '{what}'. All commands: kk help"))),
    }
}

/// Who asks: --as, KEYKNOCK_CLIENT or the default account.
fn order(o: &Options, program: &str) -> Order {
    let from_environment = || std::env::var(CLIENT_VARIABLE).ok().filter(|name| !name.is_empty());
    Order {
        client: o.get("--as").map(str::to_owned).or_else(from_environment).unwrap_or(setup::DEFAULT_CLIENT.into()),
        why: o.get("--why").unwrap_or_default().into(),
        program: program.into(),
        folder: std::env::current_dir().unwrap_or_default().display().to_string(),
    }
}

fn door() -> Result<Door> {
    Ok(Door::new(&DataFolder::usual()?)?)
}

/// The door gives no sign while the owner is asked: say so, or it looks like a hang.
async fn waiting<T>(work: impl Future<Output = T>) -> T {
    let mut work = std::pin::pin!(work);
    match tokio::time::timeout(Duration::from_millis(1500), &mut work).await {
        Ok(done) => done,
        Err(_) => {
            note("kk: waiting for the owner's answer in a KeyKnock window...");
            work.await
        }
    }
}

/// Asks KeyKnock to make the changes. KeyKnock shows them to the owner and makes them itself after a click. Returns the names of what was changed.
async fn change(o: &Options, command: &str, changes: &[Change]) -> Result<Vec<String>> {
    match waiting(door()?.change(&order(o, command), changes)).await {
        Ok(ChangeOutcome::Done(names)) => Ok(names),
        Ok(ChangeOutcome::Refused(AccessKind::Denied)) => Err(refused("the owner denied it, nothing was changed")),
        Ok(ChangeOutcome::Refused(_)) => Err(refused(format!("no answer from the owner, nothing was changed. {QUIET}"))),
        Err(x @ (Error::BadInput(_) | Error::BadRecordName(_))) => Err(usage(format!("{x}\nNothing was changed."))),
        Err(x) => Err(x.into()),
    }
}

/// A line of keyknock.env and the record it points to, `None` for a plain value.
type Variable = (EnvLine, Option<SecretRef>);

fn project_file(given: Option<&str>) -> Result<(PathBuf, Vec<Variable>)> {
    let file = Path::new(given.unwrap_or(PROJECT_FILE));
    if !file.is_file() {
        return Err(usage(format!("no {} in this folder: create it with 'kk import', or name it with --file", file.display())));
    }
    let mut variables = vec![];
    for line in parse_env(&fs_err::read_to_string(file)?) {
        let secret = line.secret().transpose()?;
        variables.push((line, secret));
    }
    Ok((file.into(), variables))
}

/// What stands before a name for a record of this computer: nothing, or "my@" when names without a place are for a server.
fn here() -> Result<String> {
    let is_usual = DataFolder::usual()?.load_settings()?.default_place.is_empty();
    Ok(if is_usual { String::new() } else { format!("{}@", SecretRef::HERE) })
}

/// As people write it: "acme/gitlab" for the field "value".
fn short_name(secret: &SecretRef) -> String {
    secret.to_string()[SecretRef::SCHEME.len()..].into()
}

fn split_list(names: &str) -> Vec<&str> {
    names.split(',').map(str::trim).filter(|n| !n.is_empty()).collect()
}

// ---- run -----------------------------------------------------------------------------------------

async fn run(mut args: Vec<OsString>) -> Result<i32> {
    const USAGE: &str = "usage: kk run [options] -- <program> [args]";
    let command = match args.iter().position(|a| a == "--") {
        Some(split) if split + 1 < args.len() => args.split_off(split).split_off(1),
        _ => return Err(usage(USAGE)),
    };
    let o = Options::parse(&args, &["--as", "--why", "--only", "--file", "--allow-env"], &["--no-mask"])?;
    o.only(0, USAGE)?;
    let (file, variables) = project_file(o.get("--file"))?;
    let only = o.get("--only").map(split_list);
    if let Some(unknown) = only.iter().flatten().find(|name| !variables.iter().any(|(line, _)| line.key == **name)) {
        return Err(usage(format!("no {unknown} in {}", file.display())));
    }
    let wanted: Vec<Variable> = variables.into_iter().filter(|(line, secret)| secret.is_none() || only.as_ref().is_none_or(|only| only.contains(&&*line.key))).collect();
    let allowed = o.get("--allow-env").map(split_list).unwrap_or_default();
    let dangerous: Vec<_> = wanted.iter().map(|(line, _)| &*line.key).filter(|key| changes_what_runs(key) && !allowed.contains(key)).collect();
    if !dangerous.is_empty() {
        return Err(usage(format!(
            "{} sets {}, which can make a program run other code than its own. Nothing was started and nothing was read.\nTake it out of the file, or, when the owner agrees, add:  --allow-env {}",
            file.display(),
            dangerous.join(", "),
            dangerous.join(",")
        )));
    }

    let program = Path::new(&command[0]).file_name().unwrap_or(&command[0]).to_string_lossy().into_owned();
    let secrets: Vec<_> = wanted.iter().filter_map(|(_, secret)| secret.as_ref().map(SecretRef::full)).collect();
    // all or nothing: KeyKnock looks first whether everything is there, and then asks one question for all of it
    let values = if secrets.is_empty() { Default::default() } else { values(&order(&o, &program), &secrets, &wanted).await? };
    // only a hint, so nothing about it stops the program, and only records with notes are looked up for it
    let (notes, _) = shared_notes(&file, &wanted);
    if !notes.is_empty() && let Ok(door) = door() {
        let is_noted = |secret: &SecretRef| notes.iter().any(|(record, _)| *record == secret.written());
        let noted: Vec<_> = wanted.iter().filter_map(|(_, secret)| secret.as_ref()).filter(|secret| is_noted(secret)).map(SecretRef::full).collect();
        let checks = door.check(&order(&o, &program), &noted).await.unwrap_or_default();
        let news = news(&notes, &noted, &checks);
        if !news.is_empty() {
            note(format!("kk: {}", news_text(&file, &news)));
        }
    }
    let environment = wanted.into_iter().map(|(line, secret)| match secret {
        None => (line.key, Zeroizing::new(line.value)),
        Some(secret) => (line.key, values[&secret.full()].clone()),
    });
    let mask = (!o.has("--no-mask")).then(|| OutputMask::new(values.values().map(|v| v.as_str())));
    child::run(&command, environment.collect(), mask).await
}

async fn values(order: &Order, secrets: &[String], wanted: &[Variable]) -> Result<std::collections::BTreeMap<String, Zeroizing<String>>> {
    match waiting(door()?.read(order, secrets)).await? {
        ReadOutcome::Values(values) => Ok(values),
        ReadOutcome::NotAllowed(records) => Err(refused(format!("client '{}' may not read: {}. Nothing was started.", order.client, records.join(", ")))),
        ReadOutcome::Missing { names, elsewhere } => Err(Stop { code: 4, text: missing_text(&names, &elsewhere, wanted) }),
        ReadOutcome::Refused(records) => {
            let quiet = if records.iter().any(|(_, kind)| *kind == AccessKind::NoAnswer) { format!(" {QUIET}") } else { String::new() };
            Err(refused(format!("{}. Nothing was started.{quiet}", refusals(&records))))
        }
        ReadOutcome::ServerFailed { server, records, why, kind } => {
            let code = match kind {
                AccessKind::RefusedByServer => 5,
                AccessKind::NotFound => 4,
                _ => 3,
            };
            Err(Stop { code, text: format!("nothing from the server {server} for {}: {why}. Nothing was started.", records.join(", ")) })
        }
    }
}

/// Why there can be no answer although the owner saw no question.
const QUIET: &str = "While it is not to disturb, such as during a game, KeyKnock refuses without asking.";

fn refusals(records: &[(String, AccessKind)]) -> String {
    let one = |(record, kind): &(String, AccessKind)| match kind {
        AccessKind::Denied => format!("the owner denied {record}"),
        AccessKind::NoAnswer => format!("no answer about {record}"),
        _ => format!("KeyKnock did not give {record}, see its history"),
    };
    records.iter().map(one).collect::<Vec<_>>().join(", ")
}

/// `elsewhere`: records of the same name in other places. Nothing is taken from there by itself: the owner did not say so.
fn missing_text(names: &[String], elsewhere: &[String], wanted: &[Variable]) -> String {
    let missing: Vec<_> = wanted.iter().filter_map(|(line, secret)| secret.as_ref().filter(|s| names.contains(&s.full())).map(|s| (&line.key, s))).collect();
    let width = missing.iter().map(|(key, _)| key.len()).max().unwrap_or_default();
    let line = |(key, secret): &(&String, &SecretRef)| {
        let others: Vec<_> = elsewhere.iter().filter(|other| other.parse::<SecretRef>().is_ok_and(|other| other.name == secret.name)).map(|other| in_other_place(other, secret)).collect();
        match others.is_empty() {
            true => format!("  {key:width$}  add it with:  kk set {}\n", short_name(secret)),
            false => format!("  {key:width$}  is not {}, but there is {}\n", short_name(secret), others.join(" and ")),
        }
    };
    let lines: String = missing.iter().map(line).collect();
    format!("these variables have no value on this computer, nothing was started:\n{lines}Ask the project's team which account to use, if you do not know.")
}

/// "kk:work@acme/jira#token", to be written in place of `secret`.
fn in_other_place(record: &str, secret: &SecretRef) -> String {
    record.parse().map_or(record.into(), |other| SecretRef { field: secret.field.clone(), ..other }.to_string())
}

// ---- vars ----------------------------------------------------------------------------------------

async fn vars(o: Options) -> Result<i32> {
    o.only(0, "usage: kk vars [--as <client>] [--file keyknock.env]")?;
    let (file, variables) = project_file(o.get("--file"))?;
    let order = order(&o, "kk vars");
    let secrets: Vec<_> = variables.iter().filter_map(|(_, secret)| secret.as_ref().map(SecretRef::full)).collect();
    let checks = door()?.check(&order, &secrets).await?;
    let (notes, wrong) = shared_notes(&file, &variables);
    for x in wrong {
        note(format!("kk: {}", x.text));
    }
    let news = news(&notes, &secrets, &checks);
    let mut checks = checks.into_iter();

    let mut rows = vec![];
    let (mut missing, mut missing_there, mut others) = (vec![], vec![], vec![]);
    for (line, secret) in variables {
        let Some(secret) = secret else {
            rows.push([line.key, "plain value in the file".into(), String::new(), line.comment]);
            continue;
        };
        let mut check = checks.next().ok_or(Error::State("KeyKnock did not check every variable".into()))?;
        let server = &check.server;
        let state = match check.state {
            VarState::Present if server.is_empty() => "set up".into(),
            VarState::Present => format!("on the server {server}"),
            VarState::MissingRecord if server.is_empty() => "MISSING record".into(),
            VarState::MissingRecord => format!("MISSING record on the server {server}"),
            VarState::MissingField if server.is_empty() => "MISSING field".into(),
            VarState::MissingField => format!("MISSING field on the server {server}"),
            VarState::NotAllowed if server.is_empty() => "NOT ALLOWED for this account".into(),
            VarState::NotAllowed => format!("NOT ALLOWED by the server {server}"),
            VarState::OnServer if check.problem.is_empty() => format!("on the server {server}, not known before it is read"),
            VarState::OnServer => format!("NOT KNOWN, server {server}: {}", check.problem),
        };
        let asks = check.asks && matches!(check.state, VarState::Present | VarState::OnServer);
        let state = if asks { state + ", asks every time" } else { state };
        if matches!(check.state, VarState::MissingRecord | VarState::MissingField) {
            let (list, text) = if !check.elsewhere.is_empty() {
                let there: Vec<_> = check.elsewhere.iter().map(|other| in_other_place(other, &secret)).collect();
                (&mut others, format!("  {}, there is {}", short_name(&secret), there.join(" and ")))
            } else if server.is_empty() { 
                (&mut missing, format!("  kk set {}", short_name(&secret)))
            } else {
                (&mut missing_there, format!("  {}", short_name(&secret)))
            };
            if !list.contains(&text) {
                list.push(text);
            }
        }
        let texts = [std::mem::take(&mut check.access), if line.comment.is_empty() { std::mem::take(&mut check.about) } else { line.comment }];
        rows.push([line.key, short_name(&secret), state, texts.into_iter().filter(|text| !text.is_empty()).collect::<Vec<_>>().join("; ")]);
    }
    say(format!("{}, account '{}':\n", std::path::absolute(&file)?.display(), order.client));
    let [a, b, c] = [0, 1, 2].map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or_default());
    for [key, record, state, comment] in rows {
        say(format!("  {key:a$}  {record:b$}  {state:c$}  {comment}").trim_end());
    }
    if !missing.is_empty() {
        say(format!("\nAdd what is missing:\n{}", missing.join("\n")));
    }
    if !missing_there.is_empty() {
        say(format!("\nWho runs the server has to add there:\n{}", missing_there.join("\n")));
    }
    if !others.is_empty() {
        say(format!("\nIn another place, write that name if you mean it:\n{}", others.join("\n")));
    }
    if !news.is_empty() {
        say(format!("\n{}", news_text(&file, &news)));
    }
    say("\nStart programs with: kk run -- <program>");
    Ok(if missing.is_empty() && missing_there.is_empty() && others.is_empty() { 0 } else { 4 })
}

// ---- records, rules and clients --------------------------------------------------------------------

async fn set(o: Options) -> Result<i32> {
    if let (0, Some(names)) = (o.positional.len(), o.get("--from-env")) {
        if o.get("--about").is_some() {
            return Err(usage("--about describes one record: name it, or write comments into keyknock.env"));
        }
        if o.get("--site").is_some() {
            return Err(usage("--site is about one record: name it"));
        }
        if o.get("--access").is_some() {
            return Err(usage("--access is about one record: name it"));
        }
        return set_from_project(&o, &split_list(names)).await;
    }
    o.only(1, "usage: kk set <company/service[#field]> [--from-env NAME] [--about \"<text>\"] [--site <address>] [--access \"<text>\"] | kk set --from-env NAME,NAME [--file keyknock.env]")?;
    let secret: SecretRef = o.positional[0].parse()?;
    let name = secret.full();
    let value = if let Some(variable) = o.get("--from-env") {
        Zeroizing::new(std::env::var(variable).map_err(|_| usage(format!("no environment variable {variable}, nothing stored")))?)
    } else if typed::is_possible()? {
        door()?.rules().await?; // before the owner types: does KeyKnock run at all?
        typed::hidden(&format!("Value of {name}: ")).await?
    } else {
        let mut text = Zeroizing::new(String::new());
        std::io::stdin().read_to_string(&mut text)?;
        Zeroizing::new(text.trim_start_matches('\u{feff}').trim_end_matches(['\r', '\n']).to_owned())
    };
    if value.is_empty() {
        return Err(usage("empty value, nothing stored"));
    }
    let mut changes = vec![Change::Set { secret: name.clone(), value }];
    let mut notes = Notes::default();
    // everybody who has the project gets the same words about the same record
    if let Ok((file, mut variables)) = project_file(None) {
        variables.retain(|(_, of)| of.as_ref().is_some_and(|of| of.written() == secret.written()));
        let shared = of_new_records(&o, &file, &variables).await?;
        notes = shared.into_iter().next().map(|(_, notes)| notes).unwrap_or_default();
        if o.get("--about").is_none() {
            changes.extend(descriptions(&variables));
        }
    }
    // what is typed goes before the file, and an empty text removes the old one
    let record = secret.written();
    if let Some(about) = o.get("--about") {
        notes.about.clear();
        changes.push(Change::Describe { record: record.clone(), text: about.into(), only_new: false });
    }
    if let Some(site) = o.get("--site") {
        notes.site.clear();
        changes.push(Change::Site { record: record.clone(), site: site.into(), only_new: false });
    }
    if let Some(access) = o.get("--access") {
        notes.access.clear();
        changes.push(Change::Access { record: record.clone(), access: access.into() });
    }
    changes.extend(noted(&record, &notes));
    change(&o, "kk set", &changes).await?;
    say(format!("stored {name}"));
    Ok(0)
}

/// Stores environment variables under the records that keyknock.env names for them: one question for all.
async fn set_from_project(o: &Options, names: &[&str]) -> Result<i32> {
    let (file, variables) = project_file(o.get("--file"))?;
    let mut changes = vec![];
    let mut described = vec![];
    let mut seen = HashSet::new();
    for name in names.iter().filter(|name| seen.insert(**name)) {
        let variable = variables.iter().find(|(line, _)| line.key == **name);
        described.extend(variable.cloned());
        let secret = variable.and_then(|(_, secret)| secret.as_ref());
        let secret = secret.ok_or_else(|| usage(format!("{} has no record for {name}, nothing stored", file.display())))?;
        let value = std::env::var(name).ok().filter(|v| !v.is_empty()).ok_or_else(|| usage(format!("no environment variable {name}, nothing stored")))?;
        changes.push(Change::Set { secret: secret.full(), value: Zeroizing::new(value) });
    }
    changes.extend(descriptions(&described));
    let shared = of_new_records(o, &file, &described).await?;
    changes.extend(shared.iter().flat_map(|(record, notes)| noted(record, notes)));
    change(o, "kk set", &changes).await?;
    for c in &changes {
        if let Change::Set { secret, .. } = c {
            say(format!("stored {secret}"));
        }
    }
    Ok(0)
}

/// What the file says for everybody about each record, see [`Notes`]. Several variables can be fields of one record.
/// The errors are about records that are left out.
fn shared_notes(file: &Path, variables: &[Variable]) -> (Vec<(String, Notes)>, Vec<Stop>) {
    let (mut result, mut wrong): (Vec<(String, Notes)>, Vec<_>) = Default::default();
    for (line, secret) in variables {
        let Some(secret) = secret.as_ref().filter(|_| !line.notes.is_empty()) else { continue };
        let record = secret.written();
        if let Err(x) = add_notes(&mut result, file, line, &record) {
            wrong.push((record, x));
        }
    }
    result.retain(|(record, _)| !wrong.iter().any(|(of, _)| of == record));
    (result, wrong.into_iter().map(|(_, x)| x).collect())
}

fn add_notes(result: &mut Vec<(String, Notes)>, file: &Path, line: &EnvLine, record: &str) -> Result<()> {
    let wrong = |x: String| usage(format!("{}, above {}: {x}", file.display(), line.key));
    let mut notes = line.notes.clone();
    notes.site = setup::check_site(&notes.site).map_err(|x| wrong(x.to_string()))?;
    setup::check_description(&notes.about).map_err(|x| wrong(x.to_string()))?;
    setup::check_access(&notes.access).map_err(|x| wrong(x.to_string()))?;
    // everybody sees them
    if let Some((name, _)) = notes.each().into_iter().find(|(_, text)| has_secret_line(text)) {
        return Err(wrong(format!("\"{name}:\" looks as if it has a secret value in it")));
    }
    let at = result.iter().position(|(of, _)| *of == record).unwrap_or_else(|| {
        result.push((record.to_owned(), Notes::default()));
        result.len() - 1
    });
    let known = &mut result[at].1;
    for (name, known, new) in [("about", &mut known.about, notes.about), ("site", &mut known.site, notes.site), ("access", &mut known.access, notes.access)] {
        if !known.is_empty() && !new.is_empty() && *known != new {
            return Err(wrong(format!("another \"{name}:\" for {record} than before")));
        }
        if !new.is_empty() {
            *known = new;
        }
    }
    Ok(())
}

/// A new value for a record that is there does not change the words about it: `kk describe` does that, with a question of its own.
/// The value is what counts here, so a wrong line in the file is only said, and the other records keep their words.
async fn of_new_records(o: &Options, file: &Path, variables: &[Variable]) -> Result<Vec<(String, Notes)>> {
    let (mut notes, wrong) = shared_notes(file, variables);
    for x in wrong {
        note(format!("kk: left out what the file says about it: {}", x.text));
    }
    if notes.is_empty() {
        return Ok(notes);
    }
    let records: Vec<_> = notes.iter().map(|(record, _)| record.clone()).collect();
    let mut checks = door()?.check(&order(o, "kk set"), &records).await?.into_iter();
    notes.retain(|_| checks.next().is_some_and(|check| check.state == VarState::MissingRecord));
    Ok(notes)
}

/// An empty note says nothing.
fn noted(record: &str, notes: &Notes) -> Vec<Change> {
    let record = || record.to_owned();
    let about = Change::Describe { record: record(), text: notes.about.clone(), only_new: false };
    let site = Change::Site { record: record(), site: notes.site.clone(), only_new: false };
    let access = Change::Access { record: record(), access: notes.access.clone() };
    [about, site, access].into_iter().zip(notes.each()).filter(|(_, (_, text))| !text.is_empty()).map(|(change, _)| change).collect()
}

/// Which of these notes are not yet at the records of this computer. A record that is missing gets them with its value.
fn news(notes: &[(String, Notes)], secrets: &[String], checks: &[VarCheck]) -> Vec<(String, Notes)> {
    let other = |record: &str, notes: &Notes| {
        let is_it = |secret: &String| secret.parse::<SecretRef>().is_ok_and(|secret| secret.written() == record);
        let (_, check) = secrets.iter().zip(checks).find(|(secret, _)| is_it(secret))?;
        if !check.server.is_empty() || !matches!(check.state, VarState::Present | VarState::MissingField) {
            return None;
        }
        let new = |now: &String, wanted: &String| if now == wanted { String::new() } else { wanted.clone() };
        let new = Notes { about: new(&check.about, &notes.about), site: new(&check.site, &notes.site), access: new(&check.access, &notes.access) };
        (!new.is_empty()).then(|| (record.to_owned(), new))
    };
    notes.iter().filter_map(|(record, notes)| other(record, notes)).collect()
}

fn news_text(file: &Path, news: &[(String, Notes)]) -> String {
    let records: Vec<_> = news.iter().map(|(record, _)| &**record).collect();
    let file = file.display().to_string();
    let command = if file == PROJECT_FILE { "kk describe".into() } else { format!("kk describe --file {file}") };
    format!("{file} says something new about {}. To take it over:  {command}", records.join(", "))
}

/// The comments of variables as descriptions for their records, where there is none yet.
fn descriptions(variables: &[Variable]) -> Vec<Change> {
    let mut comments: Vec<(String, Vec<&str>)> = vec![];
    for (line, secret) in variables {
        let Some(secret) = secret else { continue };
        // the file has a description of its own for this record
        if variables.iter().any(|(line, of)| !line.notes.about.is_empty() && of.as_ref().is_some_and(|of| of.written() == secret.written())) {
            continue;
        }
        match comments.iter_mut().find(|(record, _)| *record == secret.written()) {
            Some((_, all)) => all.push(&line.comment),
            None => comments.push((secret.written(), vec![&line.comment])),
        }
    }
    let described = comments.into_iter().map(|(record, all)| (record, description_from(&all))).filter(|(_, text)| !text.is_empty());
    described.map(|(record, text)| Change::Describe { record, text, only_new: true }).collect()
}

async fn describe(o: Options) -> Result<i32> {
    match &o.words()[..] {
        [] => {
            let (file, variables) = project_file(o.get("--file"))?;
            let mut changes = descriptions(&variables);
            let (notes, wrong) = shared_notes(&file, &variables);
            if let Some(x) = wrong.into_iter().next() {
                return Err(x);
            }
            if changes.is_empty() && notes.is_empty() {
                return Err(usage(format!("{} has no comments for its records", file.display())));
            }
            if !notes.is_empty() {
                let secrets: Vec<_> = variables.iter().filter_map(|(_, secret)| secret.as_ref().map(SecretRef::full)).collect();
                let checks = door()?.check(&order(&o, "kk describe"), &secrets).await?;
                changes.extend(news(&notes, &secrets, &checks).iter().flat_map(|(record, notes)| noted(record, notes)));
            }
            let mut done = if changes.is_empty() { vec![] } else { change(&o, "kk describe", &changes).await? };
            let mut seen = HashSet::new();
            done.retain(|record| seen.insert(record.clone()));
            say(if done.is_empty() { "nothing to do: the records that are here have descriptions".into() } else { format!("described {}", done.join(", ")) });
        }
        [record, text] if o.get("--file").is_none() => {
            let record = record.parse::<SecretRef>()?.written();
            let done = change(&o, "kk describe", &[Change::Describe { record: record.clone(), text: text.to_string(), only_new: false }]).await?;
            say(match (done.is_empty(), text.trim().is_empty()) {
                (true, _) => format!("nothing to do: {record} is as you want it"),
                (_, true) => format!("{record} has no description now"),
                _ => format!("described {record}"),
            });
        }
        _ => return Err(usage("usage: kk describe <company/service> \"<text>\" | kk describe [--file keyknock.env]")),
    }
    Ok(0)
}

/// Notes for which sites secrets are: one question for all.
async fn site(o: Options) -> Result<i32> {
    let mut changes = vec![];
    for one in o.words() {
        let (record, site) = one.split_once('=').ok_or_else(|| usage("usage: kk site <company/service>=<address> [<company/service>=<address>...]"))?;
        changes.push(Change::Site { record: record.parse::<SecretRef>()?.written(), site: site.into(), only_new: false });
    }
    if changes.is_empty() {
        return Err(usage("usage: kk site <company/service>=<address> [<company/service>=<address>...]"));
    }
    let done = change(&o, "kk site", &changes).await?;
    say(if done.is_empty() { "nothing to do: the sites are as you want them".into() } else { format!("noted the site of {}", done.join(", ")) });
    Ok(0)
}

/// Notes what secrets let a program do: one question for all.
async fn access(o: Options) -> Result<i32> {
    const USAGE: &str = "usage: kk access <company/service>=\"<text>\" [<company/service>=\"<text>\"...]";
    let mut changes = vec![];
    for one in o.words() {
        let (record, access) = one.split_once('=').ok_or_else(|| usage(USAGE))?;
        changes.push(Change::Access { record: record.parse::<SecretRef>()?.written(), access: access.into() });
    }
    if changes.is_empty() {
        return Err(usage(USAGE));
    }
    let done = change(&o, "kk access", &changes).await?;
    say(if done.is_empty() { "nothing to do: the access is noted as you want it".into() } else { format!("noted the access of {}", done.join(", ")) });
    Ok(0)
}

/// Has a token made. It goes from the service into the store and to GitHub; this program does not get it.
async fn new_token(o: Options) -> Result<i32> {
    const USAGE: &str = "usage: kk new claude-token|codex-token|token <company/service> [--github <owner/repository> [--github-secret NAME]] [--about \"<text>\"] [--why \"<text>\"]";
    o.only(2, USAGE)?;
    let kind = TokenKind::ALL.into_iter().find(|k| k.name() == o.positional[0]).ok_or_else(|| usage(USAGE))?;
    let github = match (o.get("--github"), o.get("--github-secret").or(kind.variable())) {
        (Some(repository), Some(name)) => Some(GitHubSecret { repository: repository.into(), name: name.into() }),
        (Some(_), None) => return Err(usage("name the secret on GitHub with --github-secret")),
        (None, _) if o.get("--github-secret").is_some() => return Err(usage("--github-secret needs --github <owner/repository>")),
        (None, _) => None,
    };
    let wanted = NewToken { kind, record: o.positional[1].clone(), github, about: o.get("--about").unwrap_or_default().into() };
    match waiting(door()?.new_token(&order(&o, &format!("kk new {}", kind.name())), &wanted)).await? {
        TokenOutcome::Made { record, not_copied, not_described } => {
            say(format!("stored {record}"));
            say(format!("in keyknock.env: {}={}{record}", kind.variable().unwrap_or("<VARIABLE>"), SecretRef::SCHEME));
            if let Some(problem) = not_described {
                say(format!("the description was not written: {problem}\n  kk describe {} \"<text>\"", record.split('#').next().unwrap_or_default()));
            }
            if let Some(problem) = not_copied {
                return Err(Stop { code: 3, text: format!("the token is stored, but not copied to GitHub: {problem}\nDo not make another one for that: 'kk help' says how to copy a stored value.") });
            }
            if let Some(to) = &wanted.github {
                say(format!("copied to {to}"));
            }
            Ok(0)
        }
        TokenOutcome::Refused(AccessKind::Denied) => Err(refused("the owner denied or stopped it, there is no new token")),
        TokenOutcome::Refused(_) => Err(refused(format!("no answer from the owner, there is no new token. {QUIET}"))),
    }
}

async fn list(o: Options) -> Result<i32> {
    o.only(0, "usage: kk list [--as <client>]")?;
    let door = door()?;
    let order = order(&o, "kk list");
    let records = door.list(&order).await?;
    let (here, default_place) = (here()?, DataFolder::usual()?.load_settings()?.default_place);
    let rules = door.rules().await?;
    if records.is_empty() {
        say("No records yet: add one with  kk set <company/service#field>");
    }
    for r in records {
        say(format!("  {here}{}   {}{}", r.name, r.fields.join(", "), if r.asks { "   (asks the owner)" } else { "" }));
        if !r.access.is_empty() {
            say(format!("      access: {}", r.access));
        }
        if !r.about.is_empty() {
            say(format!("      {}", r.about));
        }
        if !r.site.is_empty() {
            say(format!("      {}", r.site));
        }
    }
    for at in door.list_servers(&order).await? {
        say(format!("\nOn the server {}{}:", at.server, if at.server == default_place { ", where names without a place are read" } else { "" }));
        for name in &at.names {
            say(format!("  {name}"));
        }
        match (&*at.problem, at.is_more) {
            ("", true) => say("  and more: the list is too long, or this login may not see all folders"),
            ("", false) if at.names.is_empty() => say("  nothing"),
            ("", false) => {}
            (problem, _) => say(format!("  not known: {problem}")),
        }
    }
    say(match &*rules {
        [] => "\nNo record asks the owner. Add a rule with: kk ask add <pattern>".into(),
        rules => format!("\nAsk the owner for: {}", rules.join(", ")),
    });
    Ok(0)
}

async fn ssh_keys(o: Options) -> Result<i32> {
    match (&o.words()[..], o.get("--to")) {
        (["add", file], Some(record)) => {
            let record = record.parse::<SecretRef>()?.written();
            let text = Zeroizing::new(fs_err::read_to_string(file)?);
            let passphrase = match ssh::is_locked(&text) {
                false => Zeroizing::default(),
                true if !typed::is_possible()? => return Err(usage("this key has a passphrase: the owner runs this command in a terminal and types it there")),
                true => typed::hidden(&format!("Passphrase of {file}: ")).await?,
            };
            let mut changes = vec![Change::SetSshKey { record: record.clone(), key: ssh::open(&text, &passphrase)? }];
            if let Some(about) = o.get("--about") {
                changes.push(Change::Describe { record: record.clone(), text: about.into(), only_new: false });
            }
            if let Some(access) = o.get("--access") {
                changes.push(Change::Access { record: record.clone(), access: access.into() });
            }
            change(&o, "kk ssh add", &changes).await?;
            say(format!("stored {record}\nThe file {file} is still there. Delete it when a login has worked without it, and keep the .pub file: ssh finds the key by it.\nIf an ssh-agent has this key too, take it out there: every program can use it there without a question.  ssh-add -d \"{file}.pub\""));
        }
        (["list"], None) => {
            let here = here()?;
            let keys: Vec<_> = door()?.list(&order(&o, "kk ssh list")).await?.into_iter().filter(|r| !r.ssh_key.is_empty()).collect();
            if keys.is_empty() {
                say("No SSH keys yet: add one with  kk ssh add <file> --to <company/service>");
            }
            for key in keys {
                say(format!("  {here}{}   {}\n      {} {}", key.name, ssh::fingerprint(&key.ssh_key), key.ssh_key, key.name));
                if !key.access.is_empty() {
                    say(format!("      access: {}", key.access));
                }
            }
        }
        (["name", servers @ ..], None) if !servers.is_empty() => {
            let one = |text: &&str| {
                let (server, name) = text.split_once('=').ok_or_else(|| usage("usage: kk ssh name <server>=\"<name>\" [<server>=\"<name>\"...]"))?;
                Ok(Change::ServerName { server: server.into(), name: name.into() })
            };
            let done = change(&o, "kk ssh name", &servers.iter().map(one).collect::<Result<Vec<_>>>()?).await?;
            say(if done.is_empty() { "nothing to do: the servers are called so already".into() } else { format!("noted {}", done.join(", ")) });
        }
        (["config"], None) => {
            let usual = || std::env::home_dir().map(|home| home.join(".ssh").join("config"));
            let file = o.get("--file").map(PathBuf::from).or_else(usual).ok_or_else(|| usage("this user has no home folder, name the file with --file"))?;
            let file = std::path::absolute(file)?;
            // KeyKnock has to answer: with these lines ssh asks nobody else
            door()?.rules().await?;
            let data = DataFolder::usual()?;
            let lines = data.lead_ssh_here(&file)?;
            if lines.is_empty() {
                say(format!("nothing to do: {} leads ssh to KeyKnock already", file.display()));
                return Ok(0);
            }
            say(format!("ssh asks KeyKnock now. At the beginning of {} there is new:\n  {}", file.display(), lines.join("\n  ")));
            let old = old_ssh_config(&file);
            if old.exists() {
                say(format!("The file as it was before the first time: {}", old.display()));
            }
            say(match data.other_ssh_agent(&data.load_settings()?) {
                Some(other) if cfg!(windows) => format!("For a key that it does not have, KeyKnock asks {}", other.display()),
                Some(other) => format!("For a key that it does not have, KeyKnock asks {}, when it was started with this SSH_AUTH_SOCK or has it in its settings", other.display()),
                None => "ssh asks no other agent now: a key that is only in another one has to be stored in KeyKnock too.".into(),
            });
        }
        _ => return Err(usage("usage: kk ssh add <file of a private key> --to <company/service> [--access \"<text>\"] [--about \"<text>\"] | kk ssh config [--file <~/.ssh/config>] | kk ssh list | kk ssh name <server>=\"<name>\"")),
    }
    Ok(0)
}

async fn ask(o: Options) -> Result<i32> {
    match &o.words()[..] {
        [] => {
            let rules = door()?.rules().await?;
            say(if rules.is_empty() { "No record asks the owner.".into() } else { rules.join("\n") });
        }
        ["add", pattern] => {
            change(&o, "kk ask add", &[Change::AskAdd(pattern.trim().into())]).await?;
            say(format!("added {}", pattern.trim()));
        }
        ["remove", pattern] => {
            change(&o, "kk ask remove", &[Change::AskRemove(pattern.trim().into())]).await?;
            say(format!("removed {}", pattern.trim()));
        }
        _ => return Err(usage("usage: kk ask | kk ask add <pattern> | kk ask remove <pattern>")),
    }
    Ok(0)
}

async fn client(o: Options) -> Result<i32> {
    match (&o.words()[..], o.get("--read")) {
        (["list"], None) => {
            for (name, read) in setup::clients(&DataFolder::usual()?)? {
                say(format!("{name}\n  {}", read.join("\n  ")));
            }
        }
        (["set", name], Some(read)) => {
            let read = read.split(',').map(str::to_owned).collect();
            change(&o, "kk client set", &[Change::ClientSet { name: name.to_string(), read }]).await?;
            say(format!("client {name} is ready. Use it with --as {name} or {CLIENT_VARIABLE}={name}"));
        }
        (["remove", name], None) => {
            change(&o, "kk client remove", &[Change::ClientRemove(name.to_string())]).await?;
            say(format!("client {name} removed"));
        }
        _ => return Err(usage("usage: kk client set <name> --read <company/service,company/*> | kk client list | kk client remove <name>")),
    }
    Ok(0)
}

// ---- the store -------------------------------------------------------------------------------------

fn given_phrase() -> Option<Zeroizing<String>> {
    std::env::var(PHRASE_VARIABLE).ok().filter(|p| !p.is_empty()).map(Zeroizing::new)
}

async fn first_setup(o: Options) -> Result<i32> {
    o.only(0, "usage: kk setup [--bao <path to OpenBao's program>] [--port 8200]")?;
    let data = DataFolder::usual()?;
    if data.is_set_up() {
        return Err(usage(format!("KeyKnock is already set up in {}", data.root().display())));
    }
    let mut settings = data.load_settings()?;
    settings.bao_path = setup::find_bao(Some(o.get("--bao").map_or(&*settings.bao_path, Path::new)))?;
    if let Some(port) = o.get("--port") {
        settings.port = port.parse().ok().filter(|p| (1024..=65000).contains(p)).ok_or_else(|| usage(format!("--port {port}: use a number from 1024 to 65000")))?;
        settings.hook_port = settings.port + 2;
    } else {
        setup::choose_ports(&mut settings);
    }
    say(format!("Data folder: {}\nOpenBao:     {}\n", data.root().display(), settings.bao_path.display()));
    let phrase = match given_phrase() {
        Some(phrase) => phrase,
        None => new_phrase().await?,
    };
    setup::run(&data, &settings, &phrase).await?;
    say("\nDone. Now start KeyKnock and add records:  kk set acme/jira-viewer#password\nThen switch on the backups: \"Settings...\" in the menu of the KeyKnock icon.");
    Ok(0)
}

async fn new_phrase() -> Result<Zeroizing<String>> {
    // both: the phrase must be seen by a person, and not land in a file
    if !typed::is_possible()? || !std::io::stdout().is_terminal() {
        return Err(usage("no console to show the recovery phrase"));
    }
    let phrase = phrase::generate();
    say(format!(
        "\nRECOVERY PHRASE, shown only now:\n\n    {}\n\n\
         Write it down on paper. It brings everything back from a backup, when this computer or its system is lost.\n\
         There is no password: KeyKnock opens by itself after you log in to this computer.",
        *phrase
    ));
    while phrase::normalize(&typed::hidden("Type it from your note: ").await?) != phrase {
        say("These are not the same words.");
    }
    Ok(phrase)
}

async fn restore(o: Options) -> Result<i32> {
    o.only(1, "usage: kk restore <file.kkbackup> [--bao <path to OpenBao's program>]")?;
    let data = DataFolder::usual()?;
    if data.is_set_up() && !data.is_lost() {
        return Err(usage(format!("there is a store in {} already: close KeyKnock and move that folder away first", data.root().display())));
    }
    let not_now = || match data.is_in_use() {
        true => Err(Error::State("KeyKnock is running: restore the backup in its window, or close KeyKnock first".into())),
        false => Ok(()),
    };
    not_now()?;
    let phrase = match given_phrase() {
        Some(phrase) => phrase,
        None if !typed::is_possible()? => return Err(usage("no console to ask for the recovery phrase")),
        None => typed::hidden("Recovery phrase: ").await?,
    };
    not_now()?; // typing takes a while
    setup::restore(&data, o.get("--bao").map(Path::new), Path::new(&o.positional[0]), &phrase).await?;
    say(format!("Restored into {}. Now start KeyKnock.", data.root().display()));
    Ok(0)
}

async fn backup(o: Options) -> Result<i32> {
    o.only(0, "usage: kk backup")?;
    say(door()?.backup().await?);
    Ok(0)
}

async fn settings(o: Options) -> Result<i32> {
    const USAGE: &str = "usage: kk settings | kk settings audit-log hsm <company/service> [--address <address>] | kk settings audit-log telegram <company/service> [--chat <id>] [--all] [--heartbeat <address>] \
                         | kk settings audit-log web <address> [--heartbeat <address>] | kk settings audit-log off | kk settings backups <folder>";
    let allowed = |names: &[&str]| match ["--address", "--chat", "--heartbeat", "--all"].iter().find(|name| !names.contains(name) && (o.get(name).is_some() || o.has(name))) {
        Some(name) => Err(usage(format!("{name} does not belong here\n{USAGE}"))),
        None => Ok(()),
    };
    let text = |name: &str| o.get(name).unwrap_or_default().trim().to_owned();
    let wanted = match &o.words()[..] {
        [] => {
            allowed(&[])?;
            return show_settings().await;
        }
        ["audit-log", "off"] => {
            allowed(&[])?;
            Change::AuditLogOff
        }
        ["audit-log", "hsm", key] => {
            allowed(&["--address"])?;
            Change::AuditLogOn { to: AuditLogTo::Hsm { key: key.to_string(), address: text("--address") }, heartbeat: String::new() }
        }
        ["audit-log", "telegram", token] => {
            allowed(&["--chat", "--all", "--heartbeat"])?;
            Change::AuditLogOn { to: AuditLogTo::Telegram { token: token.to_string(), chat: text("--chat"), all: o.has("--all") }, heartbeat: text("--heartbeat") }
        }
        ["audit-log", "web", address] => {
            allowed(&["--heartbeat"])?;
            Change::AuditLogOn { to: AuditLogTo::Web { address: address.trim().into() }, heartbeat: text("--heartbeat") }
        }
        ["backups", folder] => {
            allowed(&[])?;
            Change::BackupsTo(std::path::absolute(folder)?)
        }
        _ => return Err(usage(USAGE)),
    };
    if change(&o, "kk settings", &[wanted]).await?.is_empty() {
        say("nothing to do: it is as you want it");
    }
    show_settings().await
}

async fn show_settings() -> Result<i32> {
    match door()?.outside().await? {
        None => say("Audit log: off"),
        Some(outside) => {
            say(format!("Audit log: {}", outside.place));
            if let Some(record) = &outside.record {
                say(format!("  with {record}"));
            }
            match (&outside.error, outside.is_waiting) {
                (Some(x), _) => say(format!("  it does not get through: {}", x.text)),
                (None, true) => say("  sending"),
                (None, false) => say("  everything was sent"),
            }
            say(match (&outside.heartbeat, &outside.heartbeat_error) {
                (None, _) => "  no heartbeat".into(),
                (Some(_), Some(x)) => format!("  the heartbeat does not get through: {}", x.text),
                (Some(address), None) => format!("  heartbeat every five minutes: {address}"),
            });
        }
    }
    say(format!("Backups: {}", backups(&DataFolder::usual()?)?));
    Ok(0)
}

fn backups(data: &DataFolder) -> Result<String> {
    let state = BackupState::load(data)?.map(|b| format!("{}, into {}", b.text(chrono::Local::now().fixed_offset()), b.folder.display()));
    Ok(state.unwrap_or("off".into()))
}

async fn status(o: Options) -> Result<i32> {
    o.only(0, "usage: kk status")?;
    let data = DataFolder::usual()?;
    say(format!("Data folder: {}", data.root().display()));
    if !data.is_set_up() {
        say(match data.is_in_use() {
            true => "Not set up. KeyKnock is running: its setup window waits for the owner.",
            false => "Not set up, and KeyKnock is not running: the owner starts it and finishes its setup window (or runs 'kk setup' in a terminal of their own).",
        });
        say(format!("No window on the screen? KeyKnock's log says why: {}", data.app_log_file().display()));
        return Ok(1);
    }
    let rules = match Door::new(&data) {
        Ok(door) => door.rules().await,
        Err(x) => Err(x),
    };
    match &rules {
        Ok(rules) => say(format!("KeyKnock: running\nAsks:     {}", if rules.is_empty() { "nothing".into() } else { rules.join(", ") })),
        Err(Error::Connection(text)) => say(format!("KeyKnock: not running ({text})")),
        Err(x) => say(format!("KeyKnock: not ready ({x})")),
    }
    say(format!("Clients:  {}", setup::clients(&data)?.into_keys().collect::<Vec<_>>().join(", ")));
    say(format!("Backups:  {}", backups(&data)?));
    Ok(if rules.is_ok() { 0 } else { 1 })
}
