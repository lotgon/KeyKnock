//! New tokens for the owner. For Claude KeyKnock runs the official program in a terminal nobody sees and takes the token from
//! its screen; others are pasted into the window by the owner. KeyKnock saves the token and only then gives a copy to GitHub. A
//! program chooses from the kinds here and names a record; it gives no command and no address of its own, and it never gets the
//! value.

use crate::door::InLine;
use crate::setup::{self, DEFAULT_CLIENT, Fields};
use crate::{AccessEvent, AccessKind, Caller, Change, Error, Host, Order, Reply, Result, SecretRef, Waits, log, system, terminal};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// The field that says where the copy of a token is, so that a new one gets there too.
const COPIED_TO: &str = "copied_to";
/// How long KeyKnock tries to save a token.
const PATIENCE: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenKind {
    /// Of a Claude subscription, valid for a year.
    Claude,
    /// Of a ChatGPT Business or Enterprise workspace. There is no program that makes it.
    Codex,
    /// Whatever the owner pastes.
    Other,
}

impl TokenKind {
    pub const ALL: [TokenKind; 3] = [TokenKind::Claude, TokenKind::Codex, TokenKind::Other];

    /// As `kk new` calls it.
    pub fn name(self) -> &'static str {
        match self {
            TokenKind::Claude => "claude-token",
            TokenKind::Codex => "codex-token",
            TokenKind::Other => "token",
        }
    }

    /// The variable in which programs look for it.
    pub fn variable(self) -> Option<&'static str> {
        match self {
            TokenKind::Claude => Some("CLAUDE_CODE_OAUTH_TOKEN"),
            TokenKind::Codex => Some("CODEX_ACCESS_TOKEN"),
            TokenKind::Other => None,
        }
    }

    /// The owner makes it on a page and pastes it into the window.
    pub fn is_pasted(self) -> bool {
        self != TokenKind::Claude
    }

    pub fn page(self) -> Option<&'static str> {
        (self == TokenKind::Codex).then_some("https://chatgpt.com/admin/access-tokens")
    }
}

/// A secret of the Actions of a repository.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubSecret {
    /// "owner/name".
    pub repository: String,
    pub name: String,
}

impl std::fmt::Display for GitHubSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "GitHub secret {} of {}", self.name, self.repository)
    }
}

impl GitHubSecret {
    fn check(&self) -> Result<()> {
        static REPOSITORY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+$").unwrap());
        static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").unwrap());
        if !REPOSITORY.is_match(&self.repository) {
            return Err(Error::BadInput(format!("bad repository '{}': use owner/name", self.repository)));
        }
        if !NAME.is_match(&self.name) || self.name.to_uppercase().starts_with("GITHUB_") {
            return Err(Error::BadInput(format!("bad name of a GitHub secret '{}': letters, digits and _, not beginning with GITHUB_", self.name)));
        }
        Ok(())
    }

    /// Not another server, whatever GH_HOST says.
    fn address(&self) -> String {
        format!("github.com/{}", self.repository)
    }
}

/// What a program asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewToken {
    pub kind: TokenKind,
    /// Such as "claude/ultraPersonal/oauthToken".
    pub record: String,
    pub github: Option<GitHubSecret>,
    /// The description of the record, or empty. One that is there already stays.
    #[serde(default)]
    pub about: String,
}

/// What came of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenOutcome {
    /// It is in the store. The owner may have chosen another record than the program.
    Made { record: String, not_copied: Option<String>, not_described: Option<String> },
    /// Denied, stopped or no answer. There is no new token.
    Refused(AccessKind),
}

/// How far it is, for the window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The owner has not answered yet.
    Asking,
    /// The program runs, and the owner authorizes in the browser.
    Browser,
    Saving,
    Copying,
    Made { record: String, not_copied: Option<String>, not_described: Option<String> },
    Failed(String),
}

/// The owner says yes.
pub struct TokenAnswer {
    /// Where to save it.
    pub record: String,
    /// The token, when it [is pasted](TokenKind::is_pasted).
    pub value: Zeroizing<String>,
}

/// Without the value.
impl std::fmt::Debug for TokenAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "TokenAnswer {}", self.record)
    }
}

/// What the owner is asked. The window stays for the rest of the work and shows `stage`.
#[derive(Debug)]
pub struct TokenQuestion {
    pub event: AccessEvent,
    pub wanted: NewToken,
    /// The program KeyKnock will run, as [`Caller::app`] names one. Empty: the token is pasted.
    pub maker: String,
    /// The program that takes the copy to GitHub; empty without one.
    pub copier: String,
    /// All records there are: a new value in one of them replaces the old one.
    pub records: Vec<String>,
    /// There is a secret of this name on GitHub already.
    pub replaces_copy: bool,
    pub waits: Waits,
    /// Set by the window: the owner makes a token on its page now, or has pasted it. The question stays then in any case.
    pub is_begun: Arc<AtomicBool>,
    /// `None`: no.
    pub reply: Reply<Option<TokenAnswer>>,
    pub stage: watch::Receiver<Stage>,
    /// Cancelled by the window: the owner does not want it any more. Only until the token is there.
    pub stop: CancellationToken,
}

/// A pasted token that was saved.
#[derive(Debug)]
pub(crate) struct Pasted {
    wanted: NewToken,
    outcome: TokenOutcome,
    at: Instant,
}

impl Host {
    /// Asks the owner, has the token made and saves it.
    pub(crate) async fn make_token(self: &Arc<Self>, order: &Order, wanted: NewToken, caller: &Caller, gone: CancellationToken) -> Result<TokenOutcome> {
        let arrived = Instant::now();
        let secret = self.only_here(wanted.record.parse()?)?;
        let is_here_by_default = self.default_place()?.is_empty();
        // the window is only about this computer
        let record = without_scheme(&SecretRef { place: None, ..secret.clone() });
        let wanted = NewToken { about: setup::check_description(&wanted.about)?, record, ..wanted };
        if let Some(github) = &wanted.github {
            github.check()?;
        }
        // what can not work is said before anybody is asked
        let claude = match wanted.kind.is_pasted() {
            true => None,
            false => Some(find(self.settings.claude_path.as_deref(), "claude", "Install Claude Code first.")?),
        };
        let github = match &wanted.github {
            Some(to) => {
                let gh = find(self.settings.gh_path.as_deref(), "gh", "Install GitHub CLI and log in with 'gh auth login' first.")?;
                let replaces = has_github_secret(&gh, to).await?;
                Some((gh, to.clone(), replaces))
            }
            None => None,
        };
        let (program, gh) = (claude.clone(), github.as_ref().map(|(gh, ..)| gh.clone()));
        let identity = |program: Option<PathBuf>| program.as_deref().map(system::identity).unwrap_or_default();
        let (maker, copier) = tokio::task::spawn_blocking(move || (identity(program), identity(gh))).await?;

        // One question at a time, and not longer than that: the owner may take long in the browser. A token that is pasted is made
        // there while the question is open, so it holds up only others of its kind.
        let turn = async {
            if wanted.kind.is_pasted() {
                let _in_line = InLine::new(&self.pasting_line);
                return (Some(self.pasting.clone().lock_owned().await), None);
            }
            let _in_line = InLine::new(&self.in_line);
            (None, Some(self.changing.clone().lock_owned().await))
        };
        let (mut pasting, changing) = tokio::select! {
            turn = turn => turn,
            _ = gone.cancelled() => return Ok(TokenOutcome::Refused(AccessKind::NoAnswer)),
        };
        // a program that lost its patience asked again, and the owner has answered its first question meanwhile
        if let Some(made) = pasting.as_deref().and_then(Option::as_ref).filter(|made| made.wanted == wanted && made.at > arrived) {
            log::info(&format!("{} has just been saved, so nobody is asked for it again", wanted.record));
            return Ok(made.outcome.clone());
        }
        let e = order.event(AccessKind::AskChange, &secret.name).by(caller);
        let mut bao = self.login_of(DEFAULT_CLIENT, &e).await?;
        let records = setup::list_secrets(&bao).await;
        bao.logout().await;

        self.record(e.clone())?;
        let (reply, replied) = Reply::new();
        let (stage, seen) = watch::channel(Stage::Asking);
        let stop = self.stop.child_token();
        let is_begun: Arc<AtomicBool> = Default::default();
        self.ui.ask_token(TokenQuestion {
            event: e.clone(),
            maker,
            copier,
            records: records?,
            replaces_copy: github.as_ref().is_some_and(|(_, _, replaces)| *replaces),
            waits: Waits(vec![gone.clone()]),
            reply,
            stage: seen,
            stop: stop.clone(),
            is_begun: is_begun.clone(),
            wanted: wanted.clone(),
        });
        let line = if pasting.is_some() { &self.pasting_line } else { &self.in_line };
        let answer = self.answer_to(replied, &gone, line, &is_begun).await;
        drop(changing);
        let TokenAnswer { record, value: pasted } = match answer {
            Some(Some(answer)) => answer,
            Some(None) => return Ok(TokenOutcome::Refused(self.record(e.now(AccessKind::Denied))?)),
            None => return Ok(TokenOutcome::Refused(self.record(e.now(AccessKind::NoAnswer))?)),
        };
        // a name without a place is one of this computer here, whatever the place by default
        let mut secret: SecretRef = record.parse()?;
        secret.place.get_or_insert(SecretRef::HERE.into());
        let secret = self.only_here(secret)?;
        // as it has to be in keyknock.env
        let written = without_scheme(&SecretRef { place: secret.place.clone().filter(|_| !is_here_by_default), ..secret.clone() });
        let e = AccessEvent { secret: secret.name.clone(), ..e };
        self.record(e.clone().now(AccessKind::Allowed))?;

        let work = async {
            let token = match claude {
                Some(claude) => {
                    stage.send_replace(Stage::Browser);
                    let Some(token) = claude_token(claude, stop).await? else { return Ok(TokenOutcome::Refused(self.record(e.clone().now(AccessKind::Denied))?)) };
                    token
                }
                None => pasted,
            };
            stage.send_replace(Stage::Saving);
            self.save_token(&e, &secret, &token).await.map_err(|x| Error::State(format!("The new token could not be saved, so it is lost. End it on the page of the service. {x}")))?;
            // the token is safe, so this may not look like a failure of the whole
            let not_described = self.describe_token(&e, &secret, &wanted.about).await.unwrap_or_else(|x| {
                log::error("The new token has no description", &x);
                Some(x.to_string())
            });
            let not_copied = match &github {
                Some((gh, to, _)) => {
                    stage.send_replace(Stage::Copying);
                    self.copy(&e, &secret, gh, to, &token).await.err()
                }
                None => None,
            };
            Ok(TokenOutcome::Made { record: written.clone(), not_copied: not_copied.map(|x| x.to_string()), not_described })
        };
        let outcome: Result<TokenOutcome> = work.await;
        match &outcome {
            Ok(made @ TokenOutcome::Made { record, not_copied, not_described }) => {
                log::info(&format!("A new token is in {record}"));
                stage.send_replace(Stage::Made { record: record.clone(), not_copied: not_copied.clone(), not_described: not_described.clone() });
                if let Some(pasting) = &mut pasting {
                    **pasting = Some(Pasted { wanted, outcome: made.clone(), at: Instant::now() });
                }
            }
            Ok(TokenOutcome::Refused(_)) => {}
            Err(x) => {
                log::error("No new token", x);
                stage.send_replace(Stage::Failed(x.to_string()));
            }
        }
        outcome
    }

    /// Only where there is none: the window does not show the old text. Gives back why it was not written.
    async fn describe_token(&self, e: &AccessEvent, secret: &SecretRef, text: &str) -> Result<Option<String>> {
        if text.is_empty() {
            return Ok(None);
        }
        let about = Change::Describe { record: secret.written(), text: text.into(), only_new: true };
        self.carry(e, self.plan(vec![about]).await?).await?;
        let now = self.tray(|bao| async move { setup::look(&bao, &secret.name).await }).await?.about;
        Ok((now != text).then(|| "the record had a description already, and it stays".into()))
    }

    /// OpenBao may just be starting again, and a token is shown only once.
    async fn save_token(&self, e: &AccessEvent, secret: &SecretRef, token: &Zeroizing<String>) -> Result<()> {
        let start = Instant::now();
        while let Err(x) = self.try_save_token(e, secret, token).await {
            if start.elapsed() > PATIENCE || self.stop.is_cancelled() {
                return Err(x);
            }
            log::error("The new token is not saved yet, trying it again", &x);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Ok(())
    }

    async fn try_save_token(&self, e: &AccessEvent, secret: &SecretRef, token: &Zeroizing<String>) -> Result<()> {
        let mut values = vec![(secret.clone(), token.clone())];
        // what is noted there is about the token before this one
        let record = secret.name.clone();
        let fields = self.tray(|bao| { let record = record.clone(); async move { setup::fields(&bao, &record).await } }).await?;
        if secret.field != COPIED_TO && matches!(fields, Fields::Names(names) if names.iter().any(|n| n == COPIED_TO)) {
            values.push((SecretRef { field: COPIED_TO.into(), ..secret.clone() }, Zeroizing::new("nowhere".into())));
        }
        self.save(e, values).await
    }

    async fn save(&self, e: &AccessEvent, values: Vec<(SecretRef, Zeroizing<String>)>) -> Result<()> {
        let steps = self.plan(values.into_iter().map(|(secret, value)| Change::Set { secret: secret.to_string(), value }).collect()).await?;
        self.carry(e, steps).await.map(drop)
    }

    async fn copy(&self, e: &AccessEvent, secret: &SecretRef, gh: &Path, to: &GitHubSecret, value: &str) -> Result<()> {
        // it leaves the store, so it is in the history before it goes
        self.record(AccessEvent { program: format!("copy to {to}"), asked: true, ..e.clone().now(AccessKind::Read) })?;
        let sent = run_gh(gh, &["secret", "set", &to.name, "--app", "actions", "--repo", &to.address()], Some(value)).await;
        sent.inspect_err(|x| log::error("The token is saved but not copied", x))?;
        if secret.field != COPIED_TO {
            let note = SecretRef { field: COPIED_TO.into(), ..secret.clone() };
            if let Err(x) = self.save(e, vec![(note, Zeroizing::new(to.to_string()))]).await {
                log::error(&format!("{secret} is copied, but that is not noted beside it"), &x);
            }
        }
        Ok(())
    }
}

fn without_scheme(secret: &SecretRef) -> String {
    secret.to_string()[SecretRef::SCHEME.len()..].into()
}

/// `given`: from the settings. KeyKnock is started by the system, so PATH may not have what the owner's terminal has.
fn find(given: Option<&Path>, name: &str, help: &str) -> Result<PathBuf> {
    let mut places: Vec<PathBuf> = given.map(Path::to_owned).into_iter().collect();
    if given.is_none() {
        let mut folders: Vec<PathBuf> = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).filter(|f| f.is_absolute()).collect();
        folders.extend(std::env::home_dir().map(|home| home.join(".local").join("bin")));
        if cfg!(unix) {
            folders.extend(["/usr/local/bin", "/opt/homebrew/bin"].map(PathBuf::from));
        }
        let endings: &[&str] = if cfg!(windows) { &[".exe", ".cmd"] } else { &[""] };
        places.extend(folders.iter().flat_map(|folder| endings.iter().map(move |ending| folder.join(format!("{name}{ending}")))));
    }
    places.into_iter().find(|p| p.is_file()).ok_or_else(|| Error::State(format!("KeyKnock does not find the program '{name}'. {help}")))
}

// ---- Claude ----------------------------------------------------------------------------------------

/// "claude setup-token" opens the browser by itself and shows the token when the owner has authorized. `None`: stopped.
async fn claude_token(claude: PathBuf, stop: CancellationToken) -> Result<Option<Zeroizing<String>>> {
    // with one of these it would only warn that there is a login already; the others tell it that it runs inside of itself
    const WITHOUT: [&str; 5] = ["CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"];
    let stopped = stop.clone();
    let found = tokio::task::spawn_blocking(move || terminal::watch(&claude, &["setup-token"], &WITHOUT, &stop, look_for_token)).await??;
    match found {
        Some(result) => result.map(Some),
        None if stopped.is_cancelled() => Ok(None),
        None => Err(Error::State("'claude setup-token' ended without a token. Run it once in a terminal to see why.".into())),
    }
}

fn look_for_token(screen: &str, is_all: bool) -> Option<Result<Zeroizing<String>>> {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^sk-ant-oat\d+-[A-Za-z0-9_-]{67,}$").unwrap());
    static PROBLEM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)OAuth error:.*$").unwrap());
    let mut lines = screen.lines().map(str::trim).skip_while(|line| !line.contains("sk-ant-"));
    if let Some(line) = lines.next() {
        // A part of a token must not be taken for one: it stands alone on its line, no word that could be the rest of it is on
        // the next one, and the text after it is there, so that nothing of it is still to come.
        let next = lines.next().unwrap_or_default();
        let is_whole = TOKEN.is_match(line) && (next.is_empty() || next.contains(' ')) && (!next.is_empty() || lines.any(|line| !line.is_empty()));
        if is_whole {
            return Some(Ok(Zeroizing::new(line.to_owned())));
        }
        return is_all.then(|| Err(Error::State("Claude made a token, but KeyKnock can not read it from the screen of this version of Claude Code. Nothing was saved.".into())));
    }
    // it would wait for a key to try again
    PROBLEM.find(screen).map(|problem| Err(Error::State(format!("Claude says: {}", problem.as_str().trim().chars().take(300).collect::<String>()))))
}

// ---- GitHub ----------------------------------------------------------------------------------------

/// Fails when the owner's login on GitHub may not write secrets there.
async fn has_github_secret(gh: &Path, to: &GitHubSecret) -> Result<bool> {
    let names = run_gh(gh, &["secret", "list", "--app", "actions", "--repo", &to.address(), "--json", "name", "--jq", ".[].name"], None).await?;
    Ok(names.lines().any(|name| name.trim().eq_ignore_ascii_case(&to.name)))
}

/// `input`: a value; it must not be among the arguments, where every program can see it.
async fn run_gh(gh: &Path, args: &[&str], input: Option<&str>) -> Result<String> {
    let mut command = tokio::process::Command::new(gh);
    command.args(args).env("GH_PROMPT_DISABLED", "1").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let work = async {
        let mut child = command.spawn()?;
        let mut stdin = child.stdin.take().expect("it is a pipe");
        if let Some(input) = input {
            stdin.write_all(input.as_bytes()).await?;
        }
        drop(stdin);
        child.wait_with_output().await
    };
    let output = match tokio::time::timeout(Duration::from_secs(60), work).await {
        Ok(output) => output.map_err(|x| Error::State(format!("GitHub CLI does not run: {x}")))?,
        Err(_) => return Err(Error::State("GitHub did not answer for a minute.".into())),
    };
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let mut problem = String::from_utf8_lossy(&output.stderr).trim().chars().take(300).collect::<String>();
    if input.is_some_and(|value| problem.contains(value)) {
        problem = "it failed".into();
    }
    Err(Error::State(format!("GitHub CLI says: {problem}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_whole_token_is_taken() {
        let token = format!("sk-ant-oat01-{}", "aB3_-".repeat(19));
        let look = |screen: &str, is_last| look_for_token(screen, is_last).map(|r| r.map(|t| t.to_string()).map_err(|_| ()));
        let around = |line: &str| format!("Your OAuth token (valid for 1 year):\n\n{line}\n\nStore this token securely.");
        for whole in [around(&token), around(&format!("  {token}   ")), format!("{token}\nStore this token securely.")] {
            assert_eq!(Some(Ok(token.clone())), look(&whole, false), "{whole}");
        }
        // broken in two, however long the first part is, or not all there yet
        let mut parts = vec![around(&token[..50]), around(&format!("{} {}", &token[..80], &token[80..])), token.clone(), format!("{token}\n\n")];
        parts.extend((60..token.len()).map(|at| around(&format!("{}\n{}", &token[..at], &token[at..]))));
        for part in parts {
            assert_eq!((None, Some(Err(()))), (look(&part, false), look(&part, true)), "{part}");
        }
        assert_eq!(None, look("Opening browser to sign in…\nhttps://claude.example/oauth?code=true", true));
        let Some(Err(x)) = look_for_token("OAuth error: timeout of 15000ms exceeded\n\nPress Enter to retry.", false) else { panic!() };
        assert_eq!("Claude says: OAuth error: timeout of 15000ms exceeded", x.to_string());
    }

    #[test]
    fn a_name_can_not_be_an_option_or_another_server() {
        let check = |repository: &str, name: &str| GitHubSecret { repository: repository.into(), name: name.into() }.check().is_ok();
        assert!(check("acme/shop.web", "CLAUDE_TOKEN"));
        for repository in ["acme", "--repo/x", "evil.example/acme/shop", "acme/", "acme/shop x", ""] {
            assert!(!check(repository, "TOKEN"), "{repository}");
        }
        for name in ["", "--body", "1A", "A-B", "github_token"] {
            assert!(!check("acme/shop", name), "{name}");
        }
    }
}
