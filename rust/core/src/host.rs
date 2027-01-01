use crate::changes::{ChangeQuestion, Running};
use crate::data_folder::new_password;
use crate::gate::{PERMISSIONS_PATH, RULES_MOUNT, SERVERS_DATA, SERVERS_META, TRAY_USER};
use crate::outside::Outgoing;
use crate::questions::{Questions, ReadQuestion, Saved};
use crate::recovery::RECOVERY_PHRASE;
use crate::{AccessEvent, AccessKind, BackupState, BaoClient, BaoServer, Caller, DataFolder, Error, History, Reported, Result, Settings, StoreKey};
use crate::{Verdict, door, log, new_token::{Pasted, TokenQuestion}, record::has_rule, server::Login, setup, ssh_agent::KnownKeys};
use axum::{Extension, Router, routing::post};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use futures_util::{FutureExt, future::{BoxFuture, Shared}};
use serde_json::Value;
use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};
use std::time::Duration;
use tokio::{sync::oneshot, time::{Instant, sleep}};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const HOOK_HEADER: &str = "X-KeyKnock-Hook";

/// What KeyKnock shows and asks. The calls come from background threads and must return at once.
pub trait Ui: Send + Sync {
    /// A new history line.
    fn event(&self, _: &AccessEvent) {}
    fn problem(&self, _: &str) {}
    /// The state of the backups or of the copy outside changed, or its text ("today" becomes "yesterday").
    fn state_changed(&self) {}
    fn ask(&self, _: ReadQuestion) {}
    fn ask_change(&self, _: ChangeQuestion) {}
    fn ask_token(&self, _: TokenQuestion) {}
}

/// The way back for an answer. Dropped: there is no answer.
#[derive(Debug)]
pub struct Reply<T>(oneshot::Sender<T>);

impl<T> Reply<T> {
    pub fn new() -> (Reply<T>, oneshot::Receiver<T>) {
        let (sender, receiver) = oneshot::channel();
        (Reply(sender), receiver)
    }

    pub fn send(self, answer: T) {
        let _ = self.0.send(answer); // too late: nobody waits any more
    }

    /// Nobody waits for the answer any more: the window can close.
    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
}

type Decision = Shared<BoxFuture<'static, Option<AccessKind>>>;

/// Runs OpenBao and answers its audit device. OpenBao reports every request before it runs and every answer before it is
/// sent, and refuses the request when the report is not accepted. So a read that could not be recorded, or that the owner
/// did not allow, gives no secret: to any client, not only to one that comes through the [`crate::Door`].
pub struct Host {
    pub(crate) data: DataFolder,
    pub(crate) settings: Settings,
    pub(crate) ui: Arc<dyn Ui>,
    pub history: History,
    /// Changed only while `locking` is held.
    pub(crate) key: Mutex<Arc<StoreKey>>,
    // A new secret for every run: only the OpenBao we started can report to us.
    hook_secret: Zeroizing<String>,
    /// KeyKnock's own login.
    tray_login: Mutex<BaoClient>,
    server: Mutex<Option<BaoServer>>,
    pub(crate) stop: CancellationToken,
    /// The last thing to end: until OpenBao has ended, it needs an answer to its reports.
    closed: CancellationToken,
    /// Answers OpenBao and the door until `closed`.
    serving: Mutex<Option<JoinHandle<()>>>,

    /// Request id → the decision about it; OpenBao may report one request more than once. `None`: it could not be recorded.
    asked: Mutex<HashMap<String, Decision>>,
    /// Request id → who sent it, from the record before a read to the one after it.
    callers: Mutex<HashMap<String, Caller>>,
    /// The ask rules as last read from OpenBao; `None` while they are unknown, and then every read asks.
    rules: Mutex<Option<Vec<String>>>,
    /// Started because somebody wrote KeyKnock's records; a read that may ask waits for it.
    reload: Mutex<Option<Shared<BoxFuture<'static, ()>>>>,
    /// Held while the rules and permissions are read or written.
    pub(crate) saved: tokio::sync::Mutex<Saved>,
    pub(crate) may_remember: AtomicBool,
    pub(crate) questions: Questions,
    pub(crate) ssh_keys: Mutex<KnownKeys>,

    /// The number of a request KeyKnock makes for somebody → who asked for it and what it may touch.
    pub(crate) running: Mutex<HashMap<String, Running>>,
    /// One change at a time: a program can not cover the screen with windows, and nothing changes behind an open question.
    pub(crate) changing: Arc<tokio::sync::Mutex<()>>,
    /// The same for tokens that are pasted, with the last one: who waited meanwhile for just that has it now.
    pub(crate) pasting: Arc<tokio::sync::Mutex<Option<Pasted>>>,
    /// The name of a server → held while a password is sent there: when it is refused, nobody else sends it.
    pub(crate) server_logins: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The name of a server → the address and the login it refused. Also in OpenBao, but that can fail just then.
    pub(crate) refused_logins: Mutex<HashMap<String, (String, Login)>>,
    /// How many wait for `pasting`.
    pub(crate) pasting_line: tokio::sync::watch::Sender<usize>,
    /// How many wait for `changing`.
    pub(crate) in_line: tokio::sync::watch::Sender<usize>,

    /// Held while the owner's password is written to OpenBao and to the locks; closing KeyKnock waits for it.
    pub(crate) locking: tokio::sync::Mutex<()>,
    pub(crate) recovering: AtomicBool,

    pub(crate) backup: Mutex<Option<BackupState>>,
    /// Held while an allowed change is carried out or a server is written, not while the owner is asked; closing KeyKnock waits for it.
    pub(crate) writing: tokio::sync::Mutex<()>,
    /// One backup at a time; closing KeyKnock waits for it, so that no half-made check folder stays.
    pub(crate) backing: tokio::sync::Mutex<()>,
    pub(crate) copy: Mutex<crate::backups::Copy>,
    pub(crate) outgoing: Outgoing,
}

impl Host {
    /// OpenBao runs and answers when this is done.
    pub async fn start(data: &DataFolder, settings: &Settings, key: StoreKey, ui: Arc<dyn Ui>) -> Result<Arc<Host>> {
        let host = Arc::new(Host {
            data: data.clone(),
            settings: settings.clone(),
            ui,
            history: History::new(data.history_file()),
            key: Mutex::new(Arc::new(key)),
            hook_secret: new_password(),
            tray_login: Mutex::new(BaoClient::new(settings.address())),
            server: Mutex::default(),
            stop: CancellationToken::new(),
            closed: CancellationToken::new(),
            serving: Mutex::default(),
            asked: Mutex::default(),
            callers: Mutex::default(),
            rules: Mutex::default(),
            reload: Mutex::default(),
            saved: Default::default(),
            may_remember: AtomicBool::new(false),
            questions: Questions::default(),
            ssh_keys: Mutex::default(),
            running: Mutex::default(),
            changing: Default::default(),
            pasting: Default::default(),
            pasting_line: Default::default(),
            server_logins: Mutex::default(),
            refused_logins: Mutex::default(),
            in_line: Default::default(),
            locking: Default::default(),
            recovering: AtomicBool::new(false),
            backup: Mutex::new(BackupState::load(data)?),
            writing: Default::default(),
            backing: Default::default(),
            copy: Mutex::default(),
            outgoing: Outgoing::load(data),
        });
        let started = host.clone().run().await;
        if started.is_err() {
            host.stop().await;
        }
        started.map(|()| host)
    }

    async fn run(self: Arc<Self>) -> Result<()> {
        if self.data.is_lost() {
            return Err(self.lost());
        }
        let address = SocketAddr::from(([127, 0, 0, 1], self.settings.hook_port));
        let listener = tokio::net::TcpListener::bind(address).await.map_err(|x| Error::State(format!("Port {}: {x}", self.settings.hook_port)))?;
        let routes = Router::new()
            .route("/audit", post(audit).route_layer(from_fn_with_state(self.clone(), only_from_openbao)))
            .merge(door::routes(&self.data)?)
            .layer(DefaultBodyLimit::max(32 << 20))
            .with_state(self.clone());
        let closed = self.closed.clone();
        let serving = tokio::spawn(async move {
            tokio::select! {
                _ = axum::serve(listener, routes.into_make_service_with_connect_info::<SocketAddr>()) => {}
                _ = closed.cancelled() => {}
            }
        });
        *self.serving.lock().unwrap() = Some(serving);
        log::info(&format!("Listening on {address}"));

        let ui = self.ui.clone();
        let seal = self.key.lock().unwrap().seal.clone();
        let server = BaoServer::start(&self.data, &self.settings, &seal, &self.hook_secret, move |how| {
            ui.problem(&format!("OpenBao stopped ({how}), starting it again"));
        })?;
        *self.server.lock().unwrap() = Some(server);
        self.watch(Self::watch_answers);
        let bao = BaoClient::new(self.settings.address());
        bao.wait_for(&[200, 501]).await?;
        self.check_server()?;
        let health = bao.health().await;
        log::info(&format!("OpenBao is ready, health {health}"));
        if health == 501 && self.data.is_set_up() {
            let folder = self.data.bao_data();
            return Err(Error::State(format!("OpenBao's store in {} is empty. Move this folder away and start KeyKnock again: then it offers to restore a backup.", folder.display())));
        }
        if health == 200 && self.data.is_set_up() {
            let mut attempt = 1;
            while let Err(x) = self.check_version().await {
                // it hung and was started again
                if attempt == 3 || !matches!(x, Error::Connection(_)) {
                    return Err(x);
                }
                attempt += 1;
                bao.wait_for(&[200]).await?;
            }
            self.try_reload_rules().await;
        }
        self.watch(Self::watch_rules);
        self.watch(Self::run_backups);
        self.watch(Self::send_outside);
        self.watch(Self::send_heartbeats);
        if self.data.is_set_up() {
            self.start_ssh_agent();
        }
        Ok(())
    }

    fn lost(&self) -> Error {
        Error::State(format!("The secrets are not in {} any more. Put this folder back, or restore a backup.", self.data.bao_data().display()))
    }

    /// Runs something beside the rest until KeyKnock stops.
    pub(crate) fn watch<F: Future<Output = ()> + Send + 'static>(self: &Arc<Self>, what: impl FnOnce(Arc<Self>) -> F) {
        let (stop, what) = (self.stop.clone(), what(self.clone()));
        tokio::spawn(async move {
            tokio::select! {
                _ = what => {}
                _ = stop.cancelled() => {}
            }
        });
    }

    /// Ends OpenBao too. A new phrase, an allowed change and a running backup are finished or cleaned up first.
    pub async fn stop(&self) {
        log::info("Stopping");
        self.stop.cancel();
        let _locking = self.locking.lock().await;
        let _backing = self.backing.lock().await;
        let _writing = self.writing.lock().await;
        let server = self.server.lock().unwrap().take();
        if let Some(server) = server {
            server.stop().await;
        }
        self.closed.cancel();
        let serving = self.serving.lock().unwrap().take();
        if let Some(serving) = serving {
            let _ = serving.await; // then the port is free for the next one
        }
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The OpenBao process that runs now.
    pub fn bao_pid(&self) -> u32 {
        self.server.lock().unwrap().as_ref().map_or(0, BaoServer::pid)
    }

    // ---- rules -----------------------------------------------------------------------------------

    /// The ask rules KeyKnock goes by; empty while they are unknown (then every read asks).
    pub fn ask_rules(&self) -> Vec<String> {
        self.rules.lock().unwrap().clone().unwrap_or_default()
    }

    /// Reads the ask rules and the permissions from OpenBao. Every rule added or removed since the last read is recorded and
    /// shown, next to the Write line of whoever changed them.
    pub async fn reload_rules(&self) -> Result<Vec<String>> {
        let mut saved = self.saved.lock().await;
        let now = self.tray(|bao| async move { setup::read_ask_rules(&bao).await }).await?;
        self.reload_permissions(&mut saved).await?;
        let before = self.rules.lock().unwrap().replace(now.clone());
        if before.as_ref() != Some(&now) {
            log::info(&format!("Ask rules: {}", if now.is_empty() { "none".into() } else { now.join(", ") }));
        }
        if let Some(before) = before {
            for p in before.iter().filter(|p| !now.contains(p)) {
                self.record(AccessEvent::new(AccessKind::Admin, "ask rules", &format!("removed {p}")))?;
            }
            for p in now.iter().filter(|p| !before.contains(p)) {
                self.record(AccessEvent::new(AccessKind::Admin, "ask rules", &format!("added {p}")))?;
            }
        }
        Ok(now)
    }

    async fn try_reload_rules(&self) -> bool {
        self.reload_rules().await.inspect_err(|x| self.warn(&format!("Could not read the ask rules, every read asks until they are read: {x}"))).is_ok()
    }

    async fn watch_rules(self: Arc<Self>) {
        const FIRST: Duration = Duration::from_secs(2);
        const USUAL: Duration = Duration::from_secs(60);
        let bao = BaoClient::new(self.settings.address());
        let (mut last, mut pause) = (Instant::now(), FIRST);
        loop {
            sleep(pause).await;
            // while the rules are unknown, retry ever more slowly; otherwise look once a minute
            let known = self.rules.lock().unwrap().is_some();
            if known && last.elapsed() < USUAL || !self.data.is_set_up() || bao.health().await != 200 {
                continue;
            }
            match self.reload_rules().await {
                Ok(_) => (last, pause) = (Instant::now(), FIRST),
                Err(x) => {
                    log::error("Could not read the ask rules", &x);
                    pause = (pause * 2).min(USUAL);
                }
            }
        }
    }

    /// OpenBao can hang (see aidoc/openbao-notes.md), and then nobody gets a secret until it is started again.
    async fn watch_answers(self: Arc<Self>) {
        const LIMIT: u32 = 3; // one late answer is normal, for example after the computer slept
        let bao = BaoClient::new(self.settings.address());
        let mut missed = 0;
        loop {
            if missed == 0 {
                sleep(Duration::from_secs(5)).await;
            }
            // the setup and a restore block it for a while
            if !self.data.is_set_up() || bao.answers(Duration::from_secs(10)).await {
                missed = 0;
                continue;
            }
            missed += 1;
            log::info(&format!("OpenBao did not answer for 10 seconds ({missed} of {LIMIT})"));
            if missed == LIMIT {
                self.warn("OpenBao does not answer, starting it again");
                if let Some(server) = &*self.server.lock().unwrap() {
                    server.restart();
                }
                missed = 0;
            }
        }
    }

    fn warn(&self, text: &str) {
        log::warn(text);
        self.ui.problem(text);
    }

    // ---- the audit hook ----------------------------------------------------------------------------

    /// The answer to one report. `Err`: it could not be recorded, so OpenBao must refuse the request.
    async fn take_report(self: Arc<Self>, record: Value, gone: CancellationToken) -> Result<StatusCode> {
        // Before the request runs: may it, or does the owner have to allow it?
        if let Some((request, verdict)) = Reported::upcoming(&record) {
            let may = self.may_run(request, verdict, gone).await?;
            return Ok(if may { StatusCode::OK } else { StatusCode::FORBIDDEN });
        }
        // After it: what happened.
        let Some(Reported { event: mut e, path, change, client }) = Reported::done(&record) else { return Ok(StatusCode::OK) };
        let id = e.request_id.clone().unwrap_or_default();
        let decision = self.asked.lock().unwrap().get(&id).and_then(|d| d.peek().copied()).flatten();
        if decision.is_some_and(|kind| !may_pass(kind)) {
            return Ok(StatusCode::OK); // the refusal is in the history already
        }
        if self.is_recovery(&path, client) {
            e.who = RECOVERY_PHRASE.into();
        }
        // what KeyKnock does for somebody is shown under the name of who asked for it
        let order = self.running.lock().unwrap().get(&change).map(|r| r.order.clone());
        let writes = matches!(e.kind, AccessKind::Write | AccessKind::Delete);
        if writes || e.kind == AccessKind::Admin {
            self.ssh_keys.lock().unwrap().forget();
        }
        if let Some(order) = order {
            if path == PERMISSIONS_PATH && writes || [SERVERS_DATA, SERVERS_META].iter().any(|servers| path.starts_with(servers)) {
                return Ok(StatusCode::OK); // KeyKnock writes a line of its own about it
            }
            e = AccessEvent { time: e.time, kind: e.kind, secret: e.secret, ..order };
        } else {
            let known = self.callers.lock().unwrap().remove(&id);
            e = e.by(&match known {
                Some(caller) => caller,
                None => self.find_caller(client).await,
            });
            if e.kind == AccessKind::Read {
                match decision {
                    Some(AccessKind::Allowed) => e.asked = true,
                    Some(_) => {
                        e.until = self.for_an_hour(&e);
                        e.always = e.until.is_none() && self.is_always(&e);
                    }
                    None => e.always = self.is_always(&e),
                }
            }
        }
        self.record(e)?;
        // The owner changed KeyKnock's records: read them again. Not awaited, because OpenBao waits for this answer; a read
        // that may ask waits for the reload instead.
        if writes && path.split('/').next() == Some(RULES_MOUNT) {
            let host = self.clone();
            let reload = tokio::spawn(async move {
                if let Err(x) = host.reload_rules().await {
                    *host.rules.lock().unwrap() = None;
                    host.warn(&format!("Could not read the changed ask rules, every read asks until they are read: {x}"));
                }
            });
            *self.reload.lock().unwrap() = Some(reload.map(drop).boxed().shared());
        }
        Ok(StatusCode::OK)
    }

    async fn may_run(self: &Arc<Self>, request: Reported, verdict: Verdict, gone: CancellationToken) -> Result<bool> {
        let own = self.running.lock().unwrap().get(&request.change).is_some_and(|r| r.paths.contains(&request.path));
        let refuse = match verdict {
            Verdict::Pass => return Ok(true),
            Verdict::Read if own => return Ok(true), // decided at the door already
            Verdict::Read => !is_plain_name(&request.event.secret) || self.may_be_ssh_key(&request.event.secret).await,
            Verdict::OwnerOnly => !own && !self.is_recovery(&request.path, request.client),
            Verdict::Root => self.data.is_set_up(),
        };
        if !refuse && verdict != Verdict::Read {
            return Ok(true);
        }
        let id = request.event.request_id.clone().unwrap_or_default();
        let known = self.callers.lock().unwrap().get(&id).cloned();
        let caller = match known {
            Some(caller) => caller,
            None => self.find_caller(request.client).await,
        };
        let e = request.event.by(&caller);
        if !refuse {
            let mut callers = self.callers.lock().unwrap();
            if callers.len() > 2000 {
                callers.clear();
            }
            callers.insert(id.clone(), caller.clone());
        }
        let every_time = !refuse && self.asks_every_time(&e.secret).await;
        if !refuse && !every_time && self.is_always(&e) {
            return Ok(true);
        }
        let decision = {
            let mut asked = self.asked.lock().unwrap();
            if asked.len() > 2000 {
                asked.retain(|_, decision| decision.peek().is_none()); // OpenBao asks about an open one again
            }
            let host = self.clone();
            let start = || {
                async move {
                    let asker = caller.pid.map_or(format!("{:?}", request.client), |pid| pid.to_string());
                    let kind = if refuse { host.refuse(e) } else { host.decide(e, &asker, every_time, gone).await };
                    kind.inspect_err(|x| log::error("A decision could not be recorded", x)).ok()
                }
                .boxed()
                .shared()
            };
            asked.entry(id.clone()).or_insert_with(start).clone()
        };
        let kind = decision.await.ok_or(Error::State("not recorded".into()))?;
        if !may_pass(kind) {
            self.callers.lock().unwrap().remove(&id);
        }
        Ok(may_pass(kind))
    }

    async fn find_caller(&self, client: Option<SocketAddrV4>) -> Caller {
        let server = self.settings.port;
        tokio::task::spawn_blocking(move || Caller::find(client, server)).await.unwrap_or_default()
    }

    /// An ask rule matches the record.
    pub(crate) async fn asks_every_time(&self, record: &str) -> bool {
        let reload = self.reload.lock().unwrap().clone();
        if let Some(reload) = reload {
            reload.await;
        }
        self.has_rule_for(record)
    }

    /// The same by what is known now.
    pub(crate) fn has_rule_for(&self, record: &str) -> bool {
        self.rules.lock().unwrap().as_ref().is_none_or(|rules| rules.iter().any(|p| has_rule(p, record)))
    }

    fn refuse(&self, e: AccessEvent) -> Result<AccessKind> {
        log::warn(&format!("Refused: {} on {}, program {}, {}", e.who, e.secret, e.app, e.chain));
        self.record(e.now(AccessKind::Refused))
    }

    /// When the line can not be saved, nothing may be given out.
    pub(crate) fn record(&self, e: AccessEvent) -> Result<AccessKind> {
        self.history.add(&e)?;
        self.outgoing.has_news(&e);
        self.ui.event(&e);
        Ok(e.kind)
    }

    // ---- KeyKnock's own account ----------------------------------------------------------------------

    /// See [`BaoServer::check`].
    pub(crate) fn check_server(&self) -> Result<()> {
        self.server.lock().unwrap().as_ref().map_or(Err(Error::State("KeyKnock is being closed".into())), BaoServer::check)
    }

    /// Every login of KeyKnock goes through this one.
    pub(crate) async fn login(&self, bao: &mut BaoClient, user: &str, password: &str) -> Result<()> {
        self.check_server()?;
        bao.login(user, password).await
    }

    /// Calls OpenBao as KeyKnock itself, logging in again when the token is gone.
    pub(crate) async fn tray<T, F: Future<Output = Result<T>>>(&self, call: impl Fn(BaoClient) -> F) -> Result<T> {
        self.check_server()?;
        let mut bao = self.tray_login.lock().unwrap().clone();
        if bao.token.is_some() {
            match call(bao.clone()).await {
                Err(Error::Bao { status: 403, .. }) => {}
                done => return done,
            }
        }
        self.login(&mut bao, TRAY_USER, &self.data.load_secret("tray")?).await?;
        *self.tray_login.lock().unwrap() = bao.clone();
        call(bao).await
    }

    /// Whether this store can do all that this KeyKnock needs. If not, it was made by an older one: the owner's account
    /// gives the rights.
    async fn check_version(&self) -> Result<()> {
        let mut is_current = self.tray(|bao| async move { setup::is_current(&bao).await }).await?;
        if !is_current && let Some(password) = self.data.owner_password()? {
            let mut owner = BaoClient::of_keyknock(self.settings.address(), "update of the store");
            let updated = match self.login(&mut owner, setup::OWNER_USER, &password).await {
                Ok(()) => setup::update(&owner).await,
                failed => failed,
            };
            owner.logout().await;
            match updated {
                Err(x @ Error::Connection(_)) => return Err(x),
                Err(x) => log::error("The store could not be updated", &x),
                Ok(()) => log::info("The store was made by an older KeyKnock and is up to date now"),
            }
            is_current = self.tray(|bao| async move { setup::is_current(&bao).await }).await?;
        }
        if !is_current {
            self.warn("The store was made by an older KeyKnock: nothing can be changed or allowed for always. Make a new recovery phrase.");
        }
        self.may_remember.store(is_current, Ordering::SeqCst);
        Ok(())
    }

    /// After a new phrase or password, which holds already: a failure of this is no failure of that.
    pub(crate) async fn check_again(&self) {
        if let Err(x) = self.check_version().await {
            log::error("Could not look at the store again", &x);
        }
        self.try_reload_rules().await;
    }
}

pub(crate) fn may_pass(kind: AccessKind) -> bool {
    matches!(kind, AccessKind::Allowed | AccessKind::AllowedByGrant)
}

/// "acme/*" is a pattern in rules and permissions, and no window should show such a name as one record.
fn is_plain_name(record: &str) -> bool {
    !record.chars().any(|c| c == '*' || c.is_control())
}

/// Compared in the same time whatever is given.
pub(crate) fn same(given: &[u8], expected: &[u8]) -> bool {
    given.len() == expected.len() && given.iter().zip(expected).fold(0, |all, (a, b)| all | (a ^ b)) == 0
}

/// Whether a report comes from the copy that is restored for a check.
#[derive(Clone, Copy)]
struct IsCopy(bool);

/// Before the body is read, which can be large.
async fn only_from_openbao(State(host): State<Arc<Host>>, mut request: Request, next: Next) -> Response {
    let given = request.headers().get(HOOK_HEADER).map_or(&[][..], |h| h.as_bytes());
    let is_copy = host.copy.lock().unwrap().secret.as_ref().is_some_and(|secret| same(given, secret.as_bytes()));
    if !is_copy && !same(given, host.hook_secret.as_bytes()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    request.extensions_mut().insert(IsCopy(is_copy));
    next.run(request).await
}

async fn audit(State(host): State<Arc<Host>>, Extension(IsCopy(is_copy)): Extension<IsCopy>, body: String) -> StatusCode {
    for line in body.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(record) = serde_json::from_str(line) else { return StatusCode::BAD_REQUEST };
        // a task of its own: when OpenBao gives up, the question and its line in the history still come to an end
        let host = host.clone();
        let gone = CancellationToken::new();
        let _here = gone.clone().drop_guard();
        let answer = tokio::spawn(async move { if is_copy { host.take_report_of_copy(&record) } else { host.take_report(record, gone).await } }).await;
        match answer {
            Ok(Ok(StatusCode::OK)) => {}
            Ok(Ok(refused)) => return refused,
            Ok(Err(x)) => {
                log::error("A report of OpenBao could not be taken", &x);
                return StatusCode::INTERNAL_SERVER_ERROR;
            }
            Err(x) => {
                log::error("A report of OpenBao could not be taken", &x);
                return StatusCode::INTERNAL_SERVER_ERROR;
            }
        }
    }
    StatusCode::OK
}
