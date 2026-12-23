use crate::{DataFolder, Error, Result, Settings, log, system::{self, Leash}};
use fs_err as fs;
use std::process::Stdio;
use std::sync::{Arc, atomic::{AtomicBool, AtomicU32, Ordering}};
use std::time::Duration;
use tokio::{process::{Child, Command}, sync::Notify, task::JoinHandle, time::{Instant, sleep}};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const SEAL_VARIABLE: &str = "KEYKNOCK_SEAL_KEY";
const HOOK_VARIABLE: &str = "KEYKNOCK_HOOK_SECRET";

/// Runs OpenBao as a child process and starts it again when it dies. It can not outlive KeyKnock.
pub struct BaoServer {
    shared: Arc<Shared>,
    watch: JoinHandle<()>,
    port: u16,
}

#[derive(Default)]
struct Shared {
    stop: CancellationToken,
    restart: Notify,
    pid: AtomicU32,
    running: AtomicBool,
}

struct Launch {
    data: DataFolder,
    settings: Settings,
    seal: Zeroizing<String>,
    hook_secret: Zeroizing<String>,
    leash: Leash,
}

impl BaoServer {
    /// `on_crash`: the process ended without being asked to; it is being started again.
    pub fn start(data: &DataFolder, settings: &Settings, seal: &str, hook_secret: &str, on_crash: impl Fn(&str) + Send + 'static) -> Result<BaoServer> {
        write_config(data, settings)?;
        let mut launch = Launch {
            data: data.clone(),
            settings: settings.clone(),
            seal: Zeroizing::new(seal.into()),
            hook_secret: Zeroizing::new(hook_secret.into()),
            leash: Leash::new()?,
        };
        let shared = Arc::new(Shared::default());
        let child = launch.run(&shared)?;
        let watch = tokio::spawn(watch(launch, shared.clone(), child, on_crash));
        Ok(BaoServer { shared, watch, port: settings.port })
    }

    /// Ends a process that does not answer any more; it is started again like one that died.
    pub fn restart(&self) {
        if self.shared.running.load(Ordering::SeqCst) {
            self.shared.restart.notify_one();
        }
    }

    /// The process that runs now.
    pub fn pid(&self) -> u32 {
        self.shared.pid.load(Ordering::SeqCst)
    }

    /// KeyKnock must never send a password to an OpenBao it did not start. While ours is down, anybody can take its port.
    pub fn check(&self) -> Result<()> {
        if system::listens(self.pid(), self.port) {
            return Ok(());
        }
        Err(Error::Connection(format!("KeyKnock's OpenBao does not answer at port {}: it is being started, or another program has the port", self.port)))
    }

    pub async fn stop(mut self) {
        self.shared.stop.cancel();
        let _ = (&mut self.watch).await;
    }
}

/// Also when the one who started it gives up half way.
impl Drop for BaoServer {
    fn drop(&mut self) {
        self.shared.stop.cancel();
    }
}

async fn watch(mut launch: Launch, shared: Arc<Shared>, mut child: Child, on_crash: impl Fn(&str)) {
    let mut pause = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        let ended = tokio::select! {
            ended = child.wait() => Some(ended),
            _ = shared.restart.notified() => None,
            _ = shared.stop.cancelled() => {
                let _ = child.kill().await;
                return;
            }
        };
        shared.running.store(false, Ordering::SeqCst);
        match ended {
            None => drop(child.kill().await),
            Some(ended) => {
                let how = ended.map_or_else(|x| x.to_string(), |status| status.to_string());
                log::warn(&format!("OpenBao ended by itself ({how}); its output is in {}", launch.data.bao_log_file().display()));
                on_crash(&how);
            }
        }
        if started.elapsed() > Duration::from_secs(60) {
            pause = Duration::from_secs(1);
        }
        child = loop {
            tokio::select! {
                _ = sleep(pause) => {}
                _ = shared.stop.cancelled() => return,
            }
            pause = (pause * 2).min(Duration::from_secs(60));
            match launch.run(&shared) {
                Ok(child) => break child,
                Err(x) => log::error("Could not start OpenBao again", &x),
            }
        };
    }
}

impl Launch {
    fn run(&mut self, shared: &Shared) -> Result<Child> {
        let log_file = self.data.bao_log_file();
        if log_file.metadata().is_ok_and(|m| m.len() > 5_000_000) {
            let _ = fs::rename(&log_file, log_file.with_extension("log.old"));
        }
        let output = fs::OpenOptions::new().create(true).append(true).open(&log_file)?.into_file();
        let mut command = Command::new(&self.settings.bao_path);
        command
            .arg("server")
            .arg(format!("-config={}", self.data.bao_config().display()))
            .env(SEAL_VARIABLE, self.seal.as_str())
            .env(HOOK_VARIABLE, self.hook_secret.as_str())
            // On Windows OpenBao's database file starts at 32 KB and doubles, and OpenBao can hang forever when it does: see
            // aidoc/openbao-notes.md. So it gets a size at once that a store of passwords does not outgrow.
            .env("BAO_RAFT_INITIAL_MMAP_SIZE", (64 << 20).to_string())
            .stdin(Stdio::null())
            .stdout(output.try_clone()?)
            .stderr(output)
            .kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        let child = command.spawn().map_err(|x| Error::File(format!("{} does not start: {x}", self.settings.bao_path.display())))?;
        self.leash.hold(&child)?;
        let pid = child.id().unwrap_or(0);
        shared.pid.store(pid, Ordering::SeqCst);
        shared.running.store(true, Ordering::SeqCst);
        log::info(&format!("OpenBao started: {}, process {pid}, port {}", self.settings.bao_path.display(), self.settings.port));
        Ok(child)
    }
}

fn write_config(data: &DataFolder, settings: &Settings) -> Result<()> {
    fs::create_dir_all(data.bao_data())?;
    let (port, cluster_port, hook_port) = (settings.port, settings.port + 1, settings.hook_port);
    let path = data.bao_data().display().to_string().replace('\\', "/");
    // The seal key and the hook secret are passed in the environment, they are not in the file.
    let config = format!(
        r#"ui = true
disable_mlock = true
api_addr = "http://127.0.0.1:{port}"
cluster_addr = "http://127.0.0.1:{cluster_port}"

listener "tcp" {{
  address = "127.0.0.1:{port}"
  tls_disable = true
  disable_unauthed_generate_root_endpoints = true
}}

# After five wrong passwords OpenBao would refuse the right one too, for 15 minutes. The passwords are random and long, so
# this protects nothing, and any program could lock KeyKnock out.
user_lockout "userpass" {{
  disable_lockout = true
}}

storage "raft" {{
  path = {path:?}
  node_id = "keyknock"
}}

seal "static" {{
  current_key_id = "keyknock-1"
  current_key = "env://{SEAL_VARIABLE}"
}}

# A read waits as long as the owner needs to answer. Without this OpenBao gives up after 90 seconds.
default_max_request_duration = "8760h"

# The only audit device: when KeyKnock does not answer, OpenBao refuses every request.
audit "http" "keyknock" {{
  description = "KeyKnock"
  options {{
    uri = "http://127.0.0.1:{hook_port}/audit"
    headers = "{{\"X-KeyKnock-Hook\":[\"env://{HOOK_VARIABLE}\"]}}"
    hmac_accessor = "false"
  }}
}}
"#
    );
    Ok(fs::write(data.bao_config(), config)?)
}
