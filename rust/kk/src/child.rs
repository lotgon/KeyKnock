//! The program that gets the secrets.

use crate::{PHRASE_VARIABLE, Result, usage};
use keyknock_core::OutputMask;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use zeroize::Zeroizing;

/// How long the last output may take when somebody wants kk to end.
const LAST_OUTPUT: Duration = Duration::from_secs(1);

/// Gives back the exit code of the program. `mask`: `None` leaves the program the console, without looking at its output.
pub async fn run(command: &[OsString], environment: Vec<(String, Zeroizing<String>)>, mask: Option<OutputMask>) -> Result<i32> {
    let mut signals = Signals::new()?; // before the start, or an early Ctrl+C ends only kk
    let mut start = prepared(command);
    start.env_remove(PHRASE_VARIABLE).envs(environment.iter().map(|(key, value)| (key, value.as_str())));
    if mask.is_some() {
        start.stdout(Stdio::piped()).stderr(Stdio::piped());
    }
    let mut child = start.spawn().map_err(|x| usage(format!("cannot start {}: {x}{}", command[0].display(), hint(&command[0]))))?;
    drop((start, environment)); // the program may run for days
    let mut outputs = tokio::task::JoinSet::new();
    if let (Some(mask), Some(out), Some(err)) = (mask, child.stdout.take(), child.stderr.take()) {
        outputs.spawn(pump(out, raw(io::stdout()), mask.clone()));
        outputs.spawn(pump(err, raw(io::stderr()), mask));
    }
    let status = loop {
        tokio::select! {
            status = child.wait() => break status?,
            // the console sends Ctrl+C to the program too, and the program decides; who ends only kk means the program
            end = signals.next() => if end { pass_on(&child) },
        }
    };
    // something the program left running may still hold its output; then a signal is meant for kk
    let all = async { while outputs.join_next().await.is_some() {} };
    let mut all = std::pin::pin!(all);
    tokio::select! {
        _ = &mut all => {}
        _ = signals.next() => drop(tokio::time::timeout(LAST_OUTPUT, all).await),
    }
    Ok(code(status))
}

/// Other tools start a program of the current folder by its bare name, and it is not obvious why this one does not.
fn hint(program: &OsString) -> String {
    let here = Path::new(program);
    let exists = here.components().count() == 1 && (here.is_file() || cfg!(windows) && here.with_added_extension("exe").is_file());
    let folder = if cfg!(windows) { r".\" } else { "./" };
    if exists { format!(". For the one in this folder write {folder}{}", here.display()) } else { String::new() }
}

/// Windows does not start scripts by itself; elsewhere their first line says how.
fn prepared(command: &[OsString]) -> Command {
    let (program, args) = command.split_first().expect("checked by the caller");
    let ends_with = |ending: &str| cfg!(windows) && Path::new(program).extension().is_some_and(|e| e.eq_ignore_ascii_case(ending));
    let mut start = if ends_with("sh") {
        let git = PathBuf::from(std::env::var_os("ProgramFiles").unwrap_or_default()).join(r"Git\usr\bin\bash.exe");
        let mut bash = Command::new(if git.is_file() { git } else { "bash".into() });
        bash.arg(program);
        bash
    } else if ends_with("ps1") {
        let mut powershell = Command::new("powershell");
        powershell.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]).arg(program);
        powershell
    } else {
        Command::new(program)
    };
    start.args(args);
    start
}

/// While this exists, signals do not end kk.
#[cfg(windows)]
struct Signals(tokio::signal::windows::CtrlC, tokio::signal::windows::CtrlBreak);

#[cfg(windows)]
impl Signals {
    fn new() -> io::Result<Signals> {
        Ok(Signals(tokio::signal::windows::ctrl_c()?, tokio::signal::windows::ctrl_break()?))
    }

    /// `true`: it was sent to kk alone.
    async fn next(&mut self) -> bool {
        tokio::select! { _ = self.0.recv() => false, _ = self.1.recv() => false }
    }
}

#[cfg(windows)]
fn pass_on(_: &Child) {}

/// While this exists, signals do not end kk.
#[cfg(unix)]
struct Signals([tokio::signal::unix::Signal; 3]);

#[cfg(unix)]
impl Signals {
    fn new() -> io::Result<Signals> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Signals([signal(SignalKind::interrupt())?, signal(SignalKind::quit())?, signal(SignalKind::terminate())?]))
    }

    /// `true`: it was sent to kk alone.
    async fn next(&mut self) -> bool {
        let [interrupt, quit, end] = &mut self.0;
        tokio::select! { _ = interrupt.recv() => false, _ = quit.recv() => false, _ = end.recv() => true }
    }
}

#[cfg(unix)]
fn pass_on(child: &Child) {
    use rustix::process::{Pid, Signal, kill_process};
    if let Some(pid) = child.id().and_then(|pid| Pid::from_raw(pid as i32)) {
        let _ = kill_process(pid, Signal::TERM);
    }
}

#[cfg(windows)]
fn code(status: std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

#[cfg(unix)]
fn code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status.code().or(status.signal().map(|s| 128 + s)).unwrap_or(1)
}

/// The output as a plain file: `std::io::stdout` takes only UTF-8 on a console of Windows, and programs write what they like.
/// `None`: there is none, as in a program of the background.
#[cfg(windows)]
fn raw(output: impl std::os::windows::io::AsHandle + std::os::windows::io::AsRawHandle) -> Option<File> {
    if output.as_raw_handle().is_null() {
        return None;
    }
    Some(File::from_std(output.as_handle().try_clone_to_owned().ok()?.into()))
}

#[cfg(unix)]
fn raw(output: impl std::os::fd::AsFd) -> Option<File> {
    Some(File::from_std(output.as_fd().try_clone_to_owned().ok()?.into()))
}

/// When nobody reads the output any more, this ends and closes the pipe, and the program notices. Output that has no place
/// (none was given, a full disk) is thrown away: the program must not stop because of it.
async fn pump(mut from: impl AsyncRead + Unpin, mut to: Option<File>, mut mask: OutputMask) -> io::Result<()> {
    let mut buffer = Zeroizing::new(vec![0; 8192]);
    loop {
        // a prompt without a line end must not wait for more output: after a short silence print what is held back
        let pause = if mask.has_pending() { Duration::from_millis(150) } else { Duration::MAX };
        let (text, more) = match tokio::time::timeout(pause, from.read(&mut buffer)).await {
            Err(_) => (mask.flush(), true),
            Ok(count) => match count? {
                0 => (mask.flush(), false),
                count => (mask.process(&buffer[..count]), true),
            },
        };
        if let Some(file) = &mut to
            && let Err(x) = write(file, &text).await
        {
            if x.kind() == io::ErrorKind::BrokenPipe {
                return Err(x);
            }
            crate::note(format!("kk: the output of the program can not be written: {x}"));
            to = None;
        }
        if !more {
            return Ok(());
        }
    }
}

async fn write(to: &mut File, text: &[u8]) -> io::Result<()> {
    to.write_all(text).await?;
    to.flush().await
}
