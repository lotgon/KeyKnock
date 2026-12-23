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

/// Gives back the exit code of the program. `mask`: `None` leaves the program the console, without looking at its output.
pub async fn run(command: &[OsString], environment: Vec<(String, Zeroizing<String>)>, mask: Option<OutputMask>) -> Result<i32> {
    // the console sends Ctrl+C to the program too, and the program decides; before the start, or an early one ends only kk
    let _ignored = ignore_ctrl_c()?;
    let mut start = prepared(command);
    start.env_remove(PHRASE_VARIABLE).envs(environment.iter().map(|(key, value)| (key, value.as_str())));
    if mask.is_some() {
        start.stdout(Stdio::piped()).stderr(Stdio::piped());
    }
    let mut child = start.spawn().map_err(|x| usage(format!("cannot start {}: {x}", command[0].display())))?;
    drop((start, environment)); // the program may run for days
    if let (Some(mask), Some(out), Some(err)) = (mask, child.stdout.take(), child.stderr.take()) {
        let status = tokio::join!(wait(&mut child), pump(out, raw(io::stdout()), mask.clone()), pump(err, raw(io::stderr()), mask)).0;
        return Ok(code(status?));
    }
    Ok(code(wait(&mut child).await?))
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

#[cfg(windows)]
fn ignore_ctrl_c() -> io::Result<impl Sized> {
    // while somebody listens, Windows does not end this program
    Ok((tokio::signal::windows::ctrl_c()?, tokio::signal::windows::ctrl_break()?))
}

#[cfg(unix)]
fn ignore_ctrl_c() -> io::Result<impl Sized> {
    use tokio::signal::unix::{SignalKind, signal};
    Ok((signal(SignalKind::interrupt())?, signal(SignalKind::quit())?))
}

#[cfg(windows)]
async fn wait(child: &mut Child) -> io::Result<std::process::ExitStatus> {
    child.wait().await
}

/// Who ends kk means the program: a signal to end goes on to it.
#[cfg(unix)]
async fn wait(child: &mut Child) -> io::Result<std::process::ExitStatus> {
    use rustix::process::{Pid, Signal, kill_process};
    let mut end = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            status = child.wait() => return status,
            _ = end.recv() => {
                if let Some(pid) = child.id().and_then(|pid| Pid::from_raw(pid as i32)) {
                    let _ = kill_process(pid, Signal::TERM);
                }
            }
        }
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
#[cfg(windows)]
fn raw(output: impl std::os::windows::io::AsHandle) -> Option<File> {
    Some(File::from_std(output.as_handle().try_clone_to_owned().ok()?.into()))
}

#[cfg(unix)]
fn raw(output: impl std::os::fd::AsFd) -> Option<File> {
    Some(File::from_std(output.as_fd().try_clone_to_owned().ok()?.into()))
}

/// When nobody reads the output any more, this ends and closes the pipe, and the program notices.
async fn pump(mut from: impl AsyncRead + Unpin, to: Option<File>, mut mask: OutputMask) -> io::Result<()> {
    let mut to = to.ok_or(io::ErrorKind::BrokenPipe)?;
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
        to.write_all(&text).await?;
        to.flush().await?;
        if !more {
            return Ok(());
        }
    }
}
