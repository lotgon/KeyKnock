//! A secret typed at the console, without showing it.
#![allow(unsafe_code)] // two calls of Windows

use crate::{Result, usage};
use std::io::{IsTerminal, stdin};
use std::sync::{Mutex, Once, PoisonError};
use zeroize::Zeroizing;

/// The system cuts a longer typed line off without a word.
const LONGEST: usize = if cfg!(windows) { 8000 } else if cfg!(target_os = "macos") { 1000 } else { 4000 };

/// How the console was before it stopped showing what is typed. It stays without echo when a program just ends.
static BEFORE: Mutex<Option<Mode>> = Mutex::new(None);

/// `false`: the input is a pipe or a file.
pub fn is_possible() -> Result<bool> {
    if get_mode().is_ok() {
        return Ok(true);
    }
    // the window of Git Bash is a pipe for programs of Windows
    if stdin().is_terminal() { Err(usage("this window can not hide what you type: use PowerShell or Windows Terminal, or send the value through a pipe")) } else { Ok(false) }
}

pub async fn hidden(prompt: &str) -> Result<Zeroizing<String>> {
    static WATCH: Once = Once::new();
    // from here on to the end of kk: where a signal was once listened to, it does not end the program by itself any more
    WATCH.call_once(|| {
        tokio::spawn(async {
            if tokio::signal::ctrl_c().await.is_ok() {
                show_again();
                crate::note("\nkk: cancelled");
                std::process::exit(130);
            }
        });
    });
    crate::note_without_line_end(prompt);
    let mode = get_mode()?;
    let quiet = without_echo(&mode);
    *BEFORE.lock().unwrap_or_else(PoisonError::into_inner) = Some(mode);
    set_mode(&quiet)?;
    let read = tokio::task::spawn_blocking(|| {
        let mut line = Zeroizing::new(String::with_capacity(LONGEST + 1000)); // it does not grow, so no copy is left behind
        stdin().read_line(&mut line).map(|_| line)
    });
    let line = read.await.expect("reading a line does not panic");
    show_again();
    crate::note("");
    let line = line?;
    if line.len() >= LONGEST {
        return Err(usage("too long to type: send it through a pipe"));
    }
    if !line.ends_with('\n') {
        return Err(usage("cancelled")); // the end of the input instead of a line
    }
    Ok(Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned()))
}

fn show_again() {
    if let Some(mode) = BEFORE.lock().unwrap_or_else(PoisonError::into_inner).take() {
        let _ = set_mode(&mode);
    }
}

#[cfg(windows)]
type Mode = u32;

#[cfg(windows)]
fn get_mode() -> std::io::Result<Mode> {
    use std::os::windows::io::AsRawHandle;
    let mut mode = 0;
    // SAFETY: the handle is that of this process, and mode outlives the call
    let done = unsafe { windows_sys::Win32::System::Console::GetConsoleMode(stdin().as_raw_handle(), &mut mode) };
    if done != 0 { Ok(mode) } else { Err(std::io::Error::last_os_error()) }
}

#[cfg(windows)]
fn set_mode(mode: &Mode) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    // SAFETY: the handle is that of this process
    let done = unsafe { windows_sys::Win32::System::Console::SetConsoleMode(stdin().as_raw_handle(), *mode) };
    if done != 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

#[cfg(windows)]
fn without_echo(mode: &Mode) -> Mode {
    use windows_sys::Win32::System::Console::{ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT};
    mode & !ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT
}

#[cfg(unix)]
type Mode = rustix::termios::Termios;

#[cfg(unix)]
fn get_mode() -> std::io::Result<Mode> {
    Ok(rustix::termios::tcgetattr(stdin())?)
}

#[cfg(unix)]
fn set_mode(mode: &Mode) -> std::io::Result<()> {
    Ok(rustix::termios::tcsetattr(stdin(), rustix::termios::OptionalActions::Now, mode)?)
}

#[cfg(unix)]
fn without_echo(mode: &Mode) -> Mode {
    let mut mode = mode.clone();
    mode.local_modes.remove(rustix::termios::LocalModes::ECHO);
    mode
}
