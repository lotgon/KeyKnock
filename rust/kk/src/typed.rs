//! A secret typed at the console, without showing it.
#![allow(unsafe_code)] // two calls of Windows

use crate::{Result, Stop, usage};
use zeroize::Zeroizing;

/// The system cuts a longer typed line off without a word.
const LONGEST: usize = if cfg!(windows) { 8000 } else if cfg!(target_os = "macos") { 1000 } else { 4000 };

pub async fn hidden(prompt: &str) -> Result<Zeroizing<String>> {
    crate::note_without_line_end(prompt);
    let echo = Echo::off()?;
    let read = tokio::task::spawn_blocking(|| {
        let mut line = Zeroizing::new(String::with_capacity(LONGEST + 2)); // it does not grow, so no copy is left behind
        std::io::stdin().read_line(&mut line).map(|_| line)
    });
    let line = tokio::select! {
        line = read => Some(line.expect("reading a line does not panic")),
        _ = tokio::signal::ctrl_c() => None, // a console stays as it is when a program ends, also without echo
    };
    drop(echo);
    crate::note("");
    let line = line.ok_or(Stop { code: 130, text: "cancelled".into() })??;
    if !line.ends_with('\n') && line.len() < LONGEST {
        return Err(usage("cancelled")); // the end of the input instead of a line
    }
    if line.len() >= LONGEST {
        return Err(usage("too long to type: send it through a pipe"));
    }
    Ok(Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned()))
}

#[cfg(windows)]
struct Echo(windows_sys::Win32::Foundation::HANDLE, u32);

#[cfg(windows)]
impl Echo {
    fn off() -> Result<Echo> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Console::{ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, GetConsoleMode, SetConsoleMode};
        let console = std::io::stdin().as_raw_handle();
        let mut mode = 0;
        // SAFETY: the handle is that of this process, and mode outlives the call
        let done = unsafe { GetConsoleMode(console, &mut mode) != 0 && SetConsoleMode(console, mode & !ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) != 0 };
        if done { Ok(Echo(console, mode)) } else { Err(std::io::Error::last_os_error().into()) }
    }
}

#[cfg(windows)]
impl Drop for Echo {
    fn drop(&mut self) {
        // SAFETY: the handle is that of this process
        unsafe { windows_sys::Win32::System::Console::SetConsoleMode(self.0, self.1) };
    }
}

#[cfg(unix)]
struct Echo(rustix::termios::Termios);

#[cfg(unix)]
impl Echo {
    fn off() -> Result<Echo> {
        use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
        let before = tcgetattr(std::io::stdin()).map_err(std::io::Error::from)?;
        let mut now = before.clone();
        now.local_modes.remove(LocalModes::ECHO);
        tcsetattr(std::io::stdin(), OptionalActions::Flush, &now).map_err(std::io::Error::from)?;
        Ok(Echo(before))
    }
}

#[cfg(unix)]
impl Drop for Echo {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(std::io::stdin(), rustix::termios::OptionalActions::Now, &self.0);
    }
}
