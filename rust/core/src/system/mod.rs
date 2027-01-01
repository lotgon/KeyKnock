//! What every operating system does in its own way. The only place with `unsafe` code.

#[cfg_attr(windows, path = "windows.rs")]
#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
mod this;
#[cfg(unix)]
mod unix;

use std::path::PathBuf;

pub use this::{app_icon, identity, listens, pid_of_connection, process};
#[cfg(unix)]
pub use unix::{Leash, create_private_folder, protect, unprotect};
#[cfg(windows)]
pub use this::{Leash, agent_pipe, create_private_folder, pid_of_pipe, protect, unprotect};

/// The picture in the file of a program: a square, four bytes a point (red, green, blue, alpha).
#[derive(Debug, PartialEq)]
pub struct AppIcon {
    pub side: usize,
    pub rgba: Vec<u8>,
}

/// A process as the system describes it.
#[derive(Debug)]
pub struct Process {
    /// `None`: it may not be looked at, or it ended.
    pub path: Option<PathBuf>,
    /// In a unit of the system: only for "earlier or later".
    pub started: u64,
    /// Ended, but its number is still held.
    pub ended: bool,
    pub parent: u32,
}
