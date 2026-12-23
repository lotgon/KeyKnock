//! KeyKnock's own log, keyknock.log in the data folder: what it started, what failed and why.
//! Never a secret value: only texts written here and error messages, which carry no values.

use crate::DataFolder;
use std::{fs, io::Write, path::PathBuf, sync::Mutex};

const MAX_SIZE: u64 = 2_000_000;
static FILE: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Starts writing to keyknock.log in this folder; the previous file is kept as keyknock.log.old when large.
pub fn open(data: &DataFolder) {
    let file = data.app_log_file();
    let _ = data.create(); // with its access rights, before anything is in it
    if file.metadata().is_ok_and(|m| m.len() > MAX_SIZE) {
        let _ = fs::rename(&file, file.with_extension("log.old"));
    }
    *FILE.lock().unwrap_or_else(|x| x.into_inner()) = Some(file);
}

pub fn info(text: &str) {
    write("INFO ", text);
}

pub fn warn(text: &str) {
    write("WARN ", text);
}

pub fn error(text: &str, x: &dyn std::error::Error) {
    write("ERROR", &format!("{text}: {x}"));
}

fn write(level: &str, text: &str) {
    let file = FILE.lock().unwrap_or_else(|x| x.into_inner());
    if let Some(file) = &*file {
        let line = format!("{} {level} {}\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f"), text.replace('\n', "\n    "));
        // a full disk must not stop KeyKnock
        let _ = fs::OpenOptions::new().create(true).append(true).open(file).and_then(|mut f| f.write_all(line.as_bytes()));
    }
}
