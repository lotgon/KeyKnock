use crate::AccessEvent;
use std::{collections::VecDeque, fs::{File, OpenOptions}, io::{self, BufRead, BufReader, Write}, path::PathBuf, sync::Mutex};

/// Who asked for what and when, one JSON object per line.
pub struct History {
    file: PathBuf,
    writing: Mutex<()>,
}

impl History {
    pub fn new(file: impl Into<PathBuf>) -> History {
        History { file: file.into(), writing: Mutex::new(()) }
    }

    /// When the line can not be saved, the secret must not be given out.
    pub fn add(&self, e: &AccessEvent) -> io::Result<()> {
        let mut line = serde_json::to_vec(e)?;
        line.push(b'\n');
        let _writing = self.writing.lock().unwrap_or_else(|x| x.into_inner());
        let mut file = OpenOptions::new().create(true).append(true).open(&self.file)?;
        file.write_all(&line)?;
        file.sync_all()
    }

    /// From the oldest to the newest. A line that can not be read is left out.
    pub fn each(&self, mut take: impl FnMut(AccessEvent)) -> io::Result<()> {
        let file = match File::open(&self.file) {
            Err(x) if x.kind() == io::ErrorKind::NotFound => return Ok(()),
            other => other?,
        };
        for line in BufReader::new(file).split(b'\n') {
            serde_json::from_slice(&line?).into_iter().for_each(&mut take);
        }
        Ok(())
    }

    /// Newest first. A line that can not be read is left out.
    pub fn last(&self, count: usize) -> io::Result<Vec<AccessEvent>> {
        let file = match File::open(&self.file) {
            Err(x) if x.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            other => other?,
        };
        let mut last = VecDeque::new();
        for line in BufReader::new(file).split(b'\n') {
            last.push_back(line?);
            if last.len() > count {
                last.pop_front();
            }
        }
        Ok(last.iter().rev().filter_map(|line| serde_json::from_slice(line).ok()).collect())
    }
}
