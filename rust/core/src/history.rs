use crate::AccessEvent;
use std::{collections::VecDeque, fs::{File, OpenOptions}, io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write}, path::PathBuf, sync::Mutex};

/// `None`: it can not be read. And where the one after it begins.
type NextLine = (Option<AccessEvent>, u64);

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

    /// Where the next line begins.
    pub(crate) fn size(&self) -> io::Result<u64> {
        let _writing = self.writing.lock().unwrap_or_else(|x| x.into_inner());
        match self.file.metadata() {
            Err(x) if x.kind() == io::ErrorKind::NotFound => Ok(0),
            other => Ok(other?.len()),
        }
    }

    /// The next lines from this position, with where each ends. A line that can not be read is `None`. No list: the file is shorter.
    pub(crate) fn after(&self, position: u64, most: usize) -> io::Result<Option<Vec<NextLine>>> {
        let size = self.size()?; // whole lines only
        if size < position {
            return Ok(None);
        }
        let mut lines = vec![];
        if size > position {
            let mut file = File::open(&self.file)?;
            file.seek(SeekFrom::Start(position))?;
            let (mut file, mut end) = (BufReader::new(file.take(size - position)), position);
            while lines.len() < most {
                let mut line = vec![];
                let count = file.read_until(b'\n', &mut line)?;
                if count == 0 {
                    break;
                }
                end += count as u64;
                lines.push((serde_json::from_slice(&line).ok(), end));
            }
        }
        Ok(Some(lines))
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
