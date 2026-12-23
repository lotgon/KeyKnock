//! KeyKnock without windows. The files it reads and writes are the same as those of the C# version (`src/`).

mod access_event;
mod backup_file;
mod crypto;
mod env_file;
mod gate;
mod history;
mod locks;
mod output_mask;
mod permission;
mod record;

pub use access_event::{AccessEvent, AccessKind, Upcoming, one_line};
pub use backup_file::{BackupContent, BackupFile};
pub use env_file::{EnvLine, looks_secret, parse_env, parse_env_line, rewrite_env};
pub use gate::{Verdict, judge};
pub use history::History;
pub use locks::{KeyLock, StoreKey, StoreLocks, phrase};
pub use output_mask::OutputMask;
pub use permission::{Permission, company};
pub use record::{SecretRef, matches};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("These are not the words of the recovery phrase.")]
    WrongPhrase,
    #[error("Wrong owner password.")]
    WrongPassword,
    #[error("{0}")]
    Damaged(&'static str),
    #[error("bad record name '{0}': use company/service or company/service#field, in lower case, such as acme/jira-viewer#password")]
    BadRecordName(String),
}

pub type Result<T> = std::result::Result<T, Error>;
