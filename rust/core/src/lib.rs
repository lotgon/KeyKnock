//! KeyKnock without windows. The files it reads and writes are still those of the first version, which was written in C#.

mod access_event;
mod backup_file;
mod backups;
mod bao_client;
mod bao_server;
mod caller;
mod changes;
mod crypto;
mod data_folder;
mod door;
mod env_file;
mod gate;
mod hang;
mod history;
mod host;
mod hsm;
mod keepass_file;
mod locks;
pub mod log;
mod new_token;
mod output_mask;
mod outside;
mod overview;
mod permission;
mod questions;
mod readable_copy;
mod record;
mod recovery;
pub mod server;
mod servers;
pub mod setup;
pub mod ssh;
mod ssh_agent;
mod ssh_servers;
mod system;
mod terminal;
pub mod texts;

pub use access_event::{AccessEvent, AccessKind, Reported, one_line};
pub use backup_file::{BackupContent, BackupFile};
pub use backups::BackupState;
pub use bao_client::BaoClient;
pub use bao_server::BaoServer;
pub use caller::Caller;
pub use changes::{Change, AuditLogTo, ChangeLine, ChangeOutcome, ChangeQuestion};
pub use data_folder::{DataFolder, Settings};
pub use door::{Door, Order, ReadOutcome, RecordInfo, ServerRecords, VarCheck, VarState};
pub use env_file::{EnvLine, Notes, changes_what_runs, description_from, has_secret_line, looks_secret, parse_env, parse_env_line, rewrite_env, unclear_env_lines};
pub use gate::{Verdict, judge};
pub use history::History;
pub use host::{Host, Reply, Ui};
pub use keepass_file::{Entry as KeePassEntry, read as read_keepass_file, write as write_keepass_file};
pub use locks::{KeyLock, StoreKey, StoreLocks, phrase};
pub use new_token::{GitHubSecret, NewToken, Stage, TokenAnswer, TokenKind, TokenOutcome, TokenQuestion};
pub use output_mask::OutputMask;
pub use outside::{Failure, Outside, Place as OutsidePlace};
pub use overview::{Overview, RecordUse, RecordView};
pub use permission::{Permission, Signs, company};
pub use questions::{Answer, ReadQuestion, Waits};
pub use readable_copy::ReadableCopy;
pub use record::{SecretRef, matches};
pub use recovery::RECOVERY_PHRASE;
pub use servers::{ServerCheck, ServerInfo};
pub use ssh_agent::old_config as old_ssh_config;
pub use ssh_servers::{SshKeyView, SshServer};
pub use system::{AppIcon, app_icon};

/// The messages are for the owner and hold no secret value.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("These are not the words of the recovery phrase.")]
    WrongPhrase,
    #[error("Wrong owner password.")]
    WrongPassword,
    /// Somebody changed the owner's password on the OpenBao page.
    #[error("OpenBao has another owner password than KeyKnock. Your recovery phrase sets it right.")]
    OtherPassword,
    #[error("{0}")]
    Damaged(&'static str),
    #[error("bad record name '{0}': use company/service or company/service#field, such as acme/jira-viewer#password, and work@acme/jira for one on the server work")]
    BadRecordName(String),
    /// What was asked for makes no sense. Nothing was done.
    #[error("{0}")]
    BadInput(String),
    /// It can not be done now.
    #[error("{0}")]
    State(String),
    #[error("{0}")]
    File(String),
    /// OpenBao answered with an error.
    #[error("{message}")]
    Bao { status: u16, message: String },
    #[error("no answer: {0}")]
    Connection(String),
}

impl Error {
    pub(crate) fn status(&self) -> Option<u16> {
        if let Error::Bao { status, .. } = self { Some(*status) } else { None }
    }
}

impl From<std::io::Error> for Error {
    fn from(x: std::io::Error) -> Error {
        Error::File(x.to_string())
    }
}

impl From<reqwest::Error> for Error {
    fn from(x: reqwest::Error) -> Error {
        Error::Connection(last_cause(&x))
    }
}

/// It says what happened: "connection refused".
fn last_cause(x: &dyn std::error::Error) -> String {
    let mut cause = x;
    while let Some(next) = cause.source() {
        cause = next;
    }
    cause.to_string()
}

/// A task beside the caller failed, which is a mistake in KeyKnock, or KeyKnock ends just now.
impl From<tokio::task::JoinError> for Error {
    fn from(x: tokio::task::JoinError) -> Error {
        Error::State(if x.is_cancelled() { "KeyKnock stopped answering, its history says what was done (it was closed)".into() } else { x.to_string() })
    }
}

pub type Result<T> = std::result::Result<T, Error>;
