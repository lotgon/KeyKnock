//! What there is in the store and what became of it, for the owner's window. Names and times, no values.

use crate::setup::{self, DEFAULT_CLIENT};
use crate::ssh_servers::{self, Signed, SshKeyView};
use crate::{AccessEvent, AccessKind, Host, RecordInfo, Result, door::Order, matches, permission::Signs};
use chrono::{DateTime, FixedOffset, Local, TimeDelta};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Arc;

/// So many uses of SSH keys are shown.
const MOST_SSH: usize = 2000;

type Time = DateTime<FixedOffset>;

/// The history of one record.
#[derive(Clone, Debug, Default)]
pub struct RecordUse {
    pub last_read: Option<AccessEvent>,
    pub reads_in_week: usize,
    pub reads_in_month: usize,
    pub last_change: Option<Time>,
}

#[derive(Clone, Debug)]
pub struct RecordView {
    pub info: RecordInfo,
    pub used: RecordUse,
    /// The restricted clients that may read it. `default` may read everything.
    pub clients: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Overview {
    /// Sorted by name.
    pub records: Vec<RecordView>,
    pub ssh_keys: Vec<SshKeyView>,
    /// Every use of an SSH key, also a refused one, the newest first.
    pub ssh_uses: Vec<AccessEvent>,
    /// The time of the first line of the history: nothing is known about before.
    pub since: Option<Time>,
}

/// What the history tells.
#[derive(Default)]
struct Uses {
    records: HashMap<String, RecordUse>,
    /// The newest of each kind of login and signature.
    signed: Vec<Signed>,
    /// The oldest first.
    ssh: VecDeque<AccessEvent>,
    since: Option<Time>,
}

impl Host {
    /// The records of our own store. It reads names and descriptions only, so nothing of it is news for the history.
    /// `home`: the home folder of this user, for the servers of the SSH keys.
    pub async fn overview(self: &Arc<Self>, home: &Path) -> Result<Overview> {
        let host = self.clone();
        let Uses { records: mut used, mut signed, mut ssh, since } = tokio::task::spawn_blocking(move || host.uses()).await??;
        let clients = setup::clients(&self.data)?;
        // also in the lines from before the owner gave a name
        let names = self.ssh_server_names();
        signed.iter_mut().for_each(|s| s.signs.call(&names));
        ssh.iter_mut().filter_map(|e| e.signs.as_mut()).for_each(|signs| signs.call(&names));
        let order = Order { client: DEFAULT_CLIENT.into(), ..Order::default() };
        let records = self.records_of(&order).await?;
        let ssh_keys = ssh_servers::in_home(home, &records, signed);
        let records = records.into_iter().map(|info| RecordView {
            used: used.remove(&info.name).unwrap_or_default(),
            clients: clients.iter().filter(|(client, reads)| *client != DEFAULT_CLIENT && reads.iter().any(|r| matches(r, &info.name))).map(|(client, _)| client.clone()).collect(),
            info,
        });
        Ok(Overview { records: records.collect(), ssh_keys, ssh_uses: ssh.into_iter().rev().collect(), since })
    }

    /// The servers that somebody has logged in to through KeyKnock: their keys, and the names they had in known_hosts.
    pub(crate) fn servers_seen(&self) -> Result<Vec<(String, String)>> {
        let logins = self.uses()?.signed.into_iter().filter_map(|s| match s.signs {
            Signs::Login { host_key, host, .. } if !host_key.is_empty() => Some((host_key, host)),
            _ => None,
        });
        Ok(logins.collect())
    }

    fn uses(&self) -> Result<Uses> {
        let now = Local::now().fixed_offset();
        let Uses { records: mut all, mut signed, mut ssh, mut since } = Uses::default();
        self.history.each(|e| {
            since.get_or_insert(e.time);
            // a question is followed by what became of it, and a permission that was taken back is no use
            if e.signs.is_some() && !matches!(e.kind, AccessKind::Ask | AccessKind::Allowed | AccessKind::AllowedByGrant | AccessKind::TakenBack) {
                if ssh.len() == MOST_SSH {
                    ssh.pop_front();
                }
                ssh.push_back(e.clone());
            }
            if !e.server.is_empty() || !matches!(e.kind, AccessKind::Read | AccessKind::Write) {
                return;
            }
            let used = all.entry(e.secret.clone()).or_default();
            if e.kind == AccessKind::Write {
                used.last_change = Some(e.time);
                return;
            }
            used.reads_in_week += usize::from(now - e.time < TimeDelta::days(7));
            used.reads_in_month += usize::from(now - e.time < TimeDelta::days(30));
            if let Some(signs) = &e.signs {
                match signed.iter_mut().find(|s| s.record == e.secret && s.signs == *signs) {
                    Some(last) => (last.time, last.signs) = (e.time, signs.clone()),
                    None => signed.push(Signed { record: e.secret.clone(), signs: signs.clone(), time: e.time }),
                }
            }
            used.last_read = Some(e);
        })?;
        Ok(Uses { records: all, signed, ssh, since })
    }
}
