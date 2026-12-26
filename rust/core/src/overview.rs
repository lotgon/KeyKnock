//! What there is in the store and what became of it, for the owner's window. Names and times, no values.

use crate::setup::{self, DEFAULT_CLIENT};
use crate::{AccessEvent, AccessKind, Host, RecordInfo, Result, door::Order, matches};
use chrono::{DateTime, FixedOffset, Local, TimeDelta};
use std::collections::HashMap;
use std::sync::Arc;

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
    /// The time of the first line of the history: nothing is known about before.
    pub since: Option<Time>,
}

impl Host {
    /// The records of our own store. It reads names and descriptions only, so nothing of it is news for the history.
    pub async fn overview(self: &Arc<Self>) -> Result<Overview> {
        let host = self.clone();
        let (mut used, since) = tokio::task::spawn_blocking(move || host.uses()).await??;
        let clients = setup::clients(&self.data)?;
        let order = Order { client: DEFAULT_CLIENT.into(), ..Order::default() };
        let records = self.records_of(&order).await?.into_iter().map(|info| RecordView {
            used: used.remove(&info.name).unwrap_or_default(),
            clients: clients.iter().filter(|(client, reads)| *client != DEFAULT_CLIENT && reads.iter().any(|r| matches(r, &info.name))).map(|(client, _)| client.clone()).collect(),
            info,
        });
        Ok(Overview { records: records.collect(), since })
    }

    fn uses(&self) -> Result<(HashMap<String, RecordUse>, Option<Time>)> {
        let now = Local::now().fixed_offset();
        let (mut all, mut since) = (HashMap::<String, RecordUse>::new(), None);
        self.history.each(|e| {
            since.get_or_insert(e.time);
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
            used.last_read = Some(e);
        })?;
        Ok((all, since))
    }
}
