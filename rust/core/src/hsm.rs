//! HSM (Hierarchical Sensor Monitoring) as the place for the copy of the history: a server that shows sensors and warns when one
//! turns bad or falls silent. Its access key only adds values, so nobody can take a line back with it.

use crate::outside::{COMPUTER, HTTP, cut, send};
use crate::{BackupState, Error, Result, one_line};
use chrono::{DateTime, FixedOffset, SecondsFormat, Utc};
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

type Time = DateTime<FixedOffset>;

// the numbers of its API
pub const OK: u8 = 1;
const WARNING: u8 = 2;
pub const ERROR: u8 = 3;
const BOOL: u8 = 0;
const DOUBLE: u8 = 2;
const STRING: u8 = 3;
const BYTES: u8 = 1;
/// Of a .NET TimeSpan.
const TICKS_IN_A_MINUTE: u64 = 60 * 10_000_000;

#[derive(Clone, Serialize, Deserialize)]
pub struct Hsm {
    pub address: String,
    /// The access key of a product.
    pub key: Zeroizing<String>,
}

impl Hsm {
    async fn post(&self, what: &str, body: Value) -> Result<()> {
        let mut key = HeaderValue::from_str(&self.key).map_err(|_| Error::BadInput("This is not an access key.".into()))?;
        key.set_sensitive(true);
        match send(HTTP.post(format!("{}/api/sensors/{what}", self.address.trim_end_matches('/'))).header("Key", key).json(&body)).await? {
            (200..300, _) => Ok(()),
            // it says which right the key does not have
            (status, why) if status == 406 && why.len() < 300 => Err(Error::State(format!("HSM says: {}", one_line(&why)))),
            (status, _) => Err(Error::State(format!("it answered with status {status}"))),
        }
    }

    fn path(sensor: &str) -> String {
        format!("KeyKnock/{}/{sensor}", COMPUTER.replace(['/', '\\'], "-"))
    }

    async fn value(&self, kind: &str, sensor: &str, value: Value, time: Time, status: u8, comment: &str) -> Result<()> {
        let time = time.with_timezone(&Utc).to_rfc3339_opts(SecondsFormat::Millis, true);
        self.post(kind, json!({ "path": Self::path(sensor), "value": value, "time": time, "status": status, "comment": cut(comment) })).await
    }

    /// Tells it what the sensors are. Only when the copy is switched on: later the owner may have changed the rules there.
    pub async fn register(&self) -> Result<()> {
        let sensor = |name, kind: u8, about| json!({ "path": Self::path(name), "sensorType": kind, "description": about });
        self.post("addOrUpdate", sensor("History", STRING, "Every request for a secret and what became of it. No values.")).await?;
        self.post("addOrUpdate", sensor("Changes", STRING, "What changed: secrets, permissions that last, settings, rules. Each is in History too. No values.")).await?;
        let silent = |minutes: u64, text: &str, is_off: bool| (minutes * TICKS_IN_A_MINUTE, json!({ "status": ERROR, "template": format!("$product: {text} ($path)"), "icon": "\u{23f0}", "isDisabled": is_off }));
        let mut backup = sensor("Backup", DOUBLE, "Size of the last backup. Error: the last try failed, or it is too old.");
        backup["originalUnit"] = BYTES.into();
        let mut alive = sensor("Alive", BOOL, "Comes every five minutes while KeyKnock runs. The warning is off, because a computer sleeps at night.");
        (backup["ttl"], backup["ttlAlert"]) = as_json(silent(48 * 60, "no backup of KeyKnock for two days", false));
        (alive["ttl"], alive["ttlAlert"]) = as_json(silent(15, "KeyKnock does not run", true));
        self.post("addOrUpdate", backup).await?;
        self.post("addOrUpdate", alive).await
    }

    /// `is_change`: also in the sensor that holds only such lines, where they are not lost among the reads.
    pub async fn line(&self, text: &str, time: Time, status: u8, is_change: bool) -> Result<()> {
        if is_change {
            self.value("string", "Changes", text.into(), time, status, "").await?;
        }
        self.value("string", "History", text.into(), time, status, "").await
    }

    pub async fn alive(&self, now: Time) -> Result<()> {
        self.value("bool", "Alive", true.into(), now, OK, concat!("KeyKnock ", env!("CARGO_PKG_VERSION"))).await
    }

    /// `None`: backups are off. `stays_old`: see [`crate::outside::OldBackup`].
    pub async fn backup(&self, backup: Option<&BackupState>, stays_old: bool, now: Time) -> Result<()> {
        let Some(backup) = backup else { return self.value("double", "Backup", 0.into(), now, WARNING, "Backups are off").await };
        let size = match &backup.last_file {
            Some(file) => tokio::fs::metadata(file).await.map_or(0, |m| m.len()),
            None => 0,
        };
        let is_bad = backup.error.is_some() || stays_old;
        // of a good one its own time: a start of KeyKnock is no new backup
        let time = if is_bad { now } else { backup.last.unwrap_or(now) };
        // with the date: it is still there tomorrow, when "today" is wrong
        let mut comment = backup.last.map_or("No backup yet".into(), |last| format!("Last backup: {}", last.format("%Y-%m-%d %H:%M")));
        if let Some(error) = &backup.error {
            comment += &format!(", then FAILED: {}", one_line(error));
        } else if stays_old {
            comment += ", too OLD";
        }
        self.value("double", "Backup", size.into(), time, if is_bad { ERROR } else { OK }, &comment).await
    }
}

fn as_json((ticks, alert): (u64, Value)) -> (Value, Value) {
    (ticks.into(), alert)
}
