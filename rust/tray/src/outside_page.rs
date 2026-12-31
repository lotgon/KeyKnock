//! The page "Audit log" of the settings: where it goes outside this computer.

use crate::look;
use crate::settings::{Doing, Page, SettingsWindow};
use eframe::egui::Ui;
use keyknock_core::{Failure, Outside, OutsidePlace, SecretRef};
use zeroize::Zeroizing;

const WIDTH: f32 = 330.0;
const BOT_TOKEN: &str = "Bot token";
const ACCESS_KEY: &str = "Access key";

#[derive(Clone, Copy, Default, PartialEq)]
enum Kind {
    #[default]
    Telegram,
    Hsm,
    Web,
}

/// What was done in a list of the records.
enum Chosen {
    /// A record, with its site.
    Record(String),
    /// None of them.
    New,
}

/// A list of the records a token or a key can come from.
fn choose(ui: &mut Ui, name: &str, chosen: &mut Option<SecretRef>, records: &[(SecretRef, String)]) -> Option<Chosen> {
    let mut done = None;
    look::list(ui, name, &chosen.as_ref().map_or("Choose a record of KeyKnock".into(), SecretRef::short), WIDTH, |ui| {
        if ui.selectable_label(false, "Add a new one...").clicked() {
            done = Some(Chosen::New);
        }
        ui.separator();
        for (record, site) in records {
            if ui.selectable_label(chosen.as_ref() == Some(record), record.short()).clicked() {
                *chosen = Some(record.clone());
                done = Some(Chosen::Record(site.clone()));
            }
        }
    });
    done
}

/// A token or a key that is not in KeyKnock yet.
pub(crate) struct NewSecret {
    /// "Bot token" or "Access key".
    what: &'static str,
    from: String,
    name: String,
    about: String,
    site: String,
    value: Zeroizing<String>,
}

impl NewSecret {
    fn record(&self) -> String {
        let (from, name) = (self.from.trim(), self.name.trim());
        if from.is_empty() { name.into() } else { format!("{from}/{name}") }
    }
}

/// What the owner types while it is off.
#[derive(Default)]
pub struct OutsideForm {
    kind: Kind,
    token: Option<SecretRef>,
    chat: String,
    /// Every line to Telegram.
    all: bool,
    server: String,
    key: Option<SecretRef>,
    /// It can hold a secret, but the owner has to see whether it is right.
    address: Zeroizing<String>,
    header: Zeroizing<String>,
    heartbeat: Zeroizing<String>,
}

impl OutsideForm {
    fn place(&self) -> OutsidePlace {
        let name = |record: &Option<SecretRef>| record.as_ref().map_or(String::new(), SecretRef::to_string);
        match self.kind {
            Kind::Telegram => OutsidePlace::telegram(&name(&self.token), &self.chat, self.all),
            Kind::Hsm => OutsidePlace::hsm(&self.server, &name(&self.key)),
            Kind::Web => OutsidePlace::web(&self.address, &self.header),
        }
    }

    /// HSM notices the silence itself.
    fn heartbeat(&self) -> Zeroizing<String> {
        if self.kind == Kind::Hsm { Zeroizing::default() } else { self.heartbeat.clone() }
    }

    /// What has to be added to KeyKnock first.
    fn show(&mut self, ui: &mut Ui, records: &[(SecretRef, String)]) -> Option<NewSecret> {
        let mut new = None;
        let form = |(what, name, site): (&'static str, &str, String)| NewSecret { what, from: String::new(), name: name.into(), about: String::new(), site, value: Zeroizing::default() };
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.kind, Kind::Telegram, "Telegram");
            ui.radio_value(&mut self.kind, Kind::Hsm, "HSM");
            ui.radio_value(&mut self.kind, Kind::Web, "Web address");
        });
        let row = |ui: &mut Ui, name: &str, text: &mut String, is_hidden: bool| {
            let field = if is_hidden { look::hidden_field } else { look::field };
            ui.horizontal(|ui| field(ui, name, text, WIDTH));
        };
        match self.kind {
            Kind::Web => {
                row(ui, "Address", &mut self.address, false);
                row(ui, "Header", &mut self.header, true);
                look::hint(ui, "Every line is posted there as JSON. The header can stay empty, or be such as Authorization: Bearer ...");
            }
            Kind::Hsm => {
                // a key that knows its site brings the address along
                match choose(ui, ACCESS_KEY, &mut self.key, records) {
                    Some(Chosen::New) => new = Some((ACCESS_KEY, "hsm-access-key", self.server.trim().to_owned())),
                    Some(Chosen::Record(site)) if !site.is_empty() => self.server = site,
                    _ => {}
                }
                row(ui, "Address", &mut self.server, false);
                look::hint(ui, "A server of Hierarchical Sensor Monitoring, such as https://hsm.example.com, and an access key of one of its products. The key only has to send data and to add sensors.");
                look::hint(ui, "It gets four sensors in the folder KeyKnock: \"History\" with every line, \"Changes\" with only the changed secrets, permissions and settings, \"Backup\" with the size of the last backup, red when one failed or none was made for two days, and \"Alive\" every five minutes. Which of them warns you, and where, you set there.");
                return new.map(form);
            }
            Kind::Telegram => {
                if let Some(Chosen::New) = choose(ui, BOT_TOKEN, &mut self.token, records) {
                    new = Some((BOT_TOKEN, "telegram-bot-token", "https://api.telegram.org".into()));
                }
                row(ui, "Chat", &mut self.chat, false);
                look::hint(ui, "1. In Telegram write /newbot to @BotFather: it gives you the token. 2. Open your new bot and press Start. The chat can stay empty: KeyKnock finds yours.");
                ui.checkbox(&mut self.all, "Every line, also the secrets that programs read");
                look::hint(ui, "Without it only what you have to look at: refusals, errors, a backup that failed, permissions that last, changed secrets and settings.");
            }
        }
        row(ui, "Heartbeat", &mut self.heartbeat, false);
        look::hint(ui, if self.kind == Kind::Web {
            "Can stay empty: then the address above gets it. Every five minutes KeyKnock says that it runs. Have an alarm made there when that stops."
        } else {
            "Can stay empty. An address that KeyKnock asks for every five minutes, from a service that warns you when that stops: KeyKnock can not tell you itself that it does not run any more."
        });
        new.map(form)
    }
}

fn failure(ui: &mut Ui, what: &str, failure: &Option<Failure>) {
    match failure {
        Some(Failure { text, lasts: true }) => look::problem(ui, format!("{what} does not get through: {text}")),
        Some(Failure { text, .. }) => look::notable(ui, format!("{what} did not get through just now, KeyKnock tries it again: {text}")),
        None => {}
    }
}

/// `true`: switch it off.
fn state(ui: &mut Ui, outside: &Outside) -> bool {
    ui.label(look::bold(format!("On: {}", outside.place)));
    if outside.error.is_none() {
        ui.label(if outside.is_waiting { "Sending..." } else { "Everything was sent." });
    }
    if let Some(record) = &outside.record {
        ui.label(format!("Its key is in the record {record}. When you change it there, KeyKnock takes the new one."));
    }
    failure(ui, "The audit log", &outside.error);
    if outside.error.is_some() {
        look::hint(ui, "Nothing is lost: the lines wait in the history of this computer. Programs get their secrets meanwhile.");
    }
    ui.label(match &outside.heartbeat {
        Some(address) => format!("Heartbeat every five minutes: {address}"),
        None => "No heartbeat: nobody notices when KeyKnock does not run.".into(),
    });
    failure(ui, "The heartbeat", &outside.heartbeat_error);
    ui.add_space(4.0);
    let pressed = ui.button("Switch off").clicked();
    look::hint(ui, "For another place switch it off first. That is the last line the old place gets.");
    pressed
}

impl SettingsWindow {
    pub(crate) fn load_records(&mut self, ui: &Ui) {
        let host = self.host.clone();
        self.work.start(&self.link, ui, "", async move { host.records_for_outside().await }, |w, records| w.records = records);
    }

    /// Saves a token or a key in the store, and goes on with it.
    pub(crate) fn new_secret(&mut self, ui: &mut Ui) {
        let working = self.work.is_running();
        let pressed = look::bottom(ui, &self.work.line, working, &["Save", "Cancel"]);
        let Doing::NewSecret(form) = &mut self.doing else { return };
        let mut entered = false;
        look::page(ui, &format!("Add to KeyKnock: {}", form.what.to_lowercase()), working, |ui| {
            ui.label("It is saved in KeyKnock like every other secret, encrypted and in the backups. These settings keep only its name.");
            ui.add_space(4.0);
            ui.horizontal(|ui| look::field(ui, "From", &mut form.from, WIDTH));
            look::hint(ui, "The company or person it belongs to, such as acme. It can stay empty.");
            ui.horizontal(|ui| look::field(ui, "Name", &mut form.name, WIDTH));
            let record = form.record();
            match record.parse::<SecretRef>() {
                Ok(r) if r.place.is_none() => look::hint(ui, format!("It is saved as {record}.")),
                _ => look::problem(ui, "Both are letters, digits, \"-\", \"_\" and \".\", such as acme and hsm-access-key."),
            }
            ui.horizontal(|ui| look::field(ui, "Description", &mut form.about, WIDTH));
            look::hint(ui, "What it is for, so that you know it later. It can stay empty, and it is no secret.");
            ui.horizontal(|ui| look::field(ui, "Site", &mut form.site, WIDTH));
            look::hint(ui, "The address where it is used, such as https://hsm.example.com. KeyKnock fills it in when you choose this record.");
            entered = ui.horizontal(|ui| look::hidden_field(ui, form.what, &mut form.value, WIDTH)).inner.1;
        });
        if pressed == Some(1) {
            return self.go(Page::Outside);
        }
        if pressed != Some(0) && !entered {
            return;
        }
        if form.value.trim().is_empty() {
            self.work.line = (format!("The {} is missing.", form.what.to_lowercase()), true);
            return;
        }
        let (host, record, about, site, value, what) = (self.host.clone(), form.record(), form.about.clone(), form.site.clone(), form.value.clone(), form.what);
        let work = async move {
            let added = host.add_record(&record, &about, &site, &value).await?;
            Ok((added, host.records_for_outside().await?))
        };
        self.work.start(&self.link, ui, "Saving...", work, move |w, (added, records)| {
            w.go(Page::Outside);
            let site = records.iter().find(|(record, _)| *record == added).map(|(_, site)| site.clone()).unwrap_or_default();
            if what == ACCESS_KEY && !site.is_empty() {
                w.outside_form.server = site;
            }
            w.records = records;
            w.work.note(format!("Saved in KeyKnock as {}.", added.short()));
            *(if what == ACCESS_KEY { &mut w.outside_form.key } else { &mut w.outside_form.token }) = Some(added);
        });
    }

    pub(crate) fn outside(&mut self, ui: &mut Ui) {
        let outside = self.host.outside();
        let working = self.work.is_running();
        let buttons: &[&str] = if outside.is_some() { &[] } else { &["Send a test and switch on"] };
        let mut pressed = look::bottom(ui, &self.work.line, working, buttons).is_some();
        let mut new = None;
        look::page(ui, "Audit log", working, |ui| {
            ui.label("New lines of the history also go to a place outside this computer. Who gets hold of a password here can delete the traces here, but not there.");
            look::hint(ui, "No secret value is ever sent. But that place learns the names of your secrets, programs, servers and folders, and what a program says it needs them for.");
            ui.add_space(6.0);
            match &outside {
                Some(outside) => pressed = state(ui, outside),
                None => new = self.outside_form.show(ui, &self.records),
            }
            if outside.is_none() && self.outside_form.kind == Kind::Telegram {
                look::hint(ui, "Your phone has the message at once. But a program that steals the token from this computer could delete messages of the bot in the chat for two days. A web address that only takes lines is stronger.");
            }
        });
        if let Some(new) = new {
            (self.doing, self.work.line) = (Doing::NewSecret(new), Default::default());
            return;
        }
        if !pressed {
            return;
        }
        let host = self.host.clone();
        if outside.is_some() {
            return self.work.start(&self.link, ui, "Sending the last lines...", async move { host.switch_off_outside().await }, |w, arrived| {
                let last = if arrived { "" } else { " The place was not told: the last lines did not get there." };
                w.work.note(format!("The audit log is off: the history stays on this computer only.{last}"));
            });
        }
        let missing = match self.outside_form.kind {
            Kind::Telegram => self.outside_form.token.is_none().then_some(BOT_TOKEN),
            Kind::Hsm => self.outside_form.key.is_none().then_some(ACCESS_KEY),
            Kind::Web => None,
        };
        if let Some(what) = missing {
            self.work.line = (format!("{what}: choose its record in the list, or add a new one there."), true);
            return;
        }
        let (place, heartbeat) = (self.outside_form.place(), self.outside_form.heartbeat());
        self.work.start(&self.link, ui, "Sending a test...", async move { host.switch_on_outside(place, &heartbeat).await }, |w, ()| {
            w.outside_form = OutsideForm::default();
            w.work.note("Done. The first message has to be there now: look whether you see it.");
        });
    }
}
