//! The page "Copy of the history" of the settings: where it goes outside this computer.

use crate::look;
use crate::settings::SettingsWindow;
use eframe::egui::Ui;
use keyknock_core::{Failure, Outside, OutsidePlace, SecretRef};
use zeroize::Zeroizing;

const WIDTH: f32 = 330.0;

#[derive(Clone, Copy, Default, PartialEq)]
enum Kind {
    #[default]
    Telegram,
    Hsm,
    Web,
}

/// A token or a key: out of a record of KeyKnock, or typed.
#[derive(Default)]
struct Hidden {
    record: Option<SecretRef>,
    is_typed: bool,
    text: Zeroizing<String>,
}

impl Hidden {
    /// Itself, or the name of its record.
    fn value(&self) -> Zeroizing<String> {
        match &self.record {
            Some(record) => Zeroizing::new(record.to_string()),
            None if self.is_typed => self.text.clone(),
            None => Zeroizing::default(),
        }
    }

    fn show(&mut self, ui: &mut Ui, name: &str, records: &[SecretRef]) {
        const TYPED: &str = "Type it here";
        let chosen = self.record.as_ref().map_or_else(|| if self.is_typed { TYPED.into() } else { "Choose a record of KeyKnock".into() }, SecretRef::short);
        look::list(ui, name, &chosen, WIDTH, |ui| {
            for record in records {
                if ui.selectable_label(self.record.as_ref() == Some(record), record.short()).clicked() {
                    *self = Hidden { record: Some(record.clone()), ..Hidden::default() };
                }
            }
            if ui.selectable_label(self.is_typed, TYPED).clicked() {
                (self.record, self.is_typed) = (None, true);
            }
        });
        if self.is_typed {
            ui.horizontal(|ui| look::hidden_field(ui, "Value", &mut self.text, WIDTH));
        }
    }
}

/// What the owner types while it is off.
#[derive(Default)]
pub struct OutsideForm {
    kind: Kind,
    token: Hidden,
    chat: String,
    /// Every line to Telegram.
    all: bool,
    server: String,
    key: Hidden,
    /// It can hold a secret, but the owner has to see whether it is right.
    address: Zeroizing<String>,
    header: Zeroizing<String>,
    heartbeat: Zeroizing<String>,
}

impl OutsideForm {
    fn place(&self) -> OutsidePlace {
        match self.kind {
            Kind::Telegram => OutsidePlace::telegram(&self.token.value(), &self.chat, self.all),
            Kind::Hsm => OutsidePlace::hsm(&self.server, &self.key.value()),
            Kind::Web => OutsidePlace::web(&self.address, &self.header),
        }
    }

    /// HSM notices the silence itself.
    fn heartbeat(&self) -> Zeroizing<String> {
        if self.kind == Kind::Hsm { Zeroizing::default() } else { self.heartbeat.clone() }
    }

    fn show(&mut self, ui: &mut Ui, records: &[SecretRef]) {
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
                row(ui, "Address", &mut self.server, false);
                self.key.show(ui, "Access key", records);
                look::hint(ui, "A server of Hierarchical Sensor Monitoring, such as https://hsm.example.com, and an access key of one of its products. The key only has to send data and to add sensors.");
                look::hint(ui, "It gets four sensors in the folder KeyKnock: \"History\" with every line, \"Changes\" with only the changed secrets, permissions and settings, \"Backup\" with the size of the last backup, red when one failed or none was made for two days, and \"Alive\" every five minutes. Which of them warns you, and where, you set there.");
                return;
            }
            Kind::Telegram => {
                self.token.show(ui, "Bot token", records);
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
    failure(ui, "The history", &outside.error);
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

    pub(crate) fn outside(&mut self, ui: &mut Ui) {
        let outside = self.host.outside();
        let working = self.work.is_running();
        let buttons: &[&str] = if outside.is_some() { &[] } else { &["Send a test and switch on"] };
        let mut pressed = look::bottom(ui, &self.work.line, working, buttons).is_some();
        look::page(ui, "Copy of the history", working, |ui| {
            ui.label("New lines of the history also go to a place outside this computer. Who gets hold of a password here can delete the traces here, but not there.");
            look::hint(ui, "No secret value is ever sent. But that place learns the names of your secrets, programs, servers and folders, and what a program says it needs them for.");
            ui.add_space(6.0);
            match &outside {
                Some(outside) => pressed = state(ui, outside),
                None => self.outside_form.show(ui, &self.records),
            }
            if outside.is_none() && self.outside_form.kind == Kind::Telegram {
                look::hint(ui, "Your phone has the message at once. But a program that steals the token from this computer could delete messages of the bot in the chat for two days. A web address that only takes lines is stronger.");
            }
        });
        if !pressed {
            return;
        }
        let host = self.host.clone();
        if outside.is_some() {
            return self.work.start(&self.link, ui, "Sending the last lines...", async move { host.switch_off_outside().await }, |w, arrived| {
                let last = if arrived { "" } else { " The place was not told: the last lines did not get there." };
                w.work.note(format!("The history stays on this computer only.{last}"));
            });
        }
        let (place, heartbeat) = (self.outside_form.place(), self.outside_form.heartbeat());
        self.work.start(&self.link, ui, "Sending a test...", async move { host.switch_on_outside(place, &heartbeat).await }, |w, ()| {
            w.outside_form = OutsideForm::default();
            w.work.note("Done. The first message has to be there now: look whether you see it.");
        });
    }
}
