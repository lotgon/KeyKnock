//! The page "Copy of the history" of the settings: where it goes outside this computer.

use crate::look;
use crate::settings::SettingsWindow;
use eframe::egui::Ui;
use keyknock_core::{Outside, OutsidePlace};
use zeroize::Zeroizing;

const WIDTH: f32 = 330.0;

/// What the owner types while it is off.
#[derive(Default)]
pub struct OutsideForm {
    to_web: bool,
    token: Zeroizing<String>,
    chat: String,
    /// It can hold a secret, but the owner has to see whether it is right.
    address: Zeroizing<String>,
    header: Zeroizing<String>,
    heartbeat: Zeroizing<String>,
}

impl OutsideForm {
    fn place(&self) -> OutsidePlace {
        if self.to_web { OutsidePlace::web(&self.address, &self.header) } else { OutsidePlace::telegram(&self.token, &self.chat) }
    }

    fn show(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.to_web, false, "Telegram");
            ui.radio_value(&mut self.to_web, true, "Web address");
        });
        let row = |ui: &mut Ui, name: &str, text: &mut String, is_hidden: bool| {
            let field = if is_hidden { look::hidden_field } else { look::field };
            ui.horizontal(|ui| field(ui, name, text, WIDTH));
        };
        if self.to_web {
            row(ui, "Address", &mut self.address, false);
            row(ui, "Header", &mut self.header, true);
            look::hint(ui, "Every line is posted there as JSON. The header can stay empty, or be such as Authorization: Bearer ...");
        } else {
            row(ui, "Bot token", &mut self.token, true);
            row(ui, "Chat", &mut self.chat, false);
            look::hint(ui, "1. In Telegram write /newbot to @BotFather: it gives you the token. 2. Open your new bot and press Start. The chat can stay empty: KeyKnock finds yours.");
        }
        row(ui, "Heartbeat", &mut self.heartbeat, false);
        look::hint(ui, if self.to_web {
            "Can stay empty: then the address above gets it. Every five minutes KeyKnock says that it runs. Have an alarm made there when that stops."
        } else {
            "Can stay empty. An address that KeyKnock asks for every five minutes, from a service that warns you when that stops: KeyKnock can not tell you itself that it does not run any more."
        });
    }
}

/// `true`: switch it off.
fn state(ui: &mut Ui, outside: &Outside) -> bool {
    ui.label(look::bold(format!("On: {}", outside.place)));
    match &outside.error {
        Some(error) if outside.is_problem => look::problem(ui, format!("It does not get through: {error}")),
        Some(error) => look::notable(ui, format!("It did not get through just now, KeyKnock tries it again: {error}")),
        None => _ = ui.label("Everything was sent."),
    }
    if outside.error.is_some() {
        look::hint(ui, "Nothing is lost: the lines wait in the history of this computer. Programs get their secrets meanwhile.");
    }
    ui.label(match &outside.heartbeat {
        Some(address) => format!("Heartbeat every five minutes: {address}"),
        None => "No heartbeat: nobody notices when KeyKnock does not run.".into(),
    });
    ui.add_space(4.0);
    let pressed = ui.button("Switch off").clicked();
    look::hint(ui, "For another place switch it off first. That is the last line the old place gets.");
    pressed
}

impl SettingsWindow {
    pub(crate) fn outside(&mut self, ui: &mut Ui) {
        let outside = self.host.outside();
        let working = self.work.is_running();
        let buttons: &[&str] = if outside.is_some() { &[] } else { &["Send a test and switch on"] };
        let mut pressed = look::bottom(ui, &self.work.line, working, buttons).is_some();
        look::page(ui, "Copy of the history", working, |ui| {
            ui.label("Every new line of the history also goes to a place outside this computer. Who gets hold of a password here can delete the traces here, but not there.");
            look::hint(ui, "No secret value is ever sent. But that place learns the names of your secrets, programs, servers and folders, and what a program says it needs them for.");
            ui.add_space(6.0);
            match &outside {
                Some(outside) => pressed = state(ui, outside),
                None => self.outside_form.show(ui),
            }
            if outside.is_none() && !self.outside_form.to_web {
                look::hint(ui, "Your phone has the message at once. But a program that steals the token from this computer could delete messages of the bot in the chat for two days. A web address that only takes lines is stronger.");
            }
        });
        if !pressed {
            return;
        }
        let host = self.host.clone();
        if outside.is_some() {
            return self.work.start(&self.link, ui, "Sending the last lines...", async move { host.switch_off_outside().await }, |w, ()| w.work.note("The history stays on this computer only."));
        }
        let (place, heartbeat) = (self.outside_form.place(), self.outside_form.heartbeat.clone());
        self.work.start(&self.link, ui, "Sending a test...", async move { host.switch_on_outside(place, &heartbeat).await }, |w, ()| {
            w.outside_form = OutsideForm::default();
            w.work.note("Done. The first message has to be there now: look whether you see it.");
        });
    }
}
