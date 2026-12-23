//! The icon near the clock: a key on a disc, blue, orange while the backups need the owner, grey while the
//! owner is not to be disturbed.

use crate::link::{Link, Menu, Msg};
use keyknock_core::log;

pub const SIZE: u32 = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Look {
    #[default]
    Usual,
    Warning,
    Quiet,
}

/// `SIZE` by `SIZE`, RGBA.
pub fn picture(look: Look) -> Vec<u8> {
    let back = match look {
        Look::Usual => [28.0, 110.0, 190.0],
        Look::Warning => [205.0, 120.0, 20.0],
        Look::Quiet => [120.0, 120.0, 125.0],
    };
    let distance = |x: f32, y: f32, to: (f32, f32)| (x - to.0).hypot(y - to.1);
    let bar = |x: f32, y: f32, (left, top, right, bottom): (f32, f32, f32, f32)| (left..right).contains(&x) && (top..bottom).contains(&y);
    let key = |x, y| {
        (distance(x, y, (11.5, 15.5)) - 4.5).abs() < 1.6 // the ring
            || bar(x, y, (16.0, 13.9, 27.1, 17.1)) // the shaft
            || bar(x, y, (20.4, 15.5, 23.6, 20.0)) // two teeth
            || bar(x, y, (24.0, 15.5, 27.1, 19.0))
    };
    let mut pixels = Vec::with_capacity((SIZE * SIZE * 4) as usize);
    for i in 0..SIZE * SIZE {
        // 16 points in every pixel make the edges smooth
        let (mut disc, mut white) = (0.0, 0.0);
        for j in 0..16 {
            let x = (i % SIZE) as f32 + ((j % 4) as f32 + 0.5) / 4.0;
            let y = (i / SIZE) as f32 + ((j / 4) as f32 + 0.5) / 4.0;
            if distance(x, y, (16.0, 16.0)) < 15.0 {
                disc += 1.0;
                white += if key(x, y) { 1.0 } else { 0.0 };
            }
        }
        let share = if disc > 0.0 { white / disc } else { 0.0 };
        pixels.extend(back.map(|c| (c + (255.0 - c) * share) as u8));
        pixels.push((disc / 16.0 * 255.0) as u8);
    }
    pixels
}

#[cfg(not(target_os = "linux"))]
mod near_clock {
    use super::*;
    use std::sync::Arc;
    use tray_icon::menu::{CheckMenuItem, Menu as IconMenu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    pub struct Tray(TrayIcon);

    fn icon(look: Look) -> Icon {
        Icon::from_rgba(picture(look), SIZE, SIZE).expect("the size fits")
    }

    impl Tray {
        /// Only on the thread of the windows, while they run.
        pub fn new(link: &Link) -> Option<Tray> {
            let menu = IconMenu::new();
            for (item, text) in Menu::ALL {
                let _ = match item {
                    // Windows changes the mark with the click
                    Menu::Quiet => menu.append(&PredefinedMenuItem::separator()).and_then(|()| menu.append(&CheckMenuItem::with_id(text, text, true, false, None))),
                    _ => menu.append(&MenuItem::with_id(text, text, true, None)),
                };
            }
            let to = link.clone();
            MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
                if let Some((item, _)) = Menu::ALL.iter().find(|(_, text)| e.id == *text) {
                    to.send(Msg::Menu(*item));
                }
            })));
            let to = link.clone();
            TrayIconEvent::set_event_handler(Some(move |e| {
                if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                    to.send(Msg::Menu(Menu::History));
                }
            }));
            let made = TrayIconBuilder::new().with_menu(Box::new(menu)).with_menu_on_left_click(false).with_tooltip("KeyKnock").with_icon(icon(Look::Usual)).build();
            made.inspect_err(|x| log::error("There is no icon near the clock", x)).ok().map(Tray)
        }

        pub fn set(&self, look: Look, text: &str) {
            let done = self.0.set_icon(Some(icon(look))).and_then(|()| self.0.set_tooltip(Some(text)));
            if let Err(x) = done {
                log::error("Could not change the icon near the clock", &x);
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod near_clock {
    use super::*;
    use ksni::{Handle, MenuItem, ToolTip, TrayMethods, menu::{CheckmarkItem, StandardItem}};
    use tokio::runtime::Handle as Runtime;

    struct Item {
        link: Link,
        look: Look,
        text: String,
    }

    impl ksni::Tray for Item {
        fn id(&self) -> String {
            "keyknock".into()
        }

        fn title(&self) -> String {
            "KeyKnock".into()
        }

        fn tool_tip(&self) -> ToolTip {
            ToolTip { title: self.text.clone(), ..Default::default() }
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            let argb = picture(self.look).as_chunks::<4>().0.iter().flat_map(|p| [p[3], p[0], p[1], p[2]]).collect();
            vec![ksni::Icon { width: SIZE as i32, height: SIZE as i32, data: argb }]
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            self.link.send(Msg::Menu(Menu::History));
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            let mut items = vec![];
            for (item, text) in Menu::ALL {
                let activate = Box::new(move |this: &mut Self| this.link.send(Msg::Menu(item)));
                if item == Menu::Quiet {
                    items.push(MenuItem::Separator);
                    items.push(CheckmarkItem { label: text.into(), checked: self.look == Look::Quiet, activate, ..Default::default() }.into());
                    continue;
                }
                items.push(StandardItem { label: text.into(), activate, ..Default::default() }.into());
            }
            items
        }
    }

    pub struct Tray(Handle<Item>, Runtime);

    impl Tray {
        pub fn new(link: &Link) -> Option<Tray> {
            let item = Item { link: link.clone(), look: Look::Usual, text: "KeyKnock".into() };
            // the desktop may still be starting: the icon comes when it is ready
            let made = link.runtime.block_on(item.assume_sni_available(true).spawn());
            made.inspect_err(|x| log::error("There is no icon near the clock", x)).ok().map(|handle| Tray(handle, link.runtime.clone()))
        }

        pub fn set(&self, look: Look, text: &str) {
            let (handle, text) = (self.0.clone(), text.to_owned());
            self.1.spawn(async move { handle.update(|item| (item.look, item.text) = (look, text)).await });
        }
    }
}

pub use near_clock::Tray;
