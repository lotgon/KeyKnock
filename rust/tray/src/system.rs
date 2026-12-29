//! The few things KeyKnock wants from the desktop of each system.
#![allow(unsafe_code)] // four calls of Windows

use eframe::egui::Rect;
#[cfg(windows)]
use keyknock_core::log;

/// The part of the main screen that no taskbar covers, in points. `None`: the system places the windows.
#[cfg(windows)]
pub fn work_area() -> Option<Rect> {
    use eframe::egui::pos2;
    use windows_sys::Win32::{Foundation::RECT, UI::HiDpi::GetDpiForSystem, UI::WindowsAndMessaging::*};
    let mut area = RECT::default();
    // SAFETY: the call fills the RECT, which outlives it
    let done = unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut area).cast(), 0) };
    // SAFETY: no arguments
    let scale = unsafe { GetDpiForSystem() } as f32 / 96.0;
    let point = |x: i32, y: i32| pos2(x as f32 / scale, y as f32 / scale);
    (done != 0 && scale > 0.0).then(|| Rect::from_min_max(point(area.left, area.top), point(area.right, area.bottom)))
}

#[cfg(not(windows))]
pub fn work_area() -> Option<Rect> {
    None
}

/// A game, a film or a presentation has the whole screen.
#[cfg(windows)]
pub fn is_full_screen() -> bool {
    use windows_sys::Win32::UI::Shell::*;
    let mut state = 0;
    // SAFETY: the call fills the number, which outlives it
    let done = unsafe { SHQueryUserNotificationState(&mut state) };
    done == 0 && matches!(state, QUNS_BUSY | QUNS_RUNNING_D3D_FULL_SCREEN | QUNS_PRESENTATION_MODE)
}

/// Windows would look for a library in the current folder too, and the terminal for `claude` looks for a `conpty.dll`: a file
/// of the project that KeyKnock was started from must not get into it.
#[cfg(windows)]
pub fn no_libraries_of_this_folder() {
    // SAFETY: an empty text with its end
    if unsafe { windows_sys::Win32::System::LibraryLoader::SetDllDirectoryW([0u16].as_ptr()) } == 0 {
        log::error("Windows may load libraries from the current folder", &std::io::Error::last_os_error());
    }
}

#[cfg(not(windows))]
pub fn no_libraries_of_this_folder() {}

/// What the settings of this system offer beside KeyKnock's own.
pub const HAS_DESKTOP_SETTINGS: bool = cfg!(windows);

#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

#[cfg(windows)]
pub fn autostart() -> bool {
    windows_registry::CURRENT_USER.open(RUN_KEY).and_then(|key| key.get_string("KeyKnock")).is_ok()
}

#[cfg(windows)]
pub fn set_autostart(on: bool) {
    let set = || -> Result<(), Box<dyn std::error::Error>> {
        let key = windows_registry::CURRENT_USER.create(RUN_KEY)?;
        if on { key.set_string("KeyKnock", format!("\"{}\"", std::env::current_exe()?.display()))? } else { key.remove_value("KeyKnock")? }
        Ok(())
    };
    match set() {
        Ok(()) => log::info(&format!("Start with Windows: {}", if on { "on" } else { "off" })),
        Err(x) => log::error("Could not change the start with Windows", &*x),
    }
}

/// Put there by the installer, not a copy in some folder.
#[cfg(windows)]
pub fn is_installed() -> bool {
    std::env::current_exe().is_ok_and(|me| me.with_file_name("unins000.exe").is_file())
}

/// Opens a text file for the owner. Not by its ending: known_hosts has none.
pub fn edit(file: &std::path::Path) {
    let (program, arguments): (&str, &[&str]) = if cfg!(windows) { ("notepad.exe", &[]) } else if cfg!(target_os = "macos") { ("open", &["-t"]) } else { ("xdg-open", &[]) };
    if let Err(x) = std::process::Command::new(program).args(arguments).arg(file).spawn() {
        keyknock_core::log::error(&format!("Could not open {}", file.display()), &x);
    }
}

/// An older copy started with Windows, and now this one is installed.
#[cfg(windows)]
pub fn take_over_autostart() {
    let started = windows_registry::CURRENT_USER.open(RUN_KEY).and_then(|key| key.get_string("KeyKnock"));
    let is_me = |line: &String| std::env::current_exe().is_ok_and(|me| line.trim_matches('"').eq_ignore_ascii_case(&me.to_string_lossy()));
    if started.is_ok_and(|line| !is_me(&line)) {
        set_autostart(true);
    }
}

#[cfg(windows)]
pub fn open_taskbar_settings() {
    if let Err(x) = std::process::Command::new("explorer.exe").arg("ms-settings:taskbar").spawn() {
        log::error("Could not open the taskbar settings", &x);
    }
}

/// Windows lists a program of Program Files as "{6D809377-6AF0-444B-8957-A3773F02200E}\KeyKnock\KeyKnock.exe": the number stands for the folder.
#[cfg(any(windows, test))]
pub fn is_path_of(listed: &str, program: &str) -> bool {
    let (listed, program) = (listed.to_lowercase(), program.to_lowercase());
    match listed.strip_prefix('{').and_then(|rest| rest.split_once('}')) {
        Some((_, inside)) => inside.len() > 1 && program.ends_with(inside),
        None => listed == program,
    }
}

/// Windows 11 puts a new icon under the ^ arrow. The first time it lists KeyKnock's icon, KeyKnock marks it as one to show;
/// Explorer goes by that after its next start only, the sure way is the page of the Settings. When the owner hides the icon
/// later, Windows writes 0, and that stays.
#[cfg(windows)]
pub async fn show_icon_near_clock() {
    let Ok(me) = std::env::current_exe() else { return };
    // the entry of a new icon comes a moment after the icon
    for _ in 0..30 {
        let Ok(all) = windows_registry::CURRENT_USER.open(r"Control Panel\NotifyIconSettings") else { return }; // Windows 10
        for name in all.keys().into_iter().flatten() {
            let Ok(icon) = all.options().read().write().open(&name) else { continue };
            if !icon.get_string("ExecutablePath").is_ok_and(|path| is_path_of(&path, &me.to_string_lossy())) {
                continue;
            }
            if icon.get_u32("IsPromoted").is_err() {
                match icon.set_u32("IsPromoted", 1) {
                    Ok(()) => log::info("Marked the icon as one to show; Windows goes by it after Explorer starts again"),
                    Err(x) => log::error("Could not ask Windows to show the icon next to the clock", &x),
                }
            }
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    log::warn("Windows did not list the KeyKnock icon in 30 seconds; it may be under the ^ arrow near the clock");
}

#[cfg(not(windows))]
mod other {
    pub fn autostart() -> bool {
        false
    }
    pub fn set_autostart(_: bool) {}
    pub fn is_installed() -> bool {
        false
    }
    pub fn take_over_autostart() {}
    pub fn is_full_screen() -> bool {
        false
    }
    pub fn open_taskbar_settings() {}
    pub async fn show_icon_near_clock() {}
}
#[cfg(not(windows))]
pub use other::*;
