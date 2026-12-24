//! What the windows say about programs and events.

use keyknock_core::{AccessEvent, AccessKind, RECOVERY_PHRASE};
use std::path::Path;

pub fn kind(e: &AccessEvent) -> String {
    let until = |text: &str| e.until.map(|u| format!("{text} until {}", u.with_timezone(&chrono::Local).format("%H:%M")));
    match e.kind {
        // why nobody was asked, or that somebody was
        AccessKind::Read if e.always => "read, always allowed",
        AccessKind::Read if e.asked => "read, you allowed it",
        AccessKind::Read => return until("read, allowed").unwrap_or("read".into()),
        AccessKind::NotFound => "asked for a missing secret",
        AccessKind::Ask => "asks permission",
        AccessKind::AskChange => "asks to change",
        AccessKind::Allowed if e.always => "allowed from now on",
        AccessKind::Allowed => return until("allowed").unwrap_or("allowed once".into()),
        AccessKind::AllowedByGrant => return until("allowed earlier,").unwrap_or("allowed earlier".into()),
        AccessKind::TakenBack => "permission taken back",
        AccessKind::Denied => "DENIED",
        AccessKind::NoAnswer => "no answer, not allowed",
        AccessKind::Refused => "REFUSED, no rights",
        AccessKind::Write => "changed",
        AccessKind::Delete => "deleted",
        AccessKind::LoginFailed if e.who == RECOVERY_PHRASE => "wrong recovery phrase",
        AccessKind::LoginFailed => "wrong password at login",
        AccessKind::Backup => "backup made",
        AccessKind::BackupFailed => "BACKUP FAILED",
        AccessKind::Admin => "changed the settings",
    }
    .into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Good,
    Notable,
    Bad,
}

pub fn tone(kind: AccessKind) -> Tone {
    match kind {
        AccessKind::Read | AccessKind::Allowed | AccessKind::AllowedByGrant | AccessKind::Backup => Tone::Good,
        AccessKind::Denied | AccessKind::NoAnswer | AccessKind::Refused | AccessKind::LoginFailed | AccessKind::BackupFailed => Tone::Bad,
        _ => Tone::Notable,
    }
}

/// The file name of a program as KeyKnock sees it. A name the program gave itself is never shown as if it were that.
pub fn app_name(app: &str) -> String {
    if app.is_empty() {
        return "unknown program".into();
    }
    match Path::new(app).file_name() {
        Some(name) if Path::new(app).is_absolute() => name.to_string_lossy().into(),
        _ => app.split_once(" (signed by ").map_or(app, |(name, _)| name).into(),
    }
}

/// For a narrow column: the file name first, then where it lies.
pub fn app_in_list(app: &str) -> String {
    match Path::new(app).parent() {
        Some(folder) if Path::new(app).is_absolute() => format!("{} ({})", app_name(app), folder.display()),
        _ => app.into(),
    }
}

/// What KeyKnock knows about the program that asks, and apart from that what the program says.
pub fn who_asks(e: &AccessEvent) -> String {
    let mut lines = vec![format!("Program: {}", if e.app.is_empty() { "unknown" } else { &e.app })];
    if !e.chain.is_empty() {
        lines.push(format!("Started: {}", e.chain));
    }
    lines.push(format!("Account: {}", e.who));
    let said: Vec<_> = [("for", &e.program), ("in", &e.folder)].iter().filter(|(_, text)| !text.is_empty()).map(|(word, text)| format!("{word} {text}")).collect();
    if !said.is_empty() {
        lines.push(format!("It says: {}", said.join(", ")));
    }
    lines.push(if e.why.is_empty() { "It gives no reason.".into() } else { format!("It says why: {}", e.why) });
    lines.join("\n")
}

/// The last part of the working folder: with one shared account it tells the projects apart.
pub fn folder_name(e: &AccessEvent) -> &str {
    e.folder.trim_end_matches(['\\', '/']).rsplit(['\\', '/']).next().filter(|name| !name.is_empty()).unwrap_or(&e.folder)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_shown_by_its_file_name() {
        let path = if cfg!(windows) { r"C:\tools\claude.exe" } else { "/opt/claude.exe" };
        assert_eq!("claude.exe", app_name(path));
        assert_eq!(if cfg!(windows) { r"claude.exe (C:\tools)" } else { "claude.exe (/opt)" }, app_in_list(path));
        assert_eq!("claude.exe", app_name("claude.exe (signed by Example, Inc.)"));
        assert_eq!("unknown program", app_name(""));
    }

    #[test]
    fn what_a_program_says_is_marked_as_that() {
        let mut e = AccessEvent::new(AccessKind::Ask, "default", "acme/jira");
        assert_eq!("Program: unknown\nAccount: default\nIt gives no reason.", who_asks(&e));
        (e.app, e.chain, e.program, e.folder, e.why) = ("a.exe".into(), "kk < bash".into(), "node".into(), r"C:\work\shop\".into(), "tests".into());
        assert_eq!("Program: a.exe\nStarted: kk < bash\nAccount: default\nIt says: for node, in C:\\work\\shop\\\nIt says why: tests", who_asks(&e));
        assert_eq!("shop", folder_name(&e));
    }

    #[test]
    fn every_answer_has_its_text() {
        let mut e = AccessEvent::new(AccessKind::Allowed, "default", "acme/jira");
        assert_eq!("allowed once", kind(&e));
        e.until = Some(chrono::Local::now().fixed_offset());
        assert_eq!(format!("allowed until {}", chrono::Local::now().format("%H:%M")), kind(&e));
        (e.until, e.always) = (None, true);
        assert_eq!("allowed from now on", kind(&e));
        let read = AccessEvent::new(AccessKind::Read, "default", "acme/jira");
        let until = Some(chrono::Local::now().fixed_offset());
        assert_eq!("read", kind(&read)); // an older line
        assert_eq!("read, you allowed it", kind(&AccessEvent { asked: true, ..read.clone() }));
        assert_eq!("read, always allowed", kind(&AccessEvent { always: true, ..read.clone() }));
        assert_eq!(format!("read, allowed until {}", chrono::Local::now().format("%H:%M")), kind(&AccessEvent { until, ..read }));
        let failed = |who| kind(&AccessEvent::new(AccessKind::LoginFailed, who, ""));
        assert_eq!(("wrong recovery phrase".into(), "wrong password at login".into()), (failed(RECOVERY_PHRASE), failed("owner")));
    }
}
