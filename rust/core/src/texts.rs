//! What the windows say about programs and events.

use crate::{AccessEvent, AccessKind, RECOVERY_PHRASE, Signs};
use crate::gate::TRAY_USER;
use std::path::Path;

pub fn kind(e: &AccessEvent) -> String {
    let until = |text: &str| e.until.map(|u| format!("{text} until {}", u.with_timezone(&chrono::Local).format("%H:%M")));
    // the program did not get the key; whether the server let it in, KeyKnock does not see
    let signed = match &e.signs {
        Some(Signs::Login { .. }) => Some("logs in"),
        Some(Signs::File { .. }) => Some("signed"),
        None => None,
    };
    if let (AccessKind::Read, Some(signed)) = (e.kind, signed) {
        return match () {
            _ if e.always => format!("{signed}, always allowed"),
            _ if e.asked => format!("{signed}, you allowed it"),
            _ => until(&format!("{signed}, allowed")).unwrap_or(signed.into()),
        };
    }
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
        AccessKind::RefusedByServer => "REFUSED by the server",
        AccessKind::Failed if e.server.is_empty() => "FAILED, a problem of OpenBao",
        AccessKind::Failed => "FAILED, nothing from the server",
    }
    .into()
}

/// A line of the history for somebody who is not at this computer.
pub fn line(e: &AccessEvent) -> String {
    let time = e.time.with_timezone(&chrono::Local);
    let mut text = format!("{} {}: {}", time.format("%Y-%m-%d %H:%M:%S"), kind(e), subject(e));
    if let Some(user) = login_as(e) {
        text += &format!(", user {user}");
    }
    if let Some(key) = ssh_key(e) {
        text += &format!(", key {key}");
    }
    // what KeyKnock does by itself comes from no program
    if !(e.who == TRAY_USER && e.app.is_empty()) {
        text += &format!(" | {}", if e.app.is_empty() { "unknown program" } else { &e.app });
    }
    if !e.folder.is_empty() {
        text += &format!(" | says it works in {}", folder_name(e));
    }
    if !e.why.is_empty() {
        text += &format!(" | says why: {}", e.why);
    }
    text
}

/// An address for a narrow place. That it is not encrypted stays in sight.
pub fn site(address: &str) -> &str {
    address.strip_prefix("https://").unwrap_or(address)
}

/// The access of a record that gives everything: it begins with "Full", and the windows show it in red.
pub fn is_full(access: &str) -> bool {
    access.split(|c: char| !c.is_alphanumeric()).next().is_some_and(|word| word.eq_ignore_ascii_case("full"))
}

/// What a line is about: the server of a login, the record, or the account when there is none. An SSH key is never in it, see [`ssh_key`].
pub fn subject(e: &AccessEvent) -> String {
    match &e.signs {
        Some(Signs::Login { name, .. }) if !name.is_empty() => name.clone(),
        Some(Signs::Login { host, host_key, .. }) => match host.split(", ").find(|name| !is_address(name)).or(host.split(", ").next()).unwrap_or_default() {
            "" if host_key.is_empty() => "unknown server".into(),
            "" => host_key.clone(),
            name => name.into(),
        },
        Some(signs) => signs.what(),
        None if e.secret.is_empty() => e.who.clone(),
        None => e.what(),
    }
}

/// "192.0.2.7", "[192.0.2.7]:2222" or "fe80::1%4", as known_hosts has them: a name tells the owner more.
fn is_address(name: &str) -> bool {
    let inside = name.strip_prefix('[').and_then(|rest| rest.split_once(']')).map_or(name, |(inside, _)| inside);
    inside.split('%').next().is_some_and(|address| address.parse::<std::net::IpAddr>().is_ok())
}

/// The user of a login.
pub fn login_as(e: &AccessEvent) -> Option<&str> {
    if let Some(Signs::Login { user, .. }) = &e.signs { Some(user) } else { None }
}

/// The record with the SSH key of a login or a signature.
pub fn ssh_key(e: &AccessEvent) -> Option<&str> {
    e.signs.as_ref().map(|_| e.secret.as_str())
}

/// All names that the server of a login had in known_hosts at that time.
pub fn server_names(e: &AccessEvent) -> String {
    match &e.signs {
        Some(Signs::Login { host, host_key, .. }) if host.is_empty() && !host_key.is_empty() => "no name in known_hosts".into(),
        Some(Signs::Login { host, .. }) => host.clone(),
        _ => String::new(),
    }
}

/// The fingerprint of the server's own key, when the program told it.
pub fn server_id(e: &AccessEvent) -> Option<&str> {
    if let Some(Signs::Login { host_key, .. }) = &e.signs { Some(host_key.as_str()).filter(|id| !id.is_empty()) } else { None }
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
        AccessKind::Denied | AccessKind::NoAnswer | AccessKind::Refused | AccessKind::LoginFailed | AccessKind::BackupFailed | AccessKind::RefusedByServer | AccessKind::Failed => Tone::Bad,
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
        // the last one is KeyKnock's: the name of a file may hold such words too
        _ => app.rsplit_once(" (signed by ").map_or(app, |(name, _)| name).into(),
    }
}

/// For a narrow column: the file name first, then where it lies.
pub fn app_in_list(app: &str) -> String {
    match Path::new(app).parent() {
        Some(folder) if Path::new(app).is_absolute() => format!("{} ({})", app_name(app), folder.display()),
        _ => app.into(),
    }
}

pub fn is_signed(app: &str) -> bool {
    app_origin(app).starts_with("signed by ")
}

/// Beside the name of a program: who has signed it, or else where it lies.
pub fn app_origin(app: &str) -> String {
    if Path::new(app).is_absolute() {
        // no signature, whatever its name says
        return Path::new(app).parent().map_or(String::new(), |folder| format!("in {}", folder.display()));
    }
    app.rsplit_once(" (signed by ").map_or(String::new(), |(_, signer)| format!("signed by {}", signer.strip_suffix(')').unwrap_or(signer)))
}

/// The head of a question.
pub struct Head {
    pub name: String,
    pub origin: String,
    /// The name of the file speaks of a signature. Only `origin` tells of a real one.
    pub pretends: bool,
}

/// The name and the origin so short that both fit into one line: neither can push the other out.
pub fn head(app: &str) -> Head {
    let (full, origin) = (app_name(app), app_origin(app));
    let said = full.char_indices().map(|(at, _)| at).find(|at| full[*at..].to_lowercase().starts_with("signed by"));
    let name: Vec<char> = full[..said.unwrap_or(full.len())].chars().collect();
    let is_cut = said.is_some() || name.len() > 32;
    let mut name: String = name.into_iter().take(31 + usize::from(!is_cut)).collect();
    if is_cut {
        name = format!("{}\u{2026}", name.trim_end_matches([' ', '(']));
    }
    // of a folder the last part tells the most
    let room = 70 - name.chars().count() * 5 / 4;
    let letters: Vec<char> = origin.chars().collect();
    let origin = if origin.starts_with("in ") && letters.len() > room {
        format!("in \u{2026}{}", letters[letters.len() - (room - 4)..].iter().collect::<String>())
    } else {
        origin
    };
    Head { name, origin, pretends: said.is_some() }
}

/// What KeyKnock knows about the program that asks, and apart from that what the program says.
pub fn who_asks(e: &AccessEvent) -> Vec<(&'static str, String)> {
    let mut rows = vec![("Program", if e.app.is_empty() { "unknown".into() } else { e.app.clone() }), ("Started by", e.chain.clone()), ("Account", e.who.clone())];
    if let Some(id) = server_id(e) {
        rows.push(("Server ID", id.into())); // not "key": the owner took it for his own
    }
    rows.extend([("It says: for", e.program.clone()), ("It says: in", e.folder.clone())]);
    rows.retain(|(_, text)| !text.is_empty());
    rows
}

/// The last part of the working folder: with one shared account it tells the projects apart.
pub fn folder_name(e: &AccessEvent) -> &str {
    e.folder.trim_end_matches(['\\', '/']).rsplit(['\\', '/']).next().filter(|name| !name.is_empty()).unwrap_or(&e.folder)
}

/// Such as a shell: nobody can see who is behind it.
pub fn go_between(app: &str) -> String {
    format!("{} runs other programs, and KeyKnock can not see which one asks. A permission holds for all of them.", app_name(app))
}

/// What the owner calls the server of a login, or empty.
pub fn own_server_name(e: &AccessEvent) -> &str {
    if let Some(Signs::Login { name, .. }) = &e.signs { name } else { "" }
}

/// The question about a signature.
pub struct AskedSignature {
    pub wants: &'static str,
    /// The name of the field, and what stands in it.
    pub name: &'static str,
    pub what: String,
    /// The names of the server in known_hosts, when the owner calls it something else.
    pub known_as: String,
    /// What the owner should know about it.
    pub note: Option<String>,
}

pub fn asks_to_sign(signs: &Signs) -> AskedSignature {
    let known_as = if let Signs::Login { name, host, .. } = signs && !name.is_empty() { host.clone() } else { String::new() };
    let (what, note) = match signs {
        Signs::Login { host_key, .. } if host_key.is_empty() => {
            ("not told".into(), Some("The program did not say to which server. It is an older ssh, or somebody on another computer asks through 'ssh -A'. Allow it only if you log in right now.".into()))
        }
        Signs::Login { name, .. } if !name.is_empty() => (name.clone(), None),
        Signs::Login { host_key, host, .. } if host.is_empty() => ("unknown".into(), Some(format!("Your known_hosts has no name for this server. Its key is {host_key}."))),
        Signs::Login { host, .. } => (host.clone(), None),
        Signs::File { namespace } if namespace == "git" => ("a commit or a tag of git".into(), Some("KeyKnock can not see which one.".into())),
        Signs::File { namespace } => (format!("something for \"{namespace}\""), Some("KeyKnock can not see what it is.".into())),
    };
    let (wants, name) = if matches!(signs, Signs::Login { .. }) { ("log in to a server", "Server") } else { ("sign with your SSH key", "What") };
    AskedSignature { wants, name, what, known_as, note }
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
        assert_eq!(if cfg!(windows) { r"in C:\tools" } else { "in /opt" }, app_origin(path));
        assert_eq!("signed by Example, Inc.", app_origin("claude.exe (signed by Example, Inc.)"));
        assert_eq!("", app_origin(""));
        // a file can have any name, but not a signer that it does not have
        let fake = if cfg!(windows) { r"C:\temp\claude (signed by Example)" } else { "/tmp/claude (signed by Example)" };
        assert_eq!(if cfg!(windows) { r"in C:\temp" } else { "in /tmp" }, app_origin(fake));
        let renamed = "claude (signed by Example).exe (signed by Another (UK))";
        assert_eq!(("claude (signed by Example).exe", "signed by Another (UK)"), (&*app_name(renamed), &*app_origin(renamed)));
        for app in [fake, renamed] {
            let head = head(app);
            assert_eq!(("claude\u{2026}", true), (&*head.name, head.pretends));
        }
        // letters that get longer in lower case
        let odd = head("\u{130}\u{130}\u{130}\u{130} (SIGNED BY Example)");
        assert_eq!(("\u{130}\u{130}\u{130}\u{130}\u{2026}", true), (&*odd.name, odd.pretends));
        let head = head(path);
        assert_eq!(("claude.exe", if cfg!(windows) { r"in C:\tools" } else { "in /opt" }, false), (&*head.name, &*head.origin, head.pretends));
        assert_eq!("signed by Example, Inc.", super::head("claude.exe (signed by Example, Inc.)").origin);
        let far = Path::new(path).parent().unwrap().join("deep".repeat(40)).join("last").join("tool".repeat(20));
        let head = super::head(&far.to_string_lossy());
        assert!(head.name.chars().count() == 32 && head.origin.starts_with("in \u{2026}") && head.origin.ends_with("last") && head.origin.chars().count() <= 30, "{}", head.origin);
    }

    #[test]
    fn what_a_program_says_is_marked_as_that() {
        let mut e = AccessEvent::new(AccessKind::Ask, "default", "acme/jira");
        assert_eq!([("Program", "unknown".into()), ("Account", "default".into())], *who_asks(&e));
        (e.app, e.chain, e.program, e.folder, e.why) = ("a.exe".into(), "kk < bash".into(), "node".into(), r"C:\work\shop\".into(), "tests".into());
        let said: Vec<_> = who_asks(&e).into_iter().filter(|(name, _)| name.starts_with("It says")).map(|(_, text)| text).collect();
        assert_eq!(["node", r"C:\work\shop\"], *said);
        assert_eq!("shop", folder_name(&e));
    }

    #[test]
    fn a_server_is_called_by_its_name_and_not_by_its_address() {
        let login = |host: &str| AccessEvent { signs: Some(Signs::Login { user: "deploy".into(), host_key: "SHA256:made-up".into(), host: host.into(), name: String::new() }), ..AccessEvent::new(AccessKind::Read, "default", "acme/web-ssh") };
        for (names, shown) in [
            ("web.example.com, web.lan", "web.example.com"),
            ("192.0.2.7, [192.0.2.7]:2222, fe80::1%4, web.example.com", "web.example.com"),
            ("192.0.2.7, [web.example.com]:2222", "[web.example.com]:2222"),
            ("192.0.2.7, 192.0.2.8", "192.0.2.7"),
            ("", "SHA256:made-up"),
        ] {
            assert_eq!(shown, subject(&login(names)), "{names}");
        }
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
