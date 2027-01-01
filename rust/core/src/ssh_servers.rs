//! Which servers each SSH key is for: what the settings file of ssh says, and where it has logged in through KeyKnock.
//! Of the files of keys only the public ones are read.

use crate::{RecordInfo, permission::Signs, record::matches, ssh};
use chrono::{DateTime, FixedOffset};
use std::path::{Path, PathBuf};

type Time = DateTime<FixedOffset>;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SshServer {
    /// What the owner calls it, or its names in the settings of ssh. When it has none of them, those in known_hosts, or the fingerprint of its key.
    pub name: String,
    /// Its other names, when the owner has given it one.
    pub known_as: String,
    /// "git@ssh.example.com".
    pub login: String,
    /// The settings of ssh name this server together with this key.
    pub in_settings: bool,
    /// The last signature for a login. Whether the server took it is not known.
    pub last_login: Option<Time>,
    /// What was signed to log in there.
    pub logins: Vec<Signs>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SshKeyView {
    /// `None`: a key that is only a file.
    pub record: Option<String>,
    pub about: String,
    /// Where the key logs in, in a few words.
    pub access: String,
    /// "SHA256:...", or empty: there is no public file, so it may also be a stored key.
    pub fingerprint: String,
    /// The files of its private part.
    pub files: Vec<PathBuf>,
    pub servers: Vec<SshServer>,
    /// The last file, commit or tag that was signed.
    pub last_signature: Option<Time>,
}

/// A login or a signature with a stored key, the newest of its kind.
pub(crate) struct Signed {
    pub record: String,
    pub signs: Signs,
    pub time: Time,
}

/// A "Host" of the settings, with all that holds for it.
#[derive(Debug, Default, PartialEq)]
struct Place {
    names: Vec<String>,
    host: String,
    /// The name it has in known_hosts, when that is another one.
    key_alias: String,
    user: String,
    port: String,
    files: Vec<PathBuf>,
}

/// What the folder .ssh of this home folder tells: the settings of ssh, the private keys that are there, and their public parts.
pub(crate) fn in_home(home: &Path, records: &[RecordInfo], signed: Vec<Signed>) -> Vec<SshKeyView> {
    let folder = home.join(".ssh");
    let config = std::fs::read(folder.join("config")).unwrap_or_default();
    let public = |file: &Path| {
        let mut name = file.as_os_str().to_owned();
        name.push(".pub");
        ssh::fingerprint(std::fs::read_to_string(name).unwrap_or_default().trim())
    };
    let mut keys = keys(records, signed, &places(&String::from_utf8_lossy(&config), home), public);
    // ssh also takes some that its settings do not name, and any program can take each of them
    let mut files: Vec<_> = std::fs::read_dir(folder).into_iter().flatten().flatten().map(|entry| entry.path()).filter(|file| file.extension().is_some_and(|end| end == "pub")).collect();
    files.sort();
    for file in files {
        let (file, fingerprint) = (file.with_extension(""), public(&file.with_extension("")));
        if fingerprint.is_empty() {
            continue;
        }
        if !keys.iter().any(|k| k.fingerprint == fingerprint) {
            keys.push(SshKeyView { fingerprint: fingerprint.clone(), ..Default::default() });
        }
        for key in keys.iter_mut().filter(|k| k.fingerprint == fingerprint && !k.files.contains(&file)) {
            key.files.push(file.clone());
        }
    }
    keys.iter_mut().for_each(|k| k.files.retain(|file| file.exists()));
    keys.retain(|k| k.record.is_some() || !k.files.is_empty());
    keys
}

/// The stored keys first. `public`: the fingerprint of a key by the file of its private part.
fn keys(records: &[RecordInfo], signed: Vec<Signed>, places: &[Place], public: impl Fn(&Path) -> String) -> Vec<SshKeyView> {
    let stored = records.iter().filter(|r| !r.ssh_key.is_empty());
    let mut keys: Vec<_> = stored.map(|r| SshKeyView { record: Some(r.name.clone()), about: r.about.clone(), access: r.access.clone(), fingerprint: ssh::fingerprint(&r.ssh_key), ..Default::default() }).collect();
    for place in places {
        for file in &place.files {
            let fingerprint = public(file);
            let is_it = |k: &SshKeyView| if fingerprint.is_empty() { k.files.contains(file) } else { k.fingerprint == fingerprint };
            if !keys.iter().any(is_it) {
                keys.push(SshKeyView { fingerprint: fingerprint.clone(), ..Default::default() });
                keys.last_mut().unwrap().files.push(file.clone());
            }
            for key in keys.iter_mut().filter(|k| is_it(k)) {
                if !key.files.contains(file) {
                    key.files.push(file.clone());
                }
                let server = SshServer { name: place.names.join(", "), login: place.login(), in_settings: true, ..Default::default() };
                if !key.servers.contains(&server) {
                    key.servers.push(server);
                }
            }
        }
    }
    for Signed { record, signs, time } in signed {
        let Some(key) = keys.iter_mut().find(|k| k.record.as_ref() == Some(&record)) else { continue }; // deleted since then
        let Signs::Login { user, host_key, host, name: own_name } = &signs else {
            key.last_signature = key.last_signature.max(Some(time));
            continue;
        };
        let call = |server: &mut SshServer| {
            if !own_name.is_empty() && server.name != *own_name {
                let before = std::mem::replace(&mut server.name, own_name.clone());
                if server.known_as.is_empty() {
                    server.known_as = before; // not the name of another key of it
                }
            }
        };
        let known: Vec<_> = places.iter().filter(|p| p.is(user, host)).map(|p| (p.names.join(", "), p.login())).collect();
        let mut is_known = false;
        for server in key.servers.iter_mut().filter(|s| s.in_settings && known.iter().any(|(name, login)| [&s.name, &s.known_as].contains(&name) && *login == s.login)) {
            is_known = true;
            call(server);
            server.last_login = server.last_login.max(Some(time));
            server.logins.push(signs.clone());
        }
        if !is_known {
            let name = [host, host_key].into_iter().find(|name| !name.is_empty()).map_or("unknown server", String::as_str);
            let mut server = SshServer { name: name.into(), login: user.clone(), last_login: Some(time), logins: vec![signs.clone()], ..Default::default() };
            call(&mut server);
            key.servers.push(server);
        }
    }
    keys
}

impl Place {
    fn login(&self) -> String {
        let port = if matches!(&*self.port, "" | "22") { String::new() } else { format!(":{}", self.port) };
        let user = if self.user.is_empty() { String::new() } else { format!("{}@", self.user) };
        format!("{user}{}{port}", self.host)
    }

    /// `host`: names from known_hosts, "web.example.com, [web.example.com]:2222".
    fn is(&self, user: &str, host: &str) -> bool {
        let has = |name: &str| !name.is_empty() && (name.eq_ignore_ascii_case(&self.host) || name.eq_ignore_ascii_case(&self.key_alias));
        let is_name = |name: &str| match name.strip_prefix('[').and_then(|name| name.split_once("]:")) {
            Some((name, port)) => has(name) && port == self.port,
            None => has(name) && matches!(&*self.port, "" | "22") || !self.key_alias.is_empty() && name.eq_ignore_ascii_case(&self.key_alias),
        };
        (self.user.is_empty() || self.user == user) && host.split(", ").any(is_name)
    }
}

/// The names behind a "Host", and the settings below it.
type Block = (Vec<String>, Vec<(String, String)>);

/// The servers with a name of their own that are given a key. Not followed: "Include" and "Match".
fn places(config: &str, home: &Path) -> Vec<Place> {
    // the lines before the first "Host" hold for all
    let mut blocks: Vec<Block> = vec![(vec!["*".into()], vec![])];
    for line in config.trim_start_matches('\u{feff}').lines() {
        let mut words = words(line).into_iter();
        let (Some(name), Some(value)) = (words.next().map(|name| name.to_lowercase()), words.next()) else { continue };
        match &*name {
            "host" => blocks.push(([value].into_iter().chain(words).collect(), vec![])),
            "match" => blocks.push((vec![], vec![])),
            _ => blocks.last_mut().unwrap().1.push((name, value)),
        }
    }
    let mut places = vec![];
    for (patterns, _) in &blocks {
        let names: Vec<_> = patterns.iter().filter(|p| !p.contains(['*', '?', '!'])).cloned().collect();
        let Some(name) = names.first() else { continue };
        let holds = |patterns: &[String]| {
            let is = |pattern: &str| matches(&pattern.to_lowercase(), &name.to_lowercase());
            patterns.iter().any(|p| is(p)) && !patterns.iter().filter_map(|p| p.strip_prefix('!')).any(is)
        };
        let settings: Vec<_> = blocks.iter().filter(|(patterns, _)| holds(patterns)).flat_map(|(_, settings)| settings).collect();
        let first = |wanted: &str| settings.iter().find(|(name, _)| name == wanted).map_or(String::new(), |(_, value)| value.clone());
        let files = settings.iter().filter(|(name, value)| name == "identityfile" && !value.eq_ignore_ascii_case("none")).map(|(_, value)| file(value, home)).collect::<Vec<_>>();
        let host = first("hostname").replace("%h", name);
        if !files.is_empty() {
            places.push(Place { host: if host.is_empty() { name.clone() } else { host }, key_alias: first("hostkeyalias"), user: first("user"), port: first("port"), files, names });
        }
    }
    places
}

/// The file of the private key, also when the settings name the public one.
fn file(value: &str, home: &Path) -> PathBuf {
    let value = value.strip_suffix(".pub").unwrap_or(value);
    match value.strip_prefix('~').or_else(|| value.strip_prefix("%d")).and_then(|rest| rest.strip_prefix(['/', '\\'])) {
        Some(rest) => home.join(rest),
        None => value.into(),
    }
}

/// "Name value", "Name=value" or "Name "a value"". A "#" begins a comment.
fn words(line: &str) -> Vec<String> {
    let (mut words, mut rest) = (vec![], line.trim());
    while !rest.is_empty() && !rest.starts_with('#') {
        let (word, more) = match rest.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
            None => rest.split_at(rest.find(|c: char| c.is_whitespace() || c == '=' && words.is_empty()).unwrap_or(rest.len())),
        };
        words.push(word.to_owned());
        rest = more.trim_start();
        if words.len() == 1 {
            rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
        }
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Local;
    use ssh_key::{Algorithm, PrivateKey, rand_core::OsRng};

    const CONFIG: &str = "\u{feff}IdentityAgent \"//./pipe/x\"\n\
        Host git.example.com # the code\n  User git\n  HostName=ssh.example.com\n  HostKeyAlias git.example.com\n  IdentityFile \"~/.ssh/main\"\n\
        Host web web-old\n  HostName 192.0.2.7\n  Port 2222\n  IdentityFile ~/.ssh/copy.pub\n\
        Host lonely\n  HostName 192.0.2.8\n\
        Match host web\n  User never\n\
        Host old\n  IdentityFile ~/.ssh/lost\n\
        Host * !old\n  User deploy\n";

    #[test]
    fn files_that_no_settings_name_are_keys_too() {
        let home = std::env::temp_dir().join(format!("keyknock-ssh-{}", std::process::id()));
        let folder = home.join(".ssh");
        std::fs::create_dir_all(&folder).unwrap();
        let write = |name: &str, text: &str| std::fs::write(folder.join(name), text).unwrap();
        let public = || ssh::public_line(&PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()).unwrap();
        let (stored, other) = (public(), public());
        write("config", "Host web\n  IdentityFile ~/.ssh/no-public\nHost old\n  IdentityFile ~/.ssh/lost\n");
        for (name, public) in [("id_ed25519", &stored), ("spare.key", &other)] {
            write(name, "made up");
            write(&format!("{name}.pub"), &format!("{public} me@pc\n"));
        }
        write("no-public", "made up");
        write("moved.pub", &public()); // the private file is gone
        let record = RecordInfo { name: "acme/web-ssh".into(), fields: vec![], asks: false, about: String::new(), site: String::new(), access: String::new(), ssh_key: stored };
        let keys = in_home(&home, &[record], vec![]);
        std::fs::remove_dir_all(&home).unwrap();
        let names: Vec<_> = keys.iter().map(|k| (k.record.is_some(), k.fingerprint.is_empty(), k.servers.len(), k.files.iter().map(|f| f.file_name().unwrap().to_str().unwrap()).collect::<Vec<_>>())).collect();
        assert_eq!(vec![(true, false, 0, vec!["id_ed25519"]), (false, true, 1, vec!["no-public"]), (false, false, 0, vec!["spare.key"])], names);
    }

    #[test]
    fn each_key_has_its_servers() {
        let home = Path::new("home");
        let ssh = home.join(".ssh");
        let public = |_| ssh::public_line(&PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()).unwrap();
        let (main, other) = (public(0), public(1));
        let places = places(CONFIG, home);
        let look = |signed| {
            let record = |name: &str, key: &str| RecordInfo { name: name.into(), fields: vec![], asks: false, about: String::new(), site: String::new(), access: String::new(), ssh_key: key.into() };
            // "main" and "copy" are the same key
            let public = |file: &Path| if file == ssh.join("lost") { String::new() } else { ssh::fingerprint(&main) };
            keys(&[record("acme/jira", ""), record("acme/main", &main), record("acme/unused", &other)], signed, &places, public)
        };
        let names = |key: &SshKeyView| key.servers.iter().map(|s| format!("{} {}", s.name, s.login)).collect::<Vec<_>>();

        let all = look(vec![]);
        assert_eq!(vec![Some("acme/main"), Some("acme/unused"), None], all.iter().map(|k| k.record.as_deref()).collect::<Vec<_>>());
        assert_eq!(vec!["git.example.com git@ssh.example.com", "web, web-old deploy@192.0.2.7:2222"], names(&all[0]));
        assert_eq!(vec![ssh.join("main"), ssh.join("copy")], all[0].files);
        assert!(all[1].servers.is_empty());
        assert_eq!((vec!["old old".to_owned()], vec![ssh.join("lost")], ""), (names(&all[2]), all[2].files.clone(), &*all[2].fingerprint));

        let now = Local::now().fixed_offset();
        let login = |user: &str, host_key: &str, host: &str| Signs::Login { user: user.into(), host_key: host_key.into(), host: host.into(), name: String::new() };
        let signed = |signs: Signs| Signed { record: "acme/main".into(), signs, time: now };
        let all = look(vec![
            signed(login("git", "SHA256:1", "git.example.com, 192.0.2.1")),
            signed(login("deploy", "SHA256:2", "[192.0.2.7]:2222")),
            signed(login("root", "SHA256:2", "[192.0.2.7]:2222")), // another user is another login
            signed(login("deploy", "SHA256:3", "")),
            signed(Signs::File { namespace: "git".into() }),
            Signed { record: "acme/deleted".into(), ..signed(login("git", "", "")) },
        ]);
        assert!(all[0].servers[..2].iter().all(|s| s.last_login == Some(now) && s.logins.len() == 1));
        assert_eq!(vec!["[192.0.2.7]:2222 root", "SHA256:3 deploy"], names(&all[0])[2..]);
        assert_eq!((Some(now), None), (all[0].last_signature, all[1].last_signature));
    }
}
