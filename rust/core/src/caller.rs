use crate::system;
use regex::Regex;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Who really asks, seen by KeyKnock in the list of processes and not told by the program.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    /// The program a permission is for: "claude.exe (signed by Anthropic, PBC)", or the full path of a file without a valid
    /// signature. Empty: unknown.
    pub app: String,
    /// The process that owns the connection and those that started it: "kk < bash < claude".
    pub chain: String,
    /// Only shells and interpreters were seen, so what started them is not known.
    pub go_between: bool,
    /// The process that owns the connection. `None`: unknown.
    pub pid: Option<u32>,
}

struct Seen {
    name: String,
    path: Option<PathBuf>,
}

// They run something for somebody else, so a permission for one of them would be a permission for everybody.
const GO_BETWEENS: &[&str] = &[
    "kk", "cmd", "powershell", "pwsh", "bash", "sh", "zsh", "dash", "fish", "ksh", "tcsh", "nu", "py", "uv", "uvx", "bun", "deno", "dotnet", "wsl",
    "git", "git-bash", "git-cmd", "make", "curl", "env", "xargs", "timeout", "sudo", "su", "login", "ssh", "scp", "sftp", "ssh-keygen", "ssh-add", "rsync", "sshd", "tmux", "screen",
    // terminals, and editors with a terminal and extensions
    "windowsterminal", "wt", "openconsole", "conhost", "mintty", "alacritty", "wezterm", "wezterm-gui", "conemu", "conemu64", "conemuc", "conemuc64",
    "tabby", "hyper", "kitty", "konsole", "xterm", "gnome-terminal-server", "terminal", "iterm2", "ghostty",
    "code", "code - insiders", "vscodium", "codium", "cursor", "windsurf", "devenv", "rider64", "idea64", "pycharm64", "webstorm64", "goland64",
    "clion64", "phpstorm64", "sublime_text", "zed",
];

// The system itself: what stands above them did not ask for anything.
const ROOTS: &[&str] = &[
    "explorer", "services", "svchost", "sihost", "taskhostw", "userinit", "winlogon", "wininit", "csrss", "smss", "system", "systemd", "init", "launchd",
];

// with a version in the name: python3.12, node20
static INTERPRETER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(python|pypy|node|ruby|perl|php|java)[\d.]*w?$").unwrap());

impl Caller {
    /// Who has the client's end of this connection. `server`: a port of this computer. Takes a while: it may read a whole program file.
    pub fn find(client: Option<SocketAddrV4>, server: u16) -> Caller {
        let Some(pid) = pid_of(client, server) else { return Caller::default() };
        Caller::of(pid)
    }

    /// The same for a process that is known.
    pub(crate) fn of(pid: u32) -> Caller {
        Caller { pid: Some(pid), ..describe(&chain(pid)) }
    }

    /// Whether the connection belongs to this process.
    pub fn is_me(client: Option<SocketAddrV4>, server: u16) -> bool {
        pid_of(client, server) == Some(std::process::id())
    }
}

pub(crate) fn pid_of(client: Option<SocketAddrV4>, server: u16) -> Option<u32> {
    system::pid_of_connection(client?, SocketAddrV4::new(Ipv4Addr::LOCALHOST, server))
}

fn describe(chain: &[Seen]) -> Caller {
    let Some(last) = chain.last() else { return Caller::default() };
    let app = chain.iter().find(|p| !is_go_between(&p.name, p.path.as_deref()));
    let mut names: Vec<&str> = chain.iter().map(|p| &*p.name).collect();
    names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    Caller {
        // a file KeyKnock may not look at (a program with more rights) has a name only, and a name is not enough for a permission
        app: app.unwrap_or(last).path.as_deref().map(system::identity).unwrap_or_default(),
        chain: names.join(" < "),
        go_between: app.is_none(),
        pid: None,
    }
}

fn is_go_between(name: &str, path: Option<&Path>) -> bool {
    let name = name.to_lowercase();
    GO_BETWEENS.contains(&&*name) || INTERPRETER.is_match(&name) || cfg!(windows) && path.is_some_and(is_tool_of_the_system)
}

/// The programs of Windows and those that come with Git. A project in a folder "git", or a program in C:\Windows\Temp, is
/// a program of its own.
fn is_tool_of_the_system(path: &Path) -> bool {
    static GIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\\(git|portablegit|scoop\\apps\\git\\[^\\]+)\\((cmd|bin)\\[^\\]+|(usr|mingw32|mingw64|clangarm64)\\(bin|lib|libexec)\\.+)$").unwrap());
    let path = path.to_string_lossy().to_lowercase();
    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase();
    let of_windows = path.strip_prefix(&windows).is_some_and(|rest| {
        rest.rfind('\\') == Some(0) || [r"\system32\", r"\syswow64\", r"\systemapps\", r"\microsoft.net\", r"\winsxs\"].iter().any(|folder| rest.starts_with(folder))
    });
    of_windows || GIT.is_match(&path)
}

/// The process and those that started it, the nearest first, as far as they still run.
fn chain(mut pid: u32) -> Vec<Seen> {
    let mut chain = vec![];
    let mut child_started = u64::MAX;
    while pid > 0 && chain.len() < 20 {
        // a parent that ended may have left its number to a stranger, who started later than the child
        let Some(process) = system::process(pid).filter(|p| p.started <= child_started) else { break };
        child_started = process.started;
        let name = process.path.as_deref().map_or("?".into(), name_of);
        if ROOTS.contains(&&*name.to_lowercase()) && !chain.is_empty() {
            break;
        }
        // Git Bash leaves such links behind: ended, only their number is still held
        if process.path.is_some() || !process.ended {
            chain.push(Seen { name, path: process.path });
        }
        pid = process.parent;
    }
    chain
}

/// Without ".exe". Elsewhere a dot belongs to the name: python3.12.
fn name_of(path: &Path) -> String {
    let name = if cfg!(windows) { path.file_stem() } else { path.file_name() };
    name.unwrap_or_default().to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn shells_and_interpreters_only_pass_it_on() {
        for (name, path, expected) in [
            ("kk", r"C:\tools\KeyKnock\kk.exe", true),
            ("bash", r"C:\Program Files\Git\usr\bin\bash.exe", true),
            ("NODE", r"D:\x\NODE.exe", true),
            ("python3.12", r"D:\x\python3.12.exe", true),
            ("WindowsTerminal", r"C:\Program Files\WindowsApps\x\WindowsTerminal.exe", true),
            ("Code", r"C:\x\Code.exe", true),
            ("sort", r"C:\Program Files\Git\usr\bin\sort.exe", cfg!(windows)),
            ("notepad", r"c:\windows\notepad.exe", cfg!(windows)),
            ("sh", r"D:\PortableGit\mingw64\bin\x.exe", true),
            ("ps", r"C:\Windows\System32\x\ps.exe", cfg!(windows)),
            ("tool", r"D:\git\project\target\debug\tool.exe", false),
            ("git-bash", r"C:\Program Files\Git\git-bash.exe", true),
            ("x", r"C:\Users\x\scoop\apps\git\2.50.0\usr\bin\x.exe", cfg!(windows)),
            ("tool", r"D:\git\project\bin\tool.exe", false),
            ("tool", r"C:\Windows\Temp\tool.exe", false),
            ("x", r"C:\WindowsX\x.exe", false),
            ("nodepad", r"C:\x\nodepad.exe", false),
            ("claude", r"C:\Users\x\claude.exe", false),
        ] {
            assert_eq!(expected, is_go_between(name, Some(Path::new(path))), "{name}");
        }
    }

    #[test]
    fn the_owner_of_a_connection_is_found_and_a_stranger_is_unknown() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_of = |address: std::io::Result<std::net::SocketAddr>| address.unwrap().port();
        let server = port_of(listener.local_addr());
        let connection = TcpStream::connect(("127.0.0.1", server)).unwrap();
        let port = port_of(connection.local_addr());
        let client = Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let found = Caller::find(client, server);
        assert_eq!(Some(std::process::id()), found.pid);
        assert!(found.chain.starts_with(&name_of(&std::env::current_exe().unwrap())), "{found:?}");
        assert!(found.chain.contains(" < "), "somebody started the tests: {found:?}");
        assert!(Caller::is_me(client, server));
        assert_eq!(Caller::default(), Caller::find(client, server + 1));
        assert_eq!(Caller::default(), Caller::find(None, server));
        // the same number at another address is another connection, and a port where somebody waits is none
        assert_eq!(Caller::default(), Caller::find(Some(SocketAddrV4::new([127, 0, 0, 2].into(), port)), server));
        assert!(!Caller::is_me(Some(SocketAddrV4::new([127, 0, 0, 2].into(), server)), server));
        assert!(system::listens(std::process::id(), server));
        assert!(!system::listens(std::process::id(), port));
        assert!(!system::listens(std::process::id() + 1, server));
        // others at the same port of other addresses do not get what is sent to 127.0.0.1
        #[cfg(windows)]
        {
            let _others = [[127, 0, 0, 2], [0, 0, 0, 0]].map(|ip| TcpListener::bind((std::net::Ipv4Addr::from(ip), server)).unwrap());
            let all = TcpListener::bind(("0.0.0.0", 0)).unwrap();
            assert!(system::listens(std::process::id(), server));
            assert!(!system::listens(std::process::id(), port_of(all.local_addr())));
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_signed_program_is_known_by_its_signer_and_a_changed_file_by_its_path() {
        // any program with a signature inside the file: those of Windows have theirs in a catalogue
        let signed_ones = [r"C:\Program Files\Git\cmd\git.exe", r"C:\Program Files\dotnet\dotnet.exe", r"C:\Program Files\PowerShell\7\pwsh.exe"];
        let signed = signed_ones.iter().map(Path::new).find(|p| p.exists()).expect("no signed program to test with");
        let identity = system::identity(signed);
        assert!(identity.starts_with(&format!("{} (signed by ", signed.file_name().unwrap().display())), "{identity}");
        // git.exe has no picture
        if let Some(signed) = signed_ones.iter().map(Path::new).skip(1).find(|p| p.exists()) {
            let icon = system::app_icon(&system::identity(signed)).expect("it has a picture");
            assert_eq!(icon.side * icon.side * 4, icon.rgba.len());
            let alpha = |wanted: u8| icon.rgba.as_chunks::<4>().0.iter().any(|point| point[3] == wanted);
            assert!(alpha(0) && alpha(255), "a picture on nothing");
        }
        let folder = tempfile::tempdir().unwrap();
        let copy = folder.path().join("copy.exe");
        let mut bytes = std::fs::read(signed).unwrap();
        let middle = bytes.len() / 3;
        bytes[middle] ^= 1;
        std::fs::write(&copy, bytes).unwrap();
        assert_eq!(copy.display().to_string(), system::identity(&copy));
        assert_eq!(None, system::app_icon(&copy.display().to_string())); // it could be anybody's
    }
}
