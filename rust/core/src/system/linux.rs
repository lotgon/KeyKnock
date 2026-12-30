//! Everything is in /proc.

use super::Process;
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The process at the client's end of a TCP connection. Both addresses count: another program can use the same port number
/// at 127.0.0.2.
pub fn pid_of_connection(client: SocketAddrV4, server: SocketAddrV4) -> Option<u32> {
    let sockets = sockets(|local, remote, _| local == client && remote == server);
    let [socket] = &sockets[..] else { return None };
    fs::read_dir("/proc").ok()?.flatten().find_map(|process| {
        let pid = process.file_name().to_str()?.parse().ok()?;
        has(pid, socket).then_some(pid)
    })
}

/// Whether this process, and no other one, takes the connections to 127.0.0.1 at this port. Somebody else may have the same
/// port at other addresses, also at 0.0.0.0: the system prefers the exact one.
pub fn listens(pid: u32, port: u16) -> bool {
    let sockets = sockets(|local, _, state| local == SocketAddrV4::new(Ipv4Addr::LOCALHOST, port) && state == LISTEN);
    !sockets.is_empty() && sockets.iter().all(|s| has(pid, s))
}

const LISTEN: &str = "0A";

fn sockets(wanted: impl Fn(SocketAddrV4, SocketAddrV4, &str) -> bool + Copy) -> Vec<String> {
    // a program may have used an IPv6 socket for the IPv4 address
    ["/proc/net/tcp", "/proc/net/tcp6"].iter().filter_map(|table| fs::read_to_string(table).ok()).flat_map(|table| sockets_in(&table, wanted)).collect()
}

/// The numbers of the sockets (their inodes).
fn sockets_in(table: &str, wanted: impl Fn(SocketAddrV4, SocketAddrV4, &str) -> bool) -> Vec<String> {
    let socket = |line: &str| {
        let columns: Vec<_> = line.split_whitespace().collect();
        let [_, local, remote, state, ..] = columns[..] else { return None };
        // a connection that is closing belongs to nobody any more: 0
        columns.get(9).filter(|socket| **socket != "0" && address(local).zip(address(remote)).is_some_and(|(l, r)| wanted(l, r, state))).map(|s| s.to_string())
    };
    table.lines().skip(1).filter_map(socket).collect()
}

/// "0100007F:2008": the bytes of the address in groups of four, as numbers of this processor.
fn address(text: &str) -> Option<SocketAddrV4> {
    let (ip, port) = text.split_once(':')?;
    let ip = ip.get(ip.len().checked_sub(8)?..)?; // an IPv4 address in an IPv6 one is its end
    let ip = u32::from_str_radix(ip, 16).ok()?.to_ne_bytes();
    Some(SocketAddrV4::new(ip.into(), u16::from_str_radix(port, 16).ok()?))
}

/// The files of another user can not be listed: such a process stays unknown.
fn has(pid: u32, socket: &str) -> bool {
    let link = PathBuf::from(format!("socket:[{socket}]"));
    let Ok(files) = fs::read_dir(format!("/proc/{pid}/fd")) else { return false };
    files.flatten().any(|file| fs::read_link(file.path()).is_ok_and(|to| to == link))
}

pub fn process(pid: u32) -> Option<Process> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // the name in brackets may hold anything, also brackets
    let columns: Vec<_> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    let path = fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| match p.to_str().and_then(|p| p.strip_suffix(" (deleted)")) {
        Some(updated) => updated.into(), // while it runs
        // a program that sees other disks than we do can call itself /usr/bin/claude
        None if is_same_file(&p, pid) => p,
        None => "?".into(),
    });
    Some(Process { path, started: columns.get(19)?.parse().ok()?, ended: matches!(*columns.first()?, "Z" | "X"), parent: columns.get(1)?.parse().ok()? })
}

fn is_same_file(path: &Path, pid: u32) -> bool {
    let file = |path: &Path| fs::metadata(path).map(|m| (m.dev(), m.ino())).ok();
    file(path).is_some_and(|here| file(Path::new(&format!("/proc/{pid}/exe"))) == Some(here))
}

pub fn identity(path: &Path) -> String {
    path.display().to_string()
}

/// Nothing here proves who made a program, see the one for Windows.
pub fn app_icon(_: &str) -> Option<std::sync::Arc<super::AppIcon>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_socket_in_the_table() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            0: 0100007F:2008 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1 0 100 0 0 10 0\n\
            1: 0100007F:C350 0100007F:2008 06 00000000:00000000 00:00000000 00000000  1000        0 0 1 0 20 4 30 10 -1\n\
            2: 0100007F:C351 0100007F:2008 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0 20 4 30 10 -1\n";
        let at = |text: &str| text.parse::<SocketAddrV4>().unwrap();
        let find = |client: &str, server: &str| sockets_in(table, |l, r, _| (l, r) == (at(client), at(server)));
        assert_eq!(["222"], *find("127.0.0.1:50001", "127.0.0.1:8200"));
        assert!(find("127.0.0.2:50001", "127.0.0.1:8200").is_empty());
        assert!(find("127.0.0.1:50001", "127.0.0.1:8201").is_empty());
        assert!(find("127.0.0.1:50000", "127.0.0.1:8200").is_empty(), "closing");
        assert_eq!(["111"], *sockets_in(table, |l, _, state| l.port() == 8200 && state == LISTEN));
        assert_eq!(Some(at("127.0.0.1:8200")), address("0000000000000000FFFF00000100007F:2008"));
    }
}
