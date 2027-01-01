#![allow(unsafe_code)]

use super::Process;
use libproc::{
    bsd_info::BSDInfo,
    file_info::{ListFDs, ProcFDType, pidfdinfo},
    net_info::{SocketFDInfo, SocketInfoKind},
    proc_pid::{listpidinfo, pidinfo, pidpath},
    processes::{ProcFilter, pids_by_type},
};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;

/// The process at the client's end of a TCP connection. Both addresses count: another program can use the same port number
/// at another address.
pub fn pid_of_connection(client: SocketAddrV4, server: SocketAddrV4) -> Option<u32> {
    let mut found = pids_by_type(ProcFilter::All).ok()?.into_iter().filter(|&pid| sockets(pid).any(|(local, remote, _)| (local, remote) == (client, server)));
    let pid = found.next()?;
    if found.next().is_none() { Some(pid) } else { None }
}

/// Whether this process takes the connections to 127.0.0.1 at this port. The system gives the same address to nobody else.
pub fn listens(pid: u32, port: u16) -> bool {
    sockets(pid).any(|(local, _, is_listening)| is_listening && local == SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
}

/// Both ends of the TCP sockets of a process, and whether it waits for connections there. None for a process of another user.
fn sockets(pid: u32) -> impl Iterator<Item = (SocketAddrV4, SocketAddrV4, bool)> {
    let count = pidinfo::<BSDInfo>(pid as i32, 0).map_or(0, |info| info.pbi_nfiles as usize);
    let files = if count > 0 { listpidinfo::<ListFDs>(pid as i32, count).unwrap_or_default() } else { vec![] };
    files.into_iter().filter(|f| matches!(f.proc_fdtype.into(), ProcFDType::Socket)).filter_map(move |file| {
        let socket = pidfdinfo::<SocketFDInfo>(pid as i32, file.proc_fd).ok()?;
        if !matches!(socket.psi.soi_kind.into(), SocketInfoKind::Tcp) {
            return None;
        }
        // SAFETY: the kind tells which part of the union is filled, and an address is 16 bytes in both forms
        let (tcp, local, remote) = unsafe {
            let tcp = socket.psi.soi_proto.pri_tcp;
            (tcp, tcp.tcpsi_ini.insi_laddr.ina_6.s6_addr, tcp.tcpsi_ini.insi_faddr.ina_6.s6_addr)
        };
        // an IPv4 address is the end of the 16 bytes
        let address = |ip: [u8; 16], port: i32| SocketAddrV4::new([ip[12], ip[13], ip[14], ip[15]].into(), u16::from_be(port as u16));
        const LISTEN: i32 = 1;
        Some((address(local, tcp.tcpsi_ini.insi_lport), address(remote, tcp.tcpsi_ini.insi_fport), tcp.tcpsi_state == LISTEN))
    })
}

pub fn process(pid: u32) -> Option<Process> {
    const ENDED: u32 = 5; // SZOMB
    let info = pidinfo::<BSDInfo>(pid as i32, 0).ok()?;
    Some(Process {
        path: pidpath(pid as i32).ok().map(Into::into),
        started: info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
        ended: info.pbi_status == ENDED,
        parent: info.pbi_ppid,
    })
}

pub fn identity(path: &Path) -> String {
    path.display().to_string()
}

/// Nothing here proves who made a program, see the one for Windows.
pub fn app_icon(_: &str) -> Option<std::sync::Arc<super::AppIcon>> {
    None
}
