#![allow(unsafe_code)]

use super::{AppIcon, Process};
use std::ffi::{OsStr, OsString, c_void};
use std::os::windows::{
    ffi::{OsStrExt, OsStringExt},
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use std::{collections::HashMap, io, mem, ptr, slice, sync::{Arc, Mutex}, time::SystemTime};
use windows_sys::{
    Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation},
    Win32::{
        Foundation::{FILETIME, LocalFree},
        Graphics::Gdi::{BI_RGB, BITMAPINFO, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits, HBITMAP, ReleaseDC},
        NetworkManagement::IpHelper::{GetExtendedTcpTable, MIB_TCP_STATE_LISTEN, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL},
        Networking::WinSock::AF_INET,
        Security::{
            Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
            Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CertGetNameStringW, CryptProtectData, CryptUnprotectData},
            GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
            WinTrust::*,
        },
        Storage::FileSystem::CreateDirectoryW,
        System::{
            JobObjects::*,
            Pipes::GetNamedPipeClientProcessId,
            Threading::{
                GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_BASIC_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
                QueryFullProcessImageNameW,
            },
        },
        UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO, PrivateExtractIconsW},
    },
};

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

// ---- files of this Windows user --------------------------------------------------------------

type Dpapi<'a> = &'a dyn Fn(*const CRYPT_INTEGER_BLOB, *mut CRYPT_INTEGER_BLOB) -> i32;

fn dpapi(bytes: &[u8], call: Dpapi) -> io::Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: bytes.len() as u32, pbData: bytes.as_ptr().cast_mut() };
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: ptr::null_mut() };
    check(call(&input, &mut output))?;
    // SAFETY: after a success Windows gives cbData bytes that belong to us until LocalFree
    unsafe {
        let result = slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let copy = result.to_vec();
        zeroize::Zeroize::zeroize(result);
        LocalFree(output.pbData.cast());
        Ok(copy)
    }
}

/// DPAPI: only this Windows user opens it again.
pub fn protect(_folder: &Path, plain: &[u8]) -> io::Result<Vec<u8>> {
    // SAFETY: both pointers come from `dpapi` and live through the call; the others may be null
    dpapi(plain, &|i, o| unsafe { CryptProtectData(i, ptr::null(), ptr::null(), ptr::null(), ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, o) })
}

pub fn unprotect(_folder: &Path, protected: &[u8]) -> io::Result<Vec<u8>> {
    // SAFETY: as in `protect`
    dpapi(protected, &|i, o| unsafe { CryptUnprotectData(i, ptr::null_mut(), ptr::null(), ptr::null(), ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, o) })
}

/// A new folder for this user, SYSTEM and Administrators only; what is made in it inherits that.
pub fn create_private_folder(folder: &Path) -> io::Result<()> {
    // SAFETY: the name ends with 0
    with_rights("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;USER)", |rights| check(unsafe { CreateDirectoryW(wide(folder.as_os_str()).as_ptr(), rights) }))
}

/// `rights`: with USER for this user. `make` gets a pointer that is good until it returns.
fn with_rights<T>(rights: &str, make: impl FnOnce(*const SECURITY_ATTRIBUTES) -> io::Result<T>) -> io::Result<T> {
    let rights = wide(OsStr::new(&rights.replace("USER", &user_sid()?)));
    let mut descriptor = ptr::null_mut();
    // SAFETY: the text ends with 0 and the descriptor lives until LocalFree
    unsafe {
        check(ConvertStringSecurityDescriptorToSecurityDescriptorW(rights.as_ptr(), SDDL_REVISION_1, &mut descriptor, ptr::null_mut()))?;
        let attributes = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor, bInheritHandle: 0 };
        let made = make(&attributes);
        LocalFree(descriptor);
        made
    }
}

/// An end of a pipe that programs of this user may open. `is_first`: nobody has a pipe of this name yet.
pub fn agent_pipe(name: &str, is_first: bool) -> io::Result<NamedPipeServer> {
    // SAFETY: the rights are good through the call
    with_rights("D:P(A;;FA;;;SY)(A;;FA;;;USER)", |rights| unsafe {
        ServerOptions::new().first_pipe_instance(is_first).create_with_security_attributes_raw(name, rights.cast_mut().cast())
    })
}

/// The process at the other end.
pub fn pid_of_pipe(pipe: &NamedPipeServer) -> Option<u32> {
    let mut pid = 0;
    // SAFETY: the handle is open as long as `pipe` is borrowed
    check(unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) }).ok().map(|()| pid)
}

fn user_sid() -> io::Result<String> {
    // SAFETY: the buffer is aligned for TOKEN_USER and as large as Windows is told; the SID in it lives as long as the buffer
    unsafe {
        let mut token = ptr::null_mut();
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token))?;
        let token = OwnedHandle::from_raw_handle(token);
        let mut buffer = [0u64; 32];
        let mut size = 0;
        check(GetTokenInformation(token.as_raw_handle(), TokenUser, buffer.as_mut_ptr().cast(), size_of_val(&buffer) as u32, &mut size))?;
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        let mut text = ptr::null_mut();
        check(ConvertSidToStringSidW(user.User.Sid, &mut text))?;
        let length = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(sid)
    }
}

// ---- processes ---------------------------------------------------------------------------------

/// A job object: Windows ends its processes together with us, also after a crash.
pub struct Leash(OwnedHandle);

impl Leash {
    pub fn new() -> io::Result<Leash> {
        // SAFETY: a new handle that belongs to us, and a plain structure of the size that is told
        unsafe {
            let job = CreateJobObjectW(ptr::null(), ptr::null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = OwnedHandle::from_raw_handle(job);
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            check(SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            ))?;
            Ok(Leash(job))
        }
    }

    pub fn hold(&mut self, child: &tokio::process::Child) -> io::Result<()> {
        // it has ended already when there is no handle
        let Some(process) = child.raw_handle() else { return Ok(()) };
        // SAFETY: both handles are open: `child` and `self` are borrowed
        check(unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), process) })
    }
}

/// The process at the client's end of a TCP connection. Both addresses count: another program can use the same port number
/// at 127.0.0.2.
pub fn pid_of_connection(client: SocketAddrV4, server: SocketAddrV4) -> Option<u32> {
    let mut rows = tcp_table().into_iter().filter(|r| local(r) == client && remote(r) == server && r.dwOwningPid > 0);
    let pid = rows.next()?.dwOwningPid;
    if rows.all(|r| r.dwOwningPid == pid) { Some(pid) } else { None }
}

/// Whether this process, and no other one, takes the connections to 127.0.0.1 at this port. Somebody else may have the same
/// port at other addresses, also at 0.0.0.0: the system prefers the exact one.
pub fn listens(pid: u32, port: u16) -> bool {
    let rows: Vec<_> = tcp_table().into_iter().filter(|r| r.dwState == MIB_TCP_STATE_LISTEN as u32 && local(r) == SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).collect();
    !rows.is_empty() && rows.iter().all(|r| r.dwOwningPid == pid)
}

fn local(row: &MIB_TCPROW_OWNER_PID) -> SocketAddrV4 {
    address(row.dwLocalAddr, row.dwLocalPort)
}

fn remote(row: &MIB_TCPROW_OWNER_PID) -> SocketAddrV4 {
    address(row.dwRemoteAddr, row.dwRemotePort)
}

fn address(ip: u32, port: u32) -> SocketAddrV4 {
    SocketAddrV4::new(ip.to_ne_bytes().into(), u16::from_be(port as u16))
}

fn tcp_table() -> Vec<MIB_TCPROW_OWNER_PID> {
    let mut size = 0;
    for _ in 0..5 {
        size += 4096; // it may have grown since the last call
        let mut buffer = vec![0u32; size as usize / 4];
        // SAFETY: Windows writes at most `size` bytes: a count, then that many rows
        unsafe {
            if GetExtendedTcpTable(buffer.as_mut_ptr().cast(), &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0) != 0 {
                continue;
            }
            return slice::from_raw_parts(buffer.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(), buffer[0] as usize).to_vec();
        }
    }
    vec![]
}

pub fn process(pid: u32) -> Option<Process> {
    // SAFETY: the handle is ours, and every pointer is to a local variable of the right type and size
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let handle = OwnedHandle::from_raw_handle(handle);
        let raw = handle.as_raw_handle();
        let mut times = [FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }; 4];
        let [start, end, kernel, user] = &mut times;
        if GetProcessTimes(raw, start, end, kernel, user) == 0 {
            return None;
        }
        let ticks = |t: &FILETIME| (t.dwHighDateTime as u64) << 32 | t.dwLowDateTime as u64;
        let mut text = vec![0u16; 32768];
        let mut length = text.len() as u32;
        let named = QueryFullProcessImageNameW(raw, 0, text.as_mut_ptr(), &mut length) != 0;
        let mut basic: PROCESS_BASIC_INFORMATION = mem::zeroed();
        let told = NtQueryInformationProcess(raw, ProcessBasicInformation, (&raw mut basic).cast(), size_of_val(&basic) as u32, ptr::null_mut());
        Some(Process {
            path: named.then(|| PathBuf::from(OsString::from_wide(&text[..length as usize]))),
            started: ticks(&times[0]),
            ended: ticks(&times[1]) != 0,
            parent: if told == 0 { basic.InheritedFromUniqueProcessId as u32 } else { 0 },
        })
    }
}

// ---- signatures --------------------------------------------------------------------------------

struct Known {
    identity: String,
    icon: Option<Arc<AppIcon>>,
}

/// By path, size and time: checking a signature reads the whole file.
type KnownFiles = HashMap<(PathBuf, u64, SystemTime), Known>;

static KNOWN: Mutex<Option<KnownFiles>> = Mutex::new(None);

/// The picture of a program that was seen since KeyKnock started, by its [`identity`]. Only of a signed one: any file can carry
/// the picture of another program, and the owner believes a picture sooner than a path.
pub fn app_icon(app: &str) -> Option<Arc<AppIcon>> {
    let known = KNOWN.lock().unwrap();
    known.iter().flatten().filter(|(_, file)| file.identity == app).max_by_key(|((_, _, time), _)| *time)?.1.icon.clone()
}

/// The signer instead of the path where there is one: the path of a program that updates itself changes with every version.
pub fn identity(path: &Path) -> String {
    let plain = path.display().to_string();
    let Ok((size, time)) = path.metadata().and_then(|m| Ok((m.len(), m.modified()?))) else { return plain };
    let key = (path.to_owned(), size, time);
    if let Some(file) = KNOWN.lock().unwrap().get_or_insert_default().get(&key) {
        return file.identity.clone();
    }
    let (identity, icon) = match (signer(path), path.file_name()) {
        (Some(signer), Some(name)) => (format!("{} (signed by {signer})", name.display()), icon(path).map(Arc::new)),
        _ => (plain, None),
    };
    KNOWN.lock().unwrap().get_or_insert_default().insert(key, Known { identity: identity.clone(), icon });
    identity
}

/// The first picture in a program file.
fn icon(path: &Path) -> Option<AppIcon> {
    const SIDE: i32 = 64; // sharp also on a screen with large points
    let path = wide(path.as_os_str());
    // SAFETY: every pointer is to a local variable of the right type, or to `path`, which ends with 0. What Windows makes is given back
    unsafe {
        let mut handle = ptr::null_mut();
        if PrivateExtractIconsW(path.as_ptr(), 0, SIDE, SIDE, &mut handle, ptr::null_mut(), 1, 0) != 1 || handle.is_null() {
            return None;
        }
        let mut parts: ICONINFO = mem::zeroed();
        let is_known = GetIconInfo(handle, &mut parts) != 0;
        DestroyIcon(handle);
        if !is_known {
            return None;
        }
        let color = points(parts.hbmColor, SIDE);
        let mask = points(parts.hbmMask, SIDE);
        for part in [parts.hbmColor, parts.hbmMask] {
            if !part.is_null() {
                DeleteObject(part);
            }
        }
        let mut rgba = color?;
        let has_alpha = rgba.as_chunks::<4>().0.iter().any(|point| point[3] != 0);
        let mask = if has_alpha { None } else { Some(mask?) };
        for (at, point) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            point.swap(0, 2);
            if let Some(mask) = &mask {
                point[3] = if mask[at * 4] == 0 { 255 } else { 0 }; // an old picture: white in the mask is not drawn
            }
        }
        Some(AppIcon { side: SIDE as usize, rgba })
    }
}

/// Blue, green, red and alpha of every point, the upper line first.
fn points(bitmap: HBITMAP, side: i32) -> Option<Vec<u8>> {
    if bitmap.is_null() {
        return None;
    }
    let mut bytes = vec![0; (side * side * 4) as usize];
    // SAFETY: `bytes` has room for `side` lines of 32 bits a point, as `info` says
    unsafe {
        let mut info: BITMAPINFO = mem::zeroed();
        info.bmiHeader.biSize = size_of_val(&info.bmiHeader) as u32;
        (info.bmiHeader.biWidth, info.bmiHeader.biHeight) = (side, -side);
        (info.bmiHeader.biPlanes, info.bmiHeader.biBitCount, info.bmiHeader.biCompression) = (1, 32, BI_RGB);
        let screen = GetDC(ptr::null_mut());
        let lines = GetDIBits(screen, bitmap, 0, side as u32, bytes.as_mut_ptr().cast(), &mut info, DIB_RGB_COLORS);
        ReleaseDC(ptr::null_mut(), screen);
        (lines == side).then_some(bytes)
    }
}

/// The name in the certificate of a valid Authenticode signature inside the file.
fn signer(path: &Path) -> Option<String> {
    let path = wide(path.as_os_str());
    // SAFETY: the structures are plain, `path` and `file` live until the last call, and the state of the check is closed at the end.
    // The pointers of the WTHelper functions are used only before that.
    unsafe {
        let mut file: WINTRUST_FILE_INFO = mem::zeroed();
        file.cbStruct = size_of_val(&file) as u32;
        file.pcwszFilePath = path.as_ptr();
        let mut trust: WINTRUST_DATA = mem::zeroed();
        trust.cbStruct = size_of_val(&trust) as u32;
        trust.dwUIChoice = WTD_UI_NONE;
        trust.fdwRevocationChecks = WTD_REVOKE_NONE; // looking at the lists goes to the network
        trust.dwUnionChoice = WTD_CHOICE_FILE;
        trust.Anonymous.pFile = &mut file;
        trust.dwStateAction = WTD_STATEACTION_VERIFY;
        trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let nobody = usize::MAX as *mut c_void; // INVALID_HANDLE_VALUE: no window
        let valid = WinVerifyTrust(nobody, &mut action, (&raw mut trust).cast()) == 0;
        let name = if valid { signer_name(trust.hWVTStateData) } else { None };
        trust.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nobody, &mut action, (&raw mut trust).cast());
        name
    }
}

/// # Safety
/// `state` is the open state of a successful WinVerifyTrust.
unsafe fn signer_name(state: *mut c_void) -> Option<String> {
    // SAFETY: every pointer is checked before it is used
    unsafe {
        let data = WTHelperProvDataFromStateData(state);
        let signer = if data.is_null() { ptr::null_mut() } else { WTHelperGetProvSignerFromChain(data, 0, 0, 0) };
        let certificate = if signer.is_null() { ptr::null_mut() } else { WTHelperGetProvCertFromChain(signer, 0) };
        if certificate.is_null() {
            return None;
        }
        let mut text = [0u16; 512];
        let length = CertGetNameStringW((*certificate).pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, ptr::null(), text.as_mut_ptr(), text.len() as u32);
        // the length counts the 0 at the end
        let name = String::from_utf16_lossy(&text[..(length as usize).saturating_sub(1)]);
        if name.is_empty() { None } else { Some(name) }
    }
}
