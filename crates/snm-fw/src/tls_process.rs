//! Local TCP socket/process attribution helpers used by TLS application
//! scope enforcement. The pure tuple/path/argv matching helpers are host
//! independent so their security semantics are tested on development hosts;
//! operating-system collection is compiled only where supported.

use std::net::SocketAddr;

/// Choose the owning PID for one exact TCP four-tuple. The first associated
/// PID preserves netstat2/platform-table semantics; multiple owner rows never
/// broaden to a guess because only an exact local/remote tuple is considered.
pub fn select_tcp_flow_pid<'a>(
    rows: impl IntoIterator<Item = (SocketAddr, SocketAddr, &'a [u32])>,
    process_local: SocketAddr,
    remote: SocketAddr,
) -> Option<u32> {
    rows.into_iter().find_map(|(local, remote_addr, pids)| {
        (local == process_local && remote_addr == remote)
            .then(|| pids.first().copied())
            .flatten()
    })
}

/// Normalize a canonicalized process/configured path for exact comparisons.
/// Rust's Windows `canonicalize` returns verbatim `\\?\` paths while process
/// image APIs commonly return ordinary Win32 paths. Strip only the verbatim
/// transport prefix (preserving real UNC semantics); this does not make a
/// nonexistent or ambiguous path trusted.
pub fn normalize_platform_identity_path(path: String) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        path
    }
}

pub fn canonical_identity_path(path: &std::path::Path) -> Option<String> {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let text = normalize_platform_identity_path(canonical.to_string_lossy().into_owned());
    (!text.is_empty()).then_some(text)
}

/// Extract the exact interpreted script argument for the narrow built-in
/// interpreter set. Module and inline-command forms have no pinnable script
/// path, relative scripts require the process cwd, and all resulting paths
/// are canonicalized before comparison.
pub fn interpreter_script_from_args(
    args: &[String],
    executable_path: &str,
    cwd: Option<&std::path::Path>,
) -> Option<String> {
    if args.len() < 2 {
        return None;
    }
    let runtime = std::path::Path::new(executable_path)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default()
        .trim_end_matches(".exe")
        .trim_end_matches(".com")
        .to_ascii_lowercase();
    if !matches!(
        runtime.as_str(),
        "python"
            | "python3"
            | "pypy"
            | "pypy3"
            | "node"
            | "nodejs"
            | "ruby"
            | "perl"
            | "php"
            | "lua"
            | "deno"
            | "bun"
            | "pwsh"
            | "powershell"
    ) {
        return None;
    }
    let mut candidate = None;
    for arg in args.iter().skip(1) {
        if matches!(arg.as_str(), "-m" | "-c" | "-e" | "--eval") {
            return None;
        }
        if arg.starts_with('-') {
            continue;
        }
        candidate = Some(arg);
        break;
    }
    let path = std::path::PathBuf::from(candidate?);
    let absolute = if path.is_absolute() {
        path
    } else {
        cwd?.join(path)
    };
    canonical_identity_path(&absolute)
}

#[cfg(target_os = "windows")]
fn socket_table_tcp_flow_pid(process_local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
    // Iterate manually rather than using collect() on get_sockets_info: one
    // transient socket-table row must not discard otherwise usable evidence.
    let sockets = netstat2::iterate_sockets_info(
        AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
        ProtocolFlags::TCP,
    )
    .ok()?
    .filter_map(Result::ok)
    .collect::<Vec<_>>();
    select_tcp_flow_pid(
        sockets
            .iter()
            .filter_map(|socket| match &socket.protocol_socket_info {
                ProtocolSocketInfo::Tcp(tcp) => Some((
                    SocketAddr::new(tcp.local_addr, tcp.local_port),
                    SocketAddr::new(tcp.remote_addr, tcp.remote_port),
                    socket.associated_pids.as_slice(),
                )),
                ProtocolSocketInfo::Udp(_) => None,
            }),
        process_local,
        remote,
    )
}

/// macOS fd scan cap per process. A process with more descriptors still gets
/// scanned up to this bounded prefix; if the exact socket is beyond it,
/// attribution fails closed instead of allocating unbounded memory.
#[cfg(target_os = "macos")]
const MAX_MACOS_ATTRIBUTION_FDS_PER_PROCESS: usize = 8192;

/// Upper bound for the transient process-id scan. Real macOS systems are far
/// below this; larger/corrupt sizes fail closed rather than allocating memory
/// proportional to an unexpected kernel result.
#[cfg(target_os = "macos")]
const MAX_MACOS_ATTRIBUTION_PIDS: usize = 65536;

#[cfg(target_os = "macos")]
const MACOS_PROC_ALL_PIDS: u32 = 1;
#[cfg(target_os = "macos")]
const MACOS_PROC_PIDLISTFDS: std::os::raw::c_int = 1;
#[cfg(target_os = "macos")]
const MACOS_PROC_PIDFDSOCKETINFO: std::os::raw::c_int = 3;
#[cfg(target_os = "macos")]
const MACOS_PROX_FDTYPE_SOCKET: u32 = 2;

/// Public xnu `proc_fdinfo` layout. Keeping the two-field list type local
/// lets every allocation be zero-initialized before the kernel writes it.
#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Copy, Clone, Default)]
struct MacosProcFdInfo {
    proc_fd: i32,
    proc_fdtype: u32,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn proc_listpids(
        type_: u32,
        typeinfo: u32,
        buffer: *mut std::ffi::c_void,
        buffersize: std::os::raw::c_int,
    ) -> std::os::raw::c_int;
    fn proc_pidinfo(
        pid: std::os::raw::c_int,
        flavor: std::os::raw::c_int,
        arg: u64,
        buffer: *mut std::ffi::c_void,
        buffersize: std::os::raw::c_int,
    ) -> std::os::raw::c_int;
    fn proc_pidfdinfo(
        pid: std::os::raw::c_int,
        fd: std::os::raw::c_int,
        flavor: std::os::raw::c_int,
        buffer: *mut std::ffi::c_void,
        buffersize: std::os::raw::c_int,
    ) -> std::os::raw::c_int;
    fn proc_pidpath(
        pid: std::os::raw::c_int,
        buffer: *mut std::ffi::c_void,
        buffersize: u32,
    ) -> std::os::raw::c_int;
}

#[cfg(any(test, target_os = "macos"))]
fn macos_socket_port(value: i32) -> u16 {
    // Apple's in_sockinfo stores the network-order 16-bit port in an int.
    // macOS targets supported by SpaceNetMon are little-endian, so the two
    // low memory bytes must be read in network order. This is the same
    // conversion used by netstat2's libproc parser.
    let bytes = (value as u32).to_le_bytes();
    u16::from_be_bytes([bytes[0], bytes[1]])
}

#[cfg(any(test, target_os = "macos"))]
fn macos_ipv4_addr(s_addr: u32) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::from(u32::from_be(s_addr))
}

#[cfg(target_os = "macos")]
fn macos_socket_tuple(
    socket: &libproc::net_info::SocketFDInfo,
) -> Option<(SocketAddr, SocketAddr)> {
    use libproc::net_info::SocketInfoKind;
    use std::net::{IpAddr, Ipv6Addr};
    if !matches!(
        SocketInfoKind::from(socket.psi.soi_kind),
        SocketInfoKind::Tcp
    ) {
        return None;
    }
    // Union access is safe only after the kind/protocol discrimination above:
    // the kernel has filled the tcp_sockinfo member for this socket fd.
    let tcp = unsafe { socket.psi.soi_proto.pri_tcp };
    let info = tcp.tcpsi_ini;
    let (local_ip, remote_ip) = unsafe {
        if info.insi_vflag & 0x1 != 0 {
            (
                IpAddr::V4(macos_ipv4_addr(info.insi_laddr.ina_46.i46a_addr4.s_addr)),
                IpAddr::V4(macos_ipv4_addr(info.insi_faddr.ina_46.i46a_addr4.s_addr)),
            )
        } else if info.insi_vflag & 0x2 != 0 {
            (
                IpAddr::V6(Ipv6Addr::from(info.insi_laddr.ina_6.s6_addr)),
                IpAddr::V6(Ipv6Addr::from(info.insi_faddr.ina_6.s6_addr)),
            )
        } else {
            return None;
        }
    };
    Some((
        SocketAddr::new(local_ip, macos_socket_port(info.insi_lport)),
        SocketAddr::new(remote_ip, macos_socket_port(info.insi_fport)),
    ))
}

#[cfg(target_os = "macos")]
fn macos_socket_fds(pid: i32) -> Option<Vec<MacosProcFdInfo>> {
    let needed = unsafe { proc_pidinfo(pid, MACOS_PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return None;
    }
    let entry_size = std::mem::size_of::<MacosProcFdInfo>();
    let count = (needed as usize / entry_size).min(MAX_MACOS_ATTRIBUTION_FDS_PER_PROCESS);
    if count == 0 {
        return Some(Vec::new());
    }
    let mut fds = Vec::new();
    fds.resize_with(count, MacosProcFdInfo::default);
    let buffer_size = i32::try_from(count.checked_mul(entry_size)?).ok()?;
    let written = unsafe {
        proc_pidinfo(
            pid,
            MACOS_PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            buffer_size,
        )
    };
    if written <= 0 {
        return None;
    }
    fds.truncate((written as usize / entry_size).min(count));
    Some(fds)
}

#[cfg(target_os = "macos")]
fn macos_socket_fdinfo(pid: i32, fd: i32) -> Option<libproc::net_info::SocketFDInfo> {
    let mut socket = libproc::net_info::SocketFDInfo::default();
    let written = unsafe {
        proc_pidfdinfo(
            pid,
            fd,
            MACOS_PROC_PIDFDSOCKETINFO,
            (&raw mut socket).cast(),
            i32::try_from(std::mem::size_of::<libproc::net_info::SocketFDInfo>()).ok()?,
        )
    };
    (written as usize == std::mem::size_of::<libproc::net_info::SocketFDInfo>()).then_some(socket)
}

#[cfg(target_os = "macos")]
fn macos_tcp_flow_pid_in_process(
    pid: u32,
    process_local: SocketAddr,
    remote: SocketAddr,
) -> Option<u32> {
    let pid = i32::try_from(pid).ok()?;
    for fd in macos_socket_fds(pid)? {
        if fd.proc_fdtype != MACOS_PROX_FDTYPE_SOCKET {
            continue;
        }
        let Some(socket) = macos_socket_fdinfo(pid, fd.proc_fd) else {
            continue;
        };
        if macos_socket_tuple(&socket) == Some((process_local, remote)) {
            return u32::try_from(pid).ok();
        }
    }
    None
}

/// macOS has no single owner-PID socket table equivalent to Windows
/// GetExtendedTcpTable. Its documented libproc interface instead exposes per-
/// process socket fds, so scan processes/fds until the exact tuple is found.
/// This is deliberately performed only when application-scoped TLS entries
/// exist and only for explicit-proxy client sockets.
#[cfg(target_os = "macos")]
fn macos_all_pids() -> Option<Vec<u32>> {
    let needed = unsafe { proc_listpids(MACOS_PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return None;
    }
    let capacity = needed as usize / std::mem::size_of::<u32>();
    if capacity == 0 || capacity > MAX_MACOS_ATTRIBUTION_PIDS {
        return None;
    }
    let mut pids = vec![0_u32; capacity];
    let written =
        unsafe { proc_listpids(MACOS_PROC_ALL_PIDS, 0, pids.as_mut_ptr().cast(), needed) };
    if written <= 0 {
        return None;
    }
    pids.truncate((written as usize / std::mem::size_of::<u32>()).min(capacity));
    Some(pids)
}

#[cfg(target_os = "macos")]
fn socket_table_tcp_flow_pid(process_local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    macos_all_pids()?
        .into_iter()
        .filter(|pid| *pid != 0)
        .find_map(|pid| macos_tcp_flow_pid_in_process(pid, process_local, remote))
}

#[cfg(target_os = "windows")]
fn platform_process_executable_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    // 32K UTF-16 code units is the documented maximum long-path namespace
    // boundary and a small fixed transient allocation per attribution.
    const WINDOWS_PROCESS_IMAGE_BUFFER_CHARS: usize = 32768;
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buffer = vec![0_u16; WINDOWS_PROCESS_IMAGE_BUFFER_CHARS];
    let mut len = u32::try_from(buffer.len()).ok()?;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &raw mut len) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 || len == 0 || len as usize >= buffer.len() {
        return None;
    }
    let text = String::from_utf16_lossy(&buffer[..len as usize]);
    canonical_identity_path(std::path::Path::new(&text))
}

#[cfg(target_os = "macos")]
fn platform_process_executable_path(pid: u32) -> Option<String> {
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
    let pid = i32::try_from(pid).ok()?;
    let mut buffer = vec![0_u8; PROC_PIDPATHINFO_MAXSIZE];
    let written = unsafe {
        proc_pidpath(
            pid,
            buffer.as_mut_ptr().cast(),
            u32::try_from(buffer.len()).ok()?,
        )
    };
    if written <= 0 || written as usize >= buffer.len() {
        return None;
    }
    let text = String::from_utf8_lossy(&buffer[..written as usize]).into_owned();
    canonical_identity_path(std::path::Path::new(&text))
}

/// Refresh only the process details needed for interpreted-script narrowing.
/// argv/cwd are platform/permission dependent; failure leaves them absent so
/// script-pinned entries fail closed without discarding the verified
/// executable identity needed by path-only entries.
#[cfg(any(target_os = "windows", target_os = "macos"))]
fn process_script_details(pid: u32) -> (Vec<String>, Option<std::path::PathBuf>) {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let pid = Pid::from_u32(pid);
    let pids = [pid];
    let Ok(mut system) = System::new() else {
        return (Vec::new(), None);
    };
    let refresh = ProcessRefreshKind::nothing()
        .without_tasks()
        .with_cmd(UpdateKind::OnlyIfNotSet)
        .with_cwd(UpdateKind::OnlyIfNotSet);
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&pids), true, refresh);
    let Some(process) = system.process(pid) else {
        return (Vec::new(), None);
    };
    (
        process
            .cmd()
            .iter()
            .map(|part| part.to_string_lossy().into_owned())
            .collect(),
        process.cwd().map(std::path::Path::to_path_buf),
    )
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn sha256_file_path(path: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(snm_core::hex_lower(hasher.finalize()))
}

/// Explicit-proxy local-process attribution on Windows/macOS. The socket
/// owner comes from the OS socket table (GetExtendedTcpTable owner rows on
/// Windows, libproc socket fd inspection on macOS); the executable image uses
/// QueryFullProcessImageNameW/proc_pidpath, while sysinfo supplies best-effort
/// argv and cwd. Missing or inaccessible process details are
/// fail-closed for the affected identity dimension: path-only entries can
/// still match a verified executable, while script/hash-pinned entries do not
/// match unless the exact required data is present.
#[cfg(any(target_os = "windows", target_os = "macos"))]
fn process_identity_for_pid(
    pid: u32,
    collect_script: bool,
    collect_hashes: bool,
) -> Option<snm_core::TlsApplicationIdentity> {
    let executable_path = platform_process_executable_path(pid)?;
    let (args, cwd) = if collect_script {
        process_script_details(pid)
    } else {
        (Vec::new(), None)
    };
    let script_path = collect_script
        .then(|| interpreter_script_from_args(&args, &executable_path, cwd.as_deref()))
        .flatten();
    let executable_sha256 = collect_hashes
        .then(|| sha256_file_path(&executable_path))
        .flatten();
    let script_sha256 = collect_hashes
        .then(|| script_path.as_deref().and_then(sha256_file_path))
        .flatten();
    Some(snm_core::TlsApplicationIdentity {
        executable_path,
        script_path,
        executable_sha256,
        script_sha256,
    })
}

/// Attribute one exact local TCP flow to a process on Windows/macOS. This is
/// intended for explicit-proxy client sockets; it does not create or imply
/// transparent redirection support.
#[cfg(any(target_os = "windows", target_os = "macos"))]
pub fn tls_process_identity_for_tcp_flow(
    process_local: SocketAddr,
    remote: SocketAddr,
    collect_script: bool,
    collect_hashes: bool,
) -> Option<snm_core::TlsApplicationIdentity> {
    let pid = socket_table_tcp_flow_pid(process_local, remote)?;
    process_identity_for_pid(pid, collect_script, collect_hashes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_flow_pid_selection_requires_the_exact_four_tuple() {
        let local = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 41000));
        let remote = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 8443));
        let wrong_remote = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 8444));
        let owners = [42_u32];
        let rows = [
            (local, wrong_remote, owners.as_slice()),
            (local, remote, owners.as_slice()),
        ];
        assert_eq!(select_tcp_flow_pid(rows, local, remote), Some(42));
        let empty: &[u32] = &[];
        assert_eq!(
            select_tcp_flow_pid([(local, remote, empty)], local, remote),
            None
        );
        assert_eq!(
            select_tcp_flow_pid([(local, remote, owners.as_slice())], local, wrong_remote),
            None
        );
    }

    #[test]
    fn macos_libproc_network_order_fields_decode_to_host_values() {
        // A 127.0.0.1 sockaddr memory image read as a little-endian u32 is
        // numerically 0x0100007f; converting it back as big-endian yields
        // the host-order IPv4 value used by SocketAddr. Likewise a memory
        // image for TCP port 443 reads numerically as 0xbb01.
        assert_eq!(macos_ipv4_addr(0x0100_007f), std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(macos_socket_port(0x0000_bb01), 443);
    }

    #[test]
    fn windows_verbatim_identity_paths_normalize_without_changing_unc_targets() {
        assert_eq!(
            normalize_platform_identity_path(r"\\?\C:\Apps\tool.exe".into()),
            r"C:\Apps\tool.exe"
        );
        assert_eq!(
            normalize_platform_identity_path(r"\\?\UNC\server\share\tool.exe".into()),
            r"\\server\share\tool.exe"
        );
        assert_eq!(
            normalize_platform_identity_path(r"C:\Apps\tool.exe".into()),
            r"C:\Apps\tool.exe"
        );
    }

    #[test]
    fn interpreter_script_args_require_exact_pinnable_script_identity() {
        let dir = std::env::temp_dir().join(format!("snm-tls-script-parse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("client.py");
        std::fs::write(&script, "print('x')\n").unwrap();
        let expected = canonical_identity_path(&script).unwrap();
        let executable = if cfg!(windows) {
            r"C:\Python312\python.exe"
        } else {
            "/usr/bin/python3"
        };
        let absolute = script.to_string_lossy().into_owned();
        let args = vec![executable.to_string(), absolute.clone()];
        assert_eq!(
            interpreter_script_from_args(&args, executable, None),
            Some(expected.clone())
        );
        let relative = vec![executable.to_string(), "client.py".into()];
        assert_eq!(
            interpreter_script_from_args(&relative, executable, Some(&dir)),
            Some(expected)
        );
        assert_eq!(
            interpreter_script_from_args(&relative, executable, None),
            None
        );
        for inline in ["-m", "-c", "-e", "--eval"] {
            let args = vec![executable.to_string(), inline.into(), "mod".into()];
            assert_eq!(
                interpreter_script_from_args(&args, executable, Some(&dir)),
                None
            );
        }
        let native = if cfg!(windows) {
            r"C:\Apps\tool.exe"
        } else {
            "/usr/bin/tool"
        };
        assert_eq!(
            interpreter_script_from_args(&args, native, Some(&dir)),
            None
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn canonical_identity_path_falls_back_to_the_input_for_missing_files() {
        let missing = std::path::Path::new("/definitely/missing/snm-cov02-identity-path");
        assert_eq!(
            canonical_identity_path(missing),
            Some(missing.to_string_lossy().into_owned())
        );
    }
}
