use crate::state::ErrorContextExt;
use crate::tls::TlsLeafIssuer;
#[cfg(target_os = "linux")]
use crate::tls_redirect;
use rustls::client::ClientConnection;
use rustls::pki_types::ServerName;
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, Connection, ServerConfig, ServerConnection, StreamOwned};
#[cfg(not(test))]
use rustls_platform_verifier::ConfigVerifierExt;
use snm_core::filter::{DomainDecision, normalize_query_name};
use snm_core::{
    TlsFlowDecision, TlsHttpMetadataEntry, TlsInspectionAction, TlsInspectionConfig,
    tls_domain_matches,
};
use snm_dns::resolver::FilterRuntime;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct TlsProxyStats {
    pub active_inspected_connections: AtomicU64,
    pub inspected_total: AtomicU64,
    pub passed_through_total: AtomicU64,
    pub blocked_total: AtomicU64,
    pub never_intercept_total: AtomicU64,
    pub http_requests_total: AtomicU64,
    pub http_blocked_total: AtomicU64,
    /// QUIC/HTTP3 packets diverted into the scoped NFQUEUE classifier.
    pub quic_packets_queued: AtomicU64,
    /// QUIC flows accepted after their ClientHello SNI proved out-of-scope.
    pub quic_flows_allowed: AtomicU64,
    /// QUIC flows dropped because their SNI is Inspect/Block-scoped or
    /// adblock/threat-blocked.
    pub quic_flows_blocked: AtomicU64,
    /// QUIC packets dropped because classification could not produce a
    /// verified SNI (unclassifiable, malformed, timed-out).
    pub quic_packets_dropped: AtomicU64,
    /// Explicit LAN-proxy connections rejected before reading any CONNECT
    /// bytes because their remote source was outside the configured ACL.
    pub lan_proxy_rejected_total: AtomicU64,
    recent_http: Mutex<VecDeque<TlsHttpMetadataEntry>>,
    recent_flows: Mutex<VecDeque<TlsFlowDecision>>,
}

/// Bounded history of per-flow proxy decisions. Each record is small; the
/// cap keeps feed-scale churn from growing daemon memory.
const MAX_TLS_FLOW_RECORDS: usize = 512;

impl TlsProxyStats {
    fn record_http(&self, entry: TlsHttpMetadataEntry) {
        if let Ok(mut entries) = self.recent_http.lock() {
            while entries.len() >= 100 {
                entries.pop_front();
            }
            entries.push_back(entry);
        }
    }

    pub fn recent_http_entries(&self) -> Vec<TlsHttpMetadataEntry> {
        self.recent_http
            .lock()
            .map(|entries| entries.iter().rev().cloned().collect())
            .unwrap_or_default()
    }

    /// Record the decision applied to one flow. Repeated calls for the same
    /// flow update the record in place (a CONNECT flow gains its resolved
    /// remote address once the upstream dial completes) and move it to the
    /// most-recent position.
    fn record_flow(
        &self,
        remote: Option<SocketAddr>,
        host: &str,
        port: u16,
        state: &str,
        detail: &str,
    ) {
        let remote = remote.map(|addr| addr.to_string()).unwrap_or_default();
        let host = snm_core::normalize_tls_domain(host);
        let Ok(mut flows) = self.recent_flows.lock() else {
            return;
        };
        let existing = flows.iter().position(|flow| {
            if flow.port != port {
                return false;
            }
            if !remote.is_empty() && flow.remote == remote {
                return true;
            }
            flow.remote.is_empty() && !host.is_empty() && flow.host == host
        });
        if let Some(index) = existing {
            let mut flow = flows.remove(index).unwrap_or_default();
            if !remote.is_empty() {
                flow.remote = remote;
            }
            if !host.is_empty() {
                flow.host = host;
            }
            flow.state = state.to_string();
            flow.detail = detail.to_string();
            flow.time_unix_ms = now_unix_ms();
            flows.push_back(flow);
            return;
        }
        while flows.len() >= MAX_TLS_FLOW_RECORDS {
            flows.pop_front();
        }
        flows.push_back(TlsFlowDecision {
            remote,
            host,
            port,
            state: state.to_string(),
            detail: detail.to_string(),
            time_unix_ms: now_unix_ms(),
        });
    }

    /// Newest-first snapshot for `TlsInspectionStatus`.
    pub fn recent_flow_entries(&self) -> Vec<TlsFlowDecision> {
        self.recent_flows
            .lock()
            .map(|entries| entries.iter().rev().cloned().collect())
            .unwrap_or_default()
    }
}

#[derive(Clone)]
struct TlsProxyRuntime {
    config: TlsInspectionConfig,
    stats: Arc<TlsProxyStats>,
    leaf_issuer: Option<TlsLeafIssuer>,
    filter_runtime: FilterRuntime,
}

/// Shutdown state shared by the TLS listener supervisor and accept loops.
/// The condition variable is only for timed supervisor waits; accept loops use
/// the operating-system readiness wake objects below. The boolean inside the
/// mutex is what makes trigger/wait ordering lossless: it is always written
/// under the same lock before waiters are notified.
#[derive(Clone)]
struct ShutdownSignal {
    inner: Arc<ShutdownSignalInner>,
}

struct ShutdownSignalInner {
    shutdown: AtomicBool,
    signaled: Mutex<bool>,
    condvar: Condvar,
}

impl ShutdownSignal {
    fn new() -> Self {
        Self {
            inner: Arc::new(ShutdownSignalInner {
                shutdown: AtomicBool::new(false),
                signaled: Mutex::new(false),
                condvar: Condvar::new(),
            }),
        }
    }

    fn is_set(&self) -> bool {
        self.inner.shutdown.load(Ordering::SeqCst)
    }

    fn lock_signaled(&self) -> std::sync::MutexGuard<'_, bool> {
        self.inner
            .signaled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn trigger(&self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        {
            let mut signaled = self.lock_signaled();
            *signaled = true;
        }
        self.inner.condvar.notify_all();
    }

    /// Wait for shutdown up to `duration`. A false result means the timeout
    /// expired without shutdown; callers use it for their legitimate periodic
    /// interface/maintenance work rather than as an accept-polling substitute.
    fn wait_timeout(&self, duration: Duration) -> bool {
        if self.is_set() {
            return true;
        }
        let deadline = Instant::now() + duration;
        let mut signaled = self.lock_signaled();
        loop {
            if *signaled || self.is_set() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return self.is_set();
            }
            let remaining = deadline.duration_since(now);
            let (guard, timeout) = self
                .inner
                .condvar
                .wait_timeout(signaled, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            signaled = guard;
            if timeout.timed_out() {
                return self.is_set();
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AcceptWaitOutcome {
    Ready,
    Shutdown,
}

#[cfg(unix)]
struct AcceptWake {
    read_fd: std::os::fd::RawFd,
    write_fd: std::os::fd::RawFd,
}

#[cfg(unix)]
impl AcceptWake {
    fn new() -> Result<Self, String> {
        let mut fds = [-1; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(format!(
                "cannot create TLS accept shutdown pipe: {}",
                std::io::Error::last_os_error()
            ));
        }
        for fd in fds {
            if let Err(error) = configure_accept_pipe_fd(fd) {
                unsafe {
                    libc::close(fds[0]);
                    libc::close(fds[1]);
                }
                return Err(format!(
                    "cannot configure TLS accept shutdown pipe: {error}"
                ));
            }
        }
        Ok(Self {
            read_fd: fds[0],
            write_fd: fds[1],
        })
    }

    fn trigger(&self) {
        let byte = [1u8; 1];
        // WouldBlock means a shutdown byte is already queued, which is enough.
        // Retry an interrupted one-byte write so a coincidental signal cannot
        // leave an idle accept thread blocked in poll after shutdown was set.
        loop {
            let written = unsafe {
                libc::write(
                    self.write_fd,
                    byte.as_ptr() as *const std::ffi::c_void,
                    byte.len(),
                )
            };
            if written >= 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                break;
            }
        }
    }

    fn drain(&self) {
        let mut bytes = [0u8; 64];
        loop {
            let read = unsafe {
                libc::read(
                    self.read_fd,
                    bytes.as_mut_ptr() as *mut std::ffi::c_void,
                    bytes.len(),
                )
            };
            if read <= 0 {
                break;
            }
            if read < bytes.len() as isize {
                break;
            }
        }
    }
}

#[cfg(unix)]
impl Drop for AcceptWake {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.read_fd);
            libc::close(self.write_fd);
        }
    }
}

#[cfg(unix)]
fn configure_accept_pipe_fd(fd: std::os::fd::RawFd) -> Result<(), std::io::Error> {
    unsafe {
        let descriptor_flags = libc::fcntl(fd, libc::F_GETFD);
        if descriptor_flags < 0
            || libc::fcntl(fd, libc::F_SETFD, descriptor_flags | libc::FD_CLOEXEC) < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let status_flags = libc::fcntl(fd, libc::F_GETFL);
        if status_flags < 0 || libc::fcntl(fd, libc::F_SETFL, status_flags | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(unix)]
struct AcceptWaiter {
    wake: Arc<AcceptWake>,
}

#[cfg(unix)]
impl AcceptWaiter {
    fn new(wake: Arc<AcceptWake>) -> Result<Self, String> {
        Ok(Self { wake })
    }

    fn wait(
        &self,
        listener: &TcpListener,
        shutdown: &ShutdownSignal,
    ) -> std::io::Result<AcceptWaitOutcome> {
        use std::os::fd::AsRawFd;
        loop {
            if shutdown.is_set() {
                return Ok(AcceptWaitOutcome::Shutdown);
            }
            let mut fds = [
                libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.wake.read_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
            if result < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if result == 0 {
                continue;
            }
            let wake_events = fds[1].revents;
            if wake_events & libc::POLLNVAL != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "TLS accept shutdown pipe became invalid",
                ));
            }
            if wake_events & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) != 0 {
                self.wake.drain();
                return Ok(AcceptWaitOutcome::Shutdown);
            }
            let listener_events = fds[0].revents;
            if listener_events & (libc::POLLIN | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)
                != 0
            {
                return Ok(AcceptWaitOutcome::Ready);
            }
        }
    }
}

#[cfg(windows)]
struct AcceptWake {
    event: windows_sys::Win32::Networking::WinSock::WSAEVENT,
}

#[cfg(windows)]
impl AcceptWake {
    fn new() -> Result<Self, String> {
        let event = unsafe { windows_sys::Win32::Networking::WinSock::WSACreateEvent() };
        if event == windows_sys::Win32::Networking::WinSock::WSA_INVALID_EVENT {
            return Err(format!(
                "cannot create TLS accept shutdown event: {}",
                windows_wsa_error()
            ));
        }
        Ok(Self { event })
    }

    fn trigger(&self) {
        unsafe {
            windows_sys::Win32::Networking::WinSock::WSASetEvent(self.event);
        }
    }
}

#[cfg(windows)]
impl Drop for AcceptWake {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Networking::WinSock::WSACloseEvent(self.event);
        }
    }
}

#[cfg(windows)]
fn windows_wsa_error() -> std::io::Error {
    std::io::Error::from_raw_os_error(unsafe {
        windows_sys::Win32::Networking::WinSock::WSAGetLastError()
    })
}

#[cfg(windows)]
struct AcceptWaiter {
    wake: Arc<AcceptWake>,
    accept_event: windows_sys::Win32::Networking::WinSock::WSAEVENT,
}

#[cfg(windows)]
impl AcceptWaiter {
    fn new(wake: Arc<AcceptWake>) -> Result<Self, String> {
        let accept_event = unsafe { windows_sys::Win32::Networking::WinSock::WSACreateEvent() };
        if accept_event == windows_sys::Win32::Networking::WinSock::WSA_INVALID_EVENT {
            return Err(format!(
                "cannot create TLS listener readiness event: {}",
                windows_wsa_error()
            ));
        }
        Ok(Self { wake, accept_event })
    }

    fn wait(
        &self,
        listener: &TcpListener,
        shutdown: &ShutdownSignal,
    ) -> std::io::Result<AcceptWaitOutcome> {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0};
        use windows_sys::Win32::Networking::WinSock::{
            FD_ACCEPT, SOCKET, WSA_INFINITE, WSAEnumNetworkEvents, WSAEventSelect,
            WSANETWORKEVENTS, WSAWaitForMultipleEvents,
        };
        let socket = listener.as_raw_socket() as SOCKET;
        if unsafe { WSAEventSelect(socket, self.accept_event, FD_ACCEPT as i32) } != 0 {
            return Err(windows_wsa_error());
        }
        let events = [self.accept_event as HANDLE, self.wake.event as HANDLE];
        loop {
            if shutdown.is_set() {
                return Ok(AcceptWaitOutcome::Shutdown);
            }
            let wait_result = unsafe {
                WSAWaitForMultipleEvents(events.len() as u32, events.as_ptr(), 0, WSA_INFINITE, 0)
            };
            if wait_result == WAIT_FAILED {
                return Err(windows_wsa_error());
            }
            if wait_result == WAIT_OBJECT_0 {
                let mut network_events: WSANETWORKEVENTS = unsafe { std::mem::zeroed() };
                if unsafe { WSAEnumNetworkEvents(socket, self.accept_event, &mut network_events) }
                    != 0
                {
                    return Err(windows_wsa_error());
                }
                if network_events.lNetworkEvents as u32 & FD_ACCEPT != 0 {
                    return Ok(AcceptWaitOutcome::Ready);
                }
                continue;
            }
            if wait_result == WAIT_OBJECT_0 + 1 {
                return Ok(AcceptWaitOutcome::Shutdown);
            }
            return Err(std::io::Error::other(format!(
                "unexpected TLS listener wait result {wait_result}"
            )));
        }
    }
}

#[cfg(windows)]
impl AcceptWaiter {
    fn disarm(&self, listener: &TcpListener) {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{SOCKET, WSAEventSelect};
        unsafe {
            WSAEventSelect(listener.as_raw_socket() as SOCKET, 0, 0);
        }
    }
}

#[cfg(windows)]
impl Drop for AcceptWaiter {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Networking::WinSock::WSACloseEvent(self.accept_event);
        }
    }
}

#[cfg(not(any(unix, windows)))]
struct AcceptWake;

#[cfg(not(any(unix, windows)))]
impl AcceptWake {
    fn new() -> Result<Self, String> {
        Ok(Self)
    }

    fn trigger(&self) {}
}

#[cfg(not(any(unix, windows)))]
struct AcceptWaiter;

#[cfg(not(any(unix, windows)))]
impl AcceptWaiter {
    fn new(_wake: Arc<AcceptWake>) -> Result<Self, String> {
        Ok(Self)
    }

    /// Unsupported platforms keep the previous bounded fallback rather than
    /// pretending that a portable Rust readiness event exists. Unix platforms
    /// (including Linux/macOS) and Windows use the evented implementations above.
    fn wait(
        &self,
        _listener: &TcpListener,
        shutdown: &ShutdownSignal,
    ) -> std::io::Result<AcceptWaitOutcome> {
        thread::sleep(Duration::from_millis(50));
        Ok(if shutdown.is_set() {
            AcceptWaitOutcome::Shutdown
        } else {
            AcceptWaitOutcome::Ready
        })
    }
}

pub struct TlsProxyControl {
    pub endpoint: String,
    pub ipv6_endpoint: Option<String>,
    pub ipv6_bind_error: Option<String>,
    pub forwarded_proxy_port: Option<u16>,
    pub forwarded_bind_error: Option<String>,
    pub lan_proxy: Option<TlsLanProxyControl>,
    shutdown: ShutdownSignal,
    accept_wakes: Vec<Arc<AcceptWake>>,
    threads: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl TlsProxyControl {
    pub fn stop(&self) {
        self.shutdown.trigger();
        for wake in &self.accept_wakes {
            wake.trigger();
        }
        if let Ok(mut threads) = self.threads.lock() {
            for thread in threads.drain(..) {
                let _ = thread.join();
            }
        }
        if let Some(lan_proxy) = &self.lan_proxy {
            lan_proxy.stop();
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct TlsLanProxyRuntimeStatus {
    pub endpoints: Vec<String>,
    pub detail: String,
    pub active_bindings: usize,
    pub total_bindings: usize,
}

pub struct TlsLanProxyControl {
    shutdown: ShutdownSignal,
    state: Arc<Mutex<TlsLanProxyRuntimeStatus>>,
    supervisor: Mutex<Option<thread::JoinHandle<()>>>,
}

impl TlsLanProxyControl {
    pub fn status(&self) -> TlsLanProxyRuntimeStatus {
        self.state
            .lock()
            .map(|state| state.clone())
            .unwrap_or_default()
    }

    pub fn stop(&self) {
        self.shutdown.trigger();
        if let Ok(mut supervisor) = self.supervisor.lock()
            && let Some(thread) = supervisor.take()
        {
            let _ = thread.join();
        }
    }
}

impl Drop for TlsLanProxyControl {
    fn drop(&mut self) {
        self.shutdown.trigger();
    }
}

#[derive(Clone, Debug, Default)]
struct InterfaceInventoryEntry {
    addresses: HashSet<IpAddr>,
    ipv6_scope_id: u32,
}

type InterfaceInventory = HashMap<String, InterfaceInventoryEntry>;

#[cfg(unix)]
fn unix_interface_scope_id(interface: &str) -> u32 {
    let Ok(name) = std::ffi::CString::new(interface) else {
        return 0;
    };
    unsafe { libc::if_nametoindex(name.as_ptr()) }
}

#[cfg(unix)]
fn assigned_interface_addresses() -> Result<InterfaceInventory, String> {
    let mut head = std::ptr::null_mut::<libc::ifaddrs>();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(format!(
            "cannot enumerate interface addresses: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut inventory = InterfaceInventory::new();
    let mut current = head;
    while !current.is_null() {
        let ifa = unsafe { &*current };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let interface = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned();
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            let address = if family == libc::AF_INET {
                let socket = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                Some(IpAddr::V4(std::net::Ipv4Addr::from(
                    socket.sin_addr.s_addr.to_ne_bytes(),
                )))
            } else if family == libc::AF_INET6 {
                let socket = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                Some(IpAddr::V6(std::net::Ipv6Addr::from(
                    socket.sin6_addr.s6_addr,
                )))
            } else {
                None
            };
            if let Some(address) = address {
                let entry = inventory.entry(interface.clone()).or_default();
                entry.addresses.insert(address);
                if entry.ipv6_scope_id == 0 {
                    entry.ipv6_scope_id = unix_interface_scope_id(&interface);
                }
            }
        }
        current = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(head) };
    Ok(inventory)
}

#[cfg(target_os = "windows")]
fn wide_z_to_string(value: windows_sys::core::PCWSTR) -> Option<String> {
    if value.is_null() {
        return None;
    }
    unsafe {
        let mut len = 0usize;
        while *value.add(len) != 0 {
            len += 1;
            if len > 4096 {
                return None;
            }
        }
        String::from_utf16(std::slice::from_raw_parts(value, len)).ok()
    }
}

#[cfg(target_os = "windows")]
fn ansi_z_to_string(value: windows_sys::core::PSTR) -> Option<String> {
    if value.is_null() {
        return None;
    }
    unsafe {
        let mut len = 0usize;
        while *value.add(len) != 0 {
            len += 1;
            if len > 4096 {
                return None;
            }
        }
        let bytes = std::slice::from_raw_parts(value as *const u8, len);
        Some(String::from_utf8_lossy(bytes).into_owned())
    }
}

#[cfg(target_os = "windows")]
fn assigned_interface_addresses() -> Result<InterfaceInventory, String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 0u32;
    let first = unsafe {
        GetAdaptersAddresses(0, flags, std::ptr::null(), std::ptr::null_mut(), &mut size)
    };
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    if first != ERROR_BUFFER_OVERFLOW || size == 0 {
        return Err(format!(
            "cannot enumerate Windows interface addresses (GetAdaptersAddresses error {first})"
        ));
    }
    let mut words = vec![0u64; (size as usize).div_ceil(std::mem::size_of::<u64>())];
    let result = unsafe {
        GetAdaptersAddresses(
            0,
            flags,
            std::ptr::null(),
            words.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        )
    };
    if result != 0 {
        return Err(format!(
            "cannot enumerate Windows interface addresses (GetAdaptersAddresses error {result})"
        ));
    }
    let mut inventory = InterfaceInventory::new();
    let mut adapter = words.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !adapter.is_null() {
        let adapter_ref = unsafe { &*adapter };
        let mut names = Vec::new();
        if let Some(name) = wide_z_to_string(adapter_ref.FriendlyName) {
            names.push(name);
        }
        if let Some(name) = ansi_z_to_string(adapter_ref.AdapterName) {
            names.push(name);
        }
        names.sort();
        names.dedup();
        let mut unicast = adapter_ref.FirstUnicastAddress;
        while !unicast.is_null() {
            let unicast_ref = unsafe { &*unicast };
            if !unicast_ref.Address.lpSockaddr.is_null() {
                let family = unsafe { (*unicast_ref.Address.lpSockaddr).sa_family };
                let address = if family == AF_INET {
                    let socket =
                        unsafe { &*(unicast_ref.Address.lpSockaddr as *const SOCKADDR_IN) };
                    let bytes = unsafe { socket.sin_addr.S_un.S_un_b };
                    Some(IpAddr::V4(std::net::Ipv4Addr::new(
                        bytes.s_b1, bytes.s_b2, bytes.s_b3, bytes.s_b4,
                    )))
                } else if family == AF_INET6 {
                    let socket =
                        unsafe { &*(unicast_ref.Address.lpSockaddr as *const SOCKADDR_IN6) };
                    let bytes = unsafe { socket.sin6_addr.u.Byte };
                    Some(IpAddr::V6(std::net::Ipv6Addr::from(bytes)))
                } else {
                    None
                };
                if let Some(address) = address {
                    for name in &names {
                        let entry = inventory.entry(name.clone()).or_default();
                        entry.addresses.insert(address);
                        if entry.ipv6_scope_id == 0 {
                            entry.ipv6_scope_id = adapter_ref.Ipv6IfIndex;
                        }
                    }
                }
            }
            unicast = unicast_ref.Next;
        }
        adapter = adapter_ref.Next;
    }
    Ok(inventory)
}

#[cfg(not(any(unix, target_os = "windows")))]
fn assigned_interface_addresses() -> Result<InterfaceInventory, String> {
    Err("LAN explicit proxy interface enumeration is not implemented on this platform".into())
}

fn inventory_entry<'a>(
    inventory: &'a InterfaceInventory,
    interface: &str,
) -> Option<&'a InterfaceInventoryEntry> {
    inventory.get(interface).or_else(|| {
        inventory
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(interface))
            .map(|(_, entry)| entry)
    })
}

struct LanListenerHandle {
    shutdown: ShutdownSignal,
    wake: Arc<AcceptWake>,
    thread: Option<thread::JoinHandle<()>>,
}

impl LanListenerHandle {
    fn stop(&mut self) {
        self.shutdown.trigger();
        self.wake.trigger();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for LanListenerHandle {
    fn drop(&mut self) {
        self.shutdown.trigger();
        self.wake.trigger();
    }
}

struct LanBindingRuntime {
    binding: snm_core::TlsLanProxyBinding,
    listener: Option<LanListenerHandle>,
    endpoint: Option<String>,
    detail: String,
}

fn bind_lan_proxy_listener(
    binding: &snm_core::TlsLanProxyBinding,
    port: u16,
    inventory: &InterfaceInventory,
) -> Result<(TcpListener, SocketAddr), String> {
    let entry = inventory_entry(inventory, &binding.interface)
        .ok_or_else(|| format!("interface {:?} is not present", binding.interface))?;
    let address = binding
        .address
        .parse::<IpAddr>()
        .map_err(|_| format!("binding address {:?} is invalid", binding.address))?;
    if !entry.addresses.contains(&address) {
        return Err(format!(
            "address {address} is not assigned to interface {:?}",
            binding.interface
        ));
    }
    let socket_addr = match address {
        IpAddr::V6(address) if address.is_unicast_link_local() => {
            if entry.ipv6_scope_id == 0 {
                return Err(format!(
                    "interface {:?} has no usable IPv6 link-local scope id",
                    binding.interface
                ));
            }
            SocketAddr::V6(std::net::SocketAddrV6::new(
                address,
                port,
                0,
                entry.ipv6_scope_id,
            ))
        }
        _ => SocketAddr::new(address, port),
    };
    let listener = TcpListener::bind(socket_addr)
        .map_err(|e| format!("cannot bind {} port {port}: {e}", binding.address))?;
    listener
        .set_nonblocking(true)
        .err_context("cannot configure LAN explicit proxy listener")?;
    let local_addr = listener
        .local_addr()
        .err_context("cannot inspect LAN explicit proxy listener")?;
    Ok((listener, local_addr))
}

/// Wait after a nonblocking accept reported WouldBlock. The wait itself is
/// indefinite and event-driven; a short sleep is retained only when the
/// operating-system readiness wait fails, because retrying accept continuously
/// in that exceptional state could spin.
fn wait_for_next_accept(
    waiter: &AcceptWaiter,
    listener: &TcpListener,
    shutdown: &ShutdownSignal,
) -> bool {
    match waiter.wait(listener, shutdown) {
        Ok(AcceptWaitOutcome::Ready) => true,
        Ok(AcceptWaitOutcome::Shutdown) => false,
        Err(_) => {
            if shutdown.is_set() {
                false
            } else {
                thread::sleep(Duration::from_millis(100));
                true
            }
        }
    }
}

fn restore_accepted_lan_client_blocking(stream: &TcpStream) -> std::io::Result<()> {
    stream.set_nonblocking(false)
}

fn prepare_accepted_lan_client(
    stream: TcpStream,
    restore_blocking: impl FnOnce(&TcpStream) -> std::io::Result<()>,
) -> std::io::Result<TcpStream> {
    restore_blocking(&stream)?;
    Ok(stream)
}

fn lan_proxy_accept_loop(
    listener: TcpListener,
    acl: Arc<Vec<ipnet::IpNet>>,
    runtime: TlsProxyRuntime,
    shutdown: ShutdownSignal,
    waiter: AcceptWaiter,
) {
    while !shutdown.is_set() {
        match listener.accept() {
            Ok((stream, peer)) => {
                if shutdown.is_set() {
                    drop(stream);
                    break;
                }
                let allowed = acl.iter().any(|network| network.contains(&peer.ip()));
                if !allowed {
                    runtime
                        .stats
                        .lan_proxy_rejected_total
                        .fetch_add(1, Ordering::Relaxed);
                    drop(stream);
                    continue;
                }
                let stream =
                    match prepare_accepted_lan_client(stream, restore_accepted_lan_client_blocking)
                    {
                        Ok(stream) => stream,
                        Err(_) => continue,
                    };
                let runtime = runtime.clone();
                thread::spawn(move || handle_client(stream, runtime, false, true));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if !wait_for_next_accept(&waiter, &listener, &shutdown) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
    #[cfg(windows)]
    waiter.disarm(&listener);
}

fn update_lan_proxy_state(
    state: &Arc<Mutex<TlsLanProxyRuntimeStatus>>,
    bindings: &[LanBindingRuntime],
    global_detail: Option<&str>,
) {
    let endpoints = bindings
        .iter()
        .filter_map(|binding| binding.endpoint.clone())
        .collect::<Vec<_>>();
    let active_bindings = endpoints.len();
    let total_bindings = bindings.len();
    let mut parts = Vec::new();
    if let Some(detail) = global_detail.filter(|detail| !detail.is_empty()) {
        parts.push(detail.to_string());
    }
    for binding in bindings {
        if binding.endpoint.is_some() {
            parts.push(format!(
                "{} {} active",
                binding.binding.interface, binding.binding.address
            ));
        } else {
            parts.push(format!(
                "{} {} inactive: {}",
                binding.binding.interface, binding.binding.address, binding.detail
            ));
        }
    }
    let mut detail = format!(
        "LAN explicit proxy: {active_bindings}/{total_bindings} exact-address binding(s) active"
    );
    if !parts.is_empty() {
        detail.push_str("; ");
        detail.push_str(&parts.join("; "));
    }
    if let Ok(mut state) = state.lock() {
        state.endpoints = endpoints;
        state.detail = detail;
        state.active_bindings = active_bindings;
        state.total_bindings = total_bindings;
    }
}

fn stop_lan_binding(binding: &mut LanBindingRuntime) {
    if let Some(mut listener) = binding.listener.take() {
        listener.stop();
    }
    binding.endpoint = None;
}

fn lan_proxy_supervisor(
    config: TlsInspectionConfig,
    stats: Arc<TlsProxyStats>,
    leaf_issuer: Option<TlsLeafIssuer>,
    filter_runtime: FilterRuntime,
    shutdown: ShutdownSignal,
    state: Arc<Mutex<TlsLanProxyRuntimeStatus>>,
) {
    let acl = match config
        .lan_proxy
        .allowed_sources
        .iter()
        .map(|source| snm_core::parse_tls_lan_proxy_source(source))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(acl) => Arc::new(acl),
        Err(error) => {
            if let Ok(mut state) = state.lock() {
                state.detail =
                    format!("LAN explicit proxy ACL is invalid and no listener is active: {error}");
                state.total_bindings = config.lan_proxy.bindings.len();
            }
            return;
        }
    };
    let mut bindings = config
        .lan_proxy
        .bindings
        .iter()
        .cloned()
        .map(|binding| LanBindingRuntime {
            binding,
            listener: None,
            endpoint: None,
            detail: "not yet bound".into(),
        })
        .collect::<Vec<_>>();
    while !shutdown.is_set() {
        let inventory = assigned_interface_addresses();
        let inventory_error = inventory.as_ref().err().cloned();
        if let Ok(inventory) = inventory.as_ref() {
            for runtime in &mut bindings {
                let assigned =
                    inventory_entry(inventory, &runtime.binding.interface).is_some_and(|entry| {
                        runtime
                            .binding
                            .address
                            .parse::<IpAddr>()
                            .ok()
                            .is_some_and(|address| entry.addresses.contains(&address))
                    });
                if !assigned {
                    stop_lan_binding(runtime);
                    runtime.detail = "selected interface/address is not currently assigned".into();
                    continue;
                }
                if runtime.listener.is_some() {
                    runtime.detail = "active".into();
                    continue;
                }
                match bind_lan_proxy_listener(&runtime.binding, config.lan_proxy.port, inventory) {
                    Ok((listener, local_addr)) => {
                        let listener_shutdown = ShutdownSignal::new();
                        let wake_waiter = AcceptWake::new().and_then(|wake| {
                            let wake = Arc::new(wake);
                            AcceptWaiter::new(Arc::clone(&wake)).map(|waiter| (wake, waiter))
                        });
                        let (wake, waiter) = match wake_waiter {
                            Ok(parts) => parts,
                            Err(error) => {
                                runtime.endpoint = None;
                                runtime.detail = error;
                                continue;
                            }
                        };
                        let thread_acl = Arc::clone(&acl);
                        let thread_runtime = TlsProxyRuntime {
                            config: config.clone(),
                            stats: Arc::clone(&stats),
                            leaf_issuer: leaf_issuer.clone(),
                            filter_runtime: filter_runtime.clone(),
                        };
                        let thread_shutdown = listener_shutdown.clone();
                        let thread =
                            thread::Builder::new()
                                .name("snm-tls-lan".into())
                                .spawn(move || {
                                    lan_proxy_accept_loop(
                                        listener,
                                        thread_acl,
                                        thread_runtime,
                                        thread_shutdown,
                                        waiter,
                                    )
                                });
                        let thread = match thread {
                            Ok(thread) => thread,
                            Err(error) => {
                                runtime.endpoint = None;
                                runtime.detail = format!(
                                    "cannot start LAN explicit proxy accept thread: {error}"
                                );
                                continue;
                            }
                        };
                        runtime.endpoint =
                            Some(format!("{} {}", runtime.binding.interface, local_addr));
                        runtime.detail = "active".into();
                        runtime.listener = Some(LanListenerHandle {
                            shutdown: listener_shutdown,
                            wake,
                            thread: Some(thread),
                        });
                    }
                    Err(error) => {
                        runtime.endpoint = None;
                        runtime.detail = error;
                    }
                }
            }
        } else {
            for runtime in &mut bindings {
                stop_lan_binding(runtime);
                runtime.detail =
                    "interface inventory unavailable; listener closed fail-safe".into();
            }
        }
        update_lan_proxy_state(&state, &bindings, inventory_error.as_deref());
        // Interface/address reassignment is legitimate periodic work and keeps
        // the previous approximately one-second rebind cadence. Unlike the old
        // ten-part sleep, shutdown interrupts this single wait immediately.
        let _ = shutdown.wait_timeout(Duration::from_secs(1));
    }
    for runtime in &mut bindings {
        stop_lan_binding(runtime);
        runtime.detail = "stopped".into();
    }
    update_lan_proxy_state(&state, &bindings, Some("LAN explicit proxy stopped"));
}

fn start_lan_proxy(
    config: TlsInspectionConfig,
    stats: Arc<TlsProxyStats>,
    leaf_issuer: Option<TlsLeafIssuer>,
    filter_runtime: FilterRuntime,
) -> Option<TlsLanProxyControl> {
    if !config.lan_proxy.enabled {
        return None;
    }
    let shutdown = ShutdownSignal::new();
    let state = Arc::new(Mutex::new(TlsLanProxyRuntimeStatus {
        total_bindings: config.lan_proxy.bindings.len(),
        detail: "LAN explicit proxy is starting".into(),
        ..Default::default()
    }));
    let thread_config = config;
    let thread_shutdown = shutdown.clone();
    let thread_state = Arc::clone(&state);
    let supervisor = thread::Builder::new()
        .name("snm-tls-lansv".into())
        .spawn(move || {
            lan_proxy_supervisor(
                thread_config,
                stats,
                leaf_issuer,
                filter_runtime,
                thread_shutdown,
                thread_state,
            )
        })
        .expect("spawn LAN explicit proxy supervisor");
    Some(TlsLanProxyControl {
        shutdown,
        state,
        supervisor: Mutex::new(Some(supervisor)),
    })
}

#[cfg(target_os = "linux")]
fn forwarded_listener_families(config: &TlsInspectionConfig) -> Result<(bool, bool), String> {
    if !config.transparent_enabled || config.forwarded_devices.is_empty() {
        return Ok((false, false));
    }
    let mut ipv4 = false;
    let mut ipv6 = false;
    for device in &config.forwarded_devices {
        if snm_core::parse_tls_forwarded_device(device)?
            .network()
            .is_ipv4()
        {
            ipv4 = true;
        } else {
            ipv6 = true;
        }
    }
    Ok((ipv4, ipv6))
}

#[cfg(target_os = "linux")]
fn bind_forwarded_tcp_listener(ipv6: bool, port: u16) -> std::io::Result<TcpListener> {
    let (domain, address) = if ipv6 {
        (
            socket2::Domain::IPV6,
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
        )
    } else {
        (
            socket2::Domain::IPV4,
            SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port)),
        )
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    if ipv6 {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.bind(&socket2::SockAddr::from(address))?;
    socket.listen(1024)?;
    let listener: TcpListener = socket.into();
    listener.set_nonblocking(true)?;
    Ok(listener)
}

#[cfg(target_os = "linux")]
fn bind_forwarded_listeners(
    ipv4_required: bool,
    ipv6_required: bool,
) -> Result<(u16, Vec<(TcpListener, bool)>), String> {
    if !ipv4_required && !ipv6_required {
        return Err("no forwarded TLS device address family is configured".into());
    }
    let first_ipv6 = !ipv4_required && ipv6_required;
    let first = bind_forwarded_tcp_listener(first_ipv6, 0)
        .err_context("cannot bind forwarded TLS proxy listener")?;
    let port = first
        .local_addr()
        .err_context("cannot inspect forwarded TLS proxy listener")?
        .port();
    let mut listeners = vec![(first, first_ipv6)];
    if ipv4_required && first_ipv6 {
        match bind_forwarded_tcp_listener(false, port) {
            Ok(listener) => listeners.push((listener, false)),
            Err(e) => {
                return Err(format!(
                    "cannot bind forwarded TLS IPv4 proxy listener on port {port}: {e}"
                ));
            }
        }
    } else if ipv6_required && !first_ipv6 {
        match bind_forwarded_tcp_listener(true, port) {
            Ok(listener) => listeners.push((listener, true)),
            Err(e) => {
                return Err(format!(
                    "cannot bind forwarded TLS IPv6 proxy listener on port {port}: {e}"
                ));
            }
        }
    }
    Ok((port, listeners))
}

pub fn start_listener(
    config: TlsInspectionConfig,
    stats: Arc<TlsProxyStats>,
    leaf_issuer: Option<TlsLeafIssuer>,
    filter_runtime: FilterRuntime,
) -> Result<TlsProxyControl, String> {
    let listener = TcpListener::bind(("127.0.0.1", config.proxy_port))
        .err_context("cannot bind TLS inspection localhost proxy")?;
    listener
        .set_nonblocking(true)
        .err_context("cannot configure TLS inspection proxy")?;
    let local_addr = listener.local_addr().err_to_string()?;
    let endpoint = local_addr.to_string();
    let mut ipv6_bind_error = None;
    let ipv6_listener = match TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, local_addr.port()))
    {
        Ok(listener) => {
            listener
                .set_nonblocking(true)
                .err_context("cannot configure TLS inspection IPv6 proxy")?;
            Some(listener)
        }
        Err(e) => {
            ipv6_bind_error = Some(e.to_string());
            None
        }
    };
    let ipv6_endpoint = ipv6_listener
        .as_ref()
        .and_then(|listener| listener.local_addr().ok())
        .map(|addr| addr.to_string());
    #[cfg(target_os = "linux")]
    let mut forwarded_proxy_port = None;
    #[cfg(not(target_os = "linux"))]
    let forwarded_proxy_port: Option<u16> = None;
    #[cfg(target_os = "linux")]
    let mut forwarded_bind_error = None;
    #[cfg(not(target_os = "linux"))]
    let forwarded_bind_error: Option<String> = None;
    #[cfg(target_os = "linux")]
    let mut forwarded_listeners: Vec<(TcpListener, bool)> = Vec::new();
    #[cfg(not(target_os = "linux"))]
    let forwarded_listeners: Vec<(TcpListener, bool)> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        // Forwarded prerouting REDIRECT rewrites to the inbound interface
        // address rather than loopback. Use a separate ephemeral transparent-only
        // wildcard listener; direct connections to it have no NAT original
        // destination and are closed by the application layer even if the
        // source-scoped nftables input guard is unavailable.
        if ipv6_listener.is_some() {
            match forwarded_listener_families(&config).and_then(|(ipv4, ipv6)| {
                if ipv4 || ipv6 {
                    bind_forwarded_listeners(ipv4, ipv6).map(Some)
                } else {
                    Ok(None)
                }
            }) {
                Ok(Some((port, listeners))) => {
                    forwarded_proxy_port = Some(port);
                    forwarded_listeners = listeners;
                }
                Ok(None) => {}
                Err(e) => forwarded_bind_error = Some(e),
            }
        } else if config.transparent_enabled && !config.forwarded_devices.is_empty() {
            forwarded_bind_error = Some(
                "forwarded-device TLS inspection requires the dual-stack loopback proxy".into(),
            );
        }
    }
    let shutdown = ShutdownSignal::new();
    let mut threads = Vec::new();
    let mut listeners = vec![(listener, false)];
    if let Some(listener) = ipv6_listener {
        listeners.push((listener, false));
    }
    listeners.extend(
        forwarded_listeners
            .into_iter()
            .map(|(listener, _)| (listener, true)),
    );
    let mut wake_parts = Vec::with_capacity(listeners.len());
    for _ in &listeners {
        let wake =
            Arc::new(AcceptWake::new().err_context("cannot initialize TLS accept shutdown wake")?);
        let waiter = AcceptWaiter::new(Arc::clone(&wake))
            .err_context("cannot initialize TLS listener readiness wait")?;
        wake_parts.push((wake, waiter));
    }
    let mut accept_wakes = Vec::with_capacity(listeners.len());
    for ((listener, transparent_only), (wake, waiter)) in listeners.into_iter().zip(wake_parts) {
        let runtime = TlsProxyRuntime {
            config: config.clone(),
            stats: Arc::clone(&stats),
            leaf_issuer: leaf_issuer.clone(),
            filter_runtime: filter_runtime.clone(),
        };
        let thread_shutdown = shutdown.clone();
        accept_wakes.push(wake);
        let thread_name = if transparent_only {
            "snm-tls-fwd"
        } else {
            "snm-tls-acc"
        };
        threads.push(
            thread::Builder::new()
                .name(thread_name.into())
                .spawn(move || {
                    proxy_loop(listener, runtime, thread_shutdown, transparent_only, waiter)
                })
                .expect("spawn TLS accept loop"),
        );
    }
    let lan_proxy = start_lan_proxy(config, Arc::clone(&stats), leaf_issuer, filter_runtime);
    Ok(TlsProxyControl {
        endpoint,
        ipv6_endpoint,
        ipv6_bind_error,
        forwarded_proxy_port,
        forwarded_bind_error,
        lan_proxy,
        shutdown,
        accept_wakes,
        threads: Mutex::new(threads),
    })
}

fn restore_accepted_proxy_client_blocking(stream: &TcpStream) -> std::io::Result<()> {
    stream.set_nonblocking(false)
}

fn prepare_accepted_proxy_client(
    stream: TcpStream,
    restore_blocking: impl FnOnce(&TcpStream) -> std::io::Result<()>,
) -> std::io::Result<TcpStream> {
    restore_blocking(&stream)?;
    Ok(stream)
}

fn proxy_loop(
    listener: TcpListener,
    runtime: TlsProxyRuntime,
    shutdown: ShutdownSignal,
    transparent_only: bool,
    waiter: AcceptWaiter,
) {
    while !shutdown.is_set() {
        match listener.accept() {
            Ok((stream, _)) => {
                if shutdown.is_set() {
                    drop(stream);
                    break;
                }
                let stream = match prepare_accepted_proxy_client(
                    stream,
                    restore_accepted_proxy_client_blocking,
                ) {
                    Ok(stream) => stream,
                    Err(_) => continue,
                };
                let runtime = runtime.clone();
                thread::spawn(move || handle_client(stream, runtime, transparent_only, false));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if !wait_for_next_accept(&waiter, &listener, &shutdown) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
    #[cfg(windows)]
    waiter.disarm(&listener);
}

/// Which optional identity fields application-scoped TLS entries require.
/// Script resolution and content hashing only run when at least one enabled
/// application entry asks for them, so path-only configurations keep the
/// existing cheap attribution.
pub(crate) fn application_identity_requirements(config: &TlsInspectionConfig) -> (bool, bool) {
    let mut script = false;
    let mut hashes = false;
    for entry in config.scope.iter().filter(|entry| {
        entry.enabled && entry.kind == snm_core::TlsInspectionScopeKind::Application
    }) {
        script |= entry.application_script.is_some() || entry.application_script_sha256.is_some();
        hashes |= entry.application_sha256.is_some() || entry.application_script_sha256.is_some();
    }
    (script, hashes)
}

#[cfg(target_os = "linux")]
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
    snm_fw::tls_process::select_tcp_flow_pid(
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

#[cfg(target_os = "linux")]
fn linux_command_interpreter_script(pid: u32, executable_path: &str) -> Option<String> {
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args = bytes
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>();
    let cwd = std::fs::read_link(format!("/proc/{pid}/cwd"))
        .unwrap_or_else(|_| std::path::PathBuf::from("/"));
    snm_fw::tls_process::interpreter_script_from_args(&args, executable_path, Some(&cwd))
}

#[cfg(target_os = "linux")]
pub(crate) fn process_identity_for_tcp_flow(
    process_local: SocketAddr,
    remote: SocketAddr,
    collect_script: bool,
    collect_hashes: bool,
) -> Option<snm_core::TlsApplicationIdentity> {
    let pid = socket_table_tcp_flow_pid(process_local, remote)?;
    let executable_path = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
        .map(|path| path.strip_suffix(" (deleted)").unwrap_or(&path).to_string())?;
    let script_path = collect_script
        .then(|| linux_command_interpreter_script(pid, &executable_path))
        .flatten();
    // Hash through the procfs executable link rather than the canonical path:
    // like per-application firewall rules, this pins the inode actually
    // executing instead of a same-path replacement file.
    let executable_sha256 = collect_hashes
        .then(|| crate::firewall_prompt::sha256_file(&format!("/proc/{pid}/exe")))
        .flatten();
    let script_sha256 = collect_hashes
        .then(|| {
            script_path
                .as_deref()
                .and_then(crate::firewall_prompt::sha256_file)
        })
        .flatten();
    Some(snm_core::TlsApplicationIdentity {
        executable_path,
        script_path,
        executable_sha256,
        script_sha256,
    })
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
pub(crate) fn process_identity_for_tcp_flow(
    process_local: SocketAddr,
    remote: SocketAddr,
    collect_script: bool,
    collect_hashes: bool,
) -> Option<snm_core::TlsApplicationIdentity> {
    snm_fw::tls_process::tls_process_identity_for_tcp_flow(
        process_local,
        remote,
        collect_script,
        collect_hashes,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn process_identity_for_tcp_flow(
    _process_local: SocketAddr,
    _remote: SocketAddr,
    _collect_script: bool,
    _collect_hashes: bool,
) -> Option<snm_core::TlsApplicationIdentity> {
    None
}

fn has_enabled_application_scope(config: &TlsInspectionConfig) -> bool {
    config
        .scope
        .iter()
        .any(|entry| entry.enabled && entry.kind == snm_core::TlsInspectionScopeKind::Application)
}

fn explicit_proxy_process_identity(
    client: &TcpStream,
    config: &TlsInspectionConfig,
) -> Option<snm_core::TlsApplicationIdentity> {
    if !has_enabled_application_scope(config) {
        return None;
    }
    let process_local = client.peer_addr().ok()?;
    let proxy_endpoint = client.local_addr().ok()?;
    let (script, hashes) = application_identity_requirements(config);
    process_identity_for_tcp_flow(process_local, proxy_endpoint, script, hashes)
}

#[cfg(any(target_os = "linux", test))]
fn transparent_proxy_process_identity(
    client: &TcpStream,
    original: SocketAddr,
    config: &TlsInspectionConfig,
) -> Option<snm_core::TlsApplicationIdentity> {
    if !has_enabled_application_scope(config) {
        return None;
    }
    let process_local = client.peer_addr().ok()?;
    let (script, hashes) = application_identity_requirements(config);
    process_identity_for_tcp_flow(process_local, original, script, hashes)
}

const VALIDATED_TLS_ANSWER_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// Correlate a hostname with the upstream address only after
/// `connect_upstream_tls` has completed certificate-chain and hostname
/// validation. Plain SNI/Host metadata is attacker-controlled and is never
/// sufficient evidence for firewall hostname correlation.
fn record_validated_tls_answer(
    filter_runtime: &FilterRuntime,
    host: &str,
    upstream_sock: &TcpStream,
) {
    if let Ok(peer) = upstream_sock.peer_addr() {
        filter_runtime.record_authenticated_answer(host, peer.ip(), VALIDATED_TLS_ANSWER_LIFETIME);
    }
}

fn handle_client(
    mut client: TcpStream,
    runtime: TlsProxyRuntime,
    transparent_only: bool,
    lan_client: bool,
) {
    let TlsProxyRuntime {
        config,
        stats,
        leaf_issuer,
        filter_runtime,
    } = runtime;
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(15)));
    #[cfg(not(target_os = "linux"))]
    let _ = transparent_only;
    #[cfg(target_os = "linux")]
    {
        let original = redirected_original_destination(&client);
        if let Some(original) = original {
            handle_transparent_client(client, original, config, stats, leaf_issuer, filter_runtime);
            return;
        }
        if transparent_only {
            // The wildcard forwarded listener exists solely for NAT-redirected
            // traffic. Never expose it as a direct CONNECT proxy.
            return;
        }
    }
    let mut first = [0u8; 1];
    match client.peek(&mut first) {
        Ok(1) if first[0] == 0x16 => return,
        Ok(1) => {}
        _ => return,
    }
    let Ok(head) = read_head(&mut client) else {
        return;
    };
    let Some((host, port)) = parse_connect(&head) else {
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n");
        return;
    };
    let application = if lan_client {
        // LAN clients are remote device identities. Local socket-table process
        // attribution would be meaningless and must never make application
        // scopes match them.
        None
    } else {
        explicit_proxy_process_identity(&client, &config)
    };
    let action = decision(&config, &host, port, application.as_ref());
    if action == TlsInspectionAction::Block {
        stats.blocked_total.fetch_add(1, Ordering::Relaxed);
        stats.record_flow(None, &host, port, "blocked", "TLS inspection scope block");
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        return;
    }
    if let Some(reason) = adblock_block_reason(&filter_runtime, &host) {
        stats.blocked_total.fetch_add(1, Ordering::Relaxed);
        stats.record_flow(None, &host, port, "blocked", &reason);
        stats.record_http(TlsHttpMetadataEntry {
            time_unix_ms: now_unix_ms(),
            connect_host: host.clone(),
            method: "CONNECT".into(),
            host: host.clone(),
            target: format!("{host}:{port}"),
            decision: "blocked".into(),
            detail: reason,
            headers: String::new(),
        });
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        return;
    }
    let never_intercepted = config
        .effective_never_intercept()
        .iter()
        .any(|domain| tls_domain_matches(domain, &host));
    if never_intercepted {
        stats.never_intercept_total.fetch_add(1, Ordering::Relaxed);
    }

    if action == TlsInspectionAction::Inspect && !never_intercepted && leaf_issuer.is_none() {
        if config.fail_closed {
            stats.blocked_total.fetch_add(1, Ordering::Relaxed);
            stats.record_flow(
                None,
                &host,
                port,
                "blocked",
                "no usable local CA (fail closed)",
            );
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
        } else {
            stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
            pass_through(
                &stats,
                client,
                &host,
                port,
                "no usable local CA (fail open)",
            );
        }
        return;
    }
    if action == TlsInspectionAction::Inspect
        && !never_intercepted
        && let Some(issuer) = leaf_issuer
    {
        let upstream_alpn_offer = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let Ok((upstream_conn, upstream_sock, upstream_close)) =
            connect_upstream_tls(&host, port, Some(upstream_alpn_offer), None)
        else {
            if config.fail_closed {
                stats.blocked_total.fetch_add(1, Ordering::Relaxed);
                stats.record_flow(
                    None,
                    &host,
                    port,
                    "blocked",
                    "upstream connect or certificate validation failed (fail closed)",
                );
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
            } else {
                stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
                pass_through(
                    &stats,
                    client,
                    &host,
                    port,
                    "upstream connect or certificate validation failed (fail open)",
                );
            }
            return;
        };
        record_validated_tls_answer(&filter_runtime, &host, &upstream_sock);
        stats.record_flow(
            upstream_sock.peer_addr().ok(),
            &host,
            port,
            "inspected",
            if lan_client {
                "LAN explicit CONNECT proxy"
            } else {
                "CONNECT proxy"
            },
        );
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        stats
            .active_inspected_connections
            .fetch_add(1, Ordering::Relaxed);
        mitm_connect_established(
            client,
            MitmSpec {
                host,
                port,
                application: application.clone(),
                issuer,
                filter_runtime,
                store_headers: config.store_headers,
                stats: Arc::clone(&stats),
            },
            upstream_conn,
            upstream_sock,
            upstream_close,
        );
        stats
            .active_inspected_connections
            .fetch_sub(1, Ordering::Relaxed);
        return;
    }

    let pass_reason = if never_intercepted {
        "never-intercept list"
    } else {
        "outside inspection scope"
    };
    stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
    pass_through(&stats, client, &host, port, pass_reason);
}

#[cfg(target_os = "linux")]
fn connect_socket_addr(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    if let Err(e) = socket.set_mark(tls_redirect::TLS_UPSTREAM_MARK)
        && tls_redirect::redirect_active()
    {
        return Err(e);
    }
    socket.connect(&socket2::SockAddr::from(addr))?;
    Ok(socket.into())
}

#[cfg(not(target_os = "linux"))]
fn connect_socket_addr(addr: SocketAddr) -> std::io::Result<TcpStream> {
    TcpStream::connect(addr)
}

fn connect_tcp(host: &str, port: u16, dial_addr: Option<SocketAddr>) -> std::io::Result<TcpStream> {
    let addresses: Vec<SocketAddr> = if let Some(addr) = dial_addr {
        vec![addr]
    } else {
        use std::net::ToSocketAddrs;
        (host, port).to_socket_addrs()?.collect()
    };
    let mut last_error = None;
    for addr in addresses {
        match connect_socket_addr(addr) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_error = Some(e),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no upstream addresses resolved",
        )
    }))
}

fn clear_socket_timeouts(stream: &TcpStream) {
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
}

#[cfg(target_os = "linux")]
fn original_destination(stream: &TcpStream) -> Result<SocketAddr, String> {
    use std::os::unix::io::AsRawFd;
    const SO_ORIGINAL_DST: libc::c_int = 80;

    if stream.local_addr().err_to_string()?.is_ipv6() {
        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_IPV6,
                SO_ORIGINAL_DST,
                (&mut addr as *mut libc::sockaddr_in6).cast(),
                &mut len,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        if i32::from(addr.sin6_family) != libc::AF_INET6 {
            return Err(format!(
                "unsupported original destination family {}",
                addr.sin6_family
            ));
        }
        let ip = std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr);
        return Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
            ip,
            u16::from_be(addr.sin6_port),
            addr.sin6_flowinfo,
            addr.sin6_scope_id,
        )));
    }

    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut addr as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    if i32::from(addr.sin_family) != libc::AF_INET {
        return Err(format!(
            "unsupported original destination family {}",
            addr.sin_family
        ));
    }
    let ip = std::net::Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
    Ok(SocketAddr::new(ip.into(), u16::from_be(addr.sin_port)))
}

#[cfg(target_os = "linux")]
fn redirected_original_destination(stream: &TcpStream) -> Option<SocketAddr> {
    let original = original_destination(stream).ok()?;
    let local = stream.local_addr().ok()?;
    (original != local).then_some(original)
}

/// Parse the first TLS ClientHello without consuming bytes from the socket.
/// The parser reassembles handshake fragments across TLS records, but it is
/// intentionally limited to the first handshake message and never trusts the
/// SNI as a network fact beyond proxy policy selection.
#[cfg(any(target_os = "linux", test))]
fn parse_tls_client_hello_sni(data: &[u8]) -> (bool, Option<String>) {
    let mut record_pos = 0usize;
    let mut handshake = Vec::new();
    let mut wanted_handshake_len = None::<usize>;
    loop {
        if data.len() < record_pos + 5 {
            return (false, None);
        }
        if data[record_pos] != 22 {
            return (true, None);
        }
        let record_len = usize::from(u16::from_be_bytes([
            data[record_pos + 3],
            data[record_pos + 4],
        ]));
        if record_len == 0 || record_len > 18_432 {
            return (true, None);
        }
        let record_end = record_pos + 5 + record_len;
        if data.len() < record_end {
            return (false, None);
        }
        handshake.extend_from_slice(&data[record_pos + 5..record_end]);
        if handshake.len() > 64 * 1024 {
            return (true, None);
        }
        if handshake.len() >= 4 {
            if handshake[0] != 1 {
                return (true, None);
            }
            let body_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | handshake[3] as usize;
            let total = 4 + body_len;
            if total > 64 * 1024 {
                return (true, None);
            }
            wanted_handshake_len = Some(total);
            if handshake.len() >= total {
                handshake.truncate(total);
                break;
            }
        }
        record_pos = record_end;
        if wanted_handshake_len.is_none() && record_pos >= data.len() {
            return (false, None);
        }
    }

    (true, tls_client_hello_body_sni(&handshake[4..]))
}

/// Extract the normalized SNI host from a complete TLS ClientHello handshake
/// body. The parser is intentionally limited to the documented fields and
/// never trusts the SNI as a network fact beyond proxy/scope policy
/// selection. Shared by the TCP proxy's record-layer parser and the scoped
/// QUIC classifier's CRYPTO-stream parser.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn tls_client_hello_body_sni(body: &[u8]) -> Option<String> {
    let mut pos = 2 + 32;
    if body.len() < pos + 1 {
        return None;
    }
    let session_len = usize::from(body[pos]);
    pos += 1 + session_len;
    if body.len() < pos + 2 {
        return None;
    }
    let cipher_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2 + cipher_len;
    if body.len() < pos + 1 {
        return None;
    }
    let compression_len = usize::from(body[pos]);
    pos += 1 + compression_len;
    if body.len() < pos + 2 {
        return None;
    }
    let extensions_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if body.len() < pos + extensions_len {
        return None;
    }
    let extensions_end = pos + extensions_len;
    while pos + 4 <= extensions_end {
        let kind = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + len > extensions_end {
            return None;
        }
        let extension = &body[pos..pos + len];
        pos += len;
        if kind != 0 || extension.len() < 5 {
            continue;
        }
        let list_len = usize::from(u16::from_be_bytes([extension[0], extension[1]]));
        if list_len + 2 != extension.len() || extension[2] != 0 {
            continue;
        }
        let name_len = usize::from(u16::from_be_bytes([extension[3], extension[4]]));
        if extension.len() < 5 + name_len {
            continue;
        }
        let Ok(name) = std::str::from_utf8(&extension[5..5 + name_len]) else {
            return None;
        };
        let normalized = snm_core::normalize_tls_domain(name);
        if !normalized.is_empty() {
            return Some(normalized);
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn peek_client_hello_sni(stream: &TcpStream) -> Option<String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf = [0u8; 32 * 1024];
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        match stream.peek(&mut buf) {
            Ok(0) => return None,
            Ok(n) => {
                let (complete, sni) = parse_tls_client_hello_sni(&buf[..n]);
                if sni.is_some() || complete || n >= buf.len() {
                    return sni;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn handle_transparent_client(
    client: TcpStream,
    original: SocketAddr,
    config: TlsInspectionConfig,
    stats: Arc<TlsProxyStats>,
    leaf_issuer: Option<TlsLeafIssuer>,
    filter_runtime: FilterRuntime,
) {
    let mut first = [0u8; 1];
    match client.peek(&mut first) {
        Ok(1) if first[0] == 0x16 => {}
        Ok(1) => {
            stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
            pass_through_direct(&stats, client, original, "", "not a TLS handshake");
            return;
        }
        _ => return,
    }
    let sni = peek_client_hello_sni(&client);
    clear_socket_timeouts(&client);
    let host = sni.unwrap_or_else(|| original.ip().to_string());
    let port = original.port();
    let application = transparent_proxy_process_identity(&client, original, &config);
    let action = decision(&config, &host, port, application.as_ref());
    let block_reason = if action == TlsInspectionAction::Block {
        Some("TLS inspection scope block".to_string())
    } else {
        adblock_block_reason(&filter_runtime, &host)
    };
    if let Some(reason) = block_reason {
        stats.blocked_total.fetch_add(1, Ordering::Relaxed);
        stats.record_flow(Some(original), &host, port, "blocked", &reason);
        stats.record_http(TlsHttpMetadataEntry {
            time_unix_ms: now_unix_ms(),
            connect_host: host.clone(),
            method: "CONNECT".into(),
            host: host.clone(),
            target: format!("{host}:{port}"),
            decision: "blocked".into(),
            detail: reason,
            headers: String::new(),
        });
        return;
    }
    let never_intercepted = config
        .effective_never_intercept()
        .iter()
        .any(|domain| tls_domain_matches(domain, &host));
    if never_intercepted {
        stats.never_intercept_total.fetch_add(1, Ordering::Relaxed);
    }
    if action == TlsInspectionAction::Inspect && !never_intercepted && leaf_issuer.is_none() {
        if config.fail_closed {
            stats.blocked_total.fetch_add(1, Ordering::Relaxed);
            stats.record_flow(
                Some(original),
                &host,
                port,
                "blocked",
                "no usable local CA (fail closed)",
            );
        } else {
            stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
            pass_through_direct(
                &stats,
                client,
                original,
                &host,
                "no usable local CA (fail open)",
            );
        }
        return;
    }
    if action == TlsInspectionAction::Inspect
        && !never_intercepted
        && let Some(issuer) = leaf_issuer
    {
        let upstream_alpn_offer = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let Ok((upstream_conn, upstream_sock, upstream_close)) =
            connect_upstream_tls(&host, port, Some(upstream_alpn_offer), Some(original))
        else {
            if config.fail_closed {
                stats.blocked_total.fetch_add(1, Ordering::Relaxed);
                stats.record_flow(
                    Some(original),
                    &host,
                    port,
                    "blocked",
                    "upstream connect or certificate validation failed (fail closed)",
                );
            } else {
                stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
                pass_through_direct(
                    &stats,
                    client,
                    original,
                    &host,
                    "upstream connect or certificate validation failed (fail open)",
                );
            }
            return;
        };
        record_validated_tls_answer(&filter_runtime, &host, &upstream_sock);
        stats.record_flow(
            Some(original),
            &host,
            port,
            "inspected",
            "transparent redirect",
        );
        stats
            .active_inspected_connections
            .fetch_add(1, Ordering::Relaxed);
        mitm_connect_established(
            client,
            MitmSpec {
                host,
                port,
                application: application.clone(),
                issuer,
                filter_runtime,
                store_headers: config.store_headers,
                stats: Arc::clone(&stats),
            },
            upstream_conn,
            upstream_sock,
            upstream_close,
        );
        stats
            .active_inspected_connections
            .fetch_sub(1, Ordering::Relaxed);
        return;
    }
    let pass_reason = if never_intercepted {
        "never-intercept list"
    } else {
        "outside inspection scope"
    };
    stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
    pass_through_direct(&stats, client, original, &host, pass_reason);
}

#[cfg(any(target_os = "linux", test))]
fn pass_through_direct(
    stats: &TlsProxyStats,
    client: TcpStream,
    upstream: SocketAddr,
    host: &str,
    detail: &str,
) {
    clear_socket_timeouts(&client);
    let Ok(server) = connect_tcp("", 0, Some(upstream)) else {
        stats.record_flow(
            Some(upstream),
            host,
            upstream.port(),
            "blocked",
            "upstream dial failed",
        );
        return;
    };
    stats.record_flow(
        Some(upstream),
        host,
        upstream.port(),
        "passed-through",
        detail,
    );
    tunnel(client, server);
}

fn pass_through(stats: &TlsProxyStats, mut client: TcpStream, host: &str, port: u16, detail: &str) {
    clear_socket_timeouts(&client);
    let Ok(server) = connect_tcp(host, port, None) else {
        stats.record_flow(None, host, port, "blocked", "upstream dial failed");
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
        return;
    };
    stats.record_flow(
        server.peer_addr().ok(),
        host,
        port,
        "passed-through",
        detail,
    );
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    tunnel(client, server);
}

fn decision(
    config: &TlsInspectionConfig,
    host: &str,
    port: u16,
    application: Option<&snm_core::TlsApplicationIdentity>,
) -> TlsInspectionAction {
    snm_core::tls_scope_action(config, host, port, application)
}

#[derive(Debug)]
struct DynamicResolver {
    issuer: TlsLeafIssuer,
    connect_host: String,
    port: u16,
    application: Option<snm_core::TlsApplicationIdentity>,
}

impl ResolvesServerCert for DynamicResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = client_hello
            .server_name()
            .unwrap_or(self.connect_host.as_str())
            .to_string();
        self.issuer
            .issue_certified_key(&host, self.port, self.application.as_ref())
            .ok()
    }
}

/// Everything the MITM phase needs besides the two tunnel ends: the client
/// socket plus the `(conn, sock, close)` upstream triple produced by
/// `connect_upstream_tls`.
struct MitmSpec {
    host: String,
    port: u16,
    application: Option<snm_core::TlsApplicationIdentity>,
    issuer: TlsLeafIssuer,
    filter_runtime: FilterRuntime,
    store_headers: bool,
    stats: Arc<TlsProxyStats>,
}

fn mitm_connect_established(
    client: TcpStream,
    spec: MitmSpec,
    upstream_conn: ClientConnection,
    upstream_sock: TcpStream,
    upstream_close: TcpStream,
) {
    let MitmSpec {
        host,
        port,
        application,
        issuer,
        filter_runtime,
        store_headers,
        stats,
    } = spec;
    clear_socket_timeouts(&client);
    let upstream_alpn = upstream_conn
        .alpn_protocol()
        .map(|protocol| protocol.to_vec());
    let Ok((downstream_conn, downstream_sock, downstream_close)) =
        accept_client_tls(client, &host, port, application, issuer, upstream_alpn)
    else {
        return;
    };
    let inspector_alpn = downstream_conn
        .alpn_protocol()
        .map(|protocol| protocol.to_vec());
    let _ = downstream_sock.set_nonblocking(true);
    let _ = upstream_sock.set_nonblocking(true);
    let downstream = Arc::new(Mutex::new(TlsEndpointState {
        conn: Connection::Server(downstream_conn),
        sock: downstream_sock,
    }));
    let upstream = Arc::new(Mutex::new(TlsEndpointState {
        conn: Connection::Client(upstream_conn),
        sock: upstream_sock,
    }));

    // For HTTP/2 connections, forged responses and flow-control credit are
    // handed to the upstream->client copy thread through this queue so they
    // can be spliced at RFC 7540-safe frame boundaries.
    let inject_queue =
        (inspector_alpn.as_deref() == Some(b"h2")).then(|| Arc::new(Mutex::new(Vec::<u8>::new())));

    let first = {
        let downstream = Arc::clone(&downstream);
        let upstream = Arc::clone(&upstream);
        let downstream_close = downstream_close.try_clone().ok();
        let upstream_close = upstream_close.try_clone().ok();
        let inject_queue = inject_queue.clone();
        thread::spawn(move || {
            let inspector = HttpStreamInspector::new(
                host.clone(),
                filter_runtime,
                store_headers,
                stats,
                inspector_alpn.as_deref(),
            );
            copy_plaintext(
                downstream,
                upstream,
                CopyHook::Inspect {
                    inspector: Box::new(inspector),
                    inject: inject_queue,
                },
            );
            close_pair(downstream_close, upstream_close);
        })
    };
    let second = {
        let downstream = Arc::clone(&downstream);
        let upstream = Arc::clone(&upstream);
        thread::spawn(move || {
            let hook = match inject_queue {
                Some(queue) => CopyHook::Splice {
                    tracker: H2BoundaryTracker::new(),
                    queue,
                },
                None => CopyHook::Plain,
            };
            copy_plaintext(upstream, downstream, hook);
            close_pair(Some(downstream_close), Some(upstream_close));
        })
    };
    let _ = first.join();
    let _ = second.join();
}

#[allow(deprecated)]
fn tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[cfg(test)]
static TEST_PLATFORM_EXTRA_ROOT: Mutex<Option<rustls::pki_types::CertificateDer<'static>>> =
    Mutex::new(None);

#[cfg(test)]
fn test_platform_extra_root() -> Option<rustls::pki_types::CertificateDer<'static>> {
    TEST_PLATFORM_EXTRA_ROOT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

#[cfg(test)]
fn set_test_platform_extra_root(root: Option<rustls::pki_types::CertificateDer<'static>>) {
    *TEST_PLATFORM_EXTRA_ROOT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = root;
}

#[cfg(not(test))]
fn upstream_tls_client_config() -> Result<ClientConfig, String> {
    ClientConfig::with_platform_verifier().err_context("platform TLS verifier unavailable")
}

#[cfg(test)]
fn upstream_tls_client_config() -> Result<ClientConfig, String> {
    let provider = tls_crypto_provider();
    let verifier = if let Some(root) = test_platform_extra_root() {
        rustls_platform_verifier::Verifier::new_with_extra_roots([root], provider.clone())
    } else {
        rustls_platform_verifier::Verifier::new(provider.clone())
    }
    .err_context("platform TLS verifier unavailable")?;
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .err_context("platform TLS protocol versions unavailable")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth())
}

fn accept_client_tls(
    client: TcpStream,
    connect_host: &str,
    port: u16,
    application: Option<snm_core::TlsApplicationIdentity>,
    issuer: TlsLeafIssuer,
    alpn: Option<Vec<u8>>,
) -> Result<(ServerConnection, TcpStream, TcpStream), String> {
    let resolver = DynamicResolver {
        issuer,
        connect_host: connect_host.to_string(),
        port,
        application,
    };
    let mut config = ServerConfig::builder_with_provider(tls_crypto_provider())
        .with_safe_default_protocol_versions()
        .err_to_string()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    if let Some(alpn) = alpn {
        config.alpn_protocols = vec![alpn];
    }
    let conn = ServerConnection::new(Arc::new(config)).err_to_string()?;
    let mut tls = StreamOwned::new(conn, client);
    for _ in 0..256 {
        if !tls.conn.is_handshaking() {
            break;
        }
        tls.conn
            .complete_io(&mut tls.sock)
            .err_context("client TLS handshake failed")?;
    }
    if tls.conn.is_handshaking() {
        return Err("client TLS handshake did not complete".into());
    }
    let (conn, sock) = tls.into_parts();
    let close = sock.try_clone().err_to_string()?;
    Ok((conn, sock, close))
}

fn connect_upstream_tls(
    host: &str,
    port: u16,
    alpn_protocols: Option<Vec<Vec<u8>>>,
    dial_addr: Option<SocketAddr>,
) -> Result<(ClientConnection, TcpStream, TcpStream), String> {
    let sock = connect_tcp(host, port, dial_addr).err_context("upstream connect failed")?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(15)));
    let mut config = upstream_tls_client_config()?;
    if let Some(protocols) = alpn_protocols {
        config.alpn_protocols = protocols;
    }
    let name =
        ServerName::try_from(host.to_string()).err_message("invalid upstream TLS server name")?;
    let conn = ClientConnection::new(Arc::new(config), name).err_to_string()?;
    let mut tls = StreamOwned::new(conn, sock);
    for _ in 0..256 {
        if !tls.conn.is_handshaking() {
            break;
        }
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("upstream TLS validation failed: {e}"))?;
    }
    if tls.conn.is_handshaking() {
        return Err("upstream TLS handshake did not complete".into());
    }
    let (conn, sock) = tls.into_parts();
    let close = sock.try_clone().err_to_string()?;
    Ok((conn, sock, close))
}

struct TlsEndpointState {
    conn: Connection,
    sock: TcpStream,
}

/// Per-connection copy behavior for one plaintext direction of an MITM
/// tunnel.
enum CopyHook {
    /// Verbatim copy with no HTTP awareness.
    Plain,
    /// Client->upstream plaintext filtered by the HTTP inspector. `inject`
    /// is the shared queue handing forged downstream bytes to the other copy
    /// direction on HTTP/2 connections.
    Inspect {
        inspector: Box<HttpStreamInspector>,
        inject: Option<Arc<Mutex<Vec<u8>>>>,
    },
    /// Upstream->client plaintext where locally generated HTTP/2 frames are
    /// spliced in only at RFC 7540-safe frame boundaries.
    Splice {
        tracker: H2BoundaryTracker,
        queue: Arc<Mutex<Vec<u8>>>,
    },
}

fn take_queued(queue: &Mutex<Vec<u8>>) -> Vec<u8> {
    queue
        .lock()
        .map(|mut queue| std::mem::take(&mut *queue))
        .unwrap_or_default()
}

fn write_endpoint(endpoint: &Arc<Mutex<TlsEndpointState>>, bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let Ok(mut endpoint) = endpoint.lock() else {
        return false;
    };
    let TlsEndpointState { conn, sock } = &mut *endpoint;
    conn.writer()
        .write_all(bytes)
        .and_then(|()| conn.complete_io(sock).map(|_| ()))
        .is_ok()
}

fn copy_plaintext(
    src: Arc<Mutex<TlsEndpointState>>,
    dst: Arc<Mutex<TlsEndpointState>>,
    mut hook: CopyHook,
) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        // Flush queued forged frames whenever the upstream->client stream is
        // at a safe boundary; this also covers idle connections because the
        // nonblocking read below spins.
        if let CopyHook::Splice { tracker, queue } = &mut hook
            && tracker.at_safe_point()
        {
            let pending = take_queued(queue);
            if !pending.is_empty() && !write_endpoint(&dst, &pending) {
                break;
            }
        }
        let read_result = {
            let Ok(mut src) = src.lock() else { break };
            let TlsEndpointState { conn, sock } = &mut *src;
            let _ = conn.complete_io(sock);
            conn.reader().read(&mut buf)
        };
        let n = match read_result {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        match &mut hook {
            CopyHook::Plain => {
                if !write_endpoint(&dst, &buf[..n]) {
                    break;
                }
            }
            CopyHook::Inspect { inspector, inject } => {
                let outcome = inspector.filter(&buf[..n]);
                if !outcome.inject.is_empty() {
                    match inject {
                        Some(queue) => {
                            if let Ok(mut queue) = queue.lock() {
                                queue.extend_from_slice(&outcome.inject);
                            }
                        }
                        None => write_tls_plaintext(&src, &outcome.inject),
                    }
                }
                if !outcome.forward.is_empty() && !write_endpoint(&dst, &outcome.forward) {
                    break;
                }
                if outcome.close {
                    break;
                }
            }
            CopyHook::Splice { tracker, queue } => {
                let safe = tracker.scan(&buf[..n]);
                match safe {
                    Some(offset) => {
                        let pending = take_queued(queue);
                        if pending.is_empty() {
                            if !write_endpoint(&dst, &buf[..n]) {
                                break;
                            }
                        } else if !(write_endpoint(&dst, &buf[..offset])
                            && write_endpoint(&dst, &pending)
                            && write_endpoint(&dst, &buf[offset..n]))
                        {
                            break;
                        }
                    }
                    None => {
                        if !write_endpoint(&dst, &buf[..n]) {
                            break;
                        }
                    }
                }
            }
        }
    }
    close_notify(&dst);
}

fn close_notify(endpoint: &Arc<Mutex<TlsEndpointState>>) {
    if let Ok(mut endpoint) = endpoint.lock() {
        let TlsEndpointState { conn, sock } = &mut *endpoint;
        conn.send_close_notify();
        let _ = conn.complete_io(sock);
    }
}

fn close_pair(first: Option<TcpStream>, second: Option<TcpStream>) {
    if let Some(stream) = first {
        let _ = stream.shutdown(Shutdown::Both);
    }
    if let Some(stream) = second {
        let _ = stream.shutdown(Shutdown::Both);
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn adblock_block_reason(filter_runtime: &FilterRuntime, host: &str) -> Option<String> {
    let normalized = normalize_query_name(host)?;
    let decision = filter_runtime.protection_decision_normalized(&normalized);
    match decision {
        DomainDecision::Block(matched) => {
            let source = match matched.origin {
                snm_core::filter::FilterRuleOrigin::ThreatIntel => "threat-intelligence",
                snm_core::filter::FilterRuleOrigin::DnsBypass => "DNS-bypass",
                _ => "adblock",
            };
            Some(format!(
                "blocked by {:?} {source} rule {:?} (line {})",
                matched.origin, matched.pattern, matched.line
            ))
        }
        DomainDecision::Allow(_) | DomainDecision::Forward => None,
    }
}

fn write_tls_plaintext(endpoint: &Arc<Mutex<TlsEndpointState>>, bytes: &[u8]) {
    let _ = write_endpoint(endpoint, bytes);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HttpParseState {
    Head,
    Body(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkCrlf(u8),
    TrailerLine,
    Done,
}

struct HttpRequestHead {
    method: String,
    target: String,
    host: String,
    content_length: u64,
    chunked: bool,
    headers: String,
}

struct Http1StreamInspector {
    state: HttpParseState,
    head: Vec<u8>,
    line: Vec<u8>,
    connect_host: String,
    filter_runtime: FilterRuntime,
    store_headers: bool,
    stats: Arc<TlsProxyStats>,
}

impl Http1StreamInspector {
    const MAX_HEAD: usize = 64 * 1024;
    const MAX_LINE: usize = 4 * 1024;

    fn new(
        connect_host: String,
        filter_runtime: FilterRuntime,
        store_headers: bool,
        stats: Arc<TlsProxyStats>,
    ) -> Self {
        Self {
            state: HttpParseState::Head,
            head: Vec::new(),
            line: Vec::new(),
            connect_host,
            filter_runtime,
            store_headers,
            stats,
        }
    }

    /// Inspect cleartext copied from the client toward the upstream. Returning
    /// true means the current bytes must not be forwarded. Bodies are skipped
    /// byte-for-byte and are never stored; only request-line/header metadata is
    /// considered; HTTP/2 uses the frame/HPACK inspector selected by ALPN.
    fn feed(&mut self, data: &[u8]) -> bool {
        let mut pos = 0usize;
        while pos < data.len() {
            match self.state {
                HttpParseState::Head => {
                    let remaining = &data[pos..];
                    let prior_len = self.head.len();
                    let capacity = Self::MAX_HEAD.saturating_sub(prior_len);
                    let take = remaining.len().min(capacity);
                    self.head.extend_from_slice(&remaining[..take]);
                    if let Some(end) = self.head.windows(4).position(|w| w == b"\r\n\r\n") {
                        let needed = end + 4;
                        self.head.truncate(needed);
                        pos += needed.saturating_sub(prior_len);
                        if self.finish_head() {
                            return true;
                        }
                    } else {
                        pos += take;
                        if take < remaining.len() {
                            self.state = HttpParseState::Done;
                            return false;
                        }
                    }
                }
                HttpParseState::Body(remaining_body) => {
                    let take = remaining_body.min((data.len() - pos) as u64);
                    pos += take as usize;
                    let left = remaining_body - take;
                    self.state = if left == 0 {
                        HttpParseState::Head
                    } else {
                        HttpParseState::Body(left)
                    };
                }
                HttpParseState::ChunkSize => {
                    let Some((line, consumed)) = self.read_crlf_line(&data[pos..]) else {
                        pos = data.len();
                        continue;
                    };
                    pos += consumed;
                    let Some(size_text) = std::str::from_utf8(&line)
                        .ok()
                        .map(|text| text.split(';').next().unwrap_or("").trim())
                    else {
                        self.state = HttpParseState::Done;
                        continue;
                    };
                    let Ok(size) = u64::from_str_radix(size_text, 16) else {
                        self.state = HttpParseState::Done;
                        continue;
                    };
                    self.state = if size == 0 {
                        HttpParseState::TrailerLine
                    } else {
                        HttpParseState::ChunkData(size)
                    };
                }
                HttpParseState::ChunkData(remaining_chunk) => {
                    let take = remaining_chunk.min((data.len() - pos) as u64);
                    pos += take as usize;
                    let left = remaining_chunk - take;
                    self.state = if left == 0 {
                        HttpParseState::ChunkCrlf(2)
                    } else {
                        HttpParseState::ChunkData(left)
                    };
                }
                HttpParseState::ChunkCrlf(remaining_crlf) => {
                    let take = usize::from(remaining_crlf).min(data.len() - pos);
                    pos += take;
                    let left = remaining_crlf - take as u8;
                    self.state = if left == 0 {
                        HttpParseState::ChunkSize
                    } else {
                        HttpParseState::ChunkCrlf(left)
                    };
                }
                HttpParseState::TrailerLine => {
                    let Some((line, consumed)) = self.read_crlf_line(&data[pos..]) else {
                        pos = data.len();
                        continue;
                    };
                    pos += consumed;
                    self.state = if line.is_empty() {
                        HttpParseState::Head
                    } else {
                        HttpParseState::TrailerLine
                    };
                }
                HttpParseState::Done => return false,
            }
        }
        false
    }

    fn read_crlf_line(&mut self, data: &[u8]) -> Option<(Vec<u8>, usize)> {
        let prior_len = self.line.len();
        let capacity = Self::MAX_LINE.saturating_sub(prior_len);
        let take = data.len().min(capacity);
        self.line.extend_from_slice(&data[..take]);
        if let Some(end) = self.line.windows(2).position(|w| w == b"\r\n") {
            let needed = end + 2;
            let consumed = needed.saturating_sub(prior_len);
            let mut line = std::mem::take(&mut self.line);
            line.truncate(end);
            return Some((line, consumed));
        }
        if take < data.len() {
            self.state = HttpParseState::Done;
        }
        None
    }

    fn finish_head(&mut self) -> bool {
        let head = std::mem::take(&mut self.head);
        let Some(request) = parse_request_head(&head, self.store_headers) else {
            self.state = HttpParseState::Done;
            return false;
        };
        let blocked = self.record_request(&request);
        self.state = if request.chunked {
            HttpParseState::ChunkSize
        } else if request.content_length > 0 {
            HttpParseState::Body(request.content_length)
        } else {
            HttpParseState::Head
        };
        blocked
    }

    fn forbidden_response(&self) -> Vec<u8> {
        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 39\r\nConnection: close\r\n\r\nSpaceNetMon blocked this HTTP request.\n"
            .to_vec()
    }

    fn record_request(&mut self, request: &HttpRequestHead) -> bool {
        let host = if request.host.is_empty() {
            self.connect_host.clone()
        } else {
            request.host.clone()
        };
        let block_reason = adblock_block_reason(&self.filter_runtime, &host);
        self.stats
            .http_requests_total
            .fetch_add(1, Ordering::Relaxed);
        let decision = if block_reason.is_some() {
            self.stats
                .http_blocked_total
                .fetch_add(1, Ordering::Relaxed);
            "blocked"
        } else {
            "allowed"
        };
        let detail = if let Some(reason) = &block_reason {
            reason.clone()
        } else if host != self.connect_host {
            format!(
                "allowed; HTTP Host {:?} differs from CONNECT destination {:?}",
                host, self.connect_host
            )
        } else {
            "allowed".into()
        };
        self.stats.record_http(TlsHttpMetadataEntry {
            time_unix_ms: now_unix_ms(),
            connect_host: self.connect_host.clone(),
            method: request.method.clone(),
            host,
            target: request.target.clone(),
            decision: decision.into(),
            detail,
            headers: request.headers.clone(),
        });
        block_reason.is_some()
    }
}

/// Result of filtering one chunk of client-to-upstream plaintext.
#[derive(Default)]
struct InspectOutcome {
    /// Plaintext bytes permitted to continue toward the upstream server.
    forward: Vec<u8>,
    /// Locally generated bytes to deliver to the client: forged responses and
    /// HTTP/2 flow-control credit for suppressed frames.
    inject: Vec<u8>,
    /// Terminate the whole connection once pending output is written.
    close: bool,
}

enum HttpStreamInspector {
    Http1(Http1StreamInspector),
    Http2(Box<Http2StreamInspector>),
}

impl HttpStreamInspector {
    fn new(
        connect_host: String,
        filter_runtime: FilterRuntime,
        store_headers: bool,
        stats: Arc<TlsProxyStats>,
        alpn: Option<&[u8]>,
    ) -> Self {
        let core = Http1StreamInspector::new(connect_host, filter_runtime, store_headers, stats);
        if alpn == Some(b"h2") {
            Self::Http2(Box::new(Http2StreamInspector::new(core)))
        } else {
            Self::Http1(core)
        }
    }

    /// Filter one chunk of client-to-upstream plaintext. HTTP/1 keeps its
    /// historical whole-connection semantics; HTTP/2 can suppress individual
    /// streams while keeping the multiplexed connection alive.
    fn filter(&mut self, data: &[u8]) -> InspectOutcome {
        match self {
            Self::Http1(inspector) => {
                let mut outcome = InspectOutcome::default();
                if inspector.feed(data) {
                    outcome.inject = inspector.forbidden_response();
                    outcome.close = true;
                } else {
                    outcome.forward.extend_from_slice(data);
                }
                outcome
            }
            Self::Http2(inspector) => inspector.filter(data),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum H2ReadState {
    Preface,
    FrameHeader,
    Payload,
}

/// What the filter does with the payload bytes of one HTTP/2 frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum H2FrameAction {
    /// Echo the frame header and payload verbatim toward the upstream.
    Forward,
    /// Buffer the frame as part of a header block; emission is decided once
    /// the block completes with END_HEADERS.
    Capture,
    /// Drop the frame (blocked stream that upstream never opened).
    Drop,
    /// Drop the frame and compensate the client with connection- and
    /// stream-level WINDOW_UPDATE credit for the suppressed payload.
    DropCredited,
}

struct H2FrameRead {
    length: usize,
    kind: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
    consumed: usize,
    action: H2FrameAction,
}

/// One in-flight client->upstream header block, kept as raw fragments for
/// verbatim re-emission plus the concatenated stripped fragment for HPACK
/// decoding.
struct H2HeaderBlock {
    stream_id: u32,
    /// (kind, flags, raw payload) of each HEADERS/CONTINUATION fragment.
    raw: Vec<(u8, u8, Vec<u8>)>,
    /// Concatenated header-block fragment bytes with padding and priority
    /// fields removed.
    fragment: Vec<u8>,
    /// END_STREAM carried on the initial HEADERS frame.
    end_stream: bool,
    /// The 5-byte priority fields when FLAG_PRIORITY was present.
    priority: Option<[u8; 5]>,
}

/// HTTP/2 client->upstream filter. Requests are normally relayed verbatim.
/// When a request is blocked, only that stream is suppressed: the client
/// receives a forged `403` HEADERS+END_STREAM response, later frames on the
/// stream are dropped, and suppressed DATA payload is compensated with
/// WINDOW_UPDATE credit so the client's send window stays consistent.
///
/// Suppressing a header block breaks HPACK parity: the client encoder's
/// dynamic table no longer matches the upstream decoder's, so raw client
/// blocks may reference entries upstream never received. Once `diverged`,
/// every later header block is decoded and re-encoded using only
/// static-table references and literal-without-indexing fields, which never
/// depend on or mutate the upstream dynamic table. Any protocol or decoder
/// failure while diverged closes the connection rather than risking
/// upstream header misdecoding.
struct Http2StreamInspector {
    recorder: Http1StreamInspector,
    decoder: hpack_patched::Decoder<'static>,
    state: H2ReadState,
    preface_pos: usize,
    header_bytes: Vec<u8>,
    frame: Option<H2FrameRead>,
    block: Option<H2HeaderBlock>,
    blocked_streams: HashSet<u32>,
    diverged: bool,
    protocol_done: bool,
}

impl Http2StreamInspector {
    const PREFACE: &'static [u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const MAX_HEADER_BLOCK: usize = 64 * 1024;
    /// Peers are never allowed to advertise a smaller max frame size, so
    /// re-encoded header blocks are chunked at the RFC 7540 default.
    const MAX_EMIT_PAYLOAD: usize = 16 * 1024;
    const MAX_BLOCKED_STREAMS: usize = 1024;

    fn new(recorder: Http1StreamInspector) -> Self {
        Self {
            recorder,
            decoder: hpack_patched::Decoder::new(),
            state: H2ReadState::Preface,
            preface_pos: 0,
            header_bytes: Vec::with_capacity(9),
            frame: None,
            block: None,
            blocked_streams: HashSet::new(),
            diverged: false,
            protocol_done: false,
        }
    }

    /// Filter HTTP/2 cleartext. Until the first blocked stream all bytes are
    /// forwarded verbatim; blocked streams are suppressed per-stream and the
    /// connection survives.
    fn filter(&mut self, data: &[u8]) -> InspectOutcome {
        let mut outcome = InspectOutcome::default();
        if self.protocol_done {
            outcome.forward.extend_from_slice(data);
            return outcome;
        }
        let mut pos = 0usize;
        while pos < data.len() {
            match self.state {
                H2ReadState::Preface => {
                    let expected = Self::PREFACE[self.preface_pos];
                    if data[pos] != expected {
                        self.protocol_done = true;
                        outcome
                            .forward
                            .extend_from_slice(&Self::PREFACE[..self.preface_pos]);
                        outcome.forward.extend_from_slice(&data[pos..]);
                        return outcome;
                    }
                    outcome.forward.push(data[pos]);
                    self.preface_pos += 1;
                    pos += 1;
                    if self.preface_pos == Self::PREFACE.len() {
                        self.state = H2ReadState::FrameHeader;
                    }
                }
                H2ReadState::FrameHeader => {
                    let take = (9 - self.header_bytes.len()).min(data.len() - pos);
                    self.header_bytes.extend_from_slice(&data[pos..pos + take]);
                    pos += take;
                    if self.header_bytes.len() == 9 {
                        let length = ((self.header_bytes[0] as usize) << 16)
                            | ((self.header_bytes[1] as usize) << 8)
                            | self.header_bytes[2] as usize;
                        let kind = self.header_bytes[3];
                        let flags = self.header_bytes[4];
                        let stream_id = u32::from_be_bytes([
                            self.header_bytes[5] & 0x7f,
                            self.header_bytes[6],
                            self.header_bytes[7],
                            self.header_bytes[8],
                        ]);
                        self.header_bytes.clear();
                        let action = self.frame_action(kind, stream_id);
                        if action == H2FrameAction::Forward {
                            push_frame_header(&mut outcome.forward, length, kind, flags, stream_id);
                        }
                        self.frame = Some(H2FrameRead {
                            length,
                            kind,
                            flags,
                            stream_id,
                            payload: Vec::new(),
                            consumed: 0,
                            action,
                        });
                        self.state = H2ReadState::Payload;
                    }
                }
                H2ReadState::Payload => {
                    enum Step {
                        Advance,
                        Fail,
                    }
                    let step = {
                        let Some(frame) = self.frame.as_mut() else {
                            self.state = H2ReadState::FrameHeader;
                            continue;
                        };
                        let remaining = frame.length.saturating_sub(frame.consumed);
                        let take = remaining.min(data.len() - pos);
                        match frame.action {
                            H2FrameAction::Forward => {
                                outcome.forward.extend_from_slice(&data[pos..pos + take]);
                                frame.consume(take);
                                pos += take;
                                Step::Advance
                            }
                            H2FrameAction::Capture => {
                                let capacity =
                                    Self::MAX_HEADER_BLOCK.saturating_sub(frame.payload.len());
                                if take > capacity {
                                    // Losing part of a header block makes all
                                    // later HPACK state unsafe to interpret.
                                    frame.payload.extend_from_slice(&data[pos..pos + capacity]);
                                    pos += capacity;
                                    Step::Fail
                                } else {
                                    frame.payload.extend_from_slice(&data[pos..pos + take]);
                                    frame.consume(take);
                                    pos += take;
                                    Step::Advance
                                }
                            }
                            H2FrameAction::Drop | H2FrameAction::DropCredited => {
                                frame.consume(take);
                                pos += take;
                                Step::Advance
                            }
                        }
                    };
                    match step {
                        Step::Fail => {
                            if self.fail(&mut outcome.forward) {
                                outcome.close = true;
                                return outcome;
                            }
                            outcome.forward.extend_from_slice(&data[pos..]);
                            return outcome;
                        }
                        Step::Advance => {
                            if self
                                .frame
                                .as_ref()
                                .is_some_and(|frame| frame.consumed >= frame.length)
                            {
                                let frame = self.frame.take().unwrap();
                                self.state = H2ReadState::FrameHeader;
                                if self.finish_frame(frame, &mut outcome) {
                                    outcome.close = true;
                                    return outcome;
                                }
                            }
                        }
                    }
                }
            }
        }
        outcome
    }

    /// Decide how a completed frame header is handled. Header-block frames
    /// are always captured so suppression and re-encoding stay atomic; all
    /// other frames forward verbatim unless they belong to a blocked stream.
    fn frame_action(&self, kind: u8, stream_id: u32) -> H2FrameAction {
        const TYPE_DATA: u8 = 0x0;
        const TYPE_HEADERS: u8 = 0x1;
        const TYPE_PRIORITY: u8 = 0x2;
        const TYPE_CONTINUATION: u8 = 0x9;
        match kind {
            TYPE_HEADERS | TYPE_CONTINUATION => H2FrameAction::Capture,
            _ => {
                if self.diverged && stream_id != 0 && self.blocked_streams.contains(&stream_id) {
                    match kind {
                        // DATA is flow-controlled: suppression must be
                        // compensated with WINDOW_UPDATE credit toward the
                        // client or its connection-level send window stalls.
                        TYPE_DATA => H2FrameAction::DropCredited,
                        // PRIORITY is legal on idle and unknown streams.
                        TYPE_PRIORITY => H2FrameAction::Forward,
                        // RST_STREAM/WINDOW_UPDATE/unknown frames on a stream
                        // upstream never opened would be connection errors.
                        _ => H2FrameAction::Drop,
                    }
                } else {
                    H2FrameAction::Forward
                }
            }
        }
    }

    /// Inspection can no longer keep byte or HPACK parity. While undiverged
    /// the failure degrades to verbatim pass-through of the buffered frame
    /// bytes, matching the previous passive-inspector behavior; once diverged
    /// the connection must close because raw client header blocks could
    /// silently misdecode upstream.
    fn fail(&mut self, forward: &mut Vec<u8>) -> bool {
        if self.diverged {
            return true;
        }
        self.protocol_done = true;
        if let Some(block) = self.block.take() {
            emit_raw_block(forward, &block);
        }
        if let Some(frame) = self.frame.take()
            && frame.action == H2FrameAction::Capture
        {
            push_frame_header(
                forward,
                frame.length,
                frame.kind,
                frame.flags,
                frame.stream_id,
            );
            forward.extend_from_slice(&frame.payload);
        }
        self.state = H2ReadState::FrameHeader;
        false
    }

    /// Same as `fail` but the just-completed captured frame is emitted too.
    fn fail_with_frame(&mut self, frame: H2FrameRead, forward: &mut Vec<u8>) -> bool {
        if self.diverged {
            return true;
        }
        self.protocol_done = true;
        if let Some(block) = self.block.take() {
            emit_raw_block(forward, &block);
        }
        push_frame_header(
            forward,
            frame.length,
            frame.kind,
            frame.flags,
            frame.stream_id,
        );
        forward.extend_from_slice(&frame.payload);
        self.state = H2ReadState::FrameHeader;
        false
    }

    fn finish_frame(&mut self, frame: H2FrameRead, outcome: &mut InspectOutcome) -> bool {
        const TYPE_HEADERS: u8 = 0x1;
        const TYPE_CONTINUATION: u8 = 0x9;
        const FLAG_END_STREAM: u8 = 0x1;
        const FLAG_END_HEADERS: u8 = 0x4;
        const FLAG_PADDED: u8 = 0x8;
        const FLAG_PRIORITY: u8 = 0x20;

        match frame.action {
            H2FrameAction::DropCredited => {
                push_window_update(&mut outcome.inject, 0, frame.length);
                push_window_update(&mut outcome.inject, frame.stream_id, frame.length);
                return false;
            }
            H2FrameAction::Forward | H2FrameAction::Drop => return false,
            H2FrameAction::Capture => {}
        }

        if frame.kind != TYPE_CONTINUATION && self.block.is_some() {
            return self.fail_with_frame(frame, &mut outcome.forward);
        }
        match frame.kind {
            TYPE_HEADERS => {
                if frame.stream_id == 0 || frame.stream_id.is_multiple_of(2) {
                    return self.fail_with_frame(frame, &mut outcome.forward);
                }
                let mut payload = frame.payload.as_slice();
                let mut pad_len = 0usize;
                if frame.flags & FLAG_PADDED != 0 {
                    let Some((&pad, rest)) = payload.split_first() else {
                        return self.fail_with_frame(frame, &mut outcome.forward);
                    };
                    pad_len = usize::from(pad);
                    payload = rest;
                }
                let mut priority = None;
                if frame.flags & FLAG_PRIORITY != 0 {
                    if payload.len() < 5 {
                        return self.fail_with_frame(frame, &mut outcome.forward);
                    }
                    priority = Some(<[u8; 5]>::try_from(&payload[..5]).unwrap());
                    payload = &payload[5..];
                }
                if payload.len() < pad_len {
                    return self.fail_with_frame(frame, &mut outcome.forward);
                }
                let fragment = payload[..payload.len() - pad_len].to_vec();
                let block = H2HeaderBlock {
                    stream_id: frame.stream_id,
                    raw: vec![(frame.kind, frame.flags, frame.payload)],
                    fragment,
                    end_stream: frame.flags & FLAG_END_STREAM != 0,
                    priority,
                };
                if frame.flags & FLAG_END_HEADERS != 0 {
                    return self.finish_block(block, outcome);
                }
                self.block = Some(block);
                false
            }
            TYPE_CONTINUATION => {
                let Some(mut block) = self.block.take() else {
                    return self.fail_with_frame(frame, &mut outcome.forward);
                };
                if block.stream_id != frame.stream_id {
                    self.block = Some(block);
                    return self.fail_with_frame(frame, &mut outcome.forward);
                }
                if block.fragment.len() + frame.payload.len() > Self::MAX_HEADER_BLOCK {
                    self.block = Some(block);
                    return self.fail_with_frame(frame, &mut outcome.forward);
                }
                block.fragment.extend_from_slice(&frame.payload);
                block.raw.push((frame.kind, frame.flags, frame.payload));
                if frame.flags & FLAG_END_HEADERS != 0 {
                    return self.finish_block(block, outcome);
                }
                self.block = Some(block);
                false
            }
            _ => false,
        }
    }

    /// A complete header block was captured: decode it (keeping our HPACK
    /// state in sync with the client encoder), then suppress, re-encode, or
    /// relay it verbatim depending on block and divergence state.
    fn finish_block(&mut self, block: H2HeaderBlock, outcome: &mut InspectOutcome) -> bool {
        let headers = match self.decoder.decode(&block.fragment) {
            Ok(headers) => headers,
            Err(_) => {
                if self.diverged {
                    return true;
                }
                self.protocol_done = true;
                emit_raw_block(&mut outcome.forward, &block);
                self.state = H2ReadState::FrameHeader;
                return false;
            }
        };
        if self.blocked_streams.contains(&block.stream_id) {
            // Trailers on a blocked stream: decoding kept our HPACK state
            // consistent; upstream never sees the stream.
            return false;
        }
        let request = parse_h2_request_headers(&headers, self.recorder.store_headers);
        let blocked = request
            .as_ref()
            .is_some_and(|request| self.recorder.record_request(request));
        if blocked {
            if self.blocked_streams.len() >= Self::MAX_BLOCKED_STREAMS {
                return true;
            }
            self.blocked_streams.insert(block.stream_id);
            self.diverged = true;
            outcome
                .inject
                .extend_from_slice(&h2_forbidden_frame(block.stream_id));
            return false;
        }
        if self.diverged {
            emit_reencoded_block(
                &mut outcome.forward,
                &block,
                headers.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
            );
        } else {
            emit_raw_block(&mut outcome.forward, &block);
        }
        false
    }
}

impl H2FrameRead {
    fn consume(&mut self, take: usize) {
        self.consumed = self.consumed.saturating_add(take);
    }
}

fn push_frame_header(out: &mut Vec<u8>, length: usize, kind: u8, flags: u8, stream_id: u32) {
    out.extend_from_slice(&[
        ((length >> 16) & 0xff) as u8,
        ((length >> 8) & 0xff) as u8,
        (length & 0xff) as u8,
        kind,
        flags,
    ]);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
}

fn push_window_update(out: &mut Vec<u8>, stream_id: u32, increment: usize) {
    let increment = (increment as u64).min(0x7fff_ffff) as u32;
    if increment == 0 {
        return;
    }
    push_frame_header(out, 4, 0x8, 0, stream_id);
    out.extend_from_slice(&increment.to_be_bytes());
}

fn emit_raw_block(out: &mut Vec<u8>, block: &H2HeaderBlock) {
    for (kind, flags, payload) in &block.raw {
        push_frame_header(out, payload.len(), *kind, *flags, block.stream_id);
        out.extend_from_slice(payload);
    }
}

/// Re-encode a decoded header block toward the upstream after HPACK parity
/// was broken by suppression. END_STREAM and priority metadata are
/// preserved; padding is dropped, which is semantically safe.
fn emit_reencoded_block<'a, I>(out: &mut Vec<u8>, block: &H2HeaderBlock, headers: I)
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    const TYPE_HEADERS: u8 = 0x1;
    const TYPE_CONTINUATION: u8 = 0x9;
    const FLAG_END_STREAM: u8 = 0x1;
    const FLAG_END_HEADERS: u8 = 0x4;
    const FLAG_PRIORITY: u8 = 0x20;

    let mut encoded = Vec::with_capacity(block.fragment.len());
    h2_encode_header_block(headers, &mut encoded);
    let priority_len = if block.priority.is_some() { 5 } else { 0 };
    let first_take = encoded
        .len()
        .min(Http2StreamInspector::MAX_EMIT_PAYLOAD - priority_len);
    let mut flags = 0;
    if block.end_stream {
        flags |= FLAG_END_STREAM;
    }
    if first_take == encoded.len() {
        flags |= FLAG_END_HEADERS;
    }
    if block.priority.is_some() {
        flags |= FLAG_PRIORITY;
    }
    push_frame_header(
        out,
        priority_len + first_take,
        TYPE_HEADERS,
        flags,
        block.stream_id,
    );
    if let Some(priority) = &block.priority {
        out.extend_from_slice(priority);
    }
    out.extend_from_slice(&encoded[..first_take]);
    let mut pos = first_take;
    while pos < encoded.len() {
        let take = (encoded.len() - pos).min(Http2StreamInspector::MAX_EMIT_PAYLOAD);
        let last = pos + take == encoded.len();
        push_frame_header(
            out,
            take,
            TYPE_CONTINUATION,
            if last { FLAG_END_HEADERS } else { 0 },
            block.stream_id,
        );
        out.extend_from_slice(&encoded[pos..pos + take]);
        pos += take;
    }
}

/// The forged per-stream rejection sent to the client. Uses the same
/// table-independent encoding as upstream-bound re-encoded blocks, so it is
/// also safe to splice into the downstream HPACK stream.
fn h2_forbidden_frame(stream_id: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    h2_encode_header_block([(b":status".as_slice(), b"403".as_slice())], &mut payload);
    let mut frame = Vec::new();
    push_frame_header(&mut frame, payload.len(), 0x1, 0x5, stream_id);
    frame.extend_from_slice(&payload);
    frame
}

/// RFC 7541 Appendix A static table for re-encoding. Note this differs from
/// the bundled `hpack_patched` table at index 15, which carries an old
/// draft name; upstream peers must see the final RFC name.
const H2_STATIC_TABLE: &[(&[u8], &[u8])] = &[
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

fn h2_static_index(name: &[u8], value: &[u8]) -> Option<usize> {
    H2_STATIC_TABLE
        .iter()
        .position(|&(n, v)| n == name && v == value)
        .map(|i| i + 1)
}

fn h2_static_name_index(name: &[u8]) -> Option<usize> {
    H2_STATIC_TABLE
        .iter()
        .position(|&(n, _)| n == name)
        .map(|i| i + 1)
}

/// HPACK integer encoding (RFC 7541 section 5.1).
fn h2_encode_integer(out: &mut Vec<u8>, mut value: usize, prefix_bits: u8, flags: u8) {
    let mask = (1usize << prefix_bits) - 1;
    if value < mask {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | mask as u8);
    value -= mask;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// HPACK string literal without Huffman coding (RFC 7541 section 5.2).
fn h2_encode_string(out: &mut Vec<u8>, value: &[u8]) {
    h2_encode_integer(out, value.len(), 7, 0x00);
    out.extend_from_slice(value);
}

/// Encode a decoded header block using only representations that neither
/// reference nor mutate the dynamic table: indexed static-table entries and
/// literal-without-indexing fields. The output is therefore safe to emit
/// toward the upstream after suppressed client blocks broke HPACK parity.
fn h2_encode_header_block<'a, I>(headers: I, out: &mut Vec<u8>)
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    for (name, value) in headers {
        if let Some(index) = h2_static_index(name, value) {
            h2_encode_integer(out, index, 7, 0x80);
        } else if let Some(index) = h2_static_name_index(name) {
            h2_encode_integer(out, index, 4, 0x00);
            h2_encode_string(out, value);
        } else {
            out.push(0x00);
            h2_encode_string(out, name);
            h2_encode_string(out, value);
        }
    }
}

/// Tracks HTTP/2 frame boundaries on the upstream->client direction so that
/// locally generated frames (forged stream responses and flow-control
/// credit) are only spliced where RFC 7540 permits: at a frame boundary and
/// never inside a HEADERS/PUSH_PROMISE + CONTINUATION sequence, which must
/// be delivered contiguously.
struct H2BoundaryTracker {
    /// Partial 9-byte frame header accumulated so far.
    header: Vec<u8>,
    /// Remaining payload bytes of the current frame.
    payload_left: usize,
    /// A HEADERS/PUSH_PROMISE whose CONTINUATION sequence is still open.
    in_header_block: bool,
}

impl H2BoundaryTracker {
    fn new() -> Self {
        Self {
            header: Vec::with_capacity(9),
            payload_left: 0,
            in_header_block: false,
        }
    }

    /// The current stream position is between frames and outside any
    /// header-block sequence: injected frames may be written here.
    fn at_safe_point(&self) -> bool {
        self.payload_left == 0 && self.header.is_empty() && !self.in_header_block
    }

    /// Consume `data` and return the first offset within it at which locally
    /// generated frames may be spliced, if any.
    fn scan(&mut self, data: &[u8]) -> Option<usize> {
        const FLAG_END_HEADERS: u8 = 0x4;
        const TYPE_HEADERS: u8 = 0x1;
        const TYPE_PUSH_PROMISE: u8 = 0x5;
        const TYPE_CONTINUATION: u8 = 0x9;

        let mut first = None;
        let mut pos = 0usize;
        while pos < data.len() {
            if self.payload_left == 0 {
                if self.header.is_empty() && !self.in_header_block && first.is_none() {
                    first = Some(pos);
                }
                let take = (9 - self.header.len()).min(data.len() - pos);
                self.header.extend_from_slice(&data[pos..pos + take]);
                pos += take;
                if self.header.len() == 9 {
                    let length = ((self.header[0] as usize) << 16)
                        | ((self.header[1] as usize) << 8)
                        | self.header[2] as usize;
                    let kind = self.header[3];
                    let flags = self.header[4];
                    self.header.clear();
                    match kind {
                        TYPE_HEADERS | TYPE_PUSH_PROMISE => {
                            self.in_header_block = flags & FLAG_END_HEADERS == 0;
                        }
                        TYPE_CONTINUATION if flags & FLAG_END_HEADERS != 0 => {
                            self.in_header_block = false;
                        }
                        _ => {}
                    }
                    self.payload_left = length;
                }
            } else {
                let take = self.payload_left.min(data.len() - pos);
                self.payload_left -= take;
                pos += take;
            }
        }
        first
    }
}

fn parse_h2_request_headers(
    headers: &[(Vec<u8>, Vec<u8>)],
    store_headers: bool,
) -> Option<HttpRequestHead> {
    fn as_text(value: &[u8]) -> Option<&str> {
        std::str::from_utf8(value).ok()
    }
    let mut method = None;
    let mut authority = None;
    let mut path = None;
    let mut host = None;
    let mut retained_headers = Vec::new();
    for (name, value) in headers {
        let name = as_text(name)?;
        let value = as_text(value)?;
        let name_lower = name.to_ascii_lowercase();
        match name_lower.as_str() {
            ":method" => {
                if method.is_some() {
                    return None;
                }
                method = Some(value.to_string());
            }
            ":authority" => {
                if authority.is_some() {
                    return None;
                }
                authority = Some(normalize_http_host(value));
            }
            ":path" => {
                if path.is_some() {
                    return None;
                }
                path = Some(value.to_string());
            }
            "host" if host.is_none() => host = Some(normalize_http_host(value)),
            _ => {}
        }
        if store_headers && !name_lower.starts_with(':') {
            let sensitive = matches!(
                name_lower.as_str(),
                "authorization"
                    | "proxy-authorization"
                    | "cookie"
                    | "set-cookie"
                    | "x-api-key"
                    | "x-auth-token"
                    | "x-csrf-token"
                    | "x-xsrf-token"
            );
            let value = if sensitive {
                "[redacted]".to_string()
            } else {
                value
                    .chars()
                    .map(|ch| {
                        if ch.is_control() && ch != '\t' {
                            ' '
                        } else {
                            ch
                        }
                    })
                    .take(160)
                    .collect()
            };
            retained_headers.push(format!("{}: {}", name_lower, value));
        }
    }
    let method = method?;
    if !valid_http_method(&method) {
        return None;
    }
    let mut headers_text = retained_headers.join("\r\n");
    if headers_text.len() > 2048 {
        headers_text.truncate(2048);
    }
    Some(HttpRequestHead {
        method,
        target: path
            .unwrap_or_else(|| "/".into())
            .chars()
            .take(1024)
            .collect(),
        host: authority.or(host).unwrap_or_default(),
        content_length: 0,
        chunked: false,
        headers: headers_text,
    })
}

fn valid_http_method(method: &str) -> bool {
    method.len() >= 3
        && method.len() <= 16
        && method.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn parse_request_head(head: &[u8], store_headers: bool) -> Option<HttpRequestHead> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?.trim_end();
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || !version.starts_with("HTTP/1.")
        || !valid_http_method(method)
        || target.is_empty()
        || target.len() > 8192
    {
        return None;
    }
    let mut host = String::new();
    let mut host_seen = false;
    let mut content_length = 0_u64;
    let mut content_length_seen = false;
    let mut chunked = false;
    let mut retained_headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            // Obsolete folded headers are not interpreted as separate metadata.
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name_lower = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name_lower.as_str() {
            "host" => {
                if host_seen {
                    return None;
                }
                host_seen = true;
                host = normalize_http_host(value);
            }
            "content-length" => {
                if content_length_seen {
                    return None;
                }
                content_length_seen = true;
                content_length = value.parse::<u64>().ok()?;
            }
            "transfer-encoding" => {
                chunked = chunked
                    || value
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("chunked"));
            }
            _ => {}
        }
        if store_headers {
            let sensitive = matches!(
                name_lower.as_str(),
                "authorization"
                    | "proxy-authorization"
                    | "cookie"
                    | "set-cookie"
                    | "x-api-key"
                    | "x-auth-token"
                    | "x-csrf-token"
                    | "x-xsrf-token"
            );
            let value = if sensitive {
                "[redacted]".to_string()
            } else {
                value
                    .chars()
                    .map(|ch| {
                        if ch.is_control() && ch != '\t' {
                            ' '
                        } else {
                            ch
                        }
                    })
                    .take(160)
                    .collect()
            };
            retained_headers.push(format!("{}: {}", name_lower, value));
        }
    }
    let mut headers = retained_headers.join("\r\n");
    if headers.len() > 2048 {
        headers.truncate(2048);
    }
    Some(HttpRequestHead {
        method: method.into(),
        target: target.chars().take(1024).collect(),
        host,
        content_length,
        chunked,
        headers,
    })
}

fn normalize_http_host(value: &str) -> String {
    let trimmed = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return rest[..end].to_string();
    }
    if trimmed.matches(':').count() == 1
        && trimmed
            .rsplit_once(':')
            .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
    {
        return trimmed
            .rsplit_once(':')
            .map(|(host, _)| host.to_string())
            .unwrap_or(trimmed);
    }
    trimmed
}

fn read_head(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut data = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while data.len() < 16 * 1024 {
        stream.read_exact(&mut byte)?;
        data.push(byte[0]);
        if data.ends_with(b"\r\n\r\n") {
            return Ok(data);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "proxy request head is too large",
    ))
}

fn parse_connect(head: &[u8]) -> Option<(String, u16)> {
    let text = std::str::from_utf8(head).ok()?;
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    if parts.next()? != "CONNECT" {
        return None;
    }
    let authority = parts.next()?;
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        let host = authority.get(1..end)?.to_string();
        let port = authority.get(end + 2..)?.parse().ok()?;
        return Some((host, port));
    }
    let (host, port) = authority.rsplit_once(':')?;
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    Some((host.to_string(), port.parse().ok()?))
}

const TUNNEL_STACK_BYTES: usize = 256 * 1024;

fn spawn_tunnel_copy<F>(name: &str, work: F)
where
    F: FnOnce() + Send + 'static,
{
    if let Err(e) = thread::Builder::new()
        .name(name.to_string())
        .stack_size(TUNNEL_STACK_BYTES)
        .spawn(work)
    {
        eprintln!("spacenetmond: tls tunnel copy thread spawn failed: {e}");
    }
}

fn tunnel(client: TcpStream, server: TcpStream) {
    // Both directions run on dedicated shallow-stack detached threads so the
    // per-connection handler thread can exit: a handler blocked inside the
    // tunnel keeps every stack page it touched while parsing/attributing the
    // connection resident for the tunnel's whole lifetime.
    let Ok(mut client_read) = client.try_clone() else {
        return;
    };
    let Ok(mut server_write) = server.try_clone() else {
        return;
    };
    spawn_tunnel_copy("tls-tunnel", move || {
        let _ = std::io::copy(&mut client_read, &mut server_write);
        let _ = server_write.shutdown(Shutdown::Write);
    });
    let mut server_read = server;
    let mut client_write = client;
    spawn_tunnel_copy("tls-tunnel", move || {
        let _ = std::io::copy(&mut server_read, &mut client_write);
        let _ = client_write.shutdown(Shutdown::Write);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::{Config as ProptestConfig, TestRng, TestRunner};
    use rustls::pki_types::pem::PemObject;

    fn client_hello_records(name: &str, split_at: Option<usize>) -> Vec<u8> {
        let host = name.as_bytes();
        let mut entry = vec![0u8];
        entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
        entry.extend_from_slice(host);
        let mut sni_ext_data = (entry.len() as u16).to_be_bytes().to_vec();
        sni_ext_data.extend_from_slice(&entry);
        let mut extension = 0u16.to_be_bytes().to_vec();
        extension.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        extension.extend_from_slice(&sni_ext_data);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(extension.len() as u16).to_be_bytes());
        body.extend_from_slice(&extension);
        let mut handshake = vec![1u8];
        let len = body.len();
        handshake.extend_from_slice(&[
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]);
        handshake.extend_from_slice(&body);
        let parts = if let Some(split) = split_at {
            vec![handshake[..split].to_vec(), handshake[split..].to_vec()]
        } else {
            vec![handshake]
        };
        let mut out = Vec::new();
        for part in parts {
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(&part);
        }
        out
    }

    static SSL_CERT_FILE_LOCK: Mutex<()> = Mutex::new(());
    static SSL_CERT_FILE_UNIQUE: AtomicU64 = AtomicU64::new(0);

    /// Serialized temporary platform-root override. rustls-platform-verifier
    /// honors `SSL_CERT_FILE` on Linux; because environment variables are
    /// process-global, every certificate-validation test in this module must
    /// hold this lock until both client and server handshakes are finished.
    struct SslCertFileGuard {
        path: std::path::PathBuf,
        old: Option<std::ffi::OsString>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for SslCertFileGuard {
        fn drop(&mut self) {
            set_test_platform_extra_root(None);
            if let Some(old) = &self.old {
                unsafe {
                    std::env::set_var("SSL_CERT_FILE", old);
                }
            } else {
                unsafe {
                    std::env::remove_var("SSL_CERT_FILE");
                }
            }
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn install_test_platform_root(ca_pem: &str) -> SslCertFileGuard {
        let root = rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes())
            .next()
            .expect("test CA PEM must contain a certificate")
            .expect("test CA certificate must parse");
        let lock = SSL_CERT_FILE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        set_test_platform_extra_root(Some(root));
        let unique = SSL_CERT_FILE_UNIQUE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "snm-test-roots-{}-{}-{unique}.pem",
            std::process::id(),
            now_unix_ms()
        ));
        std::fs::write(&path, ca_pem).unwrap();
        let old = std::env::var_os("SSL_CERT_FILE");
        unsafe {
            std::env::set_var("SSL_CERT_FILE", &path);
        }
        SslCertFileGuard {
            path,
            old,
            _lock: lock,
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum UpstreamLeafKind {
        Valid,
        WrongHost,
        Expired,
    }

    /// Build a leaf signed by a fresh test CA. Wrong-host and expired leaves
    /// are otherwise structurally valid certificates, so the platform verifier
    /// itself — not malformed input — is what must reject them.
    fn upstream_leaf_material(host: &str, kind: UpstreamLeafKind) -> (String, String, String) {
        let (issuer, ca_pem) = crate::tls::test_ca_issuer();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let certificate_host = match kind {
            UpstreamLeafKind::WrongHost => "wrong-host.example",
            UpstreamLeafKind::Valid | UpstreamLeafKind::Expired => host,
        };
        let mut params = rcgen::CertificateParams::new(vec![certificate_host.to_string()]).unwrap();
        let now = time::OffsetDateTime::now_utc();
        match kind {
            UpstreamLeafKind::Expired => {
                params.not_before = now - time::Duration::days(3);
                params.not_after = now - time::Duration::days(1);
            }
            UpstreamLeafKind::Valid | UpstreamLeafKind::WrongHost => {
                params.not_before = now - time::Duration::minutes(5);
                params.not_after = now + time::Duration::hours(2);
            }
        }
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, certificate_host);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&leaf_key, &issuer).unwrap();
        (ca_pem, cert.pem(), leaf_key.serialize_pem())
    }

    fn tls_server_config(cert_pem: &str, key_pem: &str) -> Arc<ServerConfig> {
        let certs = rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .map(|cert| cert.unwrap())
            .collect::<Vec<_>>();
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        Arc::new(
            ServerConfig::builder_with_provider(tls_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        )
    }

    fn tls12_server_config(cert_pem: &str, key_pem: &str) -> Arc<ServerConfig> {
        let certs = rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .map(|cert| cert.unwrap())
            .collect::<Vec<_>>();
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        Arc::new(
            ServerConfig::builder_with_provider(tls_crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        )
    }

    fn spawn_tls12_upstream(
        cert_pem: String,
        key_pem: String,
    ) -> (SocketAddr, thread::JoinHandle<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let config = tls12_server_config(&cert_pem, &key_pem);
            let (stream, _) = listener.accept().unwrap();
            complete_test_server_handshake(config, stream)
        });
        (addr, server)
    }

    fn complete_test_server_handshake(config: Arc<ServerConfig>, stream: TcpStream) -> bool {
        let conn = ServerConnection::new(config).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        for _ in 0..256 {
            if !tls.conn.is_handshaking() {
                return true;
            }
            if tls.conn.complete_io(&mut tls.sock).is_err() {
                return false;
            }
        }
        !tls.conn.is_handshaking()
    }

    fn spawn_tls_upstream(
        cert_pem: String,
        key_pem: String,
    ) -> (SocketAddr, thread::JoinHandle<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let config = tls_server_config(&cert_pem, &key_pem);
            let (stream, _) = listener.accept().unwrap();
            complete_test_server_handshake(config, stream)
        });
        (addr, server)
    }

    fn deterministic_runner(cases: u32) -> TestRunner {
        // Keep failures easy to replay and avoid unbounded shrinking work in
        // the 4 GiB/sequential verification environment. The generated corpus
        // itself remains deterministic because the RNG seed is fixed.
        let config = ProptestConfig {
            cases,
            max_shrink_iters: 0,
            failure_persistence: None,
            ..ProptestConfig::default()
        };
        let algorithm = config.rng_algorithm;
        TestRunner::new_with_rng(config, TestRng::deterministic_rng(algorithm))
    }

    #[test]
    fn tls_client_hello_sni_is_extracted_without_consuming_stream_bytes() {
        let hello = client_hello_records("WWW.Example.com.", None);
        assert_eq!(
            parse_tls_client_hello_sni(&hello),
            (true, Some("www.example.com".into()))
        );
        assert_eq!(
            parse_tls_client_hello_sni(&hello[..hello.len() - 1]),
            (false, None)
        );
    }

    #[test]
    fn tls_client_hello_sni_survives_tls_record_fragmentation() {
        let hello = client_hello_records("example.com", Some(9));
        assert_eq!(
            parse_tls_client_hello_sni(&hello),
            (true, Some("example.com".into()))
        );
    }

    #[test]
    fn parsers_treat_invalid_utf8_as_malformed_input_without_panicking() {
        let mut hello = client_hello_records("example.com", None);
        let start = hello
            .windows(b"example.com".len())
            .position(|window| window == b"example.com")
            .unwrap();
        hello[start..start + b"example.com".len()].fill(0xff);
        assert_eq!(parse_tls_client_hello_sni(&hello), (true, None));

        // Multiple maximum-sized records exercise the 64 KiB handshake cap;
        // the parser must stop instead of accumulating unbounded input.
        let mut oversized = Vec::new();
        for record_index in 0..5 {
            oversized.extend_from_slice(&[0x16, 0x03, 0x01, 0x48, 0x00]);
            if record_index == 0 {
                oversized.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]);
                oversized.extend_from_slice(&vec![0u8; 18_432 - 4]);
            } else {
                oversized.extend_from_slice(&vec![0u8; 18_432]);
            }
        }
        assert_eq!(parse_tls_client_hello_sni(&oversized), (true, None));

        let (mut inspector, stats) = inspector(FilterRuntime::default());
        assert!(
            !inspector
                .filter(b"GET / HTTP/1.1\r\nHost: \xff\xfe\r\n\r\n")
                .close
        );
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 0);
        assert!(
            parse_h2_request_headers(
                &[
                    (b":method".to_vec(), b"GET".to_vec()),
                    (b":authority".to_vec(), vec![0xff, 0xfe]),
                    (b":path".to_vec(), b"/".to_vec()),
                ],
                false,
            )
            .is_none()
        );
    }

    #[test]
    fn tls_client_hello_parser_handles_every_nonempty_fragmentation_boundary() {
        // The helper splits the handshake across two TLS records. Exhaustive
        // deterministic coverage of the interior boundary complement the
        // byte-oriented malformed-input property below.
        let unsplit = client_hello_records("boundary.example", None);
        let handshake_len = usize::from(u16::from_be_bytes([unsplit[3], unsplit[4]]));
        for split in 1..handshake_len {
            let fragmented = client_hello_records("boundary.example", Some(split));
            assert_eq!(
                parse_tls_client_hello_sni(&fragmented),
                (true, Some("boundary.example".into())),
                "ClientHello fragmented at byte {split} was not reassembled"
            );
        }
    }

    #[test]
    fn proptest_tls_client_hello_parser_bounded_malformed_inputs() {
        let valid = client_hello_records("property.example", None);
        let valid_len = valid.len();
        let mut runner = deterministic_runner(96);
        runner
            .run(
                &(
                    prop::collection::vec(any::<u8>(), 0..8192),
                    0usize..=valid_len,
                    prop::collection::vec(any::<u8>(), 0..64),
                    prop::collection::vec((0usize..valid_len, any::<u8>()), 0..8),
                ),
                |(random_input, truncation, trailing, mutations)| {
                    // Arbitrary bytes cover malformed record/handshake lengths
                    // and invalid UTF-8 in SNI-like positions without assuming
                    // any distribution of valid inputs.
                    let first = parse_tls_client_hello_sni(&random_input);
                    let second = parse_tls_client_hello_sni(&random_input);
                    prop_assert_eq!(first, second);

                    // Truncation of a valid fragmented record stream must be
                    // reported as incomplete rather than panic or invent SNI.
                    let mut truncated = valid[..truncation].to_vec();
                    let truncated_result = parse_tls_client_hello_sni(&truncated);
                    if truncation < valid_len {
                        prop_assert_eq!(truncated_result, (false, None));
                    }

                    // Extra bytes exercise oversize/trailing-input behavior;
                    // the parser may stop once a complete ClientHello was
                    // already available, which is intentional streaming behavior.
                    truncated.extend_from_slice(&trailing);
                    let _ = parse_tls_client_hello_sni(&truncated);

                    // Mutations keep the valid record/handshake shape but
                    // corrupt lengths, UUID/UTF-8 bytes, extension layout, or
                    // content at deterministic positions.
                    let mut mutated = valid.clone();
                    for (position, byte) in mutations {
                        mutated[position] = byte;
                    }
                    let first = parse_tls_client_hello_sni(&mutated);
                    let second = parse_tls_client_hello_sni(&mutated);
                    prop_assert_eq!(first, second);
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    fn mitm_server_tls_handshake_completes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (issuer, ca_pem, _, _) = crate::tls::test_leaf_issuer();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            accept_client_tls(stream, "www.example.com", 443, None, issuer, None)
                .unwrap_or_else(|e| panic!("server handshake failed: {e}"));
        });

        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let config = ClientConfig::builder_with_provider(tls_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from("www.example.com".to_string()).unwrap();
        let conn = ClientConnection::new(Arc::new(config), name).unwrap();
        let sock = TcpStream::connect(addr).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        for _ in 0..256 {
            if !tls.conn.is_handshaking() {
                break;
            }
            tls.conn.complete_io(&mut tls.sock).unwrap();
        }
        assert!(!tls.conn.is_handshaking());
        server.join().unwrap();
    }

    #[test]
    fn mitm_server_tls_negotiates_upstream_compatible_alpn() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (issuer, ca_pem, _, _) = crate::tls::test_leaf_issuer();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (conn, _, _) = accept_client_tls(
                stream,
                "www.example.com",
                443,
                None,
                issuer,
                Some(b"h2".to_vec()),
            )
            .unwrap_or_else(|e| panic!("server handshake failed: {e}"));
            assert_eq!(conn.alpn_protocol(), Some(b"h2".as_slice()));
        });

        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let mut config = ClientConfig::builder_with_provider(tls_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let name = ServerName::try_from("www.example.com".to_string()).unwrap();
        let conn = ClientConnection::new(Arc::new(config), name).unwrap();
        let sock = TcpStream::connect(addr).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        for _ in 0..256 {
            if !tls.conn.is_handshaking() {
                break;
            }
            tls.conn.complete_io(&mut tls.sock).unwrap();
        }
        assert!(!tls.conn.is_handshaking());
        assert_eq!(tls.conn.alpn_protocol(), Some(b"h2".as_slice()));
        server.join().unwrap();
    }

    #[test]
    fn upstream_tls_handshake_and_platform_validation_complete() {
        let (ca_pem, leaf_cert_pem, leaf_key_pem) =
            upstream_leaf_material("www.example.com", UpstreamLeafKind::Valid);
        let _platform_roots = install_test_platform_root(&ca_pem);
        let (addr, server) = spawn_tls_upstream(leaf_cert_pem, leaf_key_pem);
        let result = connect_upstream_tls("www.example.com", addr.port(), None, Some(addr));
        result.unwrap_or_else(|e| panic!("upstream validation failed: {e}"));
        assert!(
            server.join().unwrap(),
            "test upstream server did not complete the TLS handshake"
        );
    }

    fn assert_upstream_certificate_validation_rejected(host: &str, kind: UpstreamLeafKind) {
        let (ca_pem, leaf_cert_pem, leaf_key_pem) = upstream_leaf_material(host, kind);
        let _platform_roots = install_test_platform_root(&ca_pem);
        let (addr, server) = spawn_tls_upstream(leaf_cert_pem, leaf_key_pem);
        let error = connect_upstream_tls(host, addr.port(), None, Some(addr))
            .expect_err("invalid upstream certificate must not validate");
        assert!(
            error.contains("upstream TLS validation failed"),
            "unexpected validation error: {error}"
        );
        assert!(
            !server.join().unwrap(),
            "server must not complete a handshake rejected by certificate validation"
        );
    }

    #[test]
    fn upstream_platform_validation_rejects_wrong_hostname_certificate() {
        assert_upstream_certificate_validation_rejected("example.com", UpstreamLeafKind::WrongHost);
    }

    #[test]
    fn upstream_platform_validation_rejects_expired_certificate() {
        assert_upstream_certificate_validation_rejected("example.com", UpstreamLeafKind::Expired);
    }

    #[test]
    fn tls12_upstream_valid_certificate_still_validates() {
        // Positive control for the downgrade test below: TLS 1.2 itself is
        // still an allowed modern rustls floor, so a correct certificate must
        // validate while a wrong-host certificate must not.
        let (ca_pem, leaf_cert_pem, leaf_key_pem) =
            upstream_leaf_material("example.com", UpstreamLeafKind::Valid);
        let _platform_roots = install_test_platform_root(&ca_pem);
        let (addr, server) = spawn_tls12_upstream(leaf_cert_pem, leaf_key_pem);
        connect_upstream_tls("example.com", addr.port(), None, Some(addr))
            .unwrap_or_else(|e| panic!("valid TLS1.2 upstream validation failed: {e}"));
        assert!(server.join().unwrap());
    }

    #[test]
    fn tls12_downgrade_does_not_bypass_hostname_validation() {
        // rustls does not implement TLS 1.0/1.1 at all, so TLS 1.2 is the
        // lowest protocol version an upstream can negotiate. Force that
        // downgrade from the TLS 1.3-capable default and prove certificate
        // validation still fails closed at the upstream boundary.
        let (ca_pem, leaf_cert_pem, leaf_key_pem) =
            upstream_leaf_material("example.com", UpstreamLeafKind::WrongHost);
        let _platform_roots = install_test_platform_root(&ca_pem);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let config = tls12_server_config(&leaf_cert_pem, &leaf_key_pem);
            let (stream, _) = listener.accept().unwrap();
            complete_test_server_handshake(config, stream)
        });
        let error = connect_upstream_tls("example.com", addr.port(), None, Some(addr))
            .expect_err("TLS1.2 wrong-host certificate must not validate");
        assert!(
            error.contains("upstream TLS validation failed"),
            "unexpected validation error: {error}"
        );
        assert!(!server.join().unwrap());
    }

    #[test]
    fn parses_connect_authorities() {
        assert_eq!(
            parse_connect(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n"),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            parse_connect(b"CONNECT [2001:db8::1]:8443 HTTP/1.1\r\n\r\n"),
            Some(("2001:db8::1".into(), 8443))
        );
        assert!(parse_connect(b"GET / HTTP/1.1\r\n\r\n").is_none());
    }

    fn inspector(runtime: FilterRuntime) -> (HttpStreamInspector, Arc<TlsProxyStats>) {
        let stats = Arc::new(TlsProxyStats::default());
        (
            HttpStreamInspector::new(
                "example.com".into(),
                runtime,
                true,
                Arc::clone(&stats),
                None,
            ),
            stats,
        )
    }

    #[test]
    fn validated_tls_observation_feeds_firewall_hostname_correlation() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let runtime = FilterRuntime::default();
        record_validated_tls_answer(&runtime, "WWW.Example.COM.", &client);
        let (_, snapshot) = runtime.dns_answer_snapshot();
        assert_eq!(snapshot.get("www.example.com"), Some(&vec![addr.ip()]));
    }

    #[test]
    fn http1_metadata_is_parsed_across_fragmented_headers() {
        let (mut inspector, stats) = inspector(FilterRuntime::default());
        assert!(!inspector.filter(b"GET /ind").close);
        assert!(
            !inspector
                .filter(
                    b"ex.html HTTP/1.1\r\nHost: Example.com:443\r\nAuthorization: secret\r\n\r\n"
                )
                .close
        );
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 1);
        let entries = stats.recent_http_entries();
        assert_eq!(entries[0].method, "GET");
        assert_eq!(entries[0].host, "example.com");
        assert_eq!(entries[0].target, "/index.html");
        assert!(entries[0].headers.contains("authorization: [redacted]"));
        assert!(!entries[0].headers.contains("secret"));
    }

    #[test]
    fn http1_metadata_is_parsed_even_when_crlf_is_split_bytewise() {
        let (mut inspector, stats) = inspector(FilterRuntime::default());
        let request = b"POST /chunked HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\nGET /after HTTP/1.1\r\nHost: example.com\r\n\r\n";
        for byte in request {
            assert!(!inspector.filter(&[*byte]).close);
        }
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 2);
        let entries = stats.recent_http_entries();
        assert_eq!(entries[0].target, "/after");
        assert_eq!(entries[1].target, "/chunked");
    }

    #[test]
    fn http1_parser_skips_fixed_and_chunked_bodies_before_pipelined_requests() {
        let (mut inspector, stats) = inspector(FilterRuntime::default());
        assert!(
            !inspector
                .filter(
                    b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nWikiGET /next HTTP/1.1\r\nHost: example.com\r\n\r\n"
                )
                .close
        );
        assert!(
            !inspector
                .filter(
                    b"POST /chunked HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\nGET /after HTTP/1.1\r\nHost: example.com\r\n\r\n"
                )
                .close
        );
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 4);
        let entries = stats.recent_http_entries();
        assert_eq!(entries[0].target, "/after");
        assert_eq!(entries[1].target, "/chunked");
        assert_eq!(entries[2].target, "/next");
        assert_eq!(entries[3].target, "/upload");
    }

    #[test]
    fn http1_host_blocked_by_adblock_rules_is_not_forwarded() {
        use snm_core::filter::{CompiledDomainIndex, FilterRuleOrigin, parse_filter_list};
        let parsed = parse_filter_list("||ads.example^\n", 7, FilterRuleOrigin::Subscription);
        let runtime = FilterRuntime::new(CompiledDomainIndex::compile(&parsed.domain_rules));
        let (mut inspector, stats) = inspector(runtime);
        assert!(
            inspector
                .filter(b"GET /tracker HTTP/1.1\r\nHost: ads.example\r\n\r\n")
                .close
        );
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 1);
        assert_eq!(stats.http_blocked_total.load(Ordering::Relaxed), 1);
        let entries = stats.recent_http_entries();
        assert_eq!(entries[0].decision, "blocked");
        assert!(entries[0].detail.contains("adblock rule"));
    }

    #[test]
    fn http1_host_blocked_by_threat_rules_even_when_adblock_is_paused() {
        use snm_core::filter::{
            CompiledDomainIndex, DomainFilterRule, DomainPatternKind, FilterRuleAction,
            FilterRuleOrigin,
        };
        let runtime = FilterRuntime::default();
        runtime.set_filtering_enabled(false);
        runtime.replace_threat_index(CompiledDomainIndex::compile(&[DomainFilterRule {
            name: "evil.example".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Block,
            origin: FilterRuleOrigin::ThreatIntel,
            list_id: u32::MAX,
            line: 1,
        }]));
        let runtime_check = runtime.clone();
        assert!(matches!(
            runtime_check.protection_decision_normalized("sub.evil.example"),
            DomainDecision::Block(_)
        ));
        let (mut inspector, stats) = inspector(runtime);
        assert!(
            inspector
                .filter(b"GET /login HTTP/1.1\r\nHost: sub.evil.example\r\n\r\n")
                .close
        );
        assert_eq!(stats.http_blocked_total.load(Ordering::Relaxed), 1);
        let entries = stats.recent_http_entries();
        assert_eq!(entries[0].decision, "blocked");
        assert!(entries[0].detail.contains("threat-intelligence rule"));
    }

    #[test]
    fn http1_conflicting_or_invalid_content_length_stops_metadata_parsing() {
        for request in [
            &b"POST /a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nContent-Length: 4\r\n\r\ntest"[..],
            &b"POST /a HTTP/1.1\r\nHost: example.com\r\nContent-Length: nope\r\n\r\n"[..],
        ] {
            let (mut inspector, stats) = inspector(FilterRuntime::default());
            assert!(!inspector.filter(request).close);
            assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn http1_token_methods_with_punctuation_are_parsed() {
        let (mut inspector, stats) = inspector(FilterRuntime::default());
        assert!(
            !inspector
                .filter(b"M-SEARCH * HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .close
        );
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 1);
        assert_eq!(stats.recent_http_entries()[0].method, "M-SEARCH");
    }

    #[test]
    fn http1_forbidden_response_content_length_matches_body() {
        let inspector = Http1StreamInspector::new(
            "example.com".into(),
            FilterRuntime::default(),
            false,
            Arc::new(TlsProxyStats::default()),
        );
        let response = inspector.forbidden_response();
        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        let head = String::from_utf8_lossy(&response[..split]);
        let body = &response[split + 4..];
        let declared = head
            .split("\r\n")
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap()
            .parse::<usize>()
            .unwrap();
        assert_eq!(declared, body.len());
    }

    fn h2_frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![
            ((payload.len() >> 16) & 0xff) as u8,
            ((payload.len() >> 8) & 0xff) as u8,
            (payload.len() & 0xff) as u8,
            kind,
            flags,
        ];
        out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn h2_literal_without_indexing(name_index: u8, value: &str) -> Vec<u8> {
        assert!(name_index < 15 && value.len() < 127);
        let mut out = vec![name_index, value.len() as u8];
        out.extend_from_slice(value.as_bytes());
        out
    }

    fn h2_request_bytes(authority: &str, path: &str, split_block: bool) -> Vec<u8> {
        let mut out = Http2StreamInspector::PREFACE.to_vec();
        out.extend_from_slice(&h2_frame(0x4, 0, 0, &[])); // client SETTINGS
        out.extend_from_slice(&h2_request_frames(1, authority, path, split_block));
        out
    }

    /// HEADERS(+CONTINUATION) frames for one GET request on `stream_id`
    /// without the connection preface/SETTINGS.
    fn h2_request_frames(stream_id: u32, authority: &str, path: &str, split: bool) -> Vec<u8> {
        let mut block = vec![0x82]; // :method: GET, static table index 2
        block.extend_from_slice(&h2_literal_without_indexing(1, authority));
        let mut path_header = vec![0x04, path.len() as u8];
        path_header.extend_from_slice(path.as_bytes());
        let mut out = Vec::new();
        if split {
            out.extend_from_slice(&h2_frame(0x1, 0, stream_id, &block));
            out.extend_from_slice(&h2_frame(0x9, 0x4, stream_id, &path_header));
        } else {
            block.extend_from_slice(&path_header);
            out.extend_from_slice(&h2_frame(0x1, 0x4, stream_id, &block));
        }
        out
    }

    fn h2_inspector(runtime: FilterRuntime) -> (HttpStreamInspector, Arc<TlsProxyStats>) {
        let stats = Arc::new(TlsProxyStats::default());
        (
            HttpStreamInspector::new(
                "example.com".into(),
                runtime,
                true,
                Arc::clone(&stats),
                Some(b"h2"),
            ),
            stats,
        )
    }

    #[test]
    fn http2_token_methods_with_punctuation_are_parsed() {
        let request = parse_h2_request_headers(
            &[
                (b":method".to_vec(), b"M-SEARCH".to_vec()),
                (b":authority".to_vec(), b"example.com".to_vec()),
                (b":path".to_vec(), b"/".to_vec()),
            ],
            false,
        )
        .unwrap();
        assert_eq!(request.method, "M-SEARCH");
    }

    #[test]
    fn http2_duplicate_pseudo_headers_are_not_interpreted() {
        assert!(
            parse_h2_request_headers(
                &[
                    (b":method".to_vec(), b"GET".to_vec()),
                    (b":method".to_vec(), b"POST".to_vec()),
                    (b":authority".to_vec(), b"example.com".to_vec()),
                    (b":path".to_vec(), b"/".to_vec()),
                ],
                false,
            )
            .is_none()
        );
    }

    #[test]
    fn http2_metadata_is_parsed_across_frames_and_continuations() {
        let (mut inspector, stats) = h2_inspector(FilterRuntime::default());
        let bytes = h2_request_bytes("example.com", "/h2-path", true);
        for byte in &bytes {
            assert!(!inspector.filter(&[*byte]).close);
        }
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 1);
        let entries = stats.recent_http_entries();
        assert_eq!(entries[0].method, "GET");
        assert_eq!(entries[0].host, "example.com");
        assert_eq!(entries[0].target, "/h2-path");
        assert_eq!(entries[0].decision, "allowed");
    }

    #[test]
    fn http2_huffman_and_padded_priority_headers_are_decoded() {
        let (mut inspector, stats) = h2_inspector(FilterRuntime::default());
        // RFC 7541 C.4.1: :method GET, :scheme http, :path / and a
        // Huffman-coded :authority of www.example.com.
        let block = [
            0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
            0x90, 0xf4, 0xff,
        ];
        let mut payload = vec![3, 0, 0, 0, 0, 0];
        payload.extend_from_slice(&block);
        payload.extend_from_slice(&[0, 0, 0]);
        let mut bytes = Http2StreamInspector::PREFACE.to_vec();
        bytes.extend_from_slice(&h2_frame(0x1, 0x4 | 0x8 | 0x20, 1, &payload));
        for byte in &bytes {
            assert!(!inspector.filter(&[*byte]).close);
        }
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 1);
        let entries = stats.recent_http_entries();
        assert_eq!(entries[0].host, "www.example.com");
        assert_eq!(entries[0].target, "/");
    }

    #[test]
    fn malformed_http2_header_blocks_do_not_panic_or_corrupt_parser() {
        for block in [
            vec![0x3f],
            vec![0xff, 0xff, 0xff, 0xff],
            vec![0x00, 0xff, 0xff],
            vec![0x40, 0xff],
        ] {
            let (mut inspector, _) = h2_inspector(FilterRuntime::default());
            let mut bytes = Http2StreamInspector::PREFACE.to_vec();
            bytes.extend_from_slice(&h2_frame(0x1, 0x4, 1, &block));
            for byte in &bytes {
                assert!(!inspector.filter(&[*byte]).close);
            }
            if let HttpStreamInspector::Http2(h2) = &inspector {
                assert!(h2.protocol_done);
            } else {
                panic!("expected HTTP/2 inspector");
            }
        }
    }

    #[test]
    fn proptest_http1_parser_fragmented_invalid_and_oversize_inputs() {
        let mut runner = deterministic_runner(64);
        runner
            .run(
                &(
                    prop::collection::vec(any::<u8>(), 0..8192),
                    prop::collection::vec(1usize..257, 1..64),
                ),
                |(bytes, chunk_sizes)| {
                    let (mut inspector, _) = inspector(FilterRuntime::default());
                    let mut pos = 0usize;
                    for size in chunk_sizes {
                        if pos >= bytes.len() {
                            break;
                        }
                        let end = (pos + size).min(bytes.len());
                        if inspector.filter(&bytes[pos..end]).close {
                            pos = end;
                            break;
                        }
                        pos = end;
                    }
                    if pos < bytes.len() {
                        let _ = inspector.filter(&bytes[pos..]);
                    }
                    if let HttpStreamInspector::Http1(h1) = &inspector {
                        prop_assert!(h1.head.len() <= Http1StreamInspector::MAX_HEAD);
                        prop_assert!(h1.line.len() <= Http1StreamInspector::MAX_LINE);
                    } else {
                        return Err(TestCaseError::fail("expected HTTP/1 inspector"));
                    }
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    fn proptest_http1_parser_structured_requests_and_body_boundaries() {
        let mut runner = deterministic_runner(64);
        runner
            .run(
                &(
                    "[A-Z][A-Z0-9]{0,10}",
                    "[a-z0-9][a-z0-9.-]{0,30}",
                    0usize..129,
                    prop::collection::vec(any::<u8>(), 0..256),
                    prop::collection::vec(1usize..97, 1..48),
                ),
                |(method, host, content_length, noise, chunk_sizes)| {
                    let head = format!(
                        "{method} /resource HTTP/1.1\r\nHost: {host}\r\nContent-Length: {content_length}\r\n\r\n"
                    );
                    let mut bytes = head.into_bytes();
                    bytes.extend_from_slice(&noise);
                    let (mut inspector, _) = inspector(FilterRuntime::default());
                    let mut pos = 0usize;
                    for size in chunk_sizes {
                        if pos >= bytes.len() {
                            break;
                        }
                        let end = (pos + size).min(bytes.len());
                        let _ = inspector.filter(&bytes[pos..end]);
                        pos = end;
                    }
                    if pos < bytes.len() {
                        let _ = inspector.filter(&bytes[pos..]);
                    }
                    let HttpStreamInspector::Http1(h1) = &inspector else {
                        return Err(TestCaseError::fail("expected HTTP/1 inspector"));
                    };
                    prop_assert!(h1.head.len() <= Http1StreamInspector::MAX_HEAD);
                    prop_assert!(h1.line.len() <= Http1StreamInspector::MAX_LINE);
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    fn proptest_http2_frames_hpack_malformed_fragmented_and_reordered_inputs() {
        let frame_strategy = (
            any::<u8>(),
            any::<u8>(),
            any::<u32>(),
            prop::collection::vec(any::<u8>(), 0..4096),
        );
        let mut runner = deterministic_runner(48);
        runner
            .run(
                &(
                    prop::collection::vec(frame_strategy, 1..7),
                    prop::collection::vec(1usize..509, 1..48),
                    0usize..=100usize,
                ),
                |(frames, chunk_sizes, keep_percent)| {
                    let mut bytes = Http2StreamInspector::PREFACE.to_vec();
                    for (kind, flags, stream_id, payload) in &frames {
                        bytes.extend_from_slice(&h2_frame(*kind, *flags, *stream_id, payload));
                    }
                    // Random truncation makes frame-length fields disagree
                    // with available bytes; full inputs cover complete but
                    // semantically malformed frames and out-of-order/mismatched
                    // CONTINUATION sequences.
                    let keep = bytes.len() * keep_percent / 100;
                    bytes.truncate(keep);

                    let (mut inspector, _) = h2_inspector(FilterRuntime::default());
                    let mut pos = 0usize;
                    for size in chunk_sizes {
                        if pos >= bytes.len() {
                            break;
                        }
                        let end = (pos + size).min(bytes.len());
                        if inspector.filter(&bytes[pos..end]).close {
                            pos = end;
                            break;
                        }
                        pos = end;
                    }
                    if pos < bytes.len() {
                        let _ = inspector.filter(&bytes[pos..]);
                    }

                    let HttpStreamInspector::Http2(h2) = &inspector else {
                        return Err(TestCaseError::fail("expected HTTP/2 inspector"));
                    };
                    prop_assert!(h2.header_bytes.len() < 9);
                    prop_assert!(
                        h2.blocked_streams.len() <= Http2StreamInspector::MAX_BLOCKED_STREAMS
                    );
                    if let Some(frame) = &h2.frame {
                        prop_assert!(frame.payload.len() <= Http2StreamInspector::MAX_HEADER_BLOCK);
                    }
                    if let Some(block) = &h2.block {
                        prop_assert!(
                            block.fragment.len() <= Http2StreamInspector::MAX_HEADER_BLOCK
                        );
                    }
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    fn oversized_http1_head_and_http2_header_block_are_bounded() {
        let (mut h1, _) = inspector(FilterRuntime::default());
        let outcome = h1.filter(&vec![b'a'; Http1StreamInspector::MAX_HEAD + 1024]);
        assert!(!outcome.close);
        let HttpStreamInspector::Http1(h1_state) = &h1 else {
            panic!("expected HTTP/1 inspector")
        };
        assert!(h1_state.head.len() <= Http1StreamInspector::MAX_HEAD);

        let (mut h2, _) = h2_inspector(FilterRuntime::default());
        let mut bytes = Http2StreamInspector::PREFACE.to_vec();
        bytes.extend_from_slice(&h2_frame(
            0x1,
            0x4,
            1,
            &vec![0xff; Http2StreamInspector::MAX_HEADER_BLOCK + 1],
        ));
        for chunk in bytes.chunks(1024) {
            let _ = h2.filter(chunk);
        }
        let HttpStreamInspector::Http2(h2_state) = &h2 else {
            panic!("expected HTTP/2 inspector")
        };
        assert!(h2_state.protocol_done);
    }

    fn blocking_h2_runtime() -> FilterRuntime {
        use snm_core::filter::{CompiledDomainIndex, FilterRuleOrigin, parse_filter_list};
        let parsed = parse_filter_list("||ads.example^\n", 7, FilterRuleOrigin::Subscription);
        FilterRuntime::new(CompiledDomainIndex::compile(&parsed.domain_rules))
    }

    /// Feed bytes through the h2 filter, accumulating forward/inject output
    /// and returning whether any chunk requested a connection close.
    fn h2_feed(inspector: &mut HttpStreamInspector, bytes: &[u8]) -> (Vec<u8>, Vec<u8>, bool) {
        let mut forward = Vec::new();
        let mut inject = Vec::new();
        let mut close = false;
        for chunk in bytes.chunks(97) {
            let outcome = inspector.filter(chunk);
            forward.extend_from_slice(&outcome.forward);
            inject.extend_from_slice(&outcome.inject);
            close |= outcome.close;
        }
        (forward, inject, close)
    }

    /// Parse raw HTTP/2 frames into (kind, flags, stream_id, payload).
    fn h2_parse_frames(bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut frames = Vec::new();
        let mut pos = 0usize;
        while pos + 9 <= bytes.len() {
            let length = ((bytes[pos] as usize) << 16)
                | ((bytes[pos + 1] as usize) << 8)
                | bytes[pos + 2] as usize;
            let kind = bytes[pos + 3];
            let flags = bytes[pos + 4];
            let stream_id = u32::from_be_bytes([
                bytes[pos + 5] & 0x7f,
                bytes[pos + 6],
                bytes[pos + 7],
                bytes[pos + 8],
            ]);
            frames.push((
                kind,
                flags,
                stream_id,
                bytes[pos + 9..pos + 9 + length].to_vec(),
            ));
            pos += 9 + length;
        }
        assert_eq!(pos, bytes.len(), "trailing partial frame");
        frames
    }

    #[test]
    fn http2_host_blocked_by_adblock_rules_is_suppressed_per_stream() {
        let (mut inspector, stats) = h2_inspector(blocking_h2_runtime());
        let bytes = h2_request_bytes("ads.example", "/tracker", false);
        let (last, prefix) = bytes.split_last().unwrap();
        for byte in prefix {
            let outcome = inspector.filter(&[*byte]);
            assert!(!outcome.close);
            assert!(outcome.inject.is_empty());
        }
        let outcome = inspector.filter(&[*last]);
        // Only the stream is terminated; the multiplexed connection stays up.
        assert!(!outcome.close);
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 1);
        assert_eq!(stats.http_blocked_total.load(Ordering::Relaxed), 1);
        let entries = stats.recent_http_entries();
        assert_eq!(entries[0].decision, "blocked");
        assert_eq!(entries[0].host, "ads.example");
        let response = outcome.inject;
        assert_eq!(&response[..9], &[0, 0, 5, 0x1, 0x5, 0, 0, 0, 1]);
        assert_eq!(&response[9..], &[0x08, 0x03, b'4', b'0', b'3']);
        let mut decoder = hpack_patched::Decoder::new();
        let headers = decoder.decode(&response[9..]).unwrap();
        assert_eq!(headers, vec![(b":status".to_vec(), b"403".to_vec())]);
    }

    #[test]
    fn http2_blocked_stream_never_reaches_upstream_but_other_streams_do() {
        let (mut inspector, stats) = h2_inspector(blocking_h2_runtime());
        let mut bytes = Http2StreamInspector::PREFACE.to_vec();
        bytes.extend_from_slice(&h2_frame(0x4, 0, 0, &[]));
        // A healthy request on stream 1, a blocked one on stream 3, and a
        // post-block request on stream 5.
        bytes.extend_from_slice(&h2_request_frames(1, "example.com", "/ok", false));
        bytes.extend_from_slice(&h2_request_frames(3, "ads.example", "/tracker", true));
        bytes.extend_from_slice(&h2_frame(0x0, 0x1, 3, b"late-data"));
        bytes.extend_from_slice(&h2_request_frames(5, "example.com", "/after", false));
        let (forward, inject, close) = h2_feed(&mut inspector, &bytes);
        assert!(!close);
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 3);
        assert_eq!(stats.http_blocked_total.load(Ordering::Relaxed), 1);

        // Upstream-bound stream: preface + SETTINGS + the two allowed request
        // HEADERS frames only; nothing references blocked stream 3.
        assert!(forward.starts_with(Http2StreamInspector::PREFACE));
        let frames = h2_parse_frames(&forward[Http2StreamInspector::PREFACE.len()..]);
        assert_eq!(frames[0].0, 0x4);
        let stream_kinds: Vec<(u8, u32)> = frames[1..].iter().map(|f| (f.0, f.2)).collect();
        assert_eq!(
            stream_kinds,
            vec![(0x1, 1), (0x1, 5)],
            "blocked stream 3 frames must not reach upstream"
        );

        // The stream-5 HEADERS was re-encoded after divergence: decoding it
        // with a fresh decoder that has seen only the upstream-bound bytes
        // must still yield the request headers.
        let mut upstream_decoder = hpack_patched::Decoder::new();
        let mut decoded = Vec::new();
        for (kind, flags, _stream, payload) in &frames[1..] {
            assert_eq!(*kind, 0x1);
            assert_ne!(*flags & 0x4, 0, "header block must fit one frame");
            decoded = upstream_decoder.decode(payload).unwrap();
        }
        let names: Vec<&[u8]> = decoded.iter().map(|(n, _)| n.as_slice()).collect();
        assert_eq!(
            names,
            [
                b":method".as_slice(),
                b":authority".as_slice(),
                b":path".as_slice()
            ]
        );

        // Client-bound output: exactly one forged 403 for stream 3 plus
        // connection- and stream-level credit for the suppressed DATA frame.
        let client_frames = h2_parse_frames(&inject);
        assert_eq!(client_frames.len(), 3);
        assert_eq!((client_frames[0].0, client_frames[0].2), (0x1, 3));
        assert_eq!(client_frames[0].1, 0x5); // END_HEADERS | END_STREAM
        assert_eq!(client_frames[1].0, 0x8);
        assert_eq!(client_frames[1].2, 0);
        assert_eq!(
            client_frames[1].3,
            9u32.to_be_bytes(),
            "connection credit for 9 suppressed DATA bytes"
        );
        assert_eq!((client_frames[2].0, client_frames[2].2), (0x8, 3));
        assert_eq!(client_frames[2].3, 9u32.to_be_bytes());
    }

    #[test]
    fn http2_blocked_stream_control_frames_are_dropped_upstream() {
        let (mut inspector, _) = h2_inspector(blocking_h2_runtime());
        let mut bytes = Http2StreamInspector::PREFACE.to_vec();
        bytes.extend_from_slice(&h2_request_frames(1, "ads.example", "/x", false));
        // Frames a client may still send on the stream until it sees the 403.
        bytes.extend_from_slice(&h2_frame(0x3, 0, 1, &0x8u32.to_be_bytes())); // RST_STREAM
        bytes.extend_from_slice(&h2_frame(0x8, 0, 1, &0x400u32.to_be_bytes())); // WINDOW_UPDATE
        bytes.extend_from_slice(&h2_frame(0x2, 0, 1, &[0, 0, 0, 0, 10])); // PRIORITY
        let (forward, _, close) = h2_feed(&mut inspector, &bytes);
        assert!(!close);
        let frames = h2_parse_frames(&forward[Http2StreamInspector::PREFACE.len()..]);
        // RST_STREAM/WINDOW_UPDATE on the never-opened upstream stream are
        // dropped; PRIORITY is legal on idle streams and passes through.
        let kinds: Vec<u8> = frames.iter().map(|f| f.0).collect();
        assert_eq!(kinds, [0x2]);
    }

    #[test]
    fn http2_diverged_dynamic_table_references_are_reencoded_safely() {
        // The client encoder indexes a custom header into its dynamic table
        // on the blocked stream; the next stream references that entry. The
        // re-encoded upstream bytes must not contain the dynamic reference.
        let (mut inspector, _) = h2_inspector(blocking_h2_runtime());
        let mut client_encoder = hpack_patched::Encoder::new();
        let block1 = client_encoder.encode([
            (b":method".as_slice(), b"GET".as_slice()),
            (b":authority".as_slice(), b"ads.example".as_slice()),
            (b":path".as_slice(), b"/tracker".as_slice()),
            (b"x-tag".as_slice(), b"abc".as_slice()),
        ]);
        let block3 = client_encoder.encode([
            (b":method".as_slice(), b"GET".as_slice()),
            (b":authority".as_slice(), b"example.com".as_slice()),
            (b":path".as_slice(), b"/ok".as_slice()),
            (b"x-tag".as_slice(), b"abc".as_slice()),
        ]);
        // Sanity: the second encoding must actually use a dynamic-table
        // reference for `x-tag` (index 62 encodes as 0x80|62 = 0xbe),
        // otherwise this test proves nothing.
        assert!(block3.contains(&0xbe));

        let mut bytes = Http2StreamInspector::PREFACE.to_vec();
        bytes.extend_from_slice(&h2_frame(0x1, 0x5, 1, &block1)); // HEADERS+END_STREAM
        bytes.extend_from_slice(&h2_frame(0x1, 0x5, 3, &block3));
        let (forward, _, close) = h2_feed(&mut inspector, &bytes);
        assert!(!close);

        // Simulate the upstream decoder: it only ever sees `forward` bytes.
        let mut upstream_decoder = hpack_patched::Decoder::new();
        let frames = h2_parse_frames(&forward[Http2StreamInspector::PREFACE.len()..]);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].2, 3);
        let headers = upstream_decoder.decode(&frames[0].3).unwrap();
        assert_eq!(
            headers,
            vec![
                (b":method".to_vec(), b"GET".to_vec()),
                (b":authority".to_vec(), b"example.com".to_vec()),
                (b":path".to_vec(), b"/ok".to_vec()),
                (b"x-tag".to_vec(), b"abc".to_vec()),
            ]
        );
    }

    #[test]
    fn http2_malformed_frame_after_divergence_closes_connection() {
        let (mut inspector, _) = h2_inspector(blocking_h2_runtime());
        let mut bytes = Http2StreamInspector::PREFACE.to_vec();
        bytes.extend_from_slice(&h2_request_frames(1, "ads.example", "/x", false));
        let (_, _, close) = h2_feed(&mut inspector, &bytes);
        assert!(!close);
        // A HEADERS frame on an even stream id is a protocol error; after
        // divergence raw pass-through is no longer safe, so the connection
        // must close rather than relay possibly desynchronizing bytes.
        let (_, _, close) = h2_feed(&mut inspector, &h2_frame(0x1, 0x4, 2, &[0x82]));
        assert!(close);
    }

    #[test]
    fn http2_malformed_frame_before_any_block_passes_through_verbatim() {
        let (mut inspector, _) = h2_inspector(blocking_h2_runtime());
        let mut bytes = Http2StreamInspector::PREFACE.to_vec();
        bytes.extend_from_slice(&h2_frame(0x1, 0x4, 2, &[0x82]));
        let (forward, _, close) = h2_feed(&mut inspector, &bytes);
        assert!(!close);
        assert_eq!(forward, bytes, "undiverged failures stay verbatim");
    }

    #[test]
    fn h2_boundary_tracker_defers_splice_inside_header_block() {
        let mut tracker = H2BoundaryTracker::new();
        // Server SETTINGS at the stream start: splice may happen at offset 0.
        let settings = h2_frame(0x4, 0, 0, &[]);
        assert!(tracker.at_safe_point());
        assert_eq!(tracker.scan(&settings), Some(0));
        assert!(tracker.at_safe_point());
        // Splicing before a HEADERS frame is still safe; the unsafe window
        // begins once the header-block sequence is open.
        let headers = h2_frame(0x1, 0, 1, &[0x88]);
        assert_eq!(tracker.scan(&headers), Some(0));
        assert!(!tracker.at_safe_point());
        let cont = h2_frame(0x9, 0x0, 1, &[0x01]);
        assert_eq!(tracker.scan(&cont), None);
        let cont_end = h2_frame(0x9, 0x4, 1, &[]);
        assert_eq!(tracker.scan(&cont_end), None);
        assert!(tracker.at_safe_point());
        // A following chunk may splice at offset 0 again; mid-chunk offsets
        // work too: a DATA frame followed by a WINDOW_UPDATE.
        let mut two = h2_frame(0x0, 0, 1, b"abc");
        two.extend_from_slice(&h2_frame(0x8, 0, 0, &1u32.to_be_bytes()));
        assert_eq!(tracker.scan(&two), Some(0));
    }

    #[test]
    fn h2_boundary_tracker_splices_at_mid_chunk_frame_boundary() {
        let mut tracker = H2BoundaryTracker::new();
        // First chunk ends inside a frame; second chunk ends at the frame
        // boundary and continues into another frame.
        let frame = h2_frame(0x0, 0, 1, b"abcdef");
        assert_eq!(tracker.scan(&frame[..11]), Some(0));
        let mut second = frame[11..].to_vec();
        second.extend_from_slice(&h2_frame(0x6, 0, 0, &[1, 2, 3, 4, 5, 6, 7, 8]));
        // Boundary exists only at the offset right after the DATA frame.
        assert_eq!(tracker.scan(&second), Some(4));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unredirected_loopback_is_not_classified_as_transparent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        assert_eq!(redirected_original_destination(&server), None);
        drop((client, server));
    }

    #[test]
    fn transparent_non_tls_bytes_pass_through_unconsumed() {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        thread::spawn(move || {
            let (mut stream, _) = echo.accept().unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });

        let pair = TcpListener::bind("127.0.0.1:0").unwrap();
        let pair_addr = pair.local_addr().unwrap();
        let mut client = TcpStream::connect(pair_addr).unwrap();
        let (proxy_side, _) = pair.accept().unwrap();
        let stats = Arc::new(TlsProxyStats::default());
        let handler_stats = Arc::clone(&stats);
        let handler = thread::spawn(move || {
            handle_transparent_client(
                proxy_side,
                echo_addr,
                TlsInspectionConfig::default(),
                handler_stats,
                None,
                FilterRuntime::default(),
            )
        });

        client.write_all(b"ping").unwrap();
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"ping");
        drop(client);
        handler.join().unwrap();
        assert_eq!(stats.passed_through_total.load(Ordering::Relaxed), 1);
    }

    fn spawn_certificate_validation_upstream(
        cert_pem: String,
        key_pem: String,
        expect_pass_through_probe: Option<usize>,
    ) -> (SocketAddr, thread::JoinHandle<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let config = tls_server_config(&cert_pem, &key_pem);
            let (stream, _) = listener.accept().unwrap();
            let validation_connection_finished = complete_test_server_handshake(config, stream);
            let Some(probe_len) = expect_pass_through_probe else {
                return validation_connection_finished;
            };
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut probe = vec![0u8; probe_len];
            if stream.read_exact(&mut probe).is_ok() {
                // This marker is deliberately not TLS: if the client sees it,
                // the bytes necessarily traveled on the direct pass-through
                // connection rather than an intercepted upstream TLS session.
                let _ = stream.write_all(b"direct-pass-through");
            }
            validation_connection_finished
        });
        (addr, server)
    }

    fn assert_fail_closed_stream_ends(client: &mut TcpStream) {
        let mut sink = [0u8; 16];
        match client.read(&mut sink) {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            result => panic!("fail-closed flow must end, not pass through: {result:?}"),
        }
    }

    fn transparent_certificate_validation_case(kind: UpstreamLeafKind, fail_closed: bool) {
        let host = "example.com";
        let (ca_pem, leaf_cert_pem, leaf_key_pem) = upstream_leaf_material(host, kind);
        let _platform_roots = install_test_platform_root(&ca_pem);
        let hello = client_hello_records(host, None);
        let (upstream_addr, server) = spawn_certificate_validation_upstream(
            leaf_cert_pem,
            leaf_key_pem,
            (!fail_closed).then_some(hello.len()),
        );

        let pair = TcpListener::bind("127.0.0.1:0").unwrap();
        let pair_addr = pair.local_addr().unwrap();
        let mut client = TcpStream::connect(pair_addr).unwrap();
        let (proxy_side, _) = pair.accept().unwrap();
        let mut config = TlsInspectionConfig {
            fail_closed,
            ..TlsInspectionConfig::default()
        };
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "example".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: TlsInspectionAction::Inspect,
            value: host.into(),
            ports: vec![snm_core::PortRange::single(upstream_addr.port())],
            note: String::new(),
            ..Default::default()
        });
        let stats = Arc::new(TlsProxyStats::default());
        let handler_stats = Arc::clone(&stats);
        let (issuer, _, _, _) = crate::tls::test_leaf_issuer();
        let handler = thread::spawn(move || {
            handle_transparent_client(
                proxy_side,
                upstream_addr,
                config,
                handler_stats,
                Some(issuer),
                FilterRuntime::default(),
            )
        });

        client.write_all(&hello).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        if fail_closed {
            assert_fail_closed_stream_ends(&mut client);
        } else {
            let mut marker = *b"direct-pass-through";
            client
                .read_exact(&mut marker)
                .expect("fail-open flow must pass bytes through directly");
            assert_eq!(&marker, b"direct-pass-through");
        }
        drop(client);
        handler.join().unwrap();
        server.join().unwrap();
        let flows = stats.recent_flow_entries();
        let flow = flows
            .iter()
            .find(|flow| flow.remote == upstream_addr.to_string())
            .expect("a flow decision must be recorded for the remote");
        if fail_closed {
            assert_eq!(stats.blocked_total.load(Ordering::Relaxed), 1);
            assert_eq!(stats.passed_through_total.load(Ordering::Relaxed), 0);
            assert_eq!(flow.state, "blocked");
            assert!(
                flow.detail
                    .contains("certificate validation failed (fail closed)"),
                "{}",
                flow.detail
            );
        } else {
            assert_eq!(stats.blocked_total.load(Ordering::Relaxed), 0);
            assert_eq!(stats.passed_through_total.load(Ordering::Relaxed), 1);
            assert_eq!(flow.state, "passed-through");
            assert!(
                flow.detail
                    .contains("certificate validation failed (fail open)"),
                "{}",
                flow.detail
            );
        }
    }

    #[test]
    fn transparent_wrong_hostname_certificate_fail_open_passes_through() {
        transparent_certificate_validation_case(UpstreamLeafKind::WrongHost, false);
    }

    #[test]
    fn transparent_wrong_hostname_certificate_fail_closed_blocks() {
        transparent_certificate_validation_case(UpstreamLeafKind::WrongHost, true);
    }

    #[test]
    fn transparent_expired_certificate_fail_open_passes_through() {
        transparent_certificate_validation_case(UpstreamLeafKind::Expired, false);
    }

    #[test]
    fn transparent_expired_certificate_fail_closed_blocks() {
        transparent_certificate_validation_case(UpstreamLeafKind::Expired, true);
    }

    #[test]
    fn transparent_fail_open_passes_through_when_upstream_tls_validation_fails() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let hello = client_hello_records("example.com", None);
        let hello_len = hello.len();
        let echo = thread::spawn(move || {
            let (preflight, _) = upstream.accept().unwrap();
            drop(preflight);
            let (mut stream, _) = upstream.accept().unwrap();
            let mut buf = vec![0u8; hello_len];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });

        let pair = TcpListener::bind("127.0.0.1:0").unwrap();
        let pair_addr = pair.local_addr().unwrap();
        let mut client = TcpStream::connect(pair_addr).unwrap();
        let (proxy_side, _) = pair.accept().unwrap();
        let mut config = TlsInspectionConfig::default();
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "example".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange::single(upstream_addr.port())],
            note: String::new(),
            ..Default::default()
        });
        let stats = Arc::new(TlsProxyStats::default());
        let handler_stats = Arc::clone(&stats);
        let (issuer, _, _, _) = crate::tls::test_leaf_issuer();
        let handler = thread::spawn(move || {
            handle_transparent_client(
                proxy_side,
                upstream_addr,
                config,
                handler_stats,
                Some(issuer),
                FilterRuntime::default(),
            )
        });

        client.write_all(&hello).unwrap();
        let mut echoed = vec![0u8; hello.len()];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, hello);
        drop(client);
        handler.join().unwrap();
        echo.join().unwrap();
        assert_eq!(stats.passed_through_total.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn fail_closed_connect_without_ca_returns_bad_gateway() {
        let mut config = TlsInspectionConfig {
            proxy_port: 0,
            ..TlsInspectionConfig::default()
        };
        config.fail_closed = true;
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "example".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        });
        let stats = Arc::new(TlsProxyStats::default());
        let control =
            start_listener(config, Arc::clone(&stats), None, FilterRuntime::default()).unwrap();
        let mut client = TcpStream::connect(&control.endpoint).unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .unwrap();
        let mut response = Vec::new();
        let mut buf = [0u8; 256];
        let n = client.read(&mut buf).unwrap();
        response.extend_from_slice(&buf[..n]);
        assert!(response.starts_with(b"HTTP/1.1 502 Bad Gateway"));
        control.stop();
        assert_eq!(stats.blocked_total.load(Ordering::Relaxed), 1);
        assert_eq!(stats.passed_through_total.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn transparent_fail_closed_without_ca_drops_before_upstream_connection() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let pair = TcpListener::bind("127.0.0.1:0").unwrap();
        let pair_addr = pair.local_addr().unwrap();
        let mut client = TcpStream::connect(pair_addr).unwrap();
        let (proxy_side, _) = pair.accept().unwrap();
        let mut config = TlsInspectionConfig {
            fail_closed: true,
            ..TlsInspectionConfig::default()
        };
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "example".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange::single(upstream_addr.port())],
            note: String::new(),
            ..Default::default()
        });
        let stats = Arc::new(TlsProxyStats::default());
        let handler_stats = Arc::clone(&stats);
        let handler = thread::spawn(move || {
            handle_transparent_client(
                proxy_side,
                upstream_addr,
                config,
                handler_stats,
                None,
                FilterRuntime::default(),
            )
        });
        client
            .write_all(&client_hello_records("example.com", None))
            .unwrap();
        handler.join().unwrap();
        drop(client);
        drop(upstream);
        assert_eq!(stats.blocked_total.load(Ordering::Relaxed), 1);
        assert_eq!(stats.passed_through_total.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn proxy_stop_waits_for_listener_release() {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let make_config = || TlsInspectionConfig {
            proxy_port: port,
            ..TlsInspectionConfig::default()
        };
        let first = start_listener(
            make_config(),
            Arc::new(TlsProxyStats::default()),
            None,
            FilterRuntime::default(),
        )
        .unwrap();
        first.stop();
        let second = start_listener(
            make_config(),
            Arc::new(TlsProxyStats::default()),
            None,
            FilterRuntime::default(),
        )
        .unwrap();
        assert_eq!(second.endpoint, format!("127.0.0.1:{port}"));
        second.stop();
    }

    #[test]
    fn connect_tunnel_passes_bytes_without_inspection() {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        thread::spawn(move || {
            let (mut stream, _) = echo.accept().unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });
        let control = start_listener(
            TlsInspectionConfig {
                proxy_port: 0,
                ..TlsInspectionConfig::default()
            },
            Arc::new(TlsProxyStats::default()),
            None,
            FilterRuntime::default(),
        )
        .unwrap();
        let mut proxy = TcpStream::connect(&control.endpoint).unwrap();
        write!(
            proxy,
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n",
            echo_addr.port()
        )
        .unwrap();
        let mut response = Vec::new();
        let mut byte = [0u8; 1];
        while !response.ends_with(b"\r\n\r\n") {
            proxy.read_exact(&mut byte).unwrap();
            response.push(byte[0]);
        }
        assert!(response.starts_with(b"HTTP/1.1 200"));
        proxy.write_all(b"ping").unwrap();
        let mut echoed = [0u8; 4];
        proxy.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"ping");
        control.stop();
    }

    fn spawn_test_lan_accept_loop_on_listener(
        listener: TcpListener,
        config: TlsInspectionConfig,
        acl: Vec<ipnet::IpNet>,
        stats: Arc<TlsProxyStats>,
    ) -> (SocketAddr, LanListenerHandle) {
        listener.set_nonblocking(true).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let shutdown = ShutdownSignal::new();
        let wake = Arc::new(AcceptWake::new().unwrap());
        let waiter = AcceptWaiter::new(Arc::clone(&wake)).unwrap();
        let thread_shutdown = shutdown.clone();
        let thread = thread::spawn(move || {
            let runtime = TlsProxyRuntime {
                config,
                stats,
                leaf_issuer: None,
                filter_runtime: FilterRuntime::default(),
            };
            lan_proxy_accept_loop(listener, Arc::new(acl), runtime, thread_shutdown, waiter)
        });
        (
            endpoint,
            LanListenerHandle {
                shutdown,
                wake,
                thread: Some(thread),
            },
        )
    }

    fn spawn_test_lan_accept_loop(
        config: TlsInspectionConfig,
        acl: Vec<ipnet::IpNet>,
        stats: Arc<TlsProxyStats>,
    ) -> (SocketAddr, LanListenerHandle) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        spawn_test_lan_accept_loop_on_listener(listener, config, acl, stats)
    }

    fn stop_test_lan_accept_loop(mut listener: LanListenerHandle) {
        listener.stop();
    }

    fn loopback_tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let client = TcpStream::connect(endpoint).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        (client, accepted)
    }

    #[cfg(unix)]
    fn unix_socket_nonblocking(stream: &TcpStream) -> bool {
        use std::os::fd::AsRawFd;

        let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(flags, -1, "fcntl(F_GETFL) failed for test socket");
        flags & libc::O_NONBLOCK != 0
    }

    #[test]
    fn accepted_lan_client_preparation_is_fail_closed_on_restore_error() {
        let (_client, accepted) = loopback_tcp_pair();
        assert!(
            prepare_accepted_lan_client(accepted, |_| Ok(())).is_ok(),
            "successful blocking-mode restoration must keep the accepted client"
        );

        let (_client, accepted) = loopback_tcp_pair();
        let error = prepare_accepted_lan_client(accepted, |_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "injected restoration failure",
            ))
        })
        .expect_err("restoration failure must reject the accepted client before use");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn restore_accepted_lan_client_blocking_clears_socket_nonblocking_mode() {
        let (_client, accepted) = loopback_tcp_pair();
        accepted.set_nonblocking(true).unwrap();
        assert!(unix_socket_nonblocking(&accepted));
        restore_accepted_lan_client_blocking(&accepted).unwrap();
        assert!(
            !unix_socket_nonblocking(&accepted),
            "accepted LAN clients must be returned to blocking mode"
        );
    }

    #[test]
    fn accepted_proxy_client_preparation_is_fail_closed_on_restore_error() {
        let (_client, accepted) = loopback_tcp_pair();
        assert!(
            prepare_accepted_proxy_client(accepted, |_| Ok(())).is_ok(),
            "successful blocking-mode restoration must keep the accepted client"
        );

        let (_client, accepted) = loopback_tcp_pair();
        let error = prepare_accepted_proxy_client(accepted, |_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "injected restoration failure",
            ))
        })
        .expect_err("restoration failure must reject the accepted client before use");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn restore_accepted_proxy_client_blocking_clears_socket_nonblocking_mode() {
        let (_client, accepted) = loopback_tcp_pair();
        accepted.set_nonblocking(true).unwrap();
        assert!(unix_socket_nonblocking(&accepted));
        restore_accepted_proxy_client_blocking(&accepted).unwrap();
        assert!(
            !unix_socket_nonblocking(&accepted),
            "accepted explicit/transparent proxy clients must be returned to blocking mode"
        );
    }

    #[test]
    fn proxy_stop_without_client_traffic_is_prompt() {
        let control = start_listener(
            TlsInspectionConfig {
                proxy_port: 0,
                ..TlsInspectionConfig::default()
            },
            Arc::new(TlsProxyStats::default()),
            None,
            FilterRuntime::default(),
        )
        .unwrap();
        thread::sleep(Duration::from_millis(150));
        let (stopped_tx, stopped_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            control.stop();
            let _ = stopped_tx.send(());
        });
        stopped_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("TLS proxy accept loops must stop without client traffic");
    }

    #[test]
    fn lan_proxy_stop_without_client_traffic_is_prompt() {
        let (_endpoint, listener) = spawn_test_lan_accept_loop(
            TlsInspectionConfig::default(),
            vec![ipnet::IpNet::V4(
                ipnet::Ipv4Net::new(std::net::Ipv4Addr::LOCALHOST, 32).unwrap(),
            )],
            Arc::new(TlsProxyStats::default()),
        );
        thread::sleep(Duration::from_millis(150));
        let (stopped_tx, stopped_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            stop_test_lan_accept_loop(listener);
            let _ = stopped_tx.send(());
        });
        stopped_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("LAN proxy accept loop must stop without client traffic");
    }

    #[test]
    fn lan_proxy_acl_rejects_unauthorized_peer_before_connect_without_oracle() {
        let stats = Arc::new(TlsProxyStats::default());
        let acl = vec![ipnet::IpNet::V4(
            ipnet::Ipv4Net::new(std::net::Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
        )];
        let (endpoint, listener_control) =
            spawn_test_lan_accept_loop(TlsInspectionConfig::default(), acl, Arc::clone(&stats));
        let mut client = TcpStream::connect(endpoint).unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            .unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut response = Vec::new();
        let _ = client.read_to_end(&mut response);
        stop_test_lan_accept_loop(listener_control);
        assert!(
            response.is_empty(),
            "unauthorized peer received a proxy oracle response"
        );
        assert_eq!(stats.lan_proxy_rejected_total.load(Ordering::Relaxed), 1);
        assert_eq!(stats.passed_through_total.load(Ordering::Relaxed), 0);
        assert_eq!(stats.inspected_total.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn lan_proxy_acl_allows_connect_pipeline_but_never_local_application_scope() {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        thread::spawn(move || {
            let (mut stream, _) = echo.accept().unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });
        let executable = std::env::current_exe()
            .unwrap()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let mut config = application_scope_config(&executable);
        config.scope[0].ports.clear();
        let stats = Arc::new(TlsProxyStats::default());
        let acl = vec![ipnet::IpNet::V4(
            ipnet::Ipv4Net::new(std::net::Ipv4Addr::LOCALHOST, 32).unwrap(),
        )];
        let (endpoint, listener_control) =
            spawn_test_lan_accept_loop(config, acl, Arc::clone(&stats));
        let mut client = TcpStream::connect(endpoint).unwrap();
        write!(
            client,
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n",
            echo_addr.port()
        )
        .unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut response = Vec::new();
        let mut byte = [0u8; 1];
        while !response.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut byte).unwrap();
            response.push(byte[0]);
        }
        assert!(response.starts_with(b"HTTP/1.1 200"));
        client.write_all(b"ping").unwrap();
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"ping");
        drop(client);
        stop_test_lan_accept_loop(listener_control);
        assert_eq!(stats.lan_proxy_rejected_total.load(Ordering::Relaxed), 0);
        let flow = stats
            .recent_flow_entries()
            .into_iter()
            .find(|flow| flow.remote == echo_addr.to_string())
            .expect("allowed LAN CONNECT must reuse the existing pass-through pipeline");
        assert_eq!(flow.state, "passed-through");
        assert_eq!(
            flow.detail, "outside inspection scope",
            "LAN device traffic must not inherit the test runner's local application identity"
        );
    }

    #[test]
    fn lan_proxy_acl_allows_ipv6_connect_pipeline_when_loopback_ipv6_is_available() {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        thread::spawn(move || {
            let (mut stream, _) = echo.accept().unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });
        let listener = match TcpListener::bind("[::1]:0") {
            Ok(listener) => listener,
            Err(_) => {
                eprintln!("skipping: IPv6 loopback is unavailable in this test environment");
                return;
            }
        };
        let stats = Arc::new(TlsProxyStats::default());
        let (endpoint, listener_control) = spawn_test_lan_accept_loop_on_listener(
            listener,
            TlsInspectionConfig::default(),
            vec![ipnet::IpNet::V6(
                ipnet::Ipv6Net::new(std::net::Ipv6Addr::LOCALHOST, 128).unwrap(),
            )],
            Arc::clone(&stats),
        );
        let mut client = TcpStream::connect(endpoint).unwrap();
        write!(
            client,
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n",
            echo_addr.port()
        )
        .unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut response = Vec::new();
        let mut byte = [0u8; 1];
        while !response.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut byte).unwrap();
            response.push(byte[0]);
        }
        assert!(response.starts_with(b"HTTP/1.1 200"));
        client.write_all(b"ping").unwrap();
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"ping");
        drop(client);
        stop_test_lan_accept_loop(listener_control);
        assert_eq!(stats.lan_proxy_rejected_total.load(Ordering::Relaxed), 0);
        assert!(
            stats
                .recent_flow_entries()
                .iter()
                .any(|flow| flow.remote == echo_addr.to_string())
        );
    }

    fn application_scope_config(path: &str) -> TlsInspectionConfig {
        let mut config = TlsInspectionConfig::default();
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "app".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            action: TlsInspectionAction::Inspect,
            value: path.into(),
            ports: vec![snm_core::PortRange::single(443)],
            ..Default::default()
        });
        config
    }

    fn exe_identity(path: &str) -> snm_core::TlsApplicationIdentity {
        snm_core::TlsApplicationIdentity {
            executable_path: path.into(),
            ..Default::default()
        }
    }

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
        assert_eq!(
            snm_fw::tls_process::select_tcp_flow_pid(rows, local, remote),
            Some(42)
        );
        let empty: &[u32] = &[];
        assert_eq!(
            snm_fw::tls_process::select_tcp_flow_pid(
                [(local, remote, empty), (local, remote, owners.as_slice())],
                local,
                remote
            ),
            Some(42)
        );
        assert_eq!(
            snm_fw::tls_process::select_tcp_flow_pid([(local, remote, empty)], local, remote),
            None
        );
        assert_eq!(
            snm_fw::tls_process::select_tcp_flow_pid(
                [(local, remote, owners.as_slice())],
                local,
                wrong_remote
            ),
            None
        );
    }

    #[test]
    fn windows_verbatim_identity_paths_normalize_without_changing_unc_targets() {
        assert_eq!(
            snm_fw::tls_process::normalize_platform_identity_path(r"\\?\C:\Apps\tool.exe".into()),
            r"C:\Apps\tool.exe"
        );
        assert_eq!(
            snm_fw::tls_process::normalize_platform_identity_path(
                r"\\?\UNC\server\share\tool.exe".into()
            ),
            r"\\server\share\tool.exe"
        );
        assert_eq!(
            snm_fw::tls_process::normalize_platform_identity_path(r"C:\Apps\tool.exe".into()),
            r"C:\Apps\tool.exe"
        );
    }

    #[test]
    fn interpreter_script_args_require_exact_pinnable_script_identity() {
        let dir = std::env::temp_dir().join(format!("snm-tls-script-parse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("client.py");
        std::fs::write(&script, "print('x')\n").unwrap();
        let expected = snm_fw::tls_process::canonical_identity_path(&script).unwrap();
        let executable = if cfg!(windows) {
            r"C:\Python312\python.exe"
        } else {
            "/usr/bin/python3"
        };
        let absolute = script.to_string_lossy().into_owned();
        let args = vec![executable.to_string(), absolute.clone()];
        assert_eq!(
            snm_fw::tls_process::interpreter_script_from_args(&args, executable, None),
            Some(expected.clone())
        );
        let relative = vec![executable.to_string(), "client.py".into()];
        assert_eq!(
            snm_fw::tls_process::interpreter_script_from_args(&relative, executable, Some(&dir)),
            Some(expected)
        );
        assert_eq!(
            snm_fw::tls_process::interpreter_script_from_args(&relative, executable, None),
            None
        );
        for inline in ["-m", "-c", "-e", "--eval"] {
            let args = vec![executable.to_string(), inline.into(), "mod".into()];
            assert_eq!(
                snm_fw::tls_process::interpreter_script_from_args(&args, executable, Some(&dir)),
                None
            );
        }
        let native = if cfg!(windows) {
            r"C:\Apps\tool.exe"
        } else {
            "/usr/bin/tool"
        };
        assert_eq!(
            snm_fw::tls_process::interpreter_script_from_args(&args, native, Some(&dir)),
            None
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn application_scope_decision_requires_exact_attributed_process() {
        let config = application_scope_config("/usr/bin/example");
        assert_eq!(
            decision(
                &config,
                "unrelated.example",
                443,
                Some(&exe_identity("/usr/bin/example"))
            ),
            TlsInspectionAction::Inspect
        );
        assert_eq!(
            decision(
                &config,
                "unrelated.example",
                443,
                Some(&exe_identity("/usr/bin/other"))
            ),
            TlsInspectionAction::PassThrough
        );
        assert_eq!(
            decision(&config, "unrelated.example", 443, None),
            TlsInspectionAction::PassThrough
        );
        assert_eq!(
            decision(
                &config,
                "unrelated.example",
                444,
                Some(&exe_identity("/usr/bin/example"))
            ),
            TlsInspectionAction::PassThrough
        );
    }

    #[test]
    fn application_block_scope_wins_for_attributed_process_only() {
        let mut config = application_scope_config("/usr/bin/example");
        config.scope[0].action = TlsInspectionAction::Block;
        assert_eq!(
            decision(
                &config,
                "example.com",
                443,
                Some(&exe_identity("/usr/bin/example"))
            ),
            TlsInspectionAction::Block
        );
        assert_eq!(
            decision(&config, "example.com", 443, None),
            TlsInspectionAction::PassThrough
        );
    }

    #[test]
    fn application_script_scope_decision_requires_exact_script_identity() {
        let mut config = application_scope_config("/usr/bin/python3");
        config.scope[0].application_script = Some("/opt/app/main.py".into());
        let python = |script: Option<&str>| snm_core::TlsApplicationIdentity {
            executable_path: "/usr/bin/python3".into(),
            script_path: script.map(str::to_string),
            ..Default::default()
        };
        assert_eq!(
            decision(
                &config,
                "anything.example",
                443,
                Some(&python(Some("/opt/app/main.py")))
            ),
            TlsInspectionAction::Inspect
        );
        assert_eq!(
            decision(
                &config,
                "anything.example",
                443,
                Some(&python(Some("/opt/app/other.py")))
            ),
            TlsInspectionAction::PassThrough
        );
        assert_eq!(
            decision(&config, "anything.example", 443, Some(&python(None))),
            TlsInspectionAction::PassThrough
        );

        // A path-only interpreter entry remains a broader scope than the
        // script-pinned entry, so both can coexist without ambiguity.
        let interpreter_only = application_scope_config("/usr/bin/python3");
        assert_eq!(
            decision(
                &interpreter_only,
                "anything.example",
                443,
                Some(&python(Some("/opt/app/other.py")))
            ),
            TlsInspectionAction::Inspect
        );
    }

    #[test]
    fn process_attribution_is_requested_only_for_enabled_application_scopes() {
        assert!(!has_enabled_application_scope(
            &TlsInspectionConfig::default()
        ));
        let mut config = application_scope_config("/a");
        assert!(has_enabled_application_scope(&config));
        config.scope[0].enabled = false;
        assert!(!has_enabled_application_scope(&config));
    }

    #[test]
    fn application_identity_requirements_follow_scope_fields() {
        let (script, hashes) = application_identity_requirements(&application_scope_config("/a"));
        assert!(!script && !hashes);
        let mut config = application_scope_config("/a");
        config.scope[0].application_script = Some("/s".into());
        assert_eq!(application_identity_requirements(&config), (true, false));
        config.scope[0].application_script_sha256 = Some("f".repeat(64));
        assert_eq!(application_identity_requirements(&config), (true, true));
        config.scope[0].application_script = None;
        config.scope[0].application_script_sha256 = None;
        config.scope[0].application_sha256 = Some("e".repeat(64));
        assert_eq!(application_identity_requirements(&config), (false, true));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_proxy_socket_attribution_identifies_current_process() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let expected = std::env::current_exe()
            .unwrap()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let config = application_scope_config(&expected);
        let identity = explicit_proxy_process_identity(&accepted, &config).unwrap();
        assert_eq!(identity.executable_path, expected);
        assert_eq!(identity.script_path, None);
        assert_eq!(identity.executable_sha256, None);
        drop(accepted);
        drop(client);
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    #[test]
    fn explicit_proxy_socket_attribution_identifies_current_process_cross_platform() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let expected =
            snm_fw::tls_process::canonical_identity_path(&std::env::current_exe().unwrap())
                .unwrap();
        let config = application_scope_config(&expected);
        let identity = explicit_proxy_process_identity(&accepted, &config).unwrap();
        assert_eq!(identity.executable_path, expected);
        assert_eq!(identity.script_path, None);
        assert_eq!(identity.executable_sha256, None);
        drop(accepted);
        drop(client);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn transparent_socket_attribution_uses_original_destination_tuple() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let original = listener.local_addr().unwrap();
        let client = TcpStream::connect(original).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let expected = std::env::current_exe()
            .unwrap()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let identity = transparent_proxy_process_identity(
            &accepted,
            original,
            &application_scope_config(&expected),
        )
        .unwrap();
        assert_eq!(identity.executable_path, expected);
        drop(accepted);
        drop(client);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn interpreter_socket_attribution_resolves_script_identity() {
        use sha2::Digest;
        let Ok(python) = std::fs::canonicalize("/usr/bin/python3") else {
            eprintln!("skipping: /usr/bin/python3 is unavailable");
            return;
        };
        let dir = std::env::temp_dir().join(format!("snm-tls-script-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("client.py");
        std::fs::write(
            &script,
            "import socket,sys,time\ns=socket.create_connection((sys.argv[1],int(sys.argv[2])))\ns.sendall(b'x')\ntime.sleep(15)\n",
        )
        .unwrap();
        let script = std::fs::canonicalize(&script).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut child = std::process::Command::new(&python)
            .arg(&script)
            .arg("127.0.0.1")
            .arg(addr.port().to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn python script client");
        let (accepted, _) = listener.accept().unwrap();
        let identity = process_identity_for_tcp_flow(
            accepted.peer_addr().unwrap(),
            accepted.local_addr().unwrap(),
            true,
            true,
        )
        .expect("attribute python script connection");
        let expected_exe = std::fs::canonicalize(format!("/proc/{}/exe", child.id()))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(identity.executable_path, expected_exe);
        assert_eq!(
            identity.script_path.as_deref(),
            Some(script.to_string_lossy().as_ref())
        );
        let expected_script_hash =
            snm_core::hex_lower(sha2::Sha256::digest(std::fs::read(&script).unwrap()));
        assert_eq!(
            identity.script_sha256.as_deref(),
            Some(expected_script_hash.as_str())
        );
        assert!(identity.executable_sha256.is_some());
        let _ = child.kill();
        let _ = child.wait();
        drop(accepted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_proxy_blocks_application_scoped_attributed_process() {
        let executable = std::env::current_exe()
            .unwrap()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let mut config = application_scope_config(&executable);
        config.proxy_port = 0;
        config.scope[0].action = TlsInspectionAction::Block;
        let control = start_listener(
            config,
            Arc::new(TlsProxyStats::default()),
            None,
            FilterRuntime::default(),
        )
        .unwrap();
        let mut client = TcpStream::connect(&control.endpoint).unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .unwrap();
        let mut response = Vec::new();
        let mut buf = [0u8; 256];
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        while !response.windows(4).any(|window| window == b"\r\n\r\n") {
            let n = client.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buf[..n]);
        }
        assert!(
            response.starts_with(b"HTTP/1.1 403 Forbidden"),
            "unexpected response: {}",
            String::from_utf8_lossy(&response)
        );
        control.stop();
    }

    /// TLS-08: certificate-pinned style pass-through. An Inspect-scoped host
    /// that is also on the never-intercept list is tunneled byte-for-byte to
    /// the real server and is never terminated by the local CA.
    #[test]
    fn transparent_never_intercept_passes_through_uninspected() {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let hello = client_hello_records("example.com", None);
        let hello_len = hello.len();
        thread::spawn(move || {
            let (mut stream, _) = echo.accept().unwrap();
            let mut buf = vec![0u8; hello_len];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });

        let pair = TcpListener::bind("127.0.0.1:0").unwrap();
        let pair_addr = pair.local_addr().unwrap();
        let mut client = TcpStream::connect(pair_addr).unwrap();
        let (proxy_side, _) = pair.accept().unwrap();
        let mut config = TlsInspectionConfig::default();
        config.extra_never_intercept.push("example.com".into());
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "example".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange::single(echo_addr.port())],
            note: String::new(),
            ..Default::default()
        });
        let stats = Arc::new(TlsProxyStats::default());
        let handler_stats = Arc::clone(&stats);
        let (issuer, _, _, _) = crate::tls::test_leaf_issuer();
        let handler = thread::spawn(move || {
            handle_transparent_client(
                proxy_side,
                echo_addr,
                config,
                handler_stats,
                Some(issuer),
                FilterRuntime::default(),
            )
        });

        client.write_all(&hello).unwrap();
        let mut echoed = vec![0u8; hello.len()];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, hello, "never-intercepted hello must pass verbatim");
        drop(client);
        handler.join().unwrap();
        assert_eq!(stats.never_intercept_total.load(Ordering::Relaxed), 1);
        assert_eq!(stats.passed_through_total.load(Ordering::Relaxed), 1);
        let flows = stats.recent_flow_entries();
        let flow = flows
            .iter()
            .find(|flow| flow.remote == echo_addr.to_string())
            .expect("a flow decision must be recorded for the remote");
        assert_eq!(flow.state, "passed-through");
        assert_eq!(flow.detail, "never-intercept list");
        assert_eq!(flow.host, "example.com");
    }

    /// TLS-09 complement: under fail-closed an upstream that cannot complete
    /// certificate validation must end the flow, never fall back to a silent
    /// pass-through.
    #[test]
    fn transparent_fail_closed_blocks_when_upstream_tls_validation_fails() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let accepted = Arc::new(AtomicU64::new(0));
        let accepted_server = Arc::clone(&accepted);
        let server = thread::spawn(move || {
            // Accept the first dial then close it: certificate validation can
            // never succeed against a non-TLS peer.
            let (_stream, _) = upstream.accept().unwrap();
            accepted_server.fetch_add(1, Ordering::Relaxed);
        });

        let pair = TcpListener::bind("127.0.0.1:0").unwrap();
        let pair_addr = pair.local_addr().unwrap();
        let mut client = TcpStream::connect(pair_addr).unwrap();
        let (proxy_side, _) = pair.accept().unwrap();
        let mut config = TlsInspectionConfig {
            fail_closed: true,
            ..TlsInspectionConfig::default()
        };
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "example".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange::single(upstream_addr.port())],
            note: String::new(),
            ..Default::default()
        });
        let stats = Arc::new(TlsProxyStats::default());
        let handler_stats = Arc::clone(&stats);
        let (issuer, _, _, _) = crate::tls::test_leaf_issuer();
        let handler = thread::spawn(move || {
            handle_transparent_client(
                proxy_side,
                upstream_addr,
                config,
                handler_stats,
                Some(issuer),
                FilterRuntime::default(),
            )
        });

        client
            .write_all(&client_hello_records("example.com", None))
            .unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_fail_closed_stream_ends(&mut client);
        handler.join().unwrap();
        server.join().unwrap();
        assert_eq!(accepted.load(Ordering::Relaxed), 1);
        assert_eq!(stats.blocked_total.load(Ordering::Relaxed), 1);
        assert_eq!(stats.passed_through_total.load(Ordering::Relaxed), 0);
        let flows = stats.recent_flow_entries();
        let flow = flows
            .iter()
            .find(|flow| flow.remote == upstream_addr.to_string())
            .expect("a flow decision must be recorded for the remote");
        assert_eq!(flow.state, "blocked");
        assert!(flow.detail.contains("fail closed"), "{}", flow.detail);
    }

    /// CONNECT pass-through flows resolve and record the remote socket
    /// address so the UI can correlate socket-table rows.
    #[test]
    fn connect_pass_through_records_remote_flow() {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        thread::spawn(move || {
            let (mut stream, _) = echo.accept().unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });

        let stats = Arc::new(TlsProxyStats::default());
        let control = start_listener(
            TlsInspectionConfig {
                proxy_port: 0,
                ..TlsInspectionConfig::default()
            },
            Arc::clone(&stats),
            None,
            FilterRuntime::default(),
        )
        .unwrap();
        let mut client = TcpStream::connect(&control.endpoint).unwrap();
        client
            .write_all(
                format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n").as_bytes(),
            )
            .unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));
        client.write_all(b"ping").unwrap();
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"ping");
        let flows = stats.recent_flow_entries();
        let flow = flows
            .iter()
            .find(|flow| flow.remote == echo_addr.to_string())
            .expect("pass-through must record the resolved remote");
        assert_eq!(flow.state, "passed-through");
        assert_eq!(flow.detail, "outside inspection scope");
        drop(client);
        control.stop();
    }

    #[test]
    fn flow_records_update_in_place_and_stay_bounded() {
        let stats = TlsProxyStats::default();
        stats.record_flow(None, "Example.COM", 443, "passed-through", "outside scope");
        stats.record_flow(
            Some("127.0.0.1:443".parse().unwrap()),
            "example.com",
            443,
            "inspected",
            "transparent redirect",
        );
        let flows = stats.recent_flow_entries();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].remote, "127.0.0.1:443");
        assert_eq!(flows[0].host, "example.com");
        assert_eq!(flows[0].state, "inspected");
        for index in 0..(MAX_TLS_FLOW_RECORDS + 64) {
            stats.record_flow(
                Some(SocketAddr::from(([10, 0, 0, 1], 40_000 + index as u16))),
                "",
                40_000 + index as u16,
                "passed-through",
                "outside scope",
            );
        }
        assert_eq!(stats.recent_flow_entries().len(), MAX_TLS_FLOW_RECORDS);
    }

    /// TLS-18 measurement. The budget applies to the proxy machinery, so it is
    /// measured inside a dedicated child process running only this test: the
    /// child starts just the listener and parks; the parent hosts the echo
    /// server and the 100 CONNECT clients and reads the child's VmRSS and CPU
    /// jiffies from /proc. Linux-only.
    #[cfg(target_os = "linux")]
    fn proc_pid_cpu_seconds(pid: u32) -> f64 {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                stat.rsplit_once(')').map(|(_, rest)| {
                    rest.split_whitespace()
                        .skip(11)
                        .take(2)
                        .filter_map(|field| field.parse::<u64>().ok())
                        .sum::<u64>()
                })
            })
            .unwrap_or(0) as f64
            / 100.0
    }

    #[cfg(target_os = "linux")]
    fn budget_child_main() -> ! {
        // Pure-proxy worker: only the listener runs here so the parent can
        // attribute /proc RSS and CPU to the proxy alone. The echo server and
        // the 100 CONNECT clients live in the parent test process.
        let stats = Arc::new(TlsProxyStats::default());
        let control = start_listener(
            TlsInspectionConfig {
                proxy_port: 0,
                ..TlsInspectionConfig::default()
            },
            Arc::clone(&stats),
            None,
            FilterRuntime::default(),
        )
        .unwrap();
        println!("BUDGET {}", control.endpoint);
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }

    #[cfg(target_os = "linux")]
    fn proc_pid_rss_bytes(pid: u32) -> u64 {
        std::fs::read_to_string(format!("/proc/{pid}/statm"))
            .ok()
            .and_then(|statm| {
                statm
                    .split_whitespace()
                    .nth(1)
                    .and_then(|pages| pages.parse::<u64>().ok())
            })
            .unwrap_or(0)
            * 4096
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tls_proxy_idle_budget_100_connections() {
        use std::io::{BufRead, BufReader};
        if std::env::var_os("SNM_TLS_BUDGET_CHILD").is_some() {
            budget_child_main();
        }
        // Echo server lives in the parent so the child's RSS is proxy-only.
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        thread::spawn(move || {
            loop {
                let Ok((mut stream, _)) = echo.accept() else {
                    break;
                };
                thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tls_proxy::tests::tls_proxy_idle_budget_100_connections",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("SNM_TLS_BUDGET_CHILD", "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // libtest may print "test name ..." without a trailing newline before
        // the worker's marker, so match the BUDGET token anywhere in the line.
        let mut reader = BufReader::new(child.stdout.as_mut().unwrap());
        let mut line = String::new();
        let endpoint: String;
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap() == 0 {
                let _ = child.kill();
                let _ = child.wait();
                panic!("budget child exited before reporting readiness");
            }
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if let Some(index) = tokens.iter().position(|token| *token == "BUDGET") {
                endpoint = tokens[index + 1].to_string();
                break;
            }
        }
        let pid = child.id();
        let rss_before = proc_pid_rss_bytes(pid);
        let mut clients = Vec::with_capacity(100);
        for _ in 0..100 {
            let mut client = TcpStream::connect(&endpoint).unwrap();
            client
                .write_all(
                    format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n").as_bytes(),
                )
                .unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            assert!(
                head.starts_with(b"HTTP/1.1 200"),
                "CONNECT refused: {head:?}"
            );
            clients.push(client);
        }
        // Let tunnel threads settle, then take the idle CPU/RSS window.
        thread::sleep(Duration::from_millis(300));
        let rss_delta = proc_pid_rss_bytes(pid).saturating_sub(rss_before);
        // utime/stime tick at USER_HZ (10 ms), so each 10 s window resolves
        // to 0.1% per tick while a true 0.5% burn is 5 ticks per window.
        // Idle burn is persistent but charged ticks are partly scheduler
        // noise, so the budget is checked against the minimum of three
        // windows: a genuinely busy proxy burns in every window.
        let window = Duration::from_secs(10);
        let mut cpu0 = proc_pid_cpu_seconds(pid);
        let mut cpu_fraction = f64::MAX;
        for _ in 0..3 {
            thread::sleep(window);
            let cpu1 = proc_pid_cpu_seconds(pid);
            cpu_fraction = cpu_fraction.min((cpu1 - cpu0) / window.as_secs_f64());
            cpu0 = cpu1;
        }
        // Liveness: a fresh CONNECT through the child's proxy must still be
        // answered even while the 100 tunnels sit idle.
        let mut probe = TcpStream::connect(&endpoint).unwrap();
        probe
            .write_all(
                format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n").as_bytes(),
            )
            .unwrap();
        probe
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if probe.read_exact(&mut byte).is_err() {
                break;
            }
            head.push(byte[0]);
        }
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            head.starts_with(b"HTTP/1.1 200"),
            "proxy did not answer CONNECT"
        );
        eprintln!(
            "TLS-18 measurement: idle CPU {cpu_fraction:.5} of one core, RSS +{} bytes at 100 connections",
            rss_delta
        );
        assert!(
            cpu_fraction < 0.005,
            "idle CPU {cpu_fraction:.4} of one core exceeds the 0.5% budget"
        );
        assert!(
            rss_delta <= 30 * 1024 * 1024,
            "RSS delta {rss_delta} bytes exceeds the 30 MB budget"
        );
    }

    #[test]
    #[ignore = "release-build PF11 performance measurement"]
    fn pf11_release_performance_tls_metadata_workload() {
        let hello = client_hello_records("example.com", None);
        let headers = vec![
            (b":method".to_vec(), b"GET".to_vec()),
            (b":authority".to_vec(), b"example.com".to_vec()),
            (b":path".to_vec(), b"/index.html".to_vec()),
            (b":scheme".to_vec(), b"https".to_vec()),
            (
                b"accept".to_vec(),
                b"text/html,application/xhtml+xml".to_vec(),
            ),
            (b"accept-encoding".to_vec(), b"gzip, deflate".to_vec()),
            (b"accept-language".to_vec(), b"en-US,en;q=0.9".to_vec()),
            (b"cache-control".to_vec(), b"no-cache".to_vec()),
            (b"cookie".to_vec(), b"session=redacted".to_vec()),
            (b"user-agent".to_vec(), b"SpaceNetMon-PF11/1.0".to_vec()),
            (b"x-request-id".to_vec(), b"0123456789abcdef".to_vec()),
        ];
        let block = H2HeaderBlock {
            stream_id: 1,
            raw: Vec::new(),
            fragment: vec![0; 256],
            end_stream: true,
            priority: None,
        };
        let iterations = 20_000usize;
        let started = Instant::now();
        let mut sni_bytes = 0usize;
        let mut parsed_bytes = 0usize;
        let mut encoded_bytes = 0usize;
        let mut checksum = 0usize;
        for _ in 0..iterations {
            let (complete, sni) = parse_tls_client_hello_sni(std::hint::black_box(&hello));
            if complete {
                sni_bytes += sni.as_deref().unwrap_or_default().len();
            }
            let request = parse_h2_request_headers(std::hint::black_box(headers.as_slice()), true)
                .expect("synthetic HTTP/2 request headers parse");
            parsed_bytes += request.method.len()
                + request.target.len()
                + request.host.len()
                + request.headers.len();
            let mut encoded = Vec::new();
            h2_encode_header_block(
                headers
                    .iter()
                    .map(|(name, value)| (name.as_slice(), value.as_slice())),
                &mut encoded,
            );
            encoded_bytes += encoded.len();
            let mut forward = Vec::new();
            emit_reencoded_block(
                &mut forward,
                &block,
                headers
                    .iter()
                    .map(|(name, value)| (name.as_slice(), value.as_slice())),
            );
            checksum = checksum.wrapping_add(forward.len() + encoded.len() + request.method.len());
        }
        let elapsed = started.elapsed();
        assert_eq!(sni_bytes, iterations * "example.com".len());
        assert!(parsed_bytes > 0);
        assert!(encoded_bytes > 0);
        assert_ne!(checksum, 0);
        eprintln!(
            "pf11-benchmark workload=tls-metadata iterations={} total_ms={:.3} mean_ns={:.3} sni_bytes={} parsed_bytes={} encoded_bytes={} checksum={}",
            iterations,
            elapsed.as_secs_f64() * 1000.0,
            elapsed.as_secs_f64() * 1_000_000_000.0 / iterations as f64,
            sni_bytes,
            parsed_bytes,
            encoded_bytes,
            checksum
        );
    }

    #[test]
    fn proxy_stats_bound_update_and_report_http_and_flow_history() {
        let stats = TlsProxyStats::default();
        for index in 0..105 {
            stats.record_http(TlsHttpMetadataEntry {
                time_unix_ms: index,
                connect_host: "connect.example".into(),
                method: "GET".into(),
                host: format!("host{index}.example"),
                target: "/".into(),
                decision: "forwarded".into(),
                detail: "test".into(),
                headers: String::new(),
            });
        }
        let http = stats.recent_http_entries();
        assert_eq!(http.len(), 100);
        assert_eq!(http[0].host, "host104.example");
        assert_eq!(http[99].host, "host5.example");

        let remote = "198.51.100.20:443".parse().unwrap();
        stats.record_flow(None, "WWW.Example.com.", 443, "passed-through", "initial");
        stats.record_flow(Some(remote), "www.example.com", 443, "inspected", "updated");
        for index in 0..520 {
            stats.record_flow(
                None,
                &format!("flow{index}.example"),
                443,
                "blocked",
                "bounded",
            );
        }
        let flows = stats.recent_flow_entries();
        assert_eq!(flows.len(), MAX_TLS_FLOW_RECORDS);
        assert_eq!(flows[0].host, "flow519.example");
        assert!(flows.iter().all(|flow| flow.port == 443));
        assert!(!flows.iter().any(|flow| flow.detail == "updated"));
    }

    #[test]
    fn shutdown_signal_and_unix_accept_wake_are_lossless_and_interrupting() {
        let signal = ShutdownSignal::new();
        assert!(!signal.is_set());
        assert!(!signal.wait_timeout(Duration::from_millis(2)));
        signal.trigger();
        assert!(signal.is_set());
        assert!(signal.wait_timeout(Duration::from_secs(1)));

        #[cfg(unix)]
        {
            let wake = Arc::new(AcceptWake::new().unwrap());
            wake.trigger();
            wake.trigger();
            wake.drain();
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            let waiter = AcceptWaiter::new(Arc::clone(&wake)).unwrap();
            wake.trigger();
            assert_eq!(
                waiter.wait(&listener, &ShutdownSignal::new()).unwrap(),
                AcceptWaitOutcome::Shutdown
            );
            let ready_wake = Arc::new(AcceptWake::new().unwrap());
            let ready_waiter = AcceptWaiter::new(ready_wake).unwrap();
            assert_eq!(
                ready_waiter
                    .wait(&listener, &{
                        let shutdown = ShutdownSignal::new();
                        shutdown.trigger();
                        shutdown
                    })
                    .unwrap(),
                AcceptWaitOutcome::Shutdown
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn lan_proxy_supervisor_binds_real_loopback_and_shutdown_recovers_cleanly() {
        let inventory = assigned_interface_addresses().unwrap();
        let (interface, address) = inventory
            .iter()
            .flat_map(|(name, entry)| entry.addresses.iter().map(move |address| (name, address)))
            .find(|(_, address)| **address == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            .map(|(name, address)| (name.clone(), *address))
            .expect("loopback interface inventory must contain 127.0.0.1");
        assert!(unix_interface_scope_id(&interface) != 0);
        assert!(inventory_entry(&inventory, &interface.to_uppercase()).is_some());

        let mut config = TlsInspectionConfig::default();
        config.lan_proxy.enabled = true;
        config.lan_proxy.port = 0;
        config.lan_proxy.bindings = vec![snm_core::TlsLanProxyBinding {
            interface,
            address: address.to_string(),
        }];
        config.lan_proxy.allowed_sources = vec!["192.168.0.0/16".into()];
        let stats = Arc::new(TlsProxyStats::default());
        let control = start_lan_proxy(config, Arc::clone(&stats), None, FilterRuntime::default())
            .expect("enabled LAN proxy control");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let status = control.status();
            if status.active_bindings == 1 && !status.endpoints.is_empty() {
                assert!(
                    status
                        .detail
                        .contains("1/1 exact-address binding(s) active")
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "LAN proxy did not bind: {}",
                status.detail
            );
            thread::sleep(Duration::from_millis(20));
        }
        control.stop();
        let stopped = control.status();
        assert_eq!(stopped.active_bindings, 0);
        assert!(stopped.detail.contains("LAN explicit proxy stopped"));
        drop(control);
    }

    #[test]
    fn proxy_and_lan_control_stop_paths_are_idempotent_without_workers() {
        let lan = TlsLanProxyControl {
            shutdown: ShutdownSignal::new(),
            state: Arc::new(Mutex::new(TlsLanProxyRuntimeStatus {
                endpoints: vec!["lan0 192.0.2.1:18081".into()],
                detail: "test active".into(),
                active_bindings: 1,
                total_bindings: 1,
            })),
            supervisor: Mutex::new(None),
        };
        let status = lan.status();
        assert_eq!(status.active_bindings, 1);
        assert_eq!(status.total_bindings, 1);
        lan.stop();
        drop(lan);

        #[cfg(unix)]
        {
            let wake = Arc::new(AcceptWake::new().unwrap());
            let proxy = TlsProxyControl {
                endpoint: "127.0.0.1:1".into(),
                ipv6_endpoint: None,
                ipv6_bind_error: None,
                forwarded_proxy_port: None,
                forwarded_bind_error: None,
                lan_proxy: None,
                shutdown: ShutdownSignal::new(),
                accept_wakes: vec![wake],
                threads: Mutex::new(Vec::new()),
            };
            proxy.stop();
            proxy.stop();
        }
    }

    #[test]
    fn connect_tcp_uses_explicit_loopback_dial_address_and_clearing_timeouts_is_safe() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || listener.accept().map(|accepted| accepted.0));
        let stream = connect_tcp("ignored.example", 1, Some(addr)).unwrap();
        clear_socket_timeouts(&stream);
        assert_eq!(stream.peer_addr().unwrap(), addr);
        let accepted = server.join().unwrap().unwrap();
        close_pair(Some(stream), Some(accepted));

        let error = connect_tcp("127.0.0.1", 1, None).unwrap_err();
        assert!(!error.to_string().is_empty());
    }

    #[test]
    fn prepared_lan_client_restores_blocking_and_tls_endpoint_write_reaches_client() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || listener.accept().unwrap().0);
        let client = TcpStream::connect(addr).unwrap();
        let accepted = server.join().unwrap();
        accepted.set_nonblocking(true).unwrap();
        let mut accepted =
            prepare_accepted_lan_client(accepted, restore_accepted_lan_client_blocking).unwrap();
        assert!(accepted.write_all(b"ok").is_ok());
        let mut buf = [0u8; 2];
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.try_clone().unwrap().read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ok");
        close_pair(Some(client), Some(accepted));

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let (issuer, ca_pem, _, _) = crate::tls::test_leaf_issuer();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            accept_client_tls(stream, "www.example.com", 443, None, issuer, None)
                .unwrap_or_else(|e| panic!("server handshake failed: {e}"))
        });
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let config = ClientConfig::builder_with_provider(tls_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from("www.example.com".to_string()).unwrap();
        let conn = ClientConnection::new(Arc::new(config), name).unwrap();
        let sock = TcpStream::connect(addr).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        for _ in 0..256 {
            if !tls.conn.is_handshaking() {
                break;
            }
            tls.conn.complete_io(&mut tls.sock).unwrap();
        }
        assert!(!tls.conn.is_handshaking());
        let (conn, sock, close) = server.join().unwrap();
        let endpoint = Arc::new(Mutex::new(TlsEndpointState {
            conn: Connection::Server(conn),
            sock,
        }));
        assert!(write_endpoint(&endpoint, b"ping"));
        let mut plaintext = [0u8; 4];
        tls.read_exact(&mut plaintext).unwrap();
        assert_eq!(&plaintext, b"ping");
        write_tls_plaintext(&endpoint, b"!");
        close_notify(&endpoint);
        drop(endpoint);
        close_pair(Some(tls.sock), Some(close));
    }
    #[test]
    fn queued_h2_bytes_are_taken_atomically() {
        let queue = Mutex::new(b"first".to_vec());
        assert_eq!(take_queued(&queue), b"first");
        assert_eq!(take_queued(&queue), Vec::<u8>::new());
        queue.lock().unwrap().extend_from_slice(b"second");
        assert_eq!(take_queued(&queue), b"second");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn forwarded_listeners_bind_dual_stack_ephemeral_ports() {
        let (port, listeners) = match bind_forwarded_listeners(true, true) {
            Ok(result) => result,
            Err(error) if error.contains("IPv6") || error.contains("forwarded TLS") => return,
            Err(error) => panic!("unexpected forwarded listener failure: {error}"),
        };
        assert_ne!(port, 0);
        assert_eq!(listeners.len(), 2);
        assert!(listeners.iter().any(|(_, ipv6)| !ipv6));
        assert!(listeners.iter().any(|(_, ipv6)| *ipv6));
        for (listener, _) in listeners {
            assert_eq!(listener.local_addr().unwrap().port(), port);
        }
    }

    #[test]
    fn h2_headers_without_path_use_root_target() {
        let head = parse_h2_request_headers(
            &[
                (b":method".to_vec(), b"GET".to_vec()),
                (b":authority".to_vec(), b"example.com".to_vec()),
            ],
            false,
        )
        .expect("required pseudo-headers must parse");
        assert_eq!(head.target, "/");
        assert_eq!(head.host, "example.com");
    }
}
