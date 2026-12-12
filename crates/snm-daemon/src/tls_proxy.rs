use crate::tls::TlsLeafIssuer;
#[cfg(target_os = "linux")]
use crate::tls_redirect;
use rustls::client::ClientConnection;
use rustls::pki_types::ServerName;
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, Connection, ServerConfig, ServerConnection, StreamOwned};
use rustls_platform_verifier::ConfigVerifierExt;
use snm_core::filter::{DomainDecision, normalize_query_name};
use snm_core::{
    TlsHttpMetadataEntry, TlsInspectionAction, TlsInspectionConfig, tls_domain_matches,
    tls_scope_entry_matches,
};
use snm_dns::resolver::FilterRuntime;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Default)]
pub struct TlsProxyStats {
    pub active_inspected_connections: AtomicU64,
    pub inspected_total: AtomicU64,
    pub passed_through_total: AtomicU64,
    pub blocked_total: AtomicU64,
    pub never_intercept_total: AtomicU64,
    pub http_requests_total: AtomicU64,
    pub http_blocked_total: AtomicU64,
    recent_http: Mutex<VecDeque<TlsHttpMetadataEntry>>,
}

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
}

pub struct TlsProxyControl {
    pub endpoint: String,
    pub ipv6_endpoint: Option<String>,
    pub ipv6_bind_error: Option<String>,
    pub forwarded_proxy_port: Option<u16>,
    pub forwarded_bind_error: Option<String>,
    shutdown: Arc<AtomicBool>,
    threads: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl TlsProxyControl {
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.endpoint);
        if let Some(endpoint) = &self.ipv6_endpoint {
            let _ = TcpStream::connect(endpoint.as_str());
        }
        if let Ok(mut threads) = self.threads.lock() {
            for thread in threads.drain(..) {
                let _ = thread.join();
            }
        }
    }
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
        .map_err(|e| format!("cannot bind forwarded TLS proxy listener: {e}"))?;
    let port = first
        .local_addr()
        .map_err(|e| format!("cannot inspect forwarded TLS proxy listener: {e}"))?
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
        .map_err(|e| format!("cannot bind TLS inspection localhost proxy: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot configure TLS inspection proxy: {e}"))?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let endpoint = local_addr.to_string();
    let mut ipv6_bind_error = None;
    let ipv6_listener = match TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, local_addr.port()))
    {
        Ok(listener) => {
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("cannot configure TLS inspection IPv6 proxy: {e}"))?;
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
    let mut forwarded_proxy_port = None;
    let mut forwarded_bind_error = None;
    let mut forwarded_listeners = Vec::new();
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
    let shutdown = Arc::new(AtomicBool::new(false));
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
    for (listener, transparent_only) in listeners {
        let config = config.clone();
        let stats = Arc::clone(&stats);
        let leaf_issuer = leaf_issuer.clone();
        let filter_runtime = filter_runtime.clone();
        let thread_shutdown = Arc::clone(&shutdown);
        threads.push(thread::spawn(move || {
            proxy_loop(
                listener,
                config,
                stats,
                leaf_issuer,
                filter_runtime,
                thread_shutdown,
                transparent_only,
            )
        }));
    }
    Ok(TlsProxyControl {
        endpoint,
        ipv6_endpoint,
        ipv6_bind_error,
        forwarded_proxy_port,
        forwarded_bind_error,
        shutdown,
        threads: Mutex::new(threads),
    })
}

fn proxy_loop(
    listener: TcpListener,
    config: TlsInspectionConfig,
    stats: Arc<TlsProxyStats>,
    leaf_issuer: Option<TlsLeafIssuer>,
    filter_runtime: FilterRuntime,
    shutdown: Arc<AtomicBool>,
    transparent_only: bool,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let config = config.clone();
                let stats = Arc::clone(&stats);
                let leaf_issuer = leaf_issuer.clone();
                let filter_runtime = filter_runtime.clone();
                thread::spawn(move || {
                    handle_client(
                        stream,
                        config,
                        stats,
                        leaf_issuer,
                        filter_runtime,
                        transparent_only,
                    )
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Which optional identity fields application-scoped TLS entries require.
/// Script resolution and content hashing only run when at least one enabled
/// application entry asks for them, so path-only configurations keep the
/// existing cheap attribution.
#[cfg(target_os = "linux")]
fn application_identity_requirements(config: &TlsInspectionConfig) -> (bool, bool) {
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
fn process_identity_for_tcp_flow(
    process_local: SocketAddr,
    remote: SocketAddr,
    collect_script: bool,
    collect_hashes: bool,
) -> Option<snm_core::TlsApplicationIdentity> {
    use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
    let sockets = netstat2::get_sockets_info(
        AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
        ProtocolFlags::TCP,
    )
    .ok()?;
    let socket = sockets
        .iter()
        .find(|socket| match &socket.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => {
                tcp.local_addr == process_local.ip()
                    && tcp.local_port == process_local.port()
                    && tcp.remote_addr == remote.ip()
                    && tcp.remote_port == remote.port()
            }
            ProtocolSocketInfo::Udp(_) => false,
        })?;
    let pid = socket.associated_pids.first().copied()?;
    let executable_path = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
        .map(|path| path.strip_suffix(" (deleted)").unwrap_or(&path).to_string())?;
    let script_path = collect_script
        .then(|| crate::firewall_prompt::command_interpreter_script(pid, &executable_path))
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

#[cfg(not(target_os = "linux"))]
fn application_identity_requirements(_config: &TlsInspectionConfig) -> (bool, bool) {
    (false, false)
}

#[cfg(not(target_os = "linux"))]
fn process_identity_for_tcp_flow(
    _process_local: SocketAddr,
    _remote: SocketAddr,
    _collect_script: bool,
    _collect_hashes: bool,
) -> Option<snm_core::TlsApplicationIdentity> {
    None
}

fn explicit_proxy_process_identity(
    client: &TcpStream,
    config: &TlsInspectionConfig,
) -> Option<snm_core::TlsApplicationIdentity> {
    let process_local = client.peer_addr().ok()?;
    let proxy_endpoint = client.local_addr().ok()?;
    let (script, hashes) = application_identity_requirements(config);
    process_identity_for_tcp_flow(process_local, proxy_endpoint, script, hashes)
}

fn transparent_proxy_process_identity(
    client: &TcpStream,
    original: SocketAddr,
    config: &TlsInspectionConfig,
) -> Option<snm_core::TlsApplicationIdentity> {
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
    config: TlsInspectionConfig,
    stats: Arc<TlsProxyStats>,
    leaf_issuer: Option<TlsLeafIssuer>,
    filter_runtime: FilterRuntime,
    transparent_only: bool,
) {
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
    let application = explicit_proxy_process_identity(&client, &config);
    let action = decision(&config, &host, port, application.as_ref());
    if action == TlsInspectionAction::Block {
        stats.blocked_total.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        return;
    }
    if let Some(reason) = adblock_block_reason(&filter_runtime, &host) {
        stats.blocked_total.fetch_add(1, Ordering::Relaxed);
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
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
        } else {
            stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
            pass_through(client, &host, port);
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
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
            } else {
                stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
                pass_through(client, &host, port);
            }
            return;
        };
        record_validated_tls_answer(&filter_runtime, &host, &upstream_sock);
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
            host,
            port,
            application.clone(),
            issuer,
            filter_runtime,
            config.store_headers,
            Arc::clone(&stats),
            upstream_conn,
            upstream_sock,
            upstream_close,
        );
        stats
            .active_inspected_connections
            .fetch_sub(1, Ordering::Relaxed);
        return;
    }

    stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
    pass_through(client, &host, port);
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

    if stream.local_addr().map_err(|e| e.to_string())?.is_ipv6() {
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

#[cfg(not(target_os = "linux"))]
fn original_destination(_stream: &TcpStream) -> Result<SocketAddr, String> {
    Err("transparent TLS redirection is currently implemented only on Linux nftables".into())
}

/// Parse the first TLS ClientHello without consuming bytes from the socket.
/// The parser reassembles handshake fragments across TLS records, but it is
/// intentionally limited to the first handshake message and never trusts the
/// SNI as a network fact beyond proxy policy selection.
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

    let body = &handshake[4..];
    let mut pos = 2 + 32;
    if body.len() < pos + 1 {
        return (true, None);
    }
    let session_len = usize::from(body[pos]);
    pos += 1 + session_len;
    if body.len() < pos + 2 {
        return (true, None);
    }
    let cipher_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2 + cipher_len;
    if body.len() < pos + 1 {
        return (true, None);
    }
    let compression_len = usize::from(body[pos]);
    pos += 1 + compression_len;
    if body.len() < pos + 2 {
        return (true, None);
    }
    let extensions_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if body.len() < pos + extensions_len {
        return (true, None);
    }
    let extensions_end = pos + extensions_len;
    while pos + 4 <= extensions_end {
        let kind = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + len > extensions_end {
            return (true, None);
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
            return (true, None);
        };
        let normalized = snm_core::normalize_tls_domain(name);
        if !normalized.is_empty() {
            return (true, Some(normalized));
        }
    }
    (true, None)
}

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
            pass_through_direct(client, original);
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
        Some("blocked by TLS inspection scope".to_string())
    } else {
        adblock_block_reason(&filter_runtime, &host)
    };
    if let Some(reason) = block_reason {
        stats.blocked_total.fetch_add(1, Ordering::Relaxed);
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
        } else {
            stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
            pass_through_direct(client, original);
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
            if !config.fail_closed {
                stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
                pass_through_direct(client, original);
            }
            return;
        };
        record_validated_tls_answer(&filter_runtime, &host, &upstream_sock);
        stats
            .active_inspected_connections
            .fetch_add(1, Ordering::Relaxed);
        mitm_connect_established(
            client,
            host,
            port,
            application.clone(),
            issuer,
            filter_runtime,
            config.store_headers,
            Arc::clone(&stats),
            upstream_conn,
            upstream_sock,
            upstream_close,
        );
        stats
            .active_inspected_connections
            .fetch_sub(1, Ordering::Relaxed);
        return;
    }
    stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
    pass_through_direct(client, original);
}

fn pass_through_direct(client: TcpStream, upstream: SocketAddr) {
    clear_socket_timeouts(&client);
    let Ok(server) = connect_tcp("", 0, Some(upstream)) else {
        return;
    };
    tunnel(client, server);
}

fn pass_through(mut client: TcpStream, host: &str, port: u16) {
    clear_socket_timeouts(&client);
    let Ok(server) = connect_tcp(host, port, None) else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
        return;
    };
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
    let mut selected = TlsInspectionAction::PassThrough;
    for entry in &config.scope {
        if !tls_scope_entry_matches(entry, host, port, application) {
            continue;
        }
        if entry.action == TlsInspectionAction::Block {
            return TlsInspectionAction::Block;
        }
        selected = entry.action;
    }
    selected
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

fn mitm_connect_established(
    client: TcpStream,
    host: String,
    port: u16,
    application: Option<snm_core::TlsApplicationIdentity>,
    issuer: TlsLeafIssuer,
    filter_runtime: FilterRuntime,
    store_headers: bool,
    stats: Arc<TlsProxyStats>,
    upstream_conn: ClientConnection,
    upstream_sock: TcpStream,
    upstream_close: TcpStream,
) {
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

    let first = {
        let downstream = Arc::clone(&downstream);
        let upstream = Arc::clone(&upstream);
        let downstream_close = downstream_close.try_clone().ok();
        let upstream_close = upstream_close.try_clone().ok();
        thread::spawn(move || {
            let inspector = HttpStreamInspector::new(
                host.clone(),
                filter_runtime,
                store_headers,
                stats,
                inspector_alpn.as_deref(),
            );
            copy_plaintext(downstream, upstream, Some(inspector));
            close_pair(downstream_close, upstream_close);
        })
    };
    let second = {
        let downstream = Arc::clone(&downstream);
        let upstream = Arc::clone(&upstream);
        thread::spawn(move || {
            copy_plaintext(upstream, downstream, None);
            close_pair(Some(downstream_close), Some(upstream_close));
        })
    };
    let _ = first.join();
    let _ = second.join();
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
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    if let Some(alpn) = alpn {
        config.alpn_protocols = vec![alpn];
    }
    let conn = ServerConnection::new(Arc::new(config)).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, client);
    for _ in 0..256 {
        if !tls.conn.is_handshaking() {
            break;
        }
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("client TLS handshake failed: {e}"))?;
    }
    if tls.conn.is_handshaking() {
        return Err("client TLS handshake did not complete".into());
    }
    let (conn, sock) = tls.into_parts();
    let close = sock.try_clone().map_err(|e| e.to_string())?;
    Ok((conn, sock, close))
}

fn connect_upstream_tls(
    host: &str,
    port: u16,
    alpn_protocols: Option<Vec<Vec<u8>>>,
    dial_addr: Option<SocketAddr>,
) -> Result<(ClientConnection, TcpStream, TcpStream), String> {
    let sock =
        connect_tcp(host, port, dial_addr).map_err(|e| format!("upstream connect failed: {e}"))?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(15)));
    let mut config = ClientConfig::with_platform_verifier()
        .map_err(|e| format!("platform TLS verifier unavailable: {e}"))?;
    if let Some(protocols) = alpn_protocols {
        config.alpn_protocols = protocols;
    }
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| "invalid upstream TLS server name".to_string())?;
    let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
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
    let close = sock.try_clone().map_err(|e| e.to_string())?;
    Ok((conn, sock, close))
}

struct TlsEndpointState {
    conn: Connection,
    sock: TcpStream,
}

fn copy_plaintext(
    src: Arc<Mutex<TlsEndpointState>>,
    dst: Arc<Mutex<TlsEndpointState>>,
    mut inspector: Option<HttpStreamInspector>,
) {
    let mut buf = [0u8; 16 * 1024];
    loop {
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
        if inspector
            .as_mut()
            .is_some_and(|inspector| inspector.feed(&buf[..n]))
        {
            if let Some(response) = inspector
                .as_ref()
                .and_then(HttpStreamInspector::forbidden_response)
            {
                write_tls_plaintext(&src, &response);
            }
            break;
        }
        let write_result = {
            let Ok(mut dst) = dst.lock() else { break };
            let TlsEndpointState { conn, sock } = &mut *dst;
            conn.writer()
                .write_all(&buf[..n])
                .and_then(|()| conn.complete_io(sock).map(|_| ()))
        };
        if write_result.is_err() {
            break;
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

fn adblock_block_reason(filter_runtime: &FilterRuntime, host: &str) -> Option<String> {
    let normalized = normalize_query_name(host)?;
    let decision = filter_runtime.protection_decision_normalized(&normalized);
    match decision {
        DomainDecision::Block(matched) => {
            let source = if matches!(
                matched.origin,
                snm_core::filter::FilterRuleOrigin::ThreatIntel
            ) {
                "threat-intelligence"
            } else {
                "adblock"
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
    if let Ok(mut endpoint) = endpoint.lock() {
        let TlsEndpointState { conn, sock } = &mut *endpoint;
        let _ = conn
            .writer()
            .write_all(bytes)
            .and_then(|()| conn.complete_io(sock).map(|_| ()));
    }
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

enum HttpStreamInspector {
    Http1(Http1StreamInspector),
    Http2(Http2StreamInspector),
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
            Self::Http2(Http2StreamInspector::new(core))
        } else {
            Self::Http1(core)
        }
    }

    fn feed(&mut self, data: &[u8]) -> bool {
        match self {
            Self::Http1(inspector) => inspector.feed(data),
            Self::Http2(inspector) => inspector.feed(data),
        }
    }

    fn forbidden_response(&self) -> Option<Vec<u8>> {
        match self {
            Self::Http1(_) => Some(
                b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 39\r\nConnection: close\r\n\r\nSpaceNetMon blocked this HTTP request.\n"
                    .to_vec(),
            ),
            Self::Http2(inspector) => inspector.forbidden_response(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum H2ReadState {
    Preface,
    FrameHeader,
    Payload,
}

struct H2FrameRead {
    length: usize,
    kind: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
    consumed: usize,
    capture: bool,
}

struct H2HeaderBlock {
    stream_id: u32,
    bytes: Vec<u8>,
}

struct Http2StreamInspector {
    recorder: Http1StreamInspector,
    decoder: hpack_patched::Decoder<'static>,
    state: H2ReadState,
    preface_pos: usize,
    header_bytes: Vec<u8>,
    frame: Option<H2FrameRead>,
    active_headers: Option<H2HeaderBlock>,
    blocked_stream_id: Option<u32>,
    protocol_done: bool,
}

impl Http2StreamInspector {
    const PREFACE: &'static [u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const MAX_HEADER_BLOCK: usize = 64 * 1024;

    fn new(recorder: Http1StreamInspector) -> Self {
        Self {
            recorder,
            decoder: hpack_patched::Decoder::new(),
            state: H2ReadState::Preface,
            preface_pos: 0,
            header_bytes: Vec::with_capacity(9),
            frame: None,
            active_headers: None,
            blocked_stream_id: None,
            protocol_done: false,
        }
    }

    /// Inspect HTTP/2 cleartext passively. Header blocks are decoded only when
    /// complete; DATA and control-frame payloads are consumed byte-for-byte
    /// without being stored.
    fn feed(&mut self, data: &[u8]) -> bool {
        if self.protocol_done {
            return false;
        }
        let mut pos = 0usize;
        while pos < data.len() {
            match self.state {
                H2ReadState::Preface => {
                    let expected = Self::PREFACE[self.preface_pos];
                    if data[pos] != expected {
                        self.protocol_done = true;
                        return false;
                    }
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
                        let capture = matches!(kind, 0x1 | 0x9);
                        self.frame = Some(H2FrameRead {
                            length,
                            kind,
                            flags,
                            stream_id,
                            payload: Vec::new(),
                            consumed: 0,
                            capture,
                        });
                        self.state = H2ReadState::Payload;
                    }
                }
                H2ReadState::Payload => {
                    let Some(frame) = self.frame.as_mut() else {
                        self.state = H2ReadState::FrameHeader;
                        continue;
                    };
                    let remaining = frame.length.saturating_sub(frame.consumed);
                    if remaining == 0 {
                        let frame = self.frame.take().unwrap();
                        self.state = H2ReadState::FrameHeader;
                        if self.finish_frame(frame) {
                            return true;
                        }
                        continue;
                    }
                    let take = remaining.min(data.len() - pos);
                    if frame.capture && frame.payload.len() < Self::MAX_HEADER_BLOCK {
                        let capacity = Self::MAX_HEADER_BLOCK - frame.payload.len();
                        frame
                            .payload
                            .extend_from_slice(&data[pos..pos + take.min(capacity)]);
                        if take > capacity {
                            // Losing part of a header block makes all later HPACK
                            // state unsafe to interpret. Stop inspecting rather
                            // than emitting incorrect metadata.
                            self.protocol_done = true;
                            return false;
                        }
                    }
                    frame.consume(take);
                    pos += take;
                    if frame.consumed == frame.length {
                        let frame = self.frame.take().unwrap();
                        self.state = H2ReadState::FrameHeader;
                        if self.finish_frame(frame) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn finish_frame(&mut self, frame: H2FrameRead) -> bool {
        const TYPE_HEADERS: u8 = 0x1;
        const TYPE_CONTINUATION: u8 = 0x9;
        const FLAG_END_HEADERS: u8 = 0x4;
        const FLAG_PADDED: u8 = 0x8;
        const FLAG_PRIORITY: u8 = 0x20;

        if frame.kind != TYPE_CONTINUATION && self.active_headers.is_some() {
            self.protocol_done = true;
            return false;
        }
        match frame.kind {
            TYPE_HEADERS => {
                if frame.stream_id == 0 || frame.stream_id % 2 == 0 {
                    self.protocol_done = true;
                    return false;
                }
                let mut payload = frame.payload.as_slice();
                let mut pad_len = 0usize;
                if frame.flags & FLAG_PADDED != 0 {
                    let Some((&pad, rest)) = payload.split_first() else {
                        self.protocol_done = true;
                        return false;
                    };
                    pad_len = usize::from(pad);
                    payload = rest;
                }
                if frame.flags & FLAG_PRIORITY != 0 {
                    if payload.len() < 5 {
                        self.protocol_done = true;
                        return false;
                    }
                    payload = &payload[5..];
                }
                if payload.len() < pad_len {
                    self.protocol_done = true;
                    return false;
                }
                let fragment = &payload[..payload.len() - pad_len];
                if frame.flags & FLAG_END_HEADERS != 0 {
                    self.decode_header_block(frame.stream_id, fragment)
                } else {
                    self.active_headers = Some(H2HeaderBlock {
                        stream_id: frame.stream_id,
                        bytes: fragment.to_vec(),
                    });
                    false
                }
            }
            TYPE_CONTINUATION => {
                let Some(mut active) = self.active_headers.take() else {
                    self.protocol_done = true;
                    return false;
                };
                if active.stream_id != frame.stream_id {
                    self.protocol_done = true;
                    return false;
                }
                if active.bytes.len() + frame.payload.len() > Self::MAX_HEADER_BLOCK {
                    self.protocol_done = true;
                    return false;
                }
                active.bytes.extend_from_slice(&frame.payload);
                if frame.flags & FLAG_END_HEADERS != 0 {
                    self.decode_header_block(active.stream_id, &active.bytes)
                } else {
                    self.active_headers = Some(active);
                    false
                }
            }
            _ => false,
        }
    }

    fn decode_header_block(&mut self, stream_id: u32, block: &[u8]) -> bool {
        let Ok(headers) = self.decoder.decode(block) else {
            self.protocol_done = true;
            return false;
        };
        let Some(request) = parse_h2_request_headers(&headers, self.recorder.store_headers) else {
            return false;
        };
        let blocked = self.recorder.record_request(&request);
        if blocked {
            self.blocked_stream_id = Some(stream_id);
        }
        blocked
    }

    fn forbidden_response(&self) -> Option<Vec<u8>> {
        let stream_id = self.blocked_stream_id?;
        // Literal-without-indexing does not mutate or depend on the downstream
        // HPACK dynamic table. Static-table name index 8 is `:status`.
        let payload = [0x08, 0x03, b'4', b'0', b'3'];
        let mut response = vec![
            0,
            0,
            payload.len() as u8,
            0x1, // HEADERS
            0x5, // END_HEADERS | END_STREAM
        ];
        response.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
        response.extend_from_slice(&payload);
        Some(response)
    }
}

impl H2FrameRead {
    fn consume(&mut self, take: usize) {
        self.consumed = self.consumed.saturating_add(take);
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

fn tunnel(client: TcpStream, server: TcpStream) {
    let Ok(mut client_read) = client.try_clone() else {
        return;
    };
    let Ok(mut server_write) = server.try_clone() else {
        return;
    };
    let writer = thread::spawn(move || {
        let _ = std::io::copy(&mut client_read, &mut server_write);
        let _ = server_write.shutdown(Shutdown::Write);
    });
    let mut server_read = server;
    let mut client_write = client;
    let _ = std::io::copy(&mut server_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Write);
    let _ = writer.join();
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let config = ClientConfig::builder()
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
        let mut config = ClientConfig::builder()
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
        let (_issuer, ca_pem, leaf_cert_pem, leaf_key_pem) = crate::tls::test_leaf_issuer();
        let cert_file = std::env::temp_dir().join(format!(
            "snm-test-roots-{}-{}.pem",
            std::process::id(),
            now_unix_ms()
        ));
        std::fs::write(&cert_file, ca_pem).unwrap();
        let old_cert_file = std::env::var_os("SSL_CERT_FILE");
        unsafe {
            std::env::set_var("SSL_CERT_FILE", &cert_file);
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let certs = rustls::pki_types::CertificateDer::pem_slice_iter(leaf_cert_pem.as_bytes())
                .map(|cert| cert.unwrap())
                .collect::<Vec<_>>();
            let key =
                rustls::pki_types::PrivateKeyDer::from_pem_slice(leaf_key_pem.as_bytes()).unwrap();
            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
            let (stream, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(Arc::new(config)).unwrap();
            let mut tls = StreamOwned::new(conn, stream);
            for _ in 0..256 {
                if !tls.conn.is_handshaking() {
                    break;
                }
                tls.conn.complete_io(&mut tls.sock).unwrap();
            }
            assert!(!tls.conn.is_handshaking());
        });
        let result = connect_upstream_tls("www.example.com", addr.port(), None, Some(addr));
        if let Some(old) = old_cert_file {
            unsafe {
                std::env::set_var("SSL_CERT_FILE", old);
            }
        } else {
            unsafe {
                std::env::remove_var("SSL_CERT_FILE");
            }
        }
        let _ = std::fs::remove_file(cert_file);
        result.unwrap_or_else(|e| panic!("upstream validation failed: {e}"));
        server.join().unwrap();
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
        assert!(!inspector.feed(b"GET /ind"));
        assert!(
            !inspector.feed(
                b"ex.html HTTP/1.1\r\nHost: Example.com:443\r\nAuthorization: secret\r\n\r\n"
            )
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
            assert!(!inspector.feed(&[*byte]));
        }
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 2);
        let entries = stats.recent_http_entries();
        assert_eq!(entries[0].target, "/after");
        assert_eq!(entries[1].target, "/chunked");
    }

    #[test]
    fn http1_parser_skips_fixed_and_chunked_bodies_before_pipelined_requests() {
        let (mut inspector, stats) = inspector(FilterRuntime::default());
        assert!(!inspector.feed(
            b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nWikiGET /next HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ));
        assert!(!inspector.feed(
            b"POST /chunked HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\nGET /after HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ));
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
        assert!(inspector.feed(b"GET /tracker HTTP/1.1\r\nHost: ads.example\r\n\r\n"));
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
        assert!(inspector.feed(b"GET /login HTTP/1.1\r\nHost: sub.evil.example\r\n\r\n"));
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
            assert!(!inspector.feed(request));
            assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn http1_token_methods_with_punctuation_are_parsed() {
        let (mut inspector, stats) = inspector(FilterRuntime::default());
        assert!(!inspector.feed(b"M-SEARCH * HTTP/1.1\r\nHost: example.com\r\n\r\n"));
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 1);
        assert_eq!(stats.recent_http_entries()[0].method, "M-SEARCH");
    }

    #[test]
    fn http1_forbidden_response_content_length_matches_body() {
        let inspector = HttpStreamInspector::new(
            "example.com".into(),
            FilterRuntime::default(),
            false,
            Arc::new(TlsProxyStats::default()),
            None,
        );
        let response = inspector.forbidden_response().unwrap();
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
        let mut block = vec![0x82]; // :method: GET, static table index 2
        block.extend_from_slice(&h2_literal_without_indexing(1, authority));
        let mut path_header = vec![0x04, path.len() as u8];
        path_header.extend_from_slice(path.as_bytes());
        let mut out = Http2StreamInspector::PREFACE.to_vec();
        out.extend_from_slice(&h2_frame(0x4, 0, 0, &[])); // client SETTINGS
        if split_block {
            out.extend_from_slice(&h2_frame(0x1, 0, 1, &block));
            out.extend_from_slice(&h2_frame(0x9, 0x4, 1, &path_header));
        } else {
            block.extend_from_slice(&path_header);
            out.extend_from_slice(&h2_frame(0x1, 0x4, 1, &block));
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
            assert!(!inspector.feed(&[*byte]));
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
            assert!(!inspector.feed(&[*byte]));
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
                assert!(!inspector.feed(&[*byte]));
            }
            if let HttpStreamInspector::Http2(h2) = &inspector {
                assert!(h2.protocol_done);
            } else {
                panic!("expected HTTP/2 inspector");
            }
        }
    }

    #[test]
    fn http2_host_blocked_by_adblock_rules_is_not_forwarded() {
        use snm_core::filter::{CompiledDomainIndex, FilterRuleOrigin, parse_filter_list};
        let parsed = parse_filter_list("||ads.example^\n", 7, FilterRuleOrigin::Subscription);
        let runtime = FilterRuntime::new(CompiledDomainIndex::compile(&parsed.domain_rules));
        let (mut inspector, stats) = h2_inspector(runtime);
        let bytes = h2_request_bytes("ads.example", "/tracker", false);
        let (last, prefix) = bytes.split_last().unwrap();
        for byte in prefix {
            assert!(!inspector.feed(&[*byte]));
        }
        assert!(inspector.feed(&[*last]));
        assert_eq!(stats.http_requests_total.load(Ordering::Relaxed), 1);
        assert_eq!(stats.http_blocked_total.load(Ordering::Relaxed), 1);
        let entries = stats.recent_http_entries();
        assert_eq!(entries[0].decision, "blocked");
        assert_eq!(entries[0].host, "ads.example");
        let response = inspector.forbidden_response().unwrap();
        assert_eq!(&response[..9], &[0, 0, 5, 0x1, 0x5, 0, 0, 0, 1]);
        assert_eq!(&response[9..], &[0x08, 0x03, b'4', b'0', b'3']);
        let mut decoder = hpack_patched::Decoder::new();
        let headers = decoder.decode(&response[9..]).unwrap();
        assert_eq!(headers, vec![(b":status".to_vec(), b"403".to_vec())]);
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

    #[cfg(target_os = "linux")]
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
        let config = TlsInspectionConfig::default();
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
            &TlsInspectionConfig::default(),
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
        let expected_script_hash = format!(
            "{:x}",
            sha2::Sha256::digest(std::fs::read(&script).unwrap())
        );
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
}
