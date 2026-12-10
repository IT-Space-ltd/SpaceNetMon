use crate::tls::TlsLeafIssuer;
use rustls::client::ClientConnection;
use rustls::pki_types::ServerName;
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, Connection, ServerConfig, ServerConnection, StreamOwned};
use rustls_platform_verifier::ConfigVerifierExt;
use snm_core::filter::{DomainDecision, normalize_query_name};
use snm_core::{
    TlsHttpMetadataEntry, TlsInspectionAction, TlsInspectionConfig, TlsInspectionScopeKind,
    tls_domain_matches,
};
use snm_dns::resolver::FilterRuntime;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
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
    shutdown: Arc<AtomicBool>,
}

impl TlsProxyControl {
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.endpoint);
    }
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
    let endpoint = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .to_string();
    let shutdown = Arc::new(AtomicBool::new(false));
    let thread_shutdown = Arc::clone(&shutdown);
    thread::spawn(move || {
        proxy_loop(
            listener,
            config,
            stats,
            leaf_issuer,
            filter_runtime,
            thread_shutdown,
        )
    });
    Ok(TlsProxyControl { endpoint, shutdown })
}

fn proxy_loop(
    listener: TcpListener,
    config: TlsInspectionConfig,
    stats: Arc<TlsProxyStats>,
    leaf_issuer: Option<TlsLeafIssuer>,
    filter_runtime: FilterRuntime,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let config = config.clone();
                let stats = Arc::clone(&stats);
                let leaf_issuer = leaf_issuer.clone();
                let filter_runtime = filter_runtime.clone();
                thread::spawn(move || {
                    handle_client(stream, config, stats, leaf_issuer, filter_runtime)
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

fn handle_client(
    mut client: TcpStream,
    config: TlsInspectionConfig,
    stats: Arc<TlsProxyStats>,
    leaf_issuer: Option<TlsLeafIssuer>,
    filter_runtime: FilterRuntime,
) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(15)));
    let Ok(head) = read_head(&mut client) else {
        return;
    };
    let Some((host, port)) = parse_connect(&head) else {
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n");
        return;
    };
    let action = decision(&config, &host, port);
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

    if action == TlsInspectionAction::Inspect
        && !never_intercepted
        && let Some(issuer) = leaf_issuer
    {
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        if preflight_upstream_tls(&host, port).is_ok() {
            stats
                .active_inspected_connections
                .fetch_add(1, Ordering::Relaxed);
            mitm_connect(
                client,
                host,
                port,
                issuer,
                filter_runtime,
                config.store_headers,
                Arc::clone(&stats),
            );
            stats
                .active_inspected_connections
                .fetch_sub(1, Ordering::Relaxed);
        } else if config.fail_closed {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
        } else {
            stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
            pass_through(client, &host, port);
        }
        return;
    }

    stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
    pass_through(client, &host, port);
}

fn pass_through(mut client: TcpStream, host: &str, port: u16) {
    let Ok(server) = TcpStream::connect((host, port)) else {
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

fn decision(config: &TlsInspectionConfig, host: &str, port: u16) -> TlsInspectionAction {
    let mut selected = TlsInspectionAction::PassThrough;
    for entry in &config.scope {
        if !entry.enabled
            || entry.kind != TlsInspectionScopeKind::Domain
            || !tls_domain_matches(&entry.value, host)
            || (!entry.ports.is_empty()
                && !entry
                    .ports
                    .iter()
                    .any(|range| range.start <= port && port <= range.end))
        {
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
}

impl ResolvesServerCert for DynamicResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = client_hello
            .server_name()
            .unwrap_or(self.connect_host.as_str())
            .to_string();
        self.issuer.issue_certified_key(&host, self.port).ok()
    }
}

fn mitm_connect(
    client: TcpStream,
    host: String,
    port: u16,
    issuer: TlsLeafIssuer,
    filter_runtime: FilterRuntime,
    store_headers: bool,
    stats: Arc<TlsProxyStats>,
) {
    let Ok((downstream_conn, downstream_sock, downstream_close)) =
        accept_client_tls(client, &host, port, issuer)
    else {
        return;
    };
    let alpn = downstream_conn
        .alpn_protocol()
        .map(|protocol| protocol.to_vec());
    let Ok((upstream_conn, upstream_sock, upstream_close)) =
        connect_upstream_tls(&host, port, alpn)
    else {
        return;
    };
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
            let inspector =
                HttpStreamInspector::new(host.clone(), filter_runtime, store_headers, stats);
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
    issuer: TlsLeafIssuer,
) -> Result<(ServerConnection, TcpStream, TcpStream), String> {
    let resolver = DynamicResolver {
        issuer,
        connect_host: connect_host.to_string(),
        port,
    };
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    let conn = ServerConnection::new(Arc::new(config)).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, client);
    tls.flush()
        .map_err(|e| format!("client TLS handshake failed: {e}"))?;
    if tls.conn.is_handshaking() {
        return Err("client TLS handshake did not complete".into());
    }
    let (conn, sock) = tls.into_parts();
    let close = sock.try_clone().map_err(|e| e.to_string())?;
    Ok((conn, sock, close))
}

fn preflight_upstream_tls(host: &str, port: u16) -> Result<(), String> {
    connect_upstream_tls(host, port, None).map(|_| ())
}

fn connect_upstream_tls(
    host: &str,
    port: u16,
    alpn: Option<Vec<u8>>,
) -> Result<(ClientConnection, TcpStream, TcpStream), String> {
    let sock =
        TcpStream::connect((host, port)).map_err(|e| format!("upstream connect failed: {e}"))?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(15)));
    let mut config = ClientConfig::with_platform_verifier()
        .map_err(|e| format!("platform TLS verifier unavailable: {e}"))?;
    if let Some(alpn) = alpn {
        config.alpn_protocols = vec![alpn];
    }
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| "invalid upstream TLS server name".to_string())?;
    let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, sock);
    tls.flush()
        .map_err(|e| format!("upstream TLS validation failed: {e}"))?;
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
            write_tls_plaintext(
                &src,
                b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 40\r\nConnection: close\r\n\r\nSpaceNetMon blocked this HTTP request.\n",
            );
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
    if !filter_runtime.filtering_active() {
        return None;
    }
    let normalized = normalize_query_name(host)?;
    let decision = filter_runtime.index().decide_normalized(&normalized);
    match decision {
        DomainDecision::Block(matched) => Some(format!(
            "blocked by {:?} adblock rule {:?} (line {})",
            matched.origin, matched.pattern, matched.line
        )),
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

struct HttpStreamInspector {
    state: HttpParseState,
    head: Vec<u8>,
    line: Vec<u8>,
    connect_host: String,
    filter_runtime: FilterRuntime,
    store_headers: bool,
    stats: Arc<TlsProxyStats>,
}

impl HttpStreamInspector {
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
    /// considered. HTTP/2 cleartext is deliberately not interpreted here.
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
        || method.len() < 3
        || method.len() > 16
        || !method.bytes().all(|b| b.is_ascii_uppercase())
        || target.is_empty()
        || target.len() > 8192
    {
        return None;
    }
    let mut host = String::new();
    let mut content_length = 0_u64;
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
            "host" if host.is_empty() => host = normalize_http_host(value),
            "content-length" if content_length == 0 => {
                content_length = value.parse::<u64>().unwrap_or(0);
            }
            "transfer-encoding" => {
                chunked = chunked || value.to_ascii_lowercase().contains("chunked");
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
            HttpStreamInspector::new("example.com".into(), runtime, true, Arc::clone(&stats)),
            stats,
        )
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
}
