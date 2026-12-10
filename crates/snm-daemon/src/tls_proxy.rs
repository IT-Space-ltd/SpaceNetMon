use crate::tls::TlsLeafIssuer;
use rustls::client::ClientConnection;
use rustls::pki_types::ServerName;
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, Connection, ServerConfig, ServerConnection, StreamOwned};
use rustls_platform_verifier::ConfigVerifierExt;
use snm_core::{
    TlsInspectionAction, TlsInspectionConfig, TlsInspectionScopeKind, tls_domain_matches,
};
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
    thread::spawn(move || proxy_loop(listener, config, stats, leaf_issuer, thread_shutdown));
    Ok(TlsProxyControl { endpoint, shutdown })
}

fn proxy_loop(
    listener: TcpListener,
    config: TlsInspectionConfig,
    stats: Arc<TlsProxyStats>,
    leaf_issuer: Option<TlsLeafIssuer>,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let config = config.clone();
                let stats = Arc::clone(&stats);
                let leaf_issuer = leaf_issuer.clone();
                thread::spawn(move || handle_client(stream, config, stats, leaf_issuer));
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
            mitm_connect(client, host, port, issuer);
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

fn mitm_connect(client: TcpStream, host: String, port: u16, issuer: TlsLeafIssuer) {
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
            copy_plaintext(downstream, upstream);
            close_pair(downstream_close, upstream_close);
        })
    };
    let second = {
        let downstream = Arc::clone(&downstream);
        let upstream = Arc::clone(&upstream);
        thread::spawn(move || {
            copy_plaintext(upstream, downstream);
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

fn copy_plaintext(src: Arc<Mutex<TlsEndpointState>>, dst: Arc<Mutex<TlsEndpointState>>) {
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
