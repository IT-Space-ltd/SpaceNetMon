use snm_core::{
    TlsInspectionAction, TlsInspectionConfig, TlsInspectionScopeKind, tls_domain_matches,
};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

#[derive(Default)]
pub struct TlsProxyStats {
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
    thread::spawn(move || proxy_loop(listener, config, stats, thread_shutdown));
    Ok(TlsProxyControl { endpoint, shutdown })
}

fn proxy_loop(
    listener: TcpListener,
    config: TlsInspectionConfig,
    stats: Arc<TlsProxyStats>,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let config = config.clone();
                let stats = Arc::clone(&stats);
                thread::spawn(move || handle_client(stream, config, stats));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

fn handle_client(mut client: TcpStream, config: TlsInspectionConfig, stats: Arc<TlsProxyStats>) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let Ok(head) = read_head(&mut client) else {
        return;
    };
    let Some((host, port)) = parse_connect(&head) else {
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n");
        return;
    };
    if decision(&config, &host, port) == TlsInspectionAction::Block {
        stats.blocked_total.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        return;
    }
    if config
        .effective_never_intercept()
        .iter()
        .any(|domain| tls_domain_matches(domain, &host))
    {
        stats.never_intercept_total.fetch_add(1, Ordering::Relaxed);
    } else {
        // Until the MITM engine is enabled, all non-blocked CONNECT traffic is
        // tunneled byte-for-byte. Nothing is decrypted, logged, or stored.
        stats.passed_through_total.fetch_add(1, Ordering::Relaxed);
    }
    let Ok(server) = TcpStream::connect((host.as_str(), port)) else {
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
