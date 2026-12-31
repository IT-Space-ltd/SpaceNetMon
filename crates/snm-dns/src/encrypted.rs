use futures_util::StreamExt;
use hickory_net::h2::HttpsClientStream;
use hickory_net::runtime::{
    DnsTcpStream, RuntimeProvider, TokioHandle, TokioRuntimeProvider, TokioTime,
};
use hickory_net::xfer::DnsRequestSender;
use hickory_proto::op::DnsRequest;
use rustls::client::ClientConnection;
use rustls::{ClientConfig, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use snm_core::{EncryptedDnsConfig, EncryptedDnsProtocol, EncryptedDnsServer};
use std::cell::OnceCell;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead as _, AsyncWrite as _, ReadBuf};
use tokio::net::{TcpSocket, TcpStream as TokioTcpStream};

pub struct EncryptedUpstreamResponse {
    pub packet: Vec<u8>,
    pub server_name: String,
    pub server_label: String,
    pub protocol: EncryptedDnsProtocol,
    pub latency_ms: u64,
}

fn root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

#[allow(deprecated)]
fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn tls_config(alpn: &[u8]) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("ring provider supports the default TLS versions")
        .with_root_certificates(root_store())
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(config)
}

fn dot_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| tls_config(b"dot")))
}

fn doh_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| tls_config(b"h2")))
}

/// Tokio TCP stream adapted to hickory's runtime traits. A local implementation
/// is used instead of hickory's convenience adapter so the socket can receive
/// the resolver's DNS-bypass packet mark before the TCP connect starts.
struct MarkedTokioTcpStream(TokioTcpStream);

impl futures_util::io::AsyncRead for MarkedTokioTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut read_buf = ReadBuf::new(buf);
        let polled = Pin::new(&mut self.0).poll_read(cx, &mut read_buf);
        polled.map_ok(|_| read_buf.filled().len())
    }
}

impl futures_util::io::AsyncWrite for MarkedTokioTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl DnsTcpStream for MarkedTokioTcpStream {
    type Time = TokioTime;
}

/// Tokio provider used only for DoH connections. It preserves hickory's normal
/// runtime behavior while adding the one SpaceNetMon-specific socket option the
/// generic provider cannot express: the DNS-bypass upstream SO_MARK. Without
/// this, a custom DoH server on port 853 would be cut off by the bypass rejects
/// even though the same mark already protects DoT and plaintext upstreams.
#[derive(Clone)]
struct MarkedTokioRuntimeProvider {
    inner: TokioRuntimeProvider,
    upstream_mark: u32,
}

impl MarkedTokioRuntimeProvider {
    fn new(upstream_mark: u32) -> Self {
        Self {
            inner: TokioRuntimeProvider::new(),
            upstream_mark,
        }
    }
}

impl RuntimeProvider for MarkedTokioRuntimeProvider {
    type Handle = TokioHandle;
    type Timer = TokioTime;
    type Udp = tokio::net::UdpSocket;
    type Tcp = MarkedTokioTcpStream;

    fn create_handle(&self) -> Self::Handle {
        self.inner.create_handle()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        wait_for: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = Result<Self::Tcp, io::Error>>>> {
        let upstream_mark = self.upstream_mark;
        Box::pin(async move {
            let socket = match server_addr {
                SocketAddr::V4(_) => TcpSocket::new_v4(),
                SocketAddr::V6(_) => TcpSocket::new_v6(),
            }?;
            if let Some(bind_addr) = bind_addr {
                socket.bind(bind_addr)?;
            }
            socket.set_nodelay(true)?;
            crate::resolver::apply_upstream_mark(&socket, upstream_mark)?;
            let connect = socket.connect(server_addr);
            let wait_for = wait_for.unwrap_or(Duration::from_secs(5));
            match tokio::time::timeout(wait_for, connect).await {
                Ok(Ok(socket)) => Ok(MarkedTokioTcpStream(socket)),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TCP connect timed out",
                )),
            }
        })
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = Result<Self::Udp, io::Error>>>> {
        self.inner.bind_udp(local_addr, server_addr)
    }
}

fn connect_tls(
    server: &EncryptedDnsServer,
    protocol: EncryptedDnsProtocol,
    timeout: Duration,
    upstream_mark: u32,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    if server.server_name.trim().is_empty() || server.server_name.len() > 253 {
        return Err(format!("{} has an invalid TLS server name", server.name));
    }
    let stream = crate::resolver::connect_tcp_upstream(server.address, timeout, upstream_mark)
        .map_err(|e| format!("cannot connect to {}: {e}", server.address))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|_| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| format!("cannot configure TLS socket timeouts: {e}"))?;
    let server_name = ServerName::try_from(server.server_name.clone())
        .map_err(|_| format!("{} is not a valid TLS server name", server.server_name))?;
    let config = match protocol {
        EncryptedDnsProtocol::Tls => dot_config(),
        EncryptedDnsProtocol::Https => doh_config(),
    };
    let connection = ClientConnection::new(config, server_name)
        .map_err(|e| format!("cannot create TLS connection: {e}"))?;
    Ok(StreamOwned::new(connection, stream))
}

fn forward_dot(
    packet: &[u8],
    server: &EncryptedDnsServer,
    timeout: Duration,
    upstream_mark: u32,
) -> Result<Vec<u8>, String> {
    if packet.len() > u16::MAX as usize {
        return Err("DNS query exceeds the TCP length limit".into());
    }
    let mut tls = connect_tls(server, EncryptedDnsProtocol::Tls, timeout, upstream_mark)?;
    let len = (packet.len() as u16).to_be_bytes();
    tls.write_all(&len)
        .and_then(|_| tls.write_all(packet))
        .map_err(|e| format!("DNS-over-TLS write failed: {e}"))?;
    tls.flush()
        .map_err(|e| format!("DNS-over-TLS flush failed: {e}"))?;
    let mut len_buf = [0u8; 2];
    tls.read_exact(&mut len_buf)
        .map_err(|e| format!("DNS-over-TLS response length read failed: {e}"))?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err("DNS-over-TLS server returned an empty response".into());
    }
    let mut response = vec![0u8; len];
    tls.read_exact(&mut response)
        .map_err(|e| format!("DNS-over-TLS response read failed: {e}"))?;
    Ok(response)
}

fn valid_doh_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 512
        && !path
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
}

fn forward_doh(
    packet: &[u8],
    server: &EncryptedDnsServer,
    timeout: Duration,
    upstream_mark: u32,
) -> Result<Vec<u8>, String> {
    if !valid_doh_path(&server.path) {
        return Err(format!("{} has an invalid DoH path", server.name));
    }
    if server.server_name.trim().is_empty() || server.server_name.len() > 253 {
        return Err(format!("{} has an invalid TLS server name", server.name));
    }
    let query = hickory_proto::op::Message::from_vec(packet)
        .map_err(|e| format!("invalid outgoing DNS message: {e}"))?;
    let original_id = query.metadata.id;
    thread_local! {
        static DOH_RUNTIME: OnceCell<tokio::runtime::Runtime> = const { OnceCell::new() };
    }
    DOH_RUNTIME.with(|cell| {
        let runtime = cell.get_or_init(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .enable_io()
                .build()
                .expect("DoH tokio runtime")
        });
        runtime.block_on(async {
            let builder = HttpsClientStream::builder(
                doh_config(),
                MarkedTokioRuntimeProvider::new(upstream_mark),
            );
            let connect = builder.build(
                server.address,
                server.server_name.clone().into(),
                server.path.clone().into(),
            );
            let mut stream = tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| format!("DoH connection to {} timed out", server.address))?
                .map_err(|e| format!("DoH connection to {} failed: {e}", server.address))?;
            let mut responses = Box::pin(stream.send_message(DnsRequest::from(query)));
            let response = tokio::time::timeout(timeout, responses.next())
                .await
                .map_err(|_| "DoH response timed out".to_string())?
                .ok_or_else(|| "DoH server closed the response stream".to_string())?
                .map_err(|e| format!("DoH response failed: {e}"))?;
            let mut message = hickory_proto::op::Message::from(response);
            message.metadata.id = original_id;
            message
                .to_vec()
                .map_err(|e| format!("cannot encode DoH DNS response: {e}"))
        })
    })
}

pub fn encrypted_exception_matches(name: &str, exceptions: &[String]) -> bool {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return false;
    }
    exceptions.iter().any(|exception| {
        let exception = exception
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        !exception.is_empty() && (name == exception || name.ends_with(&format!(".{exception}")))
    })
}

/// `upstream_mark` is the Linux packet mark the resolver applies to upstream
/// sockets while DNS-bypass enforcement is active (0 = unmarked). It is
/// installed before the TCP SYN for both DoT and DoH; the port-853 bypass
/// rejects would otherwise cut off encrypted upstreams, including custom DoH
/// servers explicitly configured on that port.
pub fn forward_encrypted_upstream(
    packet: &[u8],
    config: &EncryptedDnsConfig,
    upstream_mark: u32,
) -> Result<EncryptedUpstreamResponse, String> {
    if config.servers.is_empty() {
        return Err("encrypted DNS is enabled but no encrypted resolver is configured".into());
    }
    let timeout = Duration::from_millis(config.failover_timeout_ms.clamp(250, 10_000) as u64);
    let mut errors = Vec::new();
    for server in config.servers.iter().take(2) {
        let started = Instant::now();
        let result = match config.protocol {
            EncryptedDnsProtocol::Tls => forward_dot(packet, server, timeout, upstream_mark),
            EncryptedDnsProtocol::Https => forward_doh(packet, server, timeout, upstream_mark),
        };
        match result {
            Ok(packet) => {
                return Ok(EncryptedUpstreamResponse {
                    packet,
                    server_name: server.server_name.clone(),
                    server_label: server.name.clone(),
                    protocol: config.protocol,
                    latency_ms: started.elapsed().as_millis() as u64,
                });
            }
            Err(e) => errors.push(format!("{}: {e}", server.name)),
        }
    }
    Err(errors.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_exceptions_match_exact_names_and_subdomains_only() {
        let exceptions = vec!["lan".into(), "corp.example".into()];
        assert!(encrypted_exception_matches("printer.lan", &exceptions));
        assert!(encrypted_exception_matches("vpn.corp.example", &exceptions));
        assert!(encrypted_exception_matches("corp.example", &exceptions));
        assert!(!encrypted_exception_matches("notcorp.example", &exceptions));
        assert!(!encrypted_exception_matches("example.com", &exceptions));
    }

    fn example_query() -> Vec<u8> {
        let mut request = hickory_proto::op::Message::new(
            1234,
            hickory_proto::op::MessageType::Query,
            hickory_proto::op::OpCode::Query,
        );
        request.metadata.recursion_desired = true;
        request.add_query(hickory_proto::op::Query::query(
            hickory_proto::rr::Name::from_ascii("example.com.").unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        request.to_vec().unwrap()
    }

    fn unresponsive_tcp_server() -> SocketAddr {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                std::thread::sleep(Duration::from_secs(2));
                drop(stream);
            }
        });
        address
    }

    fn unresponsive_config(
        address: SocketAddr,
        protocol: EncryptedDnsProtocol,
    ) -> EncryptedDnsConfig {
        EncryptedDnsConfig {
            enabled: true,
            protocol,
            servers: vec![EncryptedDnsServer {
                name: "unresponsive test resolver".into(),
                server_name: "dns.test".into(),
                address,
                path: "/dns-query".into(),
            }],
            failover_timeout_ms: 250,
            ..EncryptedDnsConfig::default()
        }
    }

    #[test]
    fn dot_server_that_never_responds_fails_within_bounded_timeout() {
        let config = unresponsive_config(unresponsive_tcp_server(), EncryptedDnsProtocol::Tls);
        let started = Instant::now();
        let error = match forward_encrypted_upstream(&example_query(), &config, 0) {
            Err(error) => error,
            Ok(_) => panic!("unresponsive encrypted resolver unexpectedly answered"),
        };
        assert!(!error.is_empty());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "unresponsive DoT server was not bounded: {error}"
        );
    }

    #[test]
    fn doh_server_that_never_responds_times_out_boundedly() {
        let config = unresponsive_config(unresponsive_tcp_server(), EncryptedDnsProtocol::Https);
        let started = Instant::now();
        let error = match forward_encrypted_upstream(&example_query(), &config, 0) {
            Err(error) => error,
            Ok(_) => panic!("unresponsive encrypted resolver unexpectedly answered"),
        };
        assert!(
            error.contains("timed out"),
            "unexpected unresponsive DoH error: {error}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "unresponsive DoH server was not bounded: {error}"
        );
    }

    #[test]
    #[ignore = "requires network access to Cloudflare"]
    fn cloudflare_dot_roundtrip() {
        let config = EncryptedDnsConfig {
            enabled: true,
            protocol: EncryptedDnsProtocol::Tls,
            ..EncryptedDnsConfig::default()
        };
        let response = forward_encrypted_upstream(&example_query(), &config, 0).unwrap();
        let message = hickory_proto::op::Message::from_vec(&response.packet).unwrap();
        assert_eq!(message.metadata.id, 1234);
        assert!(!message.answers.is_empty());
    }

    #[test]
    #[ignore = "requires network access to Cloudflare"]
    fn encrypted_failover_uses_secondary_resolver() {
        let mut config = EncryptedDnsConfig {
            enabled: true,
            protocol: EncryptedDnsProtocol::Tls,
            ..EncryptedDnsConfig::default()
        };
        config.servers[0].address = "127.0.0.1:9".parse().unwrap();
        let response = forward_encrypted_upstream(&example_query(), &config, 0).unwrap();
        assert_eq!(response.server_label, "Cloudflare secondary");
        let message = hickory_proto::op::Message::from_vec(&response.packet).unwrap();
        assert_eq!(message.metadata.id, 1234);
        assert!(!message.answers.is_empty());
    }

    #[test]
    #[ignore = "requires network access to Cloudflare"]
    fn cloudflare_doh_roundtrip() {
        let mut config = EncryptedDnsConfig {
            enabled: true,
            protocol: EncryptedDnsProtocol::Https,
            ..EncryptedDnsConfig::default()
        };
        for server in &mut config.servers {
            server.address.set_port(443);
        }
        let response = forward_encrypted_upstream(&example_query(), &config, 0).unwrap();
        let message = hickory_proto::op::Message::from_vec(&response.packet).unwrap();
        assert_eq!(message.metadata.id, 1234);
        assert!(!message.answers.is_empty());
    }

    #[test]
    fn marked_tokio_stream_and_runtime_provider_perform_loopback_io() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener =
                tokio::net::TcpListener::bind(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)))
                    .await
                    .unwrap();
            let address = listener.local_addr().unwrap();
            let provider = MarkedTokioRuntimeProvider::new(0);
            let _handle = provider.create_handle();
            let connect = provider.connect_tcp(address, None, Some(Duration::from_secs(2)));
            let accept = listener.accept();
            let (connected, accepted) = futures_util::future::join(connect, accept).await;
            let mut marked = connected.unwrap();
            let (mut server, _) = accepted.unwrap();

            use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

            marked.write_all(b"ping").await.unwrap();
            let mut received = [0u8; 4];
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"ping");
            server.write_all(b"pong").await.unwrap();
            let mut reply = [0u8; 4];
            marked.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
            marked.close().await.unwrap();

            let udp = provider
                .bind_udp(
                    SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
                    address,
                )
                .await
                .unwrap();
            assert_ne!(udp.local_addr().unwrap().port(), 0);
        });
    }

    #[test]
    fn tls_server_name_syntax_is_rejected_before_any_handshake() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = EncryptedDnsServer {
            name: "invalid-name test resolver".into(),
            server_name: "not a valid dns name!".into(),
            address,
            path: "/dns-query".into(),
        };
        let error = connect_tls(
            &server,
            EncryptedDnsProtocol::Tls,
            Duration::from_millis(250),
            0,
        )
        .unwrap_err();
        assert!(error.contains("not a valid TLS server name"), "{error}");
        drop(listener);
    }

    #[test]
    fn dot_server_closing_immediately_produces_a_bounded_io_error() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                drop(stream);
            }
        });
        let server = EncryptedDnsServer {
            name: "closing test resolver".into(),
            server_name: "dns.test".into(),
            address,
            path: "/dns-query".into(),
        };
        let error =
            forward_dot(&example_query(), &server, Duration::from_millis(500), 0).unwrap_err();
        assert!(!error.is_empty());
    }

    #[test]
    fn doh_server_closing_immediately_produces_a_bounded_io_error() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                drop(stream);
            }
        });
        let server = EncryptedDnsServer {
            name: "closing test resolver".into(),
            server_name: "dns.test".into(),
            address,
            path: "/dns-query".into(),
        };
        let error =
            forward_doh(&example_query(), &server, Duration::from_millis(500), 0).unwrap_err();
        assert!(!error.is_empty());
    }

    #[test]
    fn doh_paths_must_be_absolute_bounded_and_free_of_controls() {
        assert!(valid_doh_path("/dns-query"));
        assert!(!valid_doh_path("dns-query"));
        assert!(!valid_doh_path("/dns query"));
        assert!(!valid_doh_path("/dns\nquery"));
        assert!(!valid_doh_path(&format!("/{}", "x".repeat(512))));
    }
}
