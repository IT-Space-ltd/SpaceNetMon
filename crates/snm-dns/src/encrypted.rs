use futures_util::StreamExt;
use hickory_net::h2::HttpsClientStream;
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::xfer::DnsRequestSender;
use hickory_proto::op::DnsRequest;
use rustls::client::ClientConnection;
use rustls::{ClientConfig, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use snm_core::{EncryptedDnsConfig, EncryptedDnsProtocol, EncryptedDnsServer};
use std::cell::OnceCell;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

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

fn tls_config(alpn: &[u8]) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder()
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
            let builder = HttpsClientStream::builder(doh_config(), TokioRuntimeProvider::new());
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
/// sockets while DNS-bypass enforcement is active (0 = unmarked). DoT TCP
/// connections to port 853 need it before the SYN; DoH upstreams stay
/// permitted through the essential-upstream accept on their own address/port.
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
            EncryptedDnsProtocol::Https => forward_doh(packet, server, timeout),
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

/// `upstream_mark` must carry the resolver's DNS-bypass mark so a manual test
/// can still reach a port-853 DoT upstream while the bypass rejects are
/// installed (port-443 DoH upstreams are already covered by essential accepts).
pub fn test_encrypted_dns(
    config: &EncryptedDnsConfig,
    upstream_mark: u32,
) -> Result<String, String> {
    let mut request = hickory_proto::op::Message::new(
        0x5eed,
        hickory_proto::op::MessageType::Query,
        hickory_proto::op::OpCode::Query,
    );
    request.metadata.recursion_desired = true;
    request.add_query(hickory_proto::op::Query::query(
        hickory_proto::rr::Name::from_ascii("example.com.").map_err(|e| e.to_string())?,
        hickory_proto::rr::RecordType::A,
    ));
    let packet = request.to_vec().map_err(|e| e.to_string())?;
    let response = forward_encrypted_upstream(&packet, config, upstream_mark)?;
    let message = hickory_proto::op::Message::from_vec(&response.packet)
        .map_err(|e| format!("encrypted resolver returned an invalid DNS response: {e}"))?;
    if message.metadata.id != 0x5eed || message.answers.is_empty() {
        return Err("encrypted resolver returned a mismatched or empty test response".into());
    }
    Ok(format!(
        "{} via {} in {} ms",
        response.server_label,
        response.protocol.as_str(),
        response.latency_ms
    ))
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
}
