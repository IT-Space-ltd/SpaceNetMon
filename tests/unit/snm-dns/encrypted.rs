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

fn unresponsive_config(address: SocketAddr, protocol: EncryptedDnsProtocol) -> EncryptedDnsConfig {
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
    let error = forward_dot(&example_query(), &server, Duration::from_millis(500), 0).unwrap_err();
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
    let error = forward_doh(&example_query(), &server, Duration::from_millis(500), 0).unwrap_err();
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

#[test]
fn doh_rejects_a_malformed_outgoing_dns_message_before_connecting() {
    let server = EncryptedDnsServer {
        name: "unreachable test resolver".into(),
        server_name: "dns.test".into(),
        address: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 9)),
        path: "/dns-query".into(),
    };
    let error = forward_doh(
        b"not a DNS wire message",
        &server,
        Duration::from_millis(50),
        0,
    )
    .unwrap_err();
    assert!(error.contains("invalid outgoing DNS message"), "{error}");
}

#[cfg(target_os = "linux")]
#[test]
fn dot_upstream_reset_during_handshake_is_a_bounded_error() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let socket = socket2::SockRef::from(&stream);
            let _ = socket.set_linger(Some(Duration::ZERO));
            drop(stream);
        }
    });
    let server = EncryptedDnsServer {
        name: "resetting test resolver".into(),
        server_name: "dns.test".into(),
        address,
        path: "/dns-query".into(),
    };
    let error = forward_dot(&example_query(), &server, Duration::from_millis(500), 0).unwrap_err();
    assert!(!error.is_empty());
}
