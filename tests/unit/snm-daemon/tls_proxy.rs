use super::*;

static TEST_PLATFORM_EXTRA_ROOT: Mutex<Option<rustls::pki_types::CertificateDer<'static>>> =
    Mutex::new(None);

pub(super) fn test_platform_extra_root() -> Option<rustls::pki_types::CertificateDer<'static>> {
    TEST_PLATFORM_EXTRA_ROOT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

fn set_test_platform_extra_root(root: Option<rustls::pki_types::CertificateDer<'static>>) {
    *TEST_PLATFORM_EXTRA_ROOT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = root;
}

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
    let (issuer, ca_pem) = crate::tls::test_support::test_ca_issuer();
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

fn spawn_tls_upstream(cert_pem: String, key_pem: String) -> (SocketAddr, thread::JoinHandle<bool>) {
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
    let (issuer, ca_pem, _, _) = crate::tls::test_support::test_leaf_issuer();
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
    let (issuer, ca_pem, _, _) = crate::tls::test_support::test_leaf_issuer();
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
            .filter(b"ex.html HTTP/1.1\r\nHost: Example.com:443\r\nAuthorization: secret\r\n\r\n")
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
        0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90,
        0xf4, 0xff,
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
                prop_assert!(h2.blocked_streams.len() <= Http2StreamInspector::MAX_BLOCKED_STREAMS);
                if let Some(frame) = &h2.frame {
                    prop_assert!(frame.payload.len() <= Http2StreamInspector::MAX_HEADER_BLOCK);
                }
                if let Some(block) = &h2.block {
                    prop_assert!(block.fragment.len() <= Http2StreamInspector::MAX_HEADER_BLOCK);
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
    let (issuer, _, _, _) = crate::tls::test_support::test_leaf_issuer();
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
    let (issuer, _, _, _) = crate::tls::test_support::test_leaf_issuer();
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
    let (endpoint, listener_control) = spawn_test_lan_accept_loop(config, acl, Arc::clone(&stats));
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
        snm_fw::tls_process::canonical_identity_path(&std::env::current_exe().unwrap()).unwrap();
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
    let (issuer, _, _, _) = crate::tls::test_support::test_leaf_issuer();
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
    let (issuer, _, _, _) = crate::tls::test_support::test_leaf_issuer();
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
        .write_all(format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n").as_bytes())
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
        .write_all(format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n").as_bytes())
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
    let (issuer, ca_pem, _, _) = crate::tls::test_support::test_leaf_issuer();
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

#[test]
fn shutdown_signal_recovers_from_poisoned_state_instead_of_hanging() {
    let signal = ShutdownSignal::new();
    let inner = Arc::clone(&signal.inner);
    let poisoned = thread::spawn(move || {
        let _guard = inner.signaled.lock().unwrap();
        panic!("intentional test poison");
    })
    .join();
    assert!(poisoned.is_err());
    assert!(!signal.wait_timeout(Duration::from_millis(1)));
    signal.trigger();
    assert!(signal.wait_timeout(Duration::from_millis(1)));
}

fn lan_binding(interface: &str, address: &str) -> snm_core::TlsLanProxyBinding {
    snm_core::TlsLanProxyBinding {
        interface: interface.into(),
        address: address.into(),
    }
}

#[test]
fn lan_proxy_bind_failures_distinguish_missing_invalid_and_busy_exact_addresses() {
    let empty = InterfaceInventory::new();
    let missing =
        bind_lan_proxy_listener(&lan_binding("missing0", "192.0.2.10"), 24443, &empty).unwrap_err();
    assert!(missing.contains("not present"), "{missing}");

    let mut inventory = InterfaceInventory::new();
    inventory.insert(
        "lo".to_string(),
        InterfaceInventoryEntry {
            addresses: HashSet::from([IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]),
            ipv6_scope_id: 0,
        },
    );
    let invalid =
        bind_lan_proxy_listener(&lan_binding("lo", "not-an-ip"), 24443, &inventory).unwrap_err();
    assert!(invalid.contains("invalid"), "{invalid}");

    let blocker = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = blocker.local_addr().unwrap().port();
    let busy =
        bind_lan_proxy_listener(&lan_binding("lo", "127.0.0.1"), port, &inventory).unwrap_err();
    assert!(busy.contains("cannot bind"), "{busy}");
}

#[cfg(target_os = "linux")]
#[test]
fn forwarded_device_listeners_are_registered_as_transparent_only_accept_loops() {
    if TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).is_err() {
        return;
    }
    let config = TlsInspectionConfig {
        enabled: true,
        proxy_port: 0,
        transparent_enabled: true,
        forwarded_devices: vec!["192.0.2.10".into()],
        ..Default::default()
    };
    let stats = Arc::new(TlsProxyStats::default());
    let control = start_listener(config, stats, None, FilterRuntime::default())
        .unwrap_or_else(|error| panic!("forwarded listener test proxy did not start: {error}"));
    assert!(
        control.forwarded_proxy_port.is_some(),
        "forwarded transparent listener missing; bind error: {:?}",
        control.forwarded_bind_error
    );
    assert!(control.forwarded_bind_error.is_none());
    control.stop();
}

fn client_hello_without_sni() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[7u8; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&0u16.to_be_bytes());
    let mut handshake = vec![1u8];
    let len = body.len();
    handshake.extend_from_slice(&[
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ]);
    handshake.extend_from_slice(&body);
    let mut out = vec![0x16, 0x03, 0x01];
    out.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    out.extend_from_slice(&handshake);
    out
}

#[cfg(target_os = "linux")]
#[test]
fn transparent_client_without_sni_falls_back_to_original_destination_ip() {
    let probe = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let closed_addr = probe.local_addr().unwrap();
    drop(probe);

    let pair = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let pair_addr = pair.local_addr().unwrap();
    let mut client = TcpStream::connect(pair_addr).unwrap();
    let (proxy_side, _) = pair.accept().unwrap();
    let stats = Arc::new(TlsProxyStats::default());
    let handler_stats = Arc::clone(&stats);
    let handler = thread::spawn(move || {
        handle_transparent_client(
            proxy_side,
            closed_addr,
            TlsInspectionConfig::default(),
            handler_stats,
            None,
            FilterRuntime::default(),
        )
    });
    client.write_all(&client_hello_without_sni()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    handler.join().unwrap();
    let flows = stats.recent_flow_entries();
    let flow = flows
        .iter()
        .find(|flow| flow.remote == closed_addr.to_string())
        .unwrap_or_else(|| panic!("missing no-SNI flow decision: {flows:?}"));
    assert_eq!(flow.host, closed_addr.ip().to_string());
    assert_eq!(flow.detail, "upstream dial failed");
}
