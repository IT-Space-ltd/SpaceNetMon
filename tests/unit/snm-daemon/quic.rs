use super::*;

fn suite() -> rustls::quic::Suite {
    quic_suite().expect("QUIC initial suite")
}

/// Build the handshake bytes of a minimal ClientHello with optional SNI.
fn client_hello_bytes(name: Option<&str>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0); // session id len
    body.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[1, 0]); // compression
    let mut extensions = Vec::new();
    if let Some(name) = name {
        let host = name.as_bytes();
        let mut sni = Vec::new();
        sni.extend_from_slice(&(host.len() as u16 + 3).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host);
        extensions.extend_from_slice(&0u16.to_be_bytes());
        extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni);
    }
    // supported_versions advertising TLS 1.3.
    extensions.extend_from_slice(&43u16.to_be_bytes());
    extensions.extend_from_slice(&3u16.to_be_bytes());
    extensions.extend_from_slice(&[2, 0x03, 0x04]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut hello = vec![0x01];
    hello.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hello.extend_from_slice(&body);
    hello
}

fn write_varint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=63 => out.push(value as u8),
        64..=16383 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        16384..=1_073_741_823 => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Wrap CRYPTO chunks into an encrypted client Initial packet.
fn craft_initial(
    dcid: &[u8],
    scid: &[u8],
    packet_number: u64,
    crypto: &[(u64, Vec<u8>)],
    version: rustls::quic::Version,
) -> Vec<u8> {
    let keys = suite().keys(dcid, rustls::Side::Client, version);
    let mut frames = Vec::new();
    for (offset, data) in crypto {
        frames.push(0x06u8);
        write_varint(&mut frames, *offset);
        write_varint(&mut frames, data.len() as u64);
        frames.extend_from_slice(data);
    }
    frames.push(0x01); // PING
    let (version_raw, type_bits): (u32, u8) = match version {
        rustls::quic::Version::V1 => (0x0000_0001, 0x00),
        rustls::quic::Version::V2 => (0x6b33_43cf, 0x10),
        _ => unreachable!(),
    };
    let pn_len = 4usize;
    let first = 0xc0 | type_bits | (pn_len as u8 - 1);
    let mut header = Vec::new();
    header.push(first);
    header.extend_from_slice(&version_raw.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(scid);
    write_varint(&mut header, 0); // empty token
    write_varint(&mut header, (pn_len + frames.len() + 16) as u64);
    let pn_offset = header.len();
    header.extend_from_slice(&(packet_number as u32).to_be_bytes());
    let mut payload = frames;
    let tag = keys
        .local
        .packet
        .encrypt_in_place(packet_number, &header, &mut payload)
        .expect("encrypt");
    payload.extend_from_slice(tag.as_ref());
    let mut packet = header;
    packet.extend_from_slice(&payload);
    // Header protection sample is at pn_offset + 4 in the packet.
    let sample = packet[pn_offset + 4..pn_offset + 4 + 16].to_vec();
    let mut first_byte = packet[0];
    let mut pn_bytes = [0u8; 4];
    pn_bytes.copy_from_slice(&packet[pn_offset..pn_offset + 4]);
    keys.local
        .header
        .encrypt_in_place(&sample, &mut first_byte, &mut pn_bytes)
        .expect("protect header");
    packet[0] = first_byte;
    packet[pn_offset..pn_offset + 4].copy_from_slice(&pn_bytes);
    packet
}

fn ipv4_udp_datagram(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total = (20 + udp_len) as usize;
    let mut packet = vec![
        0x45,
        0,
        (total >> 8) as u8,
        total as u8,
        0,
        0,
        0,
        0,
        64,
        17,
        0,
        0,
        10,
        0,
        0,
        2,
        192,
        0,
        2,
        1,
    ];
    packet.extend_from_slice(&sport.to_be_bytes());
    packet.extend_from_slice(&dport.to_be_bytes());
    packet.extend_from_slice(&udp_len.to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);
    packet
}

#[test]
fn udp_ipv4_datagram_parses() {
    let packet = ipv4_udp_datagram(50000, 443, &[0xc0, 1, 2, 3]);
    let datagram = parse_udp_datagram(&packet).expect("parse UDP");
    assert_eq!(datagram.flow.source_port, 50000);
    assert_eq!(datagram.flow.destination_port, 443);
    assert_eq!(datagram.payload, &[0xc0, 1, 2, 3]);
}

#[test]
fn crafted_initial_decrypts_to_client_hello_sni() {
    let hello = client_hello_bytes(Some("example.com"));
    let packet = craft_initial(
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &[9, 9, 9],
        0,
        &[(0, hello.clone())],
        rustls::quic::Version::V1,
    );
    let packets = split_long_packets(&packet).expect("split long packets");
    assert_eq!(packets.len(), 1);
    assert!(packets[0].is_initial);
    let crypto =
        decrypt_initial(&packets[0], rustls::quic::Version::V1, &suite()).expect("decrypt initial");
    let mut reassembly = CryptoReassembly::default();
    for (offset, data) in crypto {
        assert!(reassembly.insert(offset, data));
    }
    let prefix = reassembly.contiguous_prefix();
    assert_eq!(prefix, hello);
    match parse_quic_client_hello(&prefix) {
        HelloParse::Complete(Some(sni)) => assert_eq!(sni, "example.com"),
        other => panic!("unexpected hello parse: {other:?}"),
    }
}

#[test]
fn split_client_hello_reassembles_across_initials() {
    let hello = client_hello_bytes(Some("split.example"));
    let mid = hello.len() / 2;
    let dcid = [7u8; 8];
    let first = craft_initial(
        &dcid,
        &[1],
        0,
        &[(0, hello[..mid].to_vec())],
        rustls::quic::Version::V1,
    );
    let second = craft_initial(
        &dcid,
        &[1],
        1,
        &[(mid as u64, hello[mid..].to_vec())],
        rustls::quic::Version::V1,
    );
    let suite = suite();
    let mut reassembly = CryptoReassembly::default();
    for packet in [&first, &second] {
        let packets = split_long_packets(packet).expect("split packets");
        let crypto = decrypt_initial(&packets[0], rustls::quic::Version::V1, &suite)
            .expect("decrypt initial");
        for (offset, data) in crypto {
            assert!(reassembly.insert(offset, data));
        }
        match parse_quic_client_hello(&reassembly.contiguous_prefix()) {
            HelloParse::Incomplete => {}
            HelloParse::Complete(Some(sni)) => {
                assert_eq!(sni, "split.example");
                return;
            }
            HelloParse::Complete(None) => panic!("hello complete without SNI"),
            HelloParse::Invalid => panic!("invalid hello"),
        }
    }
    panic!("split ClientHello never completed");
}

#[test]
fn v2_initial_decrypts() {
    let hello = client_hello_bytes(Some("v2.example"));
    let packet = craft_initial(
        &[2, 4, 6, 8, 10],
        &[0],
        3,
        &[(0, hello)],
        rustls::quic::Version::V2,
    );
    let packets = split_long_packets(&packet).expect("split packets");
    assert!(packets[0].is_initial);
    let crypto = decrypt_initial(&packets[0], rustls::quic::Version::V2, &suite())
        .expect("decrypt v2 initial");
    let mut reassembly = CryptoReassembly::default();
    for (offset, data) in crypto {
        assert!(reassembly.insert(offset, data));
    }
    match parse_quic_client_hello(&reassembly.contiguous_prefix()) {
        HelloParse::Complete(Some(sni)) => assert_eq!(sni, "v2.example"),
        other => panic!("unexpected v2 hello parse: {other:?}"),
    }
}

#[test]
fn undecryptable_initial_is_rejected() {
    let mut packet = craft_initial(
        &[3, 3, 3, 3],
        &[1],
        0,
        &[(0, client_hello_bytes(Some("x.example")))],
        rustls::quic::Version::V1,
    );
    let last = packet.len() - 1;
    packet[last] ^= 0x40;
    let packets = split_long_packets(&packet).expect("split packets");
    assert!(decrypt_initial(&packets[0], rustls::quic::Version::V1, &suite()).is_err());
}

#[test]
fn sni_verdict_follows_tls_scope() {
    let mut config = TlsInspectionConfig::default();
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "inspect".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Domain,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "example.com".into(),
        ports: vec![snm_core::PortRange::single(443)],
        ..Default::default()
    });
    let runtime = FilterRuntime::default();
    // Inspect-scoped names drop so clients fall back to intercepted TCP;
    // out-of-scope and never-intercepted names keep HTTP/3.
    assert!(!sni_verdict(&config, &runtime, "example.com", None, 443));
    assert!(!sni_verdict(
        &config,
        &runtime,
        "www.example.com",
        None,
        443
    ));
    assert!(sni_verdict(&config, &runtime, "other.example", None, 443));
    config.extra_never_intercept = vec!["example.com".into()];
    assert!(sni_verdict(&config, &runtime, "example.com", None, 443));
}

#[test]
fn crypto_reassembly_requires_gapless_prefix() {
    let mut reassembly = CryptoReassembly::default();
    reassembly.insert(4, vec![9; 4]);
    assert!(reassembly.contiguous_prefix().is_empty());
    reassembly.insert(0, vec![1; 4]);
    assert_eq!(reassembly.contiguous_prefix(), vec![1, 1, 1, 1, 9, 9, 9, 9]);
}

fn test_flow(source_port: u16) -> QuicFlowKey {
    QuicFlowKey {
        source: IpAddr::V4(Ipv4Addr::LOCALHOST),
        destination: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        source_port,
        destination_port: 443,
    }
}

fn classifier_state() -> ClassifierState {
    ClassifierState {
        pending: HashMap::new(),
        decided: LruCache::new(MAX_DECIDED_FLOWS),
    }
}

#[test]
fn classifier_state_remembers_bounds_and_reports_pending_deadlines() {
    let mut state = classifier_state();
    let flow = test_flow(40_000);
    assert!(state.next_pending_wait().is_none());
    state.pending.insert(
        flow,
        PendingFlow {
            dcid: vec![1, 2, 3],
            crypto: CryptoReassembly::default(),
            held: Vec::new(),
            deadline: Instant::now() + Duration::from_millis(20),
        },
    );
    let wait = state.next_pending_wait().expect("pending deadline");
    assert!(wait <= Duration::from_millis(20));
    state.remember(flow, true);
    assert!(
        state
            .decided
            .peek(&flow)
            .is_some_and(|decided| decided.allow)
    );
    state.sweep_stale();
    assert!(state.decided.peek(&flow).is_some());
}

#[test]
fn expired_pending_flows_sweep_to_fail_safe_decisions_without_packets() {
    let Ok(queue) = Queue::open() else {
        return;
    };
    let queue = Mutex::new(queue);
    let stats = TlsProxyStats::default();
    let mut state = classifier_state();
    let flow = test_flow(40_001);
    state.pending.insert(
        flow,
        PendingFlow {
            dcid: vec![1],
            crypto: CryptoReassembly::default(),
            held: Vec::new(),
            deadline: Instant::now() - Duration::from_millis(1),
        },
    );
    state.sweep(&queue, &stats);
    assert!(!state.pending.contains_key(&flow));
    assert!(
        state
            .decided
            .peek(&flow)
            .is_some_and(|decided| !decided.allow)
    );
}

#[test]
fn classify_datagram_accepts_valid_initial_and_rejects_malformed_shapes() {
    let Ok(queue) = Queue::open() else {
        return;
    };
    let queue = Mutex::new(queue);
    let stats = TlsProxyStats::default();
    let mut state = classifier_state();
    let flow = test_flow(40_002);
    let hello = client_hello_bytes(Some("classify.example"));
    let packet = craft_initial(
        &[1, 2, 3, 4],
        &[5],
        0,
        &[(0, hello)],
        rustls::quic::Version::V1,
    );
    assert!(matches!(
        classify_datagram(&packet, &mut state, &queue, &stats, flow, &suite()),
        DatagramClass::Initial
    ));
    assert!(state.pending.contains_key(&flow));
    state.pending.get_mut(&flow).expect("pending flow").dcid = vec![9, 9, 9, 9];
    assert!(matches!(
        classify_datagram(&packet, &mut state, &queue, &stats, flow, &suite()),
        DatagramClass::Initial
    ));
    assert_eq!(
        state
            .pending
            .get(&flow)
            .expect("recreated pending flow")
            .dcid,
        vec![1, 2, 3, 4],
        "a changed connection-attempt DCID must replace stale pending state"
    );
    assert!(matches!(
        classify_datagram(&[0x40], &mut state, &queue, &stats, flow, &suite()),
        DatagramClass::Foreign
    ));
    assert!(matches!(
        classify_datagram(
            &[0xc0, 0, 0, 0, 1],
            &mut state,
            &queue,
            &stats,
            flow,
            &suite()
        ),
        DatagramClass::Undecidable
    ));
}

#[test]
fn local_udp_identity_uses_real_socket_and_application_scope_detection_is_explicit() {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    let flow = test_flow(port);
    let config = TlsInspectionConfig::default();
    assert!(!needs_application_identity(&config));
    if let Some(identity) = local_udp_application_identity(&flow, &config) {
        assert!(!identity.executable_path.is_empty());
        assert_eq!(identity.script_path, None);
        assert_eq!(identity.executable_sha256, None);
    }

    let mut scoped = TlsInspectionConfig::default();
    scoped.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "app".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Application,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "/usr/bin/example".into(),
        ports: vec![snm_core::PortRange::single(443)],
        ..Default::default()
    });
    assert!(needs_application_identity(&scoped));
}

#[test]
fn classifier_stop_without_worker_is_idempotent_and_unbinds_best_effort() {
    let Ok(queue) = Queue::open() else {
        return;
    };
    let stop = Arc::new(AtomicBool::new(false));
    let mut classifier = QuicClassifier {
        stop: Arc::clone(&stop),
        shutdown_pipe: ShutdownPipe::new().unwrap(),
        worker: None,
        queue: Arc::new(Mutex::new(queue)),
    };
    classifier.stop();
    assert!(stop.load(Ordering::SeqCst));
    assert!(classifier.worker.is_none());
    classifier.stop();
    assert!(stop.load(Ordering::SeqCst));
}
#[test]
fn local_udp_identity_collects_script_and_hash_evidence_when_scoped() {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.connect((Ipv4Addr::LOCALHOST, 9)).unwrap();
    let port = socket.local_addr().unwrap().port();
    let flow = test_flow(port);
    let mut config = TlsInspectionConfig::default();
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "app".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Application,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "/usr/bin/example".into(),
        application_script: Some("/usr/bin/example-script".into()),
        application_sha256: Some("f".repeat(64)),
        ports: vec![snm_core::PortRange::single(443)],
        ..Default::default()
    });
    if let Some(identity) = local_udp_application_identity(&flow, &config) {
        assert!(!identity.executable_path.is_empty());
        assert!(identity.executable_sha256.is_some());
    }
}
