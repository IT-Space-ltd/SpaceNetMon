use super::*;
use std::cell::RefCell;

#[test]
fn macos_capture_configuration_requests_two_mib_buffer_before_activation() {
    let configuration = capture_open_configuration(CaptureHostPlatform::Macos);
    assert_eq!(configuration.snapshot_length, CAPTURE_SNAPSHOT_LENGTH);
    assert_eq!(configuration.promiscuous, CAPTURE_PROMISCUOUS);
    assert_eq!(configuration.timeout_ms, CAPTURE_TIMEOUT_MS);
    assert_eq!(
        configuration.buffer_size_bytes,
        Some(MACOS_CAPTURE_BUFFER_BYTES)
    );
    assert_eq!(configuration.buffer_size_bytes, Some(2 * 1024 * 1024));
    assert!(configuration.uses_configured_activation());
    assert_eq!(
        capture_activation_steps(configuration),
        vec![
            CaptureActivationStep::SetSnapshotLength(CAPTURE_SNAPSHOT_LENGTH),
            CaptureActivationStep::SetPromiscuous(CAPTURE_PROMISCUOUS),
            CaptureActivationStep::SetTimeoutMs(CAPTURE_TIMEOUT_MS),
            CaptureActivationStep::SetBufferSizeBytes(MACOS_CAPTURE_BUFFER_BYTES),
            CaptureActivationStep::Activate,
        ]
    );
}

#[test]
fn non_macos_capture_configurations_keep_the_legacy_open_live_shape() {
    for platform in [
        CaptureHostPlatform::Linux,
        CaptureHostPlatform::Windows,
        CaptureHostPlatform::Other,
    ] {
        let configuration = capture_open_configuration(platform);
        assert!(configuration.buffer_size_bytes.is_none());
        assert!(!configuration.uses_configured_activation());
        assert_eq!(
            capture_activation_steps(configuration),
            vec![
                CaptureActivationStep::SetSnapshotLength(CAPTURE_SNAPSHOT_LENGTH),
                CaptureActivationStep::SetPromiscuous(CAPTURE_PROMISCUOUS),
                CaptureActivationStep::SetTimeoutMs(CAPTURE_TIMEOUT_MS),
                CaptureActivationStep::Activate,
            ]
        );
    }
}

#[test]
fn configured_activation_applies_steps_in_order_and_returns_the_handle_on_success() {
    let configuration = capture_open_configuration(CaptureHostPlatform::Macos);
    let steps = capture_activation_steps(configuration);
    let calls = RefCell::new(Vec::new());
    let closed = RefCell::new(false);
    let handle = configure_capture_before_activation(
        7usize,
        &steps,
        |handle, step| {
            assert_eq!(*handle, 7);
            calls.borrow_mut().push(step);
            Ok(())
        },
        |handle| {
            assert_eq!(*handle, 7);
            closed.replace(true);
        },
    )
    .expect("injected activation succeeds");
    assert_eq!(handle, 7);
    assert_eq!(*calls.borrow(), steps);
    assert!(!*closed.borrow());
}

#[test]
fn configured_activation_stops_at_the_first_failure_and_closes_the_inactive_handle() {
    let configuration = capture_open_configuration(CaptureHostPlatform::Macos);
    let steps = capture_activation_steps(configuration);
    let calls = RefCell::new(Vec::new());
    let closed = RefCell::new(false);
    let error = configure_capture_before_activation(
        9usize,
        &steps,
        |handle, step| {
            assert_eq!(*handle, 9);
            calls.borrow_mut().push(step);
            if matches!(step, CaptureActivationStep::SetBufferSizeBytes(_)) {
                Err("injected buffer failure".to_string())
            } else {
                Ok(())
            }
        },
        |handle| {
            assert_eq!(*handle, 9);
            closed.replace(true);
        },
    )
    .expect_err("injected activation failure");
    assert_eq!(error, "injected buffer failure");
    assert_eq!(
        *calls.borrow(),
        vec![
            CaptureActivationStep::SetSnapshotLength(CAPTURE_SNAPSHOT_LENGTH),
            CaptureActivationStep::SetPromiscuous(CAPTURE_PROMISCUOUS),
            CaptureActivationStep::SetTimeoutMs(CAPTURE_TIMEOUT_MS),
            CaptureActivationStep::SetBufferSizeBytes(MACOS_CAPTURE_BUFFER_BYTES),
        ]
    );
    assert!(*closed.borrow());
}

#[test]
fn missing_configured_capture_symbols_are_reported_in_required_order() {
    assert!(missing_configured_capture_symbols(|_| true).is_empty());
    assert_eq!(
        missing_configured_capture_symbols(|name| {
            !matches!(
                name,
                "pcap_create" | "pcap_set_buffer_size" | "pcap_activate"
            )
        }),
        vec!["pcap_create", "pcap_set_buffer_size", "pcap_activate"]
    );
}

#[test]
fn activation_failure_classification_preserves_positive_activate_warnings() {
    assert!(!capture_activation_step_failed(
        CaptureActivationStep::Activate,
        1
    ));
    assert!(!capture_activation_step_failed(
        CaptureActivationStep::Activate,
        0
    ));
    assert!(capture_activation_step_failed(
        CaptureActivationStep::Activate,
        -1
    ));
    assert!(capture_activation_step_failed(
        CaptureActivationStep::SetBufferSizeBytes(MACOS_CAPTURE_BUFFER_BYTES),
        1
    ));
    assert!(capture_activation_step_failed(
        CaptureActivationStep::SetBufferSizeBytes(MACOS_CAPTURE_BUFFER_BYTES),
        -1
    ));
    assert!(!capture_activation_step_failed(
        CaptureActivationStep::SetBufferSizeBytes(MACOS_CAPTURE_BUFFER_BYTES),
        0
    ));
}

#[test]
fn drain_available_stops_at_fairness_bound_without_dropping_input() {
    let mut input = VecDeque::from([1, 2, 3, 4]);
    let mut consumed = Vec::new();
    let first = drain_available::<i32, String>(
        3,
        || Ok(input.pop_front()),
        |value| {
            consumed.push(value);
            Ok(())
        },
    )
    .expect("first drain");
    assert_eq!(first.packets, 3);
    assert!(first.hit_fairness_bound);
    assert_eq!(consumed, vec![1, 2, 3]);
    assert_eq!(input.pop_front(), Some(4));
}

#[test]
fn drain_available_reports_idle_after_last_packet() {
    let mut input = VecDeque::from([1]);
    let mut consumed = Vec::new();
    let outcome = drain_available::<i32, String>(
        CAPTURE_DRAIN_PACKETS_PER_DEVICE,
        || Ok(input.pop_front()),
        |value| {
            consumed.push(value);
            Ok(())
        },
    )
    .expect("drain");
    assert_eq!(outcome.packets, 1);
    assert!(!outcome.hit_fairness_bound);
    assert_eq!(consumed, vec![1]);
}

#[test]
fn parses_ethernet_ipv4_tcp_packet() {
    let mut packet = vec![0u8; 14 + 20 + 20];
    packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    packet[14] = 0x45;
    packet[16..18].copy_from_slice(&40u16.to_be_bytes());
    packet[23] = 6;
    packet[26..30].copy_from_slice(&[192, 168, 1, 2]);
    packet[30..34].copy_from_slice(&[1, 1, 1, 1]);
    packet[34..36].copy_from_slice(&12345u16.to_be_bytes());
    packet[36..38].copy_from_slice(&443u16.to_be_bytes());
    packet[46] = 0x50;
    let parsed = parse_packet(&packet, DLT_EN10MB).expect("packet parses");
    assert_eq!(parsed.sport, 12345);
    assert_eq!(parsed.dport, 443);
    assert_eq!(parsed.ip_len, 40);
}

#[test]
fn parses_compressed_dns_answer() {
    let mut dns = Vec::new();
    dns.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    dns.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ]);
    dns.extend_from_slice(&[0, 1, 0, 1]);
    dns.extend_from_slice(&[0xc0, 0x0c]);
    dns.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
    let answers = parse_dns_answers(&dns, false);
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].0, "example.com");
    assert_eq!(answers[0].1, IpAddr::from([93, 184, 216, 34]));
}

#[test]
fn parses_http_host_and_user_agent() {
    let metadata = parse_http_request_metadata(
        b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: SpaceNetTest/1.0\r\n\r\n",
    )
    .expect("metadata");
    assert_eq!(metadata.http_host, "example.com");
    assert_eq!(metadata.user_agent, "SpaceNetTest/1.0");
}

fn test_client_hello(host: &[u8]) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[7u8; 32]);
    body.push(0); // session id length
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0); // null compression
    let mut server_name = Vec::new();
    server_name.extend_from_slice(&(1 + 2 + host.len() as u16).to_be_bytes());
    server_name.push(0);
    server_name.extend_from_slice(&(host.len() as u16).to_be_bytes());
    server_name.extend_from_slice(host);
    let extension_len = server_name.len() as u16;
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0u16.to_be_bytes());
    extensions.extend_from_slice(&extension_len.to_be_bytes());
    extensions.extend_from_slice(&server_name);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let handshake_len = body.len();
    let record_len = handshake_len + 4;
    let mut hello = vec![0x16, 0x03, 0x01];
    hello.extend_from_slice(&(record_len as u16).to_be_bytes());
    hello.push(0x01);
    hello.extend_from_slice(&[
        (handshake_len >> 16) as u8,
        (handshake_len >> 8) as u8,
        handshake_len as u8,
    ]);
    hello.extend_from_slice(&body);
    hello
}

#[test]
fn parses_tls_client_hello_sni() {
    let hello = test_client_hello(b"example.com");
    assert_eq!(
        parse_tls_client_hello_sni(&hello).as_deref(),
        Some("example.com")
    );
}

#[test]
fn detects_tls_client_hello_prefix() {
    assert!(looks_like_tls_client_hello(&[
        0x16, 0x03, 0x01, 0x01, 0x00, 0x01
    ]));
    assert!(!looks_like_tls_client_hello(b"GET / HTTP/1.1"));
}

#[test]
fn helper_device_encoding_round_trips() {
    let devices = vec![
        "any".to_string(),
        "Intel Wi-Fi".to_string(),
        "lo".to_string(),
    ];
    let encoded = encode_helper_devices(&devices);
    assert!(
        encoded
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_hexdigit())
    );
    assert_eq!(decode_helper_devices(&encoded).expect("decodes"), devices);
}

#[test]
fn helper_token_file_contains_64_hex_chars_and_decodes_to_the_random_token() {
    let (path, token) = create_helper_token_file().expect("token file");
    let file_path = path.to_path_buf();
    let text = std::fs::read_to_string(&file_path).expect("token file text");
    assert_eq!(text.len(), CAPTURE_HELPER_TOKEN_BYTES * 2);
    assert!(text.as_bytes().iter().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(decode_helper_token(&text).expect("token decodes"), token);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file_path)
            .expect("token file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn helper_token_decoding_rejects_wrong_length_and_non_hex_text() {
    assert!(decode_helper_token("abcd").is_err());
    assert!(decode_helper_token(&"zz".repeat(CAPTURE_HELPER_TOKEN_BYTES)).is_err());
}

#[test]
fn verify_helper_token_accepts_the_correct_token() {
    let expected = [7u8; CAPTURE_HELPER_TOKEN_BYTES];
    let mut stream = std::io::Cursor::new(expected.to_vec());
    assert!(verify_helper_token(&mut stream, &expected));
}

#[test]
fn verify_helper_token_rejects_a_wrong_token() {
    let expected = [7u8; CAPTURE_HELPER_TOKEN_BYTES];
    let mut actual = expected;
    actual[CAPTURE_HELPER_TOKEN_BYTES - 1] ^= 1;
    let mut stream = std::io::Cursor::new(actual.to_vec());
    assert!(!verify_helper_token(&mut stream, &expected));
}

#[test]
fn verify_helper_token_rejects_short_and_empty_streams() {
    let expected = [9u8; CAPTURE_HELPER_TOKEN_BYTES];
    let mut short = std::io::Cursor::new(vec![9u8; CAPTURE_HELPER_TOKEN_BYTES - 1]);
    assert!(!verify_helper_token(&mut short, &expected));
    let mut empty = std::io::Cursor::new(Vec::<u8>::new());
    assert!(!verify_helper_token(&mut empty, &expected));
}

struct PartialThenTimeout {
    bytes: Vec<u8>,
    offset: usize,
}

impl std::io::Read for PartialThenTimeout {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if self.offset >= self.bytes.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "mock helper token timeout",
            ));
        }
        if output.is_empty() {
            return Ok(0);
        }
        output[0] = self.bytes[self.offset];
        self.offset += 1;
        Ok(1)
    }
}

#[test]
fn verify_helper_token_rejects_a_slow_stream_that_times_out() {
    let expected = [11u8; CAPTURE_HELPER_TOKEN_BYTES];
    let mut stream = PartialThenTimeout {
        bytes: expected[..8].to_vec(),
        offset: 0,
    };
    assert!(!verify_helper_token(&mut stream, &expected));
}

fn loopback_tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let client = TcpStream::connect(endpoint).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    (client, accepted)
}

#[test]
fn accepted_capture_helper_preparation_restores_blocking_before_timeout() {
    let (_client, accepted) = loopback_tcp_pair();
    let calls = std::cell::RefCell::new(Vec::new());
    prepare_accepted_capture_helper(
        accepted,
        |_| {
            calls.borrow_mut().push("restore");
            Ok(())
        },
        |_| {
            calls.borrow_mut().push("timeout");
            Ok(())
        },
    )
    .expect("successful preparation keeps the accepted helper stream");
    assert_eq!(calls.borrow().as_slice(), &["restore", "timeout"]);
}

#[test]
fn accepted_capture_helper_preparation_is_fail_closed_on_restore_error() {
    let (_client, accepted) = loopback_tcp_pair();
    let timeout_called = std::cell::Cell::new(false);
    let error = prepare_accepted_capture_helper(
        accepted,
        |_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "injected restoration failure",
            ))
        },
        |_| {
            timeout_called.set(true);
            Ok(())
        },
    )
    .expect_err("restoration failure must reject the accepted helper stream before use");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(
        !timeout_called.get(),
        "the read timeout must not be installed when blocking-mode restoration fails"
    );
}

#[test]
fn accepted_capture_helper_preparation_is_fail_closed_on_timeout_error() {
    let (_client, accepted) = loopback_tcp_pair();
    let error = prepare_accepted_capture_helper(
        accepted,
        |_| Ok(()),
        |_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "injected timeout failure",
            ))
        },
    )
    .expect_err("timeout failure must reject the accepted helper stream before use");
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
}

#[cfg(target_os = "linux")]
fn linux_socket_nonblocking(stream: &TcpStream) -> bool {
    use std::os::fd::AsRawFd;

    let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFL) };
    assert_ne!(flags, -1, "fcntl(F_GETFL) failed for test socket");
    flags & libc::O_NONBLOCK != 0
}

#[cfg(target_os = "linux")]
#[test]
fn restore_accepted_capture_helper_blocking_clears_socket_nonblocking_mode() {
    let (_client, accepted) = loopback_tcp_pair();
    accepted.set_nonblocking(true).unwrap();
    assert!(linux_socket_nonblocking(&accepted));
    restore_accepted_capture_helper_blocking(&accepted).unwrap();
    assert!(
        !linux_socket_nonblocking(&accepted),
        "accepted capture-helper streams must be returned to blocking mode"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn handshake_preparation_clears_socket_nonblocking_mode() {
    let (_client, accepted) = loopback_tcp_pair();
    accepted.set_nonblocking(true).unwrap();
    assert!(linux_socket_nonblocking(&accepted));
    let accepted = prepare_accepted_capture_helper_for_handshake(accepted)
        .expect("production handshake preparation accepts a restorable socket");
    assert!(
        !linux_socket_nonblocking(&accepted),
        "production handshake preparation must return the accepted stream to blocking mode"
    );
}

#[test]
fn verify_helper_token_rejects_the_old_frame_header_first_protocol() {
    let expected = [0xa5u8; CAPTURE_HELPER_TOKEN_BYTES];
    let mut old_protocol = Vec::new();
    old_protocol.extend_from_slice(&1u32.to_le_bytes());
    old_protocol.extend_from_slice(&24u32.to_le_bytes());
    old_protocol.extend_from_slice(&[0u8; 24]);
    assert_eq!(old_protocol.len(), CAPTURE_HELPER_TOKEN_BYTES);
    let mut stream = std::io::Cursor::new(old_protocol);
    assert!(!verify_helper_token(&mut stream, &expected));
}

#[test]
fn capture_helper_protocol_version_was_bumped_for_the_token_handshake() {
    assert_eq!(CAPTURE_HELPER_PROTOCOL_VERSION, 2);
}

#[test]
fn macos_helper_command_quotes_a_token_path_with_space_and_apostrophe() {
    let command = macos_helper_shell_command(
        "/Applications/Space Net Monitor.app/Contents/MacOS/spacenetmon",
        4242,
        "deadbeef",
        "/tmp/capture helper/it's token",
    );
    assert_eq!(
        command,
        "'/Applications/Space Net Monitor.app/Contents/MacOS/spacenetmon' --capture-helper 4242 deadbeef '/tmp/capture helper/it'\\''s token'"
    );
}

#[test]
fn windows_helper_script_quotes_a_token_path_with_space_and_apostrophe() {
    let script = windows_helper_script(
        "C:\\Program Files\\SpaceNetMon\\spacenetmon.exe",
        4242,
        "deadbeef",
        "C:\\Users\\me\\AppData\\Local\\Temp\\capture helper\\it's token",
    );
    assert_eq!(
        script,
        "Start-Process -Verb RunAs -FilePath 'C:\\Program Files\\SpaceNetMon\\spacenetmon.exe' -ArgumentList '--capture-helper','4242','deadbeef','\"C:\\Users\\me\\AppData\\Local\\Temp\\capture helper\\it''s token\"'"
    );
}

#[test]
fn capture_permission_errors_are_detected() {
    assert!(is_permission_error(
        "any: You don't have permission to capture on that device"
    ));
    assert!(is_permission_error("Operation not permitted"));
    assert!(!is_permission_error("libpcap library not found"));
}

fn tcp_ipv4_packet(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut packet = vec![0u8; 14 + 20 + 20 + payload.len()];
    packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    packet[14] = 0x45;
    let total = (20 + 20 + payload.len()) as u16;
    packet[16..18].copy_from_slice(&total.to_be_bytes());
    packet[23] = 6;
    packet[26..30].copy_from_slice(&src);
    packet[30..34].copy_from_slice(&dst);
    packet[34..36].copy_from_slice(&sport.to_be_bytes());
    packet[36..38].copy_from_slice(&dport.to_be_bytes());
    packet[38..42].copy_from_slice(&seq.to_be_bytes());
    packet[46] = 0x50;
    packet[47] = flags;
    packet[54..].copy_from_slice(payload);
    packet
}

fn tcp_connection_row(key: &str, local_port: u16, remote_ip: &str, remote_port: u16) -> Connection {
    Connection {
        key: key.into(),
        app: "test-app".into(),
        exe: "/usr/bin/test-app".into(),
        pid: 1234,
        proto: "TCP".into(),
        local_ip: "192.168.1.2".into(),
        local_port,
        remote_ip: remote_ip.into(),
        remote_port,
        remote_host: String::new(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: String::new(),
        service_category: String::new(),
    }
}

fn state_with_connections(rows: Vec<Connection>) -> SharedCaptureState {
    let state = new_shared_state();
    let mut map = HashMap::new();
    for row in rows {
        map.insert(row.key.clone(), row);
    }
    update_socket_map(&state, &map);
    state
}

fn client_packet(
    local_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    tcp_ipv4_packet(
        [192, 168, 1, 2],
        remote_ip,
        local_port,
        remote_port,
        seq,
        flags,
        payload,
    )
}

#[test]
fn closed_connection_metadata_is_retired_while_bounded_history_remains() {
    let row = tcp_connection_row("c-close", 12345, "1.1.1.1", 443);
    let state = state_with_connections(vec![row]);
    process_packets(
        &state,
        &[(
            client_packet(12345, [1, 1, 1, 1], 443, 100, 0x18, b"x"),
            DLT_EN10MB,
        )],
    );
    assert!(lock_state(&state).conn_bytes.contains_key("c-close"));

    update_socket_map(&state, &HashMap::new());
    let guard = lock_state(&state);
    // Byte/minute evidence is historical and remains in the bounded LRU
    // tail; only live-row display metadata is retired immediately.
    assert!(guard.conn_bytes.contains_key("c-close"));
    assert!(!guard.conn_metadata.contains_key("c-close"));
    assert!(guard.conn_minute_activity.contains_key("c-close"));
    assert!(guard.app_bytes.contains_key("test-app"));
}

#[test]
fn connection_byte_lru_eviction_is_incremental() {
    let mut cache: LruCache<String, ByteCounts> = LruCache::new(2);
    capture_lru_entry(&mut cache, "a").rx = 1;
    capture_lru_entry(&mut cache, "b").rx = 2;
    capture_lru_entry(&mut cache, "a").tx = 1;
    capture_lru_entry(&mut cache, "c").rx = 3;
    assert!(cache.peek("a").is_some());
    assert!(cache.peek("b").is_none());
    assert!(cache.peek("c").is_some());
    assert_eq!(cache.len(), 2);
}

#[test]
fn passive_dns_cache_has_hard_incremental_cap() {
    let state = new_shared_state();
    let mut guard = lock_state(&state);
    for index in 0..PASSIVE_DNS_ENTRIES + 2 {
        guard.passive_dns.insert(
            IpAddr::from([10, 250, (index / 250) as u8, (index % 250) as u8]),
            PassiveDnsEntry {
                name: format!("host-{index}.example"),
                expires_at: now_unix() + 300,
            },
        );
    }
    assert_eq!(guard.passive_dns.len(), PASSIVE_DNS_ENTRIES);
    assert!(
        guard
            .passive_dns
            .peek(&IpAddr::from([10, 250, 0, 0]))
            .is_none()
    );
    assert!(
        guard
            .passive_dns
            .peek(&IpAddr::from([10, 250, 1, 2]))
            .is_some()
    );
}

#[test]
fn fragmented_tls_client_hello_yields_sni_after_reassembly() {
    let state = state_with_connections(vec![tcp_connection_row("c1", 12345, "1.1.1.1", 443)]);
    let hello = test_client_hello(b"fragmented.example");
    let split = hello.len() / 3;
    process_packets(
        &state,
        &[(
            client_packet(12345, [1, 1, 1, 1], 443, 1000, TCP_FLAG_SYN, b""),
            DLT_EN10MB,
        )],
    );
    process_packets(
        &state,
        &[(
            client_packet(12345, [1, 1, 1, 1], 443, 1001, 0x18, &hello[..split]),
            DLT_EN10MB,
        )],
    );
    {
        let guard = lock_state(&state);
        assert!(!guard.conn_metadata.contains_key("c1"));
        assert!(!guard.tcp_flows.is_empty());
    }
    process_packets(
        &state,
        &[(
            client_packet(
                12345,
                [1, 1, 1, 1],
                443,
                1001 + split as u32,
                0x18,
                &hello[split..],
            ),
            DLT_EN10MB,
        )],
    );
    let guard = lock_state(&state);
    assert_eq!(
        guard
            .conn_metadata
            .peek("c1")
            .map(|meta| meta.tls_sni.as_str()),
        Some("fragmented.example")
    );
}

#[test]
fn reordered_tls_client_hello_segments_still_yield_sni() {
    let state = state_with_connections(vec![tcp_connection_row("c1", 12345, "1.1.1.1", 443)]);
    let hello = test_client_hello(b"reordered.example");
    let split = 40;
    // Second half arrives before the first half.
    process_packets(
        &state,
        &[(
            client_packet(
                12345,
                [1, 1, 1, 1],
                443,
                2000 + split as u32,
                0x18,
                &hello[split..],
            ),
            DLT_EN10MB,
        )],
    );
    {
        let guard = lock_state(&state);
        assert!(!guard.conn_metadata.contains_key("c1"));
    }
    process_packets(
        &state,
        &[(
            client_packet(12345, [1, 1, 1, 1], 443, 2000, 0x18, &hello[..split]),
            DLT_EN10MB,
        )],
    );
    let guard = lock_state(&state);
    assert_eq!(
        guard
            .conn_metadata
            .peek("c1")
            .map(|meta| meta.tls_sni.as_str()),
        Some("reordered.example")
    );
}

#[test]
fn split_http_request_reports_metadata_only_after_complete_headers() {
    let state = state_with_connections(vec![tcp_connection_row("c1", 40500, "1.1.1.1", 80)]);
    let request = b"GET /x HTTP/1.1\r\nHost: split.example\r\nUser-Agent: SpaceNetTest/2.0\r\n\r\n";
    let split = request
        .windows(4)
        .position(|window| window == b"Host")
        .unwrap_or(10)
        + 4;
    process_packets(
        &state,
        &[(
            client_packet(40500, [1, 1, 1, 1], 80, 500, 0x18, &request[..split]),
            DLT_EN10MB,
        )],
    );
    {
        // A header cut mid-value must not be stored as partial metadata.
        let guard = lock_state(&state);
        assert!(!guard.conn_metadata.contains_key("c1"));
    }
    process_packets(
        &state,
        &[(
            client_packet(
                40500,
                [1, 1, 1, 1],
                80,
                500 + split as u32,
                0x18,
                &request[split..],
            ),
            DLT_EN10MB,
        )],
    );
    let guard = lock_state(&state);
    let metadata = guard.conn_metadata.peek("c1").expect("metadata");
    assert_eq!(metadata.http_host, "split.example");
    assert_eq!(metadata.user_agent, "SpaceNetTest/2.0");
}

#[test]
fn retransmitted_segment_does_not_corrupt_reassembly() {
    let state = state_with_connections(vec![tcp_connection_row("c1", 12345, "1.1.1.1", 443)]);
    let hello = test_client_hello(b"retransmit.example");
    let split = 24;
    let first = client_packet(12345, [1, 1, 1, 1], 443, 7000, 0x18, &hello[..split]);
    let first_packet = [(first, DLT_EN10MB)];
    process_packets(&state, &first_packet);
    process_packets(&state, &first_packet);
    process_packets(
        &state,
        &[(
            client_packet(
                12345,
                [1, 1, 1, 1],
                443,
                7000 + split as u32,
                0x18,
                &hello[split..],
            ),
            DLT_EN10MB,
        )],
    );
    let guard = lock_state(&state);
    assert_eq!(
        guard
            .conn_metadata
            .peek("c1")
            .map(|meta| meta.tls_sni.as_str()),
        Some("retransmit.example")
    );
}

#[test]
fn non_metadata_protocol_releases_its_buffer() {
    let state = state_with_connections(vec![tcp_connection_row("c1", 12345, "1.1.1.1", 22)]);
    process_packets(
        &state,
        &[
            (
                client_packet(12345, [1, 1, 1, 1], 22, 9000, TCP_FLAG_SYN, b""),
                DLT_EN10MB,
            ),
            (
                client_packet(12345, [1, 1, 1, 1], 22, 9001, 0x18, b"SSH-2.0-test\r\n"),
                DLT_EN10MB,
            ),
        ],
    );
    let guard = lock_state(&state);
    let flow = guard
        .tcp_flows
        .values()
        .next()
        .expect("flow tracked before teardown");
    assert!(flow.outgoing.done);
    assert!(flow.outgoing.assembled.is_empty());
}

fn dns_tcp_response_frame(name: &str, ip: [u8; 4], transaction: u16) -> Vec<u8> {
    let mut dns = Vec::new();
    dns.extend_from_slice(&transaction.to_be_bytes());
    dns.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    for label in name.split('.') {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.push(0);
    dns.extend_from_slice(&[0, 1, 0, 1]);
    dns.extend_from_slice(&[0xc0, 0x0c]);
    dns.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    dns.extend_from_slice(&ip);
    let mut framed = (dns.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&dns);
    framed
}

#[test]
fn split_dns_over_tcp_response_yields_passive_name() {
    let state = state_with_connections(vec![tcp_connection_row("dns1", 53530, "9.9.9.9", 53)]);
    let frame = dns_tcp_response_frame("parts.example", [10, 20, 30, 40], 0x1234);
    let split = frame.len() / 2;
    process_packets(
        &state,
        &[(
            tcp_ipv4_packet(
                [9, 9, 9, 9],
                [192, 168, 1, 2],
                53,
                53530,
                400,
                0x18,
                &frame[..split],
            ),
            DLT_EN10MB,
        )],
    );
    {
        let guard = lock_state(&state);
        assert!(
            !guard
                .passive_dns
                .contains_key(&IpAddr::from([10, 20, 30, 40]))
        );
    }
    process_packets(
        &state,
        &[(
            tcp_ipv4_packet(
                [9, 9, 9, 9],
                [192, 168, 1, 2],
                53,
                53530,
                400 + split as u32,
                0x18,
                &frame[split..],
            ),
            DLT_EN10MB,
        )],
    );
    let guard = lock_state(&state);
    assert_eq!(
        guard
            .passive_dns
            .peek(&IpAddr::from([10, 20, 30, 40]))
            .map(|entry| entry.name.as_str()),
        Some("parts.example")
    );
}

#[test]
fn multiple_dns_tcp_messages_in_one_segment_all_parse() {
    let state = state_with_connections(vec![tcp_connection_row("dns1", 53530, "9.9.9.9", 53)]);
    let mut payload = dns_tcp_response_frame("first.example", [10, 0, 0, 1], 0x1234);
    payload.extend_from_slice(&dns_tcp_response_frame(
        "second.example",
        [10, 0, 0, 2],
        0x5678,
    ));
    process_packets(
        &state,
        &[(
            tcp_ipv4_packet(
                [9, 9, 9, 9],
                [192, 168, 1, 2],
                53,
                53530,
                400,
                0x18,
                &payload,
            ),
            DLT_EN10MB,
        )],
    );
    let guard = lock_state(&state);
    assert_eq!(
        guard
            .passive_dns
            .peek(&IpAddr::from([10, 0, 0, 1]))
            .map(|entry| entry.name.as_str()),
        Some("first.example")
    );
    assert_eq!(
        guard
            .passive_dns
            .peek(&IpAddr::from([10, 0, 0, 2]))
            .map(|entry| entry.name.as_str()),
        Some("second.example")
    );
}

#[test]
fn unattributed_tcp_dns_still_uses_single_segment_parse() {
    let state = new_shared_state();
    let frame = dns_tcp_response_frame("unmatched.example", [10, 9, 9, 9], 0x1234);
    process_packets(
        &state,
        &[(
            tcp_ipv4_packet([9, 9, 9, 9], [192, 168, 1, 2], 53, 53530, 400, 0x18, &frame),
            DLT_EN10MB,
        )],
    );
    let guard = lock_state(&state);
    assert_eq!(
        guard
            .passive_dns
            .peek(&IpAddr::from([10, 9, 9, 9]))
            .map(|entry| entry.name.as_str()),
        Some("unmatched.example")
    );
}

#[test]
fn rst_releases_tcp_flow_state() {
    let state = state_with_connections(vec![tcp_connection_row("c1", 12345, "1.1.1.1", 443)]);
    let hello = test_client_hello(b"closing.example");
    let split = hello.len() / 2;
    process_packets(
        &state,
        &[(
            client_packet(12345, [1, 1, 1, 1], 443, 8000, 0x18, &hello[..split]),
            DLT_EN10MB,
        )],
    );
    assert!(!lock_state(&state).tcp_flows.is_empty());
    process_packets(
        &state,
        &[(
            client_packet(
                12345,
                [1, 1, 1, 1],
                443,
                8000 + split as u32,
                TCP_FLAG_RST,
                b"",
            ),
            DLT_EN10MB,
        )],
    );
    assert!(lock_state(&state).tcp_flows.is_empty());
}

#[test]
fn metadata_still_extracted_for_single_segment_hello() {
    let state = state_with_connections(vec![tcp_connection_row("c1", 12345, "1.1.1.1", 443)]);
    let hello = test_client_hello(b"single.example");
    process_packets(
        &state,
        &[(
            client_packet(12345, [1, 1, 1, 1], 443, 3000, 0x18, &hello),
            DLT_EN10MB,
        )],
    );
    let guard = lock_state(&state);
    assert_eq!(
        guard
            .conn_metadata
            .peek("c1")
            .map(|meta| meta.tls_sni.as_str()),
        Some("single.example")
    );
}

#[test]
fn tcp_reassembly_buffers_out_of_order_tail_then_drains_it_in_order() {
    let mut direction = TcpDirectionReassembly::default();
    direction.feed(100, true, b"");
    direction.feed(105, false, b"tail");
    assert_eq!(direction.buffered_bytes, 4);
    assert!(direction.assembled.is_empty());
    direction.feed(101, false, b"abcd");
    assert_eq!(direction.assembled, b"abcdtail");
    assert_eq!(direction.buffered_bytes, 0);
    assert!(direction.buffered.is_empty());
}

#[test]
fn tcp_reassembly_finishes_instead_of_growing_past_buffer_limits() {
    let mut direction = TcpDirectionReassembly::default();
    direction.feed(100, true, b"");
    direction.feed(101, false, b"a");
    let huge_gap_payload = vec![b'x'; TCP_STREAM_BUFFERED_BYTES + 1];
    direction.feed(200, false, &huge_gap_payload);
    assert!(direction.done);
    assert!(direction.assembled.is_empty());
    assert!(direction.buffered.is_empty());
}

#[test]
fn parses_ethernet_ipv6_udp_packet_and_extension_header_shape() {
    let udp_len = 8u16;
    let mut packet = vec![0u8; 14 + 40 + 8];
    packet[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    packet[14] = 0x60;
    packet[18..20].copy_from_slice(&udp_len.to_be_bytes());
    packet[20] = 17;
    packet[22..38].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    packet[38..54].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    packet[54..56].copy_from_slice(&53000u16.to_be_bytes());
    packet[56..58].copy_from_slice(&53u16.to_be_bytes());
    packet[58..60].copy_from_slice(&udp_len.to_be_bytes());
    let parsed = parse_packet(&packet, DLT_EN10MB).expect("IPv6 UDP packet parses");
    assert_eq!(parsed.proto, 17);
    assert_eq!(parsed.sport, 53000);
    assert_eq!(parsed.dport, 53);
    assert_eq!(parsed.payload_len, 0);
    assert!(parsed.src.is_ipv6());

    let mut extended = vec![0u8; 14 + 40 + 8 + 8];
    extended[..60].copy_from_slice(&packet[..60]);
    extended[18..20].copy_from_slice(&(16u16).to_be_bytes());
    extended[20] = 0;
    extended[54] = 17;
    extended[55] = 0;
    extended[62..64].copy_from_slice(&53000u16.to_be_bytes());
    extended[64..66].copy_from_slice(&53u16.to_be_bytes());
    let parsed = parse_packet(&extended, DLT_EN10MB).expect("IPv6 hop-by-hop shape parses");
    assert_eq!(parsed.proto, 17);
    assert_eq!(parsed.sport, 53000);
}

#[test]
fn anomaly_queue_is_deduplicated_capped_and_drained_once() {
    let state = new_shared_state();
    {
        let mut guard = lock_state(&state);
        push_anomaly(&mut guard, "key-a".into(), "first anomaly".into());
        push_anomaly(&mut guard, "key-a".into(), "duplicate ignored".into());
        for index in 0..100 {
            push_anomaly(
                &mut guard,
                format!("key-{index}"),
                format!("anomaly {index}"),
            );
        }
        assert!(guard.anomalies.len() <= 100);
    }
    let drained = drain_anomalies(&state);
    assert!(!drained.is_empty());
    assert!(
        !drained.contains(&"first anomaly".to_string()),
        "the 101st distinct anomaly evicts the oldest bounded entry"
    );
    assert!(!drained.contains(&"duplicate ignored".to_string()));
    assert_eq!(drained.len(), 100);
    assert!(drain_anomalies(&state).is_empty());
}

#[test]
fn capture_metadata_and_passive_dns_names_update_matching_rows_only() {
    let state = new_shared_state();
    {
        let mut guard = lock_state(&state);
        guard.conn_metadata.insert(
            "conn-tls".into(),
            FlowMetadata {
                http_host: "http.example".into(),
                user_agent: String::new(),
                tls_sni: "tls.example".into(),
            },
        );
        guard.conn_metadata.insert(
            "conn-http".into(),
            FlowMetadata {
                http_host: "http-only.example".into(),
                user_agent: String::new(),
                tls_sni: String::new(),
            },
        );
        guard.passive_dns.insert(
            IpAddr::from([198, 51, 100, 20]),
            PassiveDnsEntry {
                name: "passive.example".into(),
                expires_at: now_unix() + 120,
            },
        );
    }
    let mut rows = HashMap::from([
        (
            "conn-tls".to_string(),
            tcp_connection_row("conn-tls", 41000, "198.51.100.10", 443),
        ),
        (
            "conn-http".to_string(),
            tcp_connection_row("conn-http", 41001, "198.51.100.11", 80),
        ),
        (
            "conn-dns".to_string(),
            tcp_connection_row("conn-dns", 41002, "198.51.100.20", 443),
        ),
    ]);
    apply_capture_hostnames(&mut rows, &state);
    assert_eq!(rows["conn-tls"].remote_host, "tls.example");
    assert_eq!(rows["conn-http"].remote_host, "http-only.example");
    assert_eq!(rows["conn-dns"].remote_host, "");

    rows.get_mut("conn-tls").expect("tls row").remote_host = String::new();
    rows.get_mut("conn-http").expect("http row").remote_host = String::new();
    apply_passive_dns_names(&mut rows, &state);
    assert_eq!(rows["conn-dns"].remote_host, "passive.example");
    assert_eq!(rows["conn-tls"].remote_host, "");
}

#[test]
fn libpcap_loader_device_selection_platform_and_error_buffer_helpers_are_explicit() {
    #[cfg(target_os = "linux")]
    assert_eq!(host_capture_platform(), CaptureHostPlatform::Linux);
    #[cfg(target_os = "macos")]
    assert_eq!(host_capture_platform(), CaptureHostPlatform::Macos);
    #[cfg(target_os = "windows")]
    assert_eq!(host_capture_platform(), CaptureHostPlatform::Windows);

    let raw = b" capture error \0".map(|byte| byte as c_char);
    assert_eq!(errbuf_text(&raw), "capture error");

    if let Ok(library) = PcapLibrary::load() {
        assert!(!library.version().trim().is_empty());
        let _devices = enumerate_devices(&library);
        #[cfg(target_os = "linux")]
        assert_eq!(select_devices(&library, "*"), vec!["any".to_string()]);
        assert_eq!(
            select_devices(&library, "definitely-no-such-capture-device-snm"),
            vec!["definitely-no-such-capture-device-snm".to_string()]
        );
    }
}

#[cfg(not(target_os = "windows"))]
#[test]
fn empty_capture_handle_waits_use_bounded_fallback_shapes() {
    let handles: Vec<PcapHandle<'_>> = Vec::new();
    assert_eq!(
        capture_wait_timeout(&handles, Duration::ZERO),
        Duration::from_millis(1)
    );
    assert_eq!(
        capture_wait_timeout(&handles, Duration::from_millis(20)),
        Duration::from_millis(20)
    );
    assert_eq!(capture_wait_mode(&handles), "poll on capture descriptors");
    wait_capture_handles(&handles, Duration::from_millis(1));
}

#[test]
fn kernel_stats_empty_input_and_socket_map_duplicate_metadata_rules_are_explicit() {
    let state = new_shared_state();
    publish_kernel_stats(&state, &[]);

    let mut first = tcp_connection_row("duplicate-key", 41010, "198.51.100.30", 443);
    first.proto = "TCP".into();
    let mut second = first.clone();
    second.remote_port = 444;
    {
        let mut guard = lock_state(&state);
        guard.conn_metadata.insert(
            "duplicate-key".into(),
            FlowMetadata {
                http_host: "kept.example".into(),
                ..Default::default()
            },
        );
        guard.conn_metadata.insert(
            "stale-key".into(),
            FlowMetadata {
                http_host: "stale.example".into(),
                ..Default::default()
            },
        );
    }
    let rows = HashMap::from([
        ("duplicate-key".to_string(), first),
        ("outer-two".to_string(), second),
    ]);
    update_socket_map(&state, &rows);
    let guard = lock_state(&state);
    let local = guard
        .sockets_local
        .get(&(6, 41010))
        .expect("local socket identity");
    assert_eq!(local.len(), 1);
    assert!(guard.conn_metadata.contains_key("duplicate-key"));
    assert!(!guard.conn_metadata.contains_key("stale-key"));
}

#[test]
fn activation_step_names_are_the_exact_libpcap_symbols() {
    assert_eq!(
        capture_activation_step_name(CaptureActivationStep::SetSnapshotLength(1)),
        "pcap_set_snaplen"
    );
    assert_eq!(
        capture_activation_step_name(CaptureActivationStep::SetPromiscuous(0)),
        "pcap_set_promisc"
    );
    assert_eq!(
        capture_activation_step_name(CaptureActivationStep::SetTimeoutMs(1)),
        "pcap_set_timeout"
    );
    assert_eq!(
        capture_activation_step_name(CaptureActivationStep::SetBufferSizeBytes(1)),
        "pcap_set_buffer_size"
    );
    assert_eq!(
        capture_activation_step_name(CaptureActivationStep::Activate),
        "pcap_activate"
    );
}

#[test]
fn installed_libpcap_activation_api_loads_or_reports_missing_symbols_explicitly() {
    if let Ok(library) = PcapLibrary::load() {
        match ConfiguredCaptureApi::load(&library, "test-device") {
            Ok(_api) => {}
            Err(error) => {
                assert!(error.contains("test-device"));
                assert!(error.contains("activation APIs"));
            }
        }
        let error = match PcapHandle::open(&library, "invalid\0device") {
            Ok(_) => panic!("NUL-containing device names must be rejected before opening libpcap"),
            Err(error) => error,
        };
        assert!(error.contains("invalid capture device name"));
    }
}

#[test]
fn helper_token_file_round_trips_and_missing_files_report_the_read_error() {
    let (path, token) = create_helper_token_file().expect("token file");
    assert_eq!(
        read_helper_token_file(&path.to_string_lossy()).expect("token file reads"),
        token
    );
    let missing = path.to_string_lossy().to_string() + ".missing";
    let error = read_helper_token_file(&missing).expect_err("missing token file fails");
    assert!(error.contains("could not read the token file"));
}

#[test]
fn helper_frames_use_loopback_datalink_and_length_prefixes() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    let address = listener.local_addr().expect("listener address");
    let mut writer = std::net::TcpStream::connect(address).expect("loopback writer");
    let (mut reader, _) = listener.accept().expect("loopback reader");
    write_helper_frame(&mut writer, 113, b"packet").expect("frame writes");
    let mut header = [0u8; 8];
    reader.read_exact(&mut header).expect("frame header reads");
    assert_eq!(&header[..4], &113u32.to_le_bytes());
    assert_eq!(&header[4..], &6u32.to_le_bytes());
    let mut packet = [0u8; 6];
    reader.read_exact(&mut packet).expect("frame payload reads");
    assert_eq!(&packet, b"packet");
}

#[test]
fn capture_maintenance_removes_only_expired_passive_dns_entries() {
    let row = tcp_connection_row("c-maintenance", 12345, "1.1.1.1", 443);
    let state = state_with_connections(vec![row]);
    let now = now_unix();
    {
        let mut guard = lock_state(&state);
        guard.passive_dns.insert(
            IpAddr::from([1, 1, 1, 1]),
            PassiveDnsEntry {
                name: "expired.example".into(),
                expires_at: now - 1,
            },
        );
        guard.passive_dns.insert(
            IpAddr::from([8, 8, 8, 8]),
            PassiveDnsEntry {
                name: "valid.example".into(),
                expires_at: now + 300,
            },
        );
    }
    process_packets(
        &state,
        &[(
            client_packet(12345, [1, 1, 1, 1], 443, 100, 0x18, b"x"),
            DLT_EN10MB,
        )],
    );
    let guard = lock_state(&state);
    assert!(!guard.passive_dns.contains_key(&IpAddr::from([1, 1, 1, 1])));
    assert!(guard.passive_dns.contains_key(&IpAddr::from([8, 8, 8, 8])));
}

#[test]
fn unknown_datalink_sniffs_ip_nibbles_at_candidate_offsets() {
    assert_eq!(network_offset(&[0x40], 999), Some(0));
    let mut frame = vec![0u8; 14];
    frame.push(0x60);
    assert_eq!(network_offset(&frame, 999), Some(14));
}
