use snm_app::ControlState;
use snm_app::capture;
use snm_app::models::Connection;
use std::collections::HashMap;
use std::io::Write;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn connection_row(key: &str, proto: &str, local_port: u16, remote_port: u16) -> Connection {
    Connection {
        key: key.into(),
        app: "capture-stress".into(),
        exe: "/tmp/capture-stress".into(),
        pid: std::process::id(),
        proto: proto.into(),
        local_ip: "127.0.0.1".into(),
        local_port,
        remote_ip: "127.0.0.1".into(),
        remote_port,
        remote_host: String::new(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: String::new(),
        service_category: String::new(),
    }
}

fn dns_response_payload() -> Vec<u8> {
    let mut dns = Vec::new();
    dns.extend_from_slice(&0x42u16.to_be_bytes());
    dns.extend_from_slice(&0x8180u16.to_be_bytes());
    dns.extend_from_slice(&0u16.to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns.extend_from_slice(&0u16.to_be_bytes());
    dns.extend_from_slice(&0u16.to_be_bytes());
    for label in ["stress-node", "example"] {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.push(0);
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns.extend_from_slice(&60u32.to_be_bytes());
    dns.extend_from_slice(&4u16.to_be_bytes());
    dns.extend_from_slice(&[192, 0, 2, 42]);
    while dns.len() < 96 {
        dns.push(0);
    }
    dns
}

fn test_client_hello(host: &[u8]) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[7u8; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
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

#[derive(Clone, Copy)]
struct CaptureSample {
    udp_bytes: u64,
    dns_answers: u64,
    packets: u64,
    kernel_stats_available: bool,
    kernel_received: u64,
    kernel_dropped: u64,
    kernel_interface_dropped: u64,
}

fn capture_sample(state: &capture::SharedCaptureState) -> CaptureSample {
    let guard = state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let udp_bytes = guard
        .conn_bytes
        .peek("stress-udp")
        .map(|bytes| bytes.rx.saturating_add(bytes.tx))
        .unwrap_or(0);
    CaptureSample {
        udp_bytes,
        dns_answers: guard.dns_answers,
        packets: guard.packets,
        kernel_stats_available: guard.kernel_stats_available,
        kernel_received: guard.kernel_received,
        kernel_dropped: guard.kernel_dropped,
        kernel_interface_dropped: guard.kernel_interface_dropped,
    }
}

fn tls_sni(state: &capture::SharedCaptureState) -> Option<String> {
    let guard = state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard
        .conn_metadata
        .peek("stress-tls")
        .map(|metadata| metadata.tls_sni.clone())
        .filter(|sni| !sni.is_empty())
}

fn wait_for_condition(timeout: Duration, description: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !condition() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(target_os = "linux")]
fn capture_thread_schedstat() -> Option<(u64, u64)> {
    for entry in std::fs::read_dir("/proc/self/task").ok()? {
        let entry = entry.ok()?;
        let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        if comm.trim().starts_with("spacenetmon-cap") {
            let text = std::fs::read_to_string(entry.path().join("schedstat")).ok()?;
            let fields = text.split_whitespace().collect::<Vec<_>>();
            return Some((fields.first()?.parse().ok()?, fields.get(2)?.parse().ok()?));
        }
    }
    None
}

fn sched_delta(start: Option<(u64, u64)>, end: Option<(u64, u64)>, elapsed: f64) -> (f64, f64) {
    let (Some((runtime0, slices0)), Some((runtime1, slices1))) = (start, end) else {
        return (f64::NAN, f64::NAN);
    };
    (
        (runtime1.saturating_sub(runtime0) as f64 / 1e9) / elapsed * 100.0,
        slices1.saturating_sub(slices0) as f64 / elapsed,
    )
}

#[test]
fn netns_high_rate_capture_preserves_counts_dns_and_sni() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run through .devin/test-capture-netns.sh");
        return;
    }
    if !cfg!(target_os = "linux") {
        eprintln!("skipping: the namespace stress harness currently validates Linux capture");
        return;
    }

    let interface = std::env::var("SNM_CAPTURE_INTERFACE").unwrap_or_else(|_| "lo".into());
    let control = Arc::new(ControlState {
        paused: AtomicBool::new(false),
        show_listen: AtomicBool::new(false),
        interval_ms: AtomicU64::new(1000),
        capture_enabled: AtomicBool::new(true),
        interface: Mutex::new(interface.clone()),
        hidden: AtomicBool::new(false),
    });
    let state = capture::new_shared_state();
    capture::start_capture_worker(Arc::clone(&control), Arc::clone(&state));
    wait_for_condition(Duration::from_secs(10), "capture activation", || {
        let guard = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.status.starts_with("Capture active on ")
    });
    {
        let guard = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(
            guard.wait_mode.contains("poll"),
            "Linux netns capture must use descriptor polling, got status '{}' mode '{}'",
            guard.status,
            guard.wait_mode
        );
    }

    let dns_server = UdpSocket::bind(("127.0.0.1", 53)).expect("bind netns DNS source socket");
    let dns_client = UdpSocket::bind(("127.0.0.1", 24153)).expect("bind netns UDP client socket");
    let udp_row = connection_row("stress-udp", "UDP", 24153, 53);
    let mut rows = HashMap::new();
    rows.insert(udp_row.key.clone(), udp_row.clone());
    capture::update_socket_map(&state, &rows);

    let payload = dns_response_payload();
    assert_eq!(payload.len(), 96);
    let wire_ip_bytes = (20 + 8 + payload.len()) as u64;

    let calibration_count = 100usize;
    let calibration_before = capture_sample(&state);
    for _ in 0..calibration_count {
        dns_server
            .send_to(&payload, dns_client.local_addr().expect("client addr"))
            .expect("send calibration DNS-shaped UDP");
        thread::sleep(Duration::from_millis(2));
    }
    wait_for_condition(Duration::from_secs(3), "calibration capture", || {
        capture_sample(&state)
            .udp_bytes
            .saturating_sub(calibration_before.udp_bytes)
            >= wire_ip_bytes * calibration_count as u64
    });
    thread::sleep(Duration::from_millis(500));
    let calibration_after = capture_sample(&state);
    let calibration_delta = calibration_after
        .udp_bytes
        .saturating_sub(calibration_before.udp_bytes);
    let calibration_unit = wire_ip_bytes * calibration_count as u64;
    assert_eq!(
        calibration_delta % calibration_unit,
        0,
        "loopback capture calibration bytes must be an integer copy multiple"
    );
    let visible_copies = calibration_delta / calibration_unit;
    assert!(
        matches!(visible_copies, 1 | 2),
        "expected one or two libpcap-visible copies per loopback datagram, got {visible_copies}"
    );

    let tls_listener = TcpListener::bind(("127.0.0.1", 24443)).expect("bind TLS-shaped listener");
    let mut tls_client =
        TcpStream::connect(("127.0.0.1", 24443)).expect("connect TLS-shaped client");
    let (_tls_server, _) = tls_listener.accept().expect("accept TLS-shaped client");
    let tls_local_port = tls_client.local_addr().expect("TLS client addr").port();
    let tls_row = connection_row("stress-tls", "TCP", tls_local_port, 24443);
    rows.insert(tls_row.key.clone(), tls_row);
    capture::update_socket_map(&state, &rows);

    thread::sleep(Duration::from_millis(300));
    let idle0 = capture_thread_schedstat();
    let idle_start = Instant::now();
    thread::sleep(Duration::from_secs(2));
    let idle_elapsed = idle_start.elapsed().as_secs_f64();
    let idle1 = capture_thread_schedstat();
    let (idle_cpu, idle_sched) = sched_delta(idle0, idle1, idle_elapsed);
    println!(
        "PF02_NETNS_IDLE seconds={idle_elapsed:.3} cpu_percent={idle_cpu:.3} sched_per_sec={idle_sched:.3}"
    );

    const STRESS_COUNT: usize = 24_000;
    const STRESS_BATCH: usize = 80;
    let before = capture_sample(&state);
    let load0 = capture_thread_schedstat();
    let load_start = Instant::now();
    let generator_payload = payload.clone();
    let generator_target = dns_client.local_addr().expect("client addr");
    let generator = thread::spawn(move || {
        let mut sent = 0usize;
        for batch in 0..(STRESS_COUNT / STRESS_BATCH) {
            for _ in 0..STRESS_BATCH {
                dns_server
                    .send_to(&generator_payload, generator_target)
                    .expect("send stress DNS-shaped UDP");
                sent += 1;
            }
            if batch + 1 != STRESS_COUNT / STRESS_BATCH {
                thread::sleep(Duration::from_millis(10));
            }
        }
        sent
    });
    thread::sleep(Duration::from_millis(500));
    tls_client
        .write_all(&test_client_hello(b"stress-tls.example"))
        .expect("write TLS-shaped ClientHello");
    let sent = generator.join().expect("UDP generator panicked");
    let load_elapsed = load_start.elapsed().as_secs_f64();
    let load1 = capture_thread_schedstat();
    let during = capture_sample(&state);
    let (load_cpu, load_sched) = sched_delta(load0, load1, load_elapsed);
    assert_eq!(sent, STRESS_COUNT);

    let expected_udp_bytes = wire_ip_bytes * STRESS_COUNT as u64 * visible_copies;
    let expected_dns_answers = STRESS_COUNT as u64 * visible_copies;
    wait_for_condition(
        Duration::from_secs(8),
        "stress capture drain and TLS correlation",
        || {
            let sample = capture_sample(&state);
            sample.udp_bytes.saturating_sub(before.udp_bytes) >= expected_udp_bytes
                && tls_sni(&state).as_deref() == Some("stress-tls.example")
        },
    );
    let final_sample = capture_sample(&state);
    let counted_udp_bytes = final_sample.udp_bytes.saturating_sub(before.udp_bytes);
    let counted_udp_packets = counted_udp_bytes / wire_ip_bytes;
    let during_udp_bytes = during.udp_bytes.saturating_sub(before.udp_bytes);
    let counted_dns = final_sample.dns_answers.saturating_sub(before.dns_answers);
    let kernel_received_delta = final_sample
        .kernel_received
        .saturating_sub(before.kernel_received);
    let kernel_dropped_delta = final_sample
        .kernel_dropped
        .saturating_sub(before.kernel_dropped);
    let kernel_ifdrop_delta = final_sample
        .kernel_interface_dropped
        .saturating_sub(before.kernel_interface_dropped);

    println!(
        "PF02_NETNS_LOADED seconds={load_elapsed:.3} sent_udp={sent} send_rate={:.1}/s visible_copies={visible_copies} expected_visible_packets={} counted_packets_during_load={} throughput_visible_per_sec={:.1} cpu_percent={load_cpu:.3} sched_per_sec={load_sched:.3}",
        sent as f64 / load_elapsed,
        STRESS_COUNT as u64 * visible_copies,
        during_udp_bytes / wire_ip_bytes,
        (during_udp_bytes / wire_ip_bytes) as f64 / load_elapsed,
    );
    println!(
        "PF02_NETNS_FINAL expected_udp_bytes={expected_udp_bytes} counted_udp_bytes={counted_udp_bytes} missing_udp_bytes={} expected_udp_packets={} counted_udp_packets={counted_udp_packets} expected_dns_answers={expected_dns_answers} counted_dns_answers={counted_dns} kernel_received_delta={kernel_received_delta} kernel_drop_delta={kernel_dropped_delta} kernel_ifdrop_delta={kernel_ifdrop_delta} total_capture_packets={}",
        expected_udp_bytes.saturating_sub(counted_udp_bytes),
        STRESS_COUNT as u64 * visible_copies,
        final_sample.packets
    );

    assert_eq!(
        counted_udp_bytes, expected_udp_bytes,
        "captured IP byte total must match the replayed UDP byte total"
    );
    assert_eq!(
        counted_udp_packets,
        STRESS_COUNT as u64 * visible_copies,
        "derived captured packet count must match sent packet count"
    );
    assert_eq!(
        counted_dns, expected_dns_answers,
        "every replayed DNS-shaped datagram should still yield passive-DNS correlation"
    );
    assert_eq!(tls_sni(&state).as_deref(), Some("stress-tls.example"));
    assert!(
        final_sample.kernel_stats_available,
        "Linux libpcap kernel statistics should be available in the netns harness"
    );
    assert_eq!(
        kernel_dropped_delta, 0,
        "pcap kernel buffer drops during high-rate replay"
    );
    assert_eq!(
        kernel_ifdrop_delta, 0,
        "interface drops reported by pcap during high-rate replay"
    );

    control
        .capture_enabled
        .store(false, std::sync::atomic::Ordering::Relaxed);
}
