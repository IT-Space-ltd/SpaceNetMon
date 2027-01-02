//! COV04 runtime/domain behavior tests. Host access is read-only; active LAN
//! probing and privileged capture remain disabled or deliberately unreachable.

use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, get_sockets_info};
use snm_app::assistant::findings::Severity;
use snm_app::assistant::review::ItemFindingsSummary;
use snm_app::capture;
use snm_app::collector::{self, Collector, ProcessNormalizationConfig};
use snm_app::db::Db;
use snm_app::flow::{self, FlowRecord};
use snm_app::mdns::{self, MdnsDevice, SharedMdnsInventory};
use snm_app::models::{Connection, LanDeviceInfo, NetworkInterfaceInfo};
use snm_app::network::discovery::{self, ActiveEvidence, InterfaceScanInput, ProbeBudget};
use snm_app::network::graph;
use snm_app::network::graph_info::{self, DeviceGraphEvidence, GraphInfoContext, TrafficVolume};
use snm_app::network::{
    self, DeviceKind, GatewayInfo, MdnsEvidence, NeighborEntry, NetworkDevice, build_inventory,
    build_inventory_with_active,
};
use snm_app::{ControlState, adblock_client, firewall_client};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn connection(key: &str) -> Connection {
    Connection {
        key: key.into(),
        app: "Coverage Tool".into(),
        exe: "/usr/bin/cov04tool".into(),
        pid: 4242,
        proto: "TCP".into(),
        local_ip: "192.168.1.20".into(),
        local_port: 51000,
        remote_ip: "192.0.2.44".into(),
        remote_port: 443,
        remote_host: "example.com".into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "https".into(),
        service_category: "web".into(),
    }
}

fn wait_until(mut predicate: impl FnMut() -> bool) -> bool {
    wait_until_mapped(|| predicate().then_some(())).is_some()
}

fn wait_until_mapped<T>(mut probe: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if let Some(value) = probe() {
            return Some(value);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    probe()
}

fn wildcard_udp_ports_for_current_process() -> BTreeSet<u16> {
    let pid = std::process::id();
    let Ok(sockets) = get_sockets_info(AddressFamilyFlags::IPV4, ProtocolFlags::UDP) else {
        return BTreeSet::new();
    };
    sockets
        .into_iter()
        .filter(|socket| socket.associated_pids.contains(&pid))
        .filter_map(|socket| match socket.protocol_socket_info {
            ProtocolSocketInfo::Udp(udp)
                if udp.local_addr == IpAddr::V4(Ipv4Addr::UNSPECIFIED) && udp.local_port != 0 =>
            {
                Some(udp.local_port)
            }
            _ => None,
        })
        .collect()
}

fn network_device(id: &str) -> NetworkDevice {
    NetworkDevice {
        id: id.into(),
        ipv4_addresses: vec!["192.168.1.44".into()],
        mac: "8c:1f:64:af:a0:00".into(),
        vendor: "Coverage Vendor".into(),
        hostname: "printer.lan".into(),
        mdns_name: "Coverage Printer".into(),
        mdns_model: "Printer 3000".into(),
        mdns_services: vec!["ipp".into(), "printer".into()],
        open_ports: vec![80, 631, 9100],
        interface: "eth0".into(),
        kind: DeviceKind::Printer,
        confidence: 92,
        kind_reason: "IPP printer service".into(),
        first_seen: 1_700_000_000,
        last_seen: 1_700_000_100,
        online: true,
        presence_since: 1_700_000_000,
        cluster: "eth0".into(),
        ..NetworkDevice::default()
    }
}

#[test]
fn collector_public_snapshot_and_formatting_paths_use_real_host_readonly_state() {
    let signal = snm_app::ChangeSignal::new();
    let revision = signal.revision();
    assert!(!signal.wait_for_change(revision, Some(Duration::ZERO)));
    signal.notify();
    assert!(signal.wait_for_change(revision, Some(Duration::ZERO)));
    let control_probe = ControlState::new(false, 250, false, "eth0".into());
    let visibility_revision = control_probe.visibility_revision();
    assert!(control_probe.set_hidden(true));
    assert!(!control_probe.set_hidden(true));
    assert!(control_probe.wait_for_visibility_change(visibility_revision, Some(Duration::ZERO)));
    let capture_revision = control_probe.capture_revision();
    control_probe.notify_capture_changed();
    assert!(control_probe.wait_for_capture_change(capture_revision, Some(Duration::ZERO)));
    assert!(!snm_app::background_worker_priority_mechanism().is_empty());
    let worker = snm_app::spawn_named("cov04-control-probe", || {
        snm_app::background_worker_priority();
        snm_app::set_background_qos(snm_app::WorkerQosClass::Background);
        7usize
    });
    assert_eq!(worker.join().expect("probe worker"), 7);
    snm_app::notify_firewall_state_changed();
    assert!(snm_app::firewall_state_change_signal().revision() > 0);

    let db = Arc::new(Db::open_in_memory().expect("in-memory database"));
    db.set_setting(
        "process_alias_rules",
        "cov04tool=Coverage Alias\nbad-rule-without-equals",
    );
    db.set_setting("runtime_processes", "python3,node.exe");
    db.set_setting("helper_processes", "cov04helper");
    let config = ProcessNormalizationConfig::load(&db);
    assert!(
        config
            .aliases
            .iter()
            .any(|(pattern, replacement)| pattern == "cov04tool" && replacement == "Coverage Alias")
    );
    assert!(config.runtime_processes.contains("python3"));
    assert!(config.runtime_processes.contains("node"));
    assert!(config.helper_processes.contains("cov04helper"));

    assert!(collector::interface_is_selected("*", "eth0"));
    assert!(collector::interface_is_selected("", "eth0"));
    assert!(!collector::interface_is_selected("<none>", "eth0"));
    assert!(collector::interface_is_selected("eth0\nwlan0", "wlan0"));
    assert_eq!(collector::fmt_rate(512.0), "512 B/s");
    assert_eq!(collector::fmt_rate(2048.0), "2.0 KB/s");
    assert!(collector::is_private_or_local(IpAddr::V4(Ipv4Addr::new(
        192, 168, 1, 2
    ))));
    assert!(collector::is_private_or_local(IpAddr::V6(
        Ipv6Addr::LOCALHOST
    )));
    assert!(!collector::is_private_or_local(IpAddr::V4(Ipv4Addr::new(
        8, 8, 8, 8
    ))));
    let _passive_devices = collector::read_lan_devices();

    // A real snapshot intentionally exercises the production /proc/socket and
    // interface readers. Assertions stay coarse because host state varies.
    db.seed_services().expect("seed service names");
    let mut collector = Collector::new(db);
    let first = collector.snapshot(true, "*", false);
    assert!(first.rx_rate.is_finite() && first.tx_rate.is_finite());
    assert!(
        first
            .interfaces
            .iter()
            .all(|interface| !interface.name.is_empty())
    );
    let second = collector.snapshot(false, "<none>", true);
    assert!(second.rx_rate.is_finite() && second.tx_rate.is_finite());
}

#[test]
fn capture_state_worker_helper_and_flow_collector_cover_bounded_local_paths() {
    let capture_state = capture::new_shared_state();
    let mut rows = HashMap::new();
    let tcp = connection("4242|TCP|51000|192.0.2.44|443");
    let mut udp = connection("4242|UDP|53000|192.0.2.53|53");
    udp.proto = "UDP".into();
    udp.local_port = 53000;
    udp.remote_port = 53;
    rows.insert(tcp.key.clone(), tcp);
    rows.insert(udp.key.clone(), udp);
    capture::update_socket_map(&capture_state, &rows);
    capture::update_socket_map(&capture_state, &HashMap::new());

    assert!(capture::run_capture_helper(1, "not-hex", "/definitely/missing-token").is_err());
    let token_file = tempfile::NamedTempFile::new().expect("token file");
    std::fs::write(token_file.path(), "ab".repeat(32)).expect("write token");
    // Nothing listens on loopback port 1 in a normal test environment. Even in
    // the unlikely case that something does, this remains a loopback-only
    // unprivileged client connection and the call returns promptly.
    let _ = capture::run_capture_helper(1, "6c6f", token_file.path().to_str().expect("utf8 path"));

    let control = Arc::new(ControlState::new(
        false,
        1000,
        true,
        "snm-no-such-interface-cov04".into(),
    ));
    capture::start_capture_worker(Arc::clone(&control), Arc::clone(&capture_state));
    assert!(wait_until(|| {
        capture_state
            .lock()
            .map(|state| !state.status.is_empty())
            .unwrap_or(false)
    }));
    control.capture_enabled.store(false, Ordering::Relaxed);
    control.notify_capture_changed();

    let db = Arc::new(Db::open_in_memory().expect("flow database"));
    // Port zero makes the collector worker atomically allocate an ephemeral
    // UDP port. Reserving a numeric port and closing that socket first would
    // leave a close/rebind race with unrelated host processes.
    db.set_setting("flow_collector_enabled", "1");
    db.set_setting("flow_collector_port", "0");
    let preexisting_udp_ports = wildcard_udp_ports_for_current_process();
    let flow_state = flow::new_shared_state();
    let flow_control = Arc::new(snm_app::ChangeSignal::new());
    flow::start_flow_collector(
        Arc::clone(&db),
        Arc::clone(&flow_state),
        Arc::clone(&flow_control),
    );
    let port = wait_until_mapped(|| {
        wildcard_udp_ports_for_current_process()
            .difference(&preexisting_udp_ports)
            .next()
            .copied()
    })
    .expect("flow collector worker did not publish its ephemeral UDP socket");
    assert!(
        wait_until(|| {
            flow_state
                .lock()
                .map(|state| state.status.contains("listening"))
                .unwrap_or(false)
        }),
        "flow collector status never became listening: {:?}",
        flow_state
            .lock()
            .map(|state| state.status.clone())
            .unwrap_or_else(|_| "<poisoned>".to_string())
    );

    // Minimal NetFlow v5 datagram with one TCP record.
    let mut packet = vec![0u8; 24 + 48];
    packet[0..2].copy_from_slice(&5u16.to_be_bytes());
    packet[2..4].copy_from_slice(&1u16.to_be_bytes());
    let flow_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time after epoch")
        .as_secs()
        .min(u32::MAX as u64) as u32;
    packet[8..12].copy_from_slice(&flow_unix.to_be_bytes());
    let pos = 24;
    packet[pos..pos + 4].copy_from_slice(&[192, 168, 1, 20]);
    packet[pos + 4..pos + 8].copy_from_slice(&[192, 0, 2, 44]);
    packet[pos + 16..pos + 20].copy_from_slice(&12u32.to_be_bytes());
    packet[pos + 20..pos + 24].copy_from_slice(&4096u32.to_be_bytes());
    packet[pos + 32..pos + 34].copy_from_slice(&51000u16.to_be_bytes());
    packet[pos + 34..pos + 36].copy_from_slice(&443u16.to_be_bytes());
    packet[pos + 38] = 6;
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("sender UDP socket");
    sender
        .send_to(&packet, (Ipv4Addr::LOCALHOST, port))
        .expect("send loopback flow datagram");
    assert!(wait_until(|| {
        flow_state
            .lock()
            .map(|state| state.records > 0)
            .unwrap_or(false)
    }));
    assert_eq!(db.flow_summary(), (1, 4096, 12));
    let stored = db.flow_records_since(0, 10);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].proto, "TCP");
    db.set_setting("flow_collector_enabled", "0");
    flow_control.notify();

    let empty = FlowRecord::default();
    assert!(empty.exporter.is_empty());
}

#[test]
fn network_inventory_graph_projection_discovery_planning_and_mdns_are_deterministic() {
    assert_eq!(
        network::normalize_mac("8C-1F-64-AF-A0-00"),
        "8c:1f:64:af:a0:00"
    );
    assert!(network::mac_is_usable("8c:1f:64:af:a0:00"));
    assert!(!network::mac_is_usable("00:00:00:00:00:00"));
    assert!(network::neighbor_state_is_online("REACHABLE"));
    assert!(!network::neighbor_state_is_online("failed"));
    assert_eq!(
        network::stable_device_id(
            "8c:1f:64:af:a0:00",
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 44))
        ),
        "mac:8c:1f:64:af:a0:00"
    );
    assert_eq!(network::interface_cluster_kind("eno1"), "physical");
    assert_eq!(network::interface_cluster_key("eno1"), "physical:eno1");

    let neighbor = NeighborEntry {
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 44)),
        mac: "8c:1f:64:af:a0:00".into(),
        interface: "eth0".into(),
        state: "REACHABLE".into(),
    };
    let gateway = GatewayInfo {
        address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        interface: "eth0".into(),
        metric: 100,
    };
    let interface = NetworkInterfaceInfo {
        name: "eth0".into(),
        addresses: "192.168.1.20, fe80::1".into(),
        mac: "8c:1f:64:00:00:01".into(),
        mtu: 1500,
        speed: "1.0 Gb/s".into(),
        rx_rate: 10.0,
        tx_rate: 20.0,
    };
    let mdns = MdnsEvidence {
        ip: neighbor.ip,
        name: "Coverage Printer".into(),
        model: "Printer 3000".into(),
        services: vec!["ipp".into()],
        last_seen: 1_700_000_100,
    };
    let active = ActiveEvidence {
        ip: neighbor.ip,
        interface: "eth0".into(),
        open_ports: vec![80, 631],
        tcp_reachable: true,
        icmp_reachable: true,
        ssdp_server: "CoverageUPnP".into(),
        ssdp_type: "printer".into(),
        last_seen: 1_700_000_100,
    };
    assert!(active.responsive());
    let mut stored = network_device("mac:8c:1f:64:af:a0:00");
    stored.user_label = "Office printer".into();
    stored.user_kind = Some(DeviceKind::Printer);
    let inventory = build_inventory_with_active(
        std::slice::from_ref(&neighbor),
        std::slice::from_ref(&gateway),
        std::slice::from_ref(&interface),
        std::slice::from_ref(&mdns),
        std::slice::from_ref(&active),
        std::slice::from_ref(&stored),
        1_700_000_100,
    );
    assert!(
        inventory
            .devices
            .iter()
            .any(|device| device.id == network::THIS_COMPUTER_ID)
    );
    let printer = inventory
        .devices
        .iter()
        .find(|device| device.id == "mac:8c:1f:64:af:a0:00")
        .expect("printer inventory row");
    assert_eq!(printer.user_label, "Office printer");
    assert_eq!(printer.effective_kind(), DeviceKind::Printer);
    assert!(printer.online);
    assert!(printer.open_ports.contains(&631));
    assert!(inventory.observed_ids.contains(&printer.id));

    let passive_inventory = build_inventory(
        std::slice::from_ref(&neighbor),
        std::slice::from_ref(&gateway),
        std::slice::from_ref(&interface),
        std::slice::from_ref(&mdns),
        std::slice::from_ref(&stored),
        1_700_000_100,
    );
    assert!(!passive_inventory.devices.is_empty());

    let legacy = network::legacy_lan_devices(std::slice::from_ref(&neighbor));
    assert_eq!(legacy.len(), 1);
    assert_eq!(legacy[0].mac, neighbor.mac);
    let _host_neighbors = network::read_neighbor_entries();
    let _host_gateways = network::read_gateways();

    let mdns_inventory: SharedMdnsInventory = Arc::new(Mutex::new(HashMap::new()));
    mdns_inventory.lock().expect("mdns inventory").insert(
        "192.168.1.44".into(),
        MdnsDevice {
            name: "Coverage Printer".into(),
            model: "Printer 3000".into(),
            services: BTreeSet::from(["ipp".to_string()]),
            last_seen: u64::MAX,
        },
    );
    let evidence = network::mdns_evidence(&mdns_inventory);
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].name, "Coverage Printer");

    let mut lan_rows = vec![LanDeviceInfo {
        ip: "192.168.1.44".into(),
        mac: neighbor.mac.clone(),
        interface: "eth0".into(),
        state: "REACHABLE".into(),
        hostname: String::new(),
    }];
    mdns::merge_lan_devices(&mut lan_rows, &mdns_inventory);
    assert!(lan_rows[0].hostname.contains("Coverage Printer"));
    let mut mdns_connections = HashMap::new();
    let mut local_conn = connection("4242|TCP|51000|192.168.1.44|631");
    local_conn.is_local = true;
    local_conn.remote_ip = "192.168.1.44".into();
    local_conn.remote_host = "-".into();
    mdns_connections.insert(local_conn.key.clone(), local_conn);
    mdns::apply_mdns_connection_names(&mut mdns_connections, &mdns_inventory);
    assert_eq!(
        mdns_connections
            .values()
            .next()
            .expect("connection")
            .remote_host,
        "Coverage Printer"
    );

    assert!(discovery::scan_interface_enabled("*", "eth0"));
    assert!(!discovery::scan_interface_enabled("<none>", "eth0"));
    let selected = BTreeSet::from(["eth0".to_string()]);
    assert_eq!(
        discovery::encode_scan_interface_selection(&selected, 2),
        "eth0"
    );
    assert_eq!(
        discovery::encode_scan_interface_selection(&BTreeSet::new(), 2),
        "<none>"
    );
    assert!(
        discovery::validate_scan_network(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 24).is_ok()
    );
    assert!(discovery::validate_scan_network(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 24).is_err());
    assert!(discovery::is_ula("fd00::1".parse().expect("v6")));
    assert!(discovery::is_ipv6_link_local(
        "fe80::1".parse().expect("v6")
    ));
    let targets =
        discovery::targets_for_network("eth0", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 24, 0)
            .expect("v4 targets");
    assert!(targets.len() <= discovery::MAX_TARGETS_PER_INTERFACE);
    assert!(
        targets
            .iter()
            .all(|target| target.ip != IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)))
    );
    let scan_input = InterfaceScanInput {
        name: "eth0".into(),
        networks: vec![
            (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 24),
            (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 24),
        ],
        scope_id: 0,
    };
    let plan = discovery::plan_scan(std::slice::from_ref(&scan_input), "*");
    assert_eq!(plan.interfaces.len(), 1);
    assert!(plan.target_count() > 0);
    assert!(!plan.interfaces[0].notes.is_empty());
    assert_eq!(
        plan.interfaces[0].ssdp_bind,
        Some(Ipv4Addr::new(192, 168, 1, 20))
    );
    let mut budget = ProbeBudget::new(2, 1_000);
    let now = Instant::now();
    assert!(budget.try_acquire_at(now));
    assert!(!budget.try_acquire_at(now));
    assert_eq!(budget.in_flight(), 1);
    budget.release();
    assert_eq!(budget.in_flight(), 0);

    let discovery_db = Arc::new(Db::open_in_memory().expect("discovery database"));
    assert_eq!(discovery::retention_days(&discovery_db), 30);
    let settings = discovery::load_settings(&discovery_db);
    assert!(!settings.enabled && !settings.consent);
    let discovery_state = discovery::start_lan_discovery_worker(discovery_db);
    assert!(wait_until(|| discovery_state
        .status()
        .text
        .contains("passive")));
    assert!(discovery_state.evidence().is_empty());
    assert!(discovery_state.evidence_snapshot().is_empty());
    discovery_state.request_scan();
    discovery_state.stop_scan();
    discovery_state.clear_evidence();

    let mut traffic = BTreeMap::new();
    traffic.insert(printer.id.clone(), TrafficVolume { rx: 1024, tx: 2048 });
    let printer_for_evidence = printer.clone();
    let evidence = graph_info::collect_device_evidence(
        std::slice::from_ref(&printer_for_evidence),
        None,
        &[],
        &traffic,
    );
    assert_eq!(
        evidence
            .get(&printer.id)
            .and_then(|row| row.traffic_last_hour),
        Some(TrafficVolume { rx: 1024, tx: 2048 })
    );
    let mut ctx = GraphInfoContext {
        now_unix: 1_700_000_200,
        device_findings: BTreeMap::new(),
        evidence,
    };
    ctx.device_findings.insert(
        printer.id.clone(),
        ItemFindingsSummary {
            count: 2,
            max_severity: Severity::High,
            first_case_id: "case".into(),
            case_ids: vec!["case".into()],
        },
    );
    ctx.evidence.insert(
        printer.id.clone(),
        DeviceGraphEvidence {
            forwarded: true,
            managed: false,
            threat_hit: true,
            blocked_or_prompt: true,
            traffic_last_hour: Some(TrafficVolume { rx: 1024, tx: 2048 }),
        },
    );
    let badges = graph_info::node_badges(printer, &ctx);
    assert_eq!(badges.findings, 2);
    assert_eq!(badges.severity, 3);
    assert!(badges.threat && badges.unmanaged);
    let hover = graph_info::hover_text(printer, &ctx);
    assert!(hover.contains("Office printer"));
    assert!(hover.contains("Traffic last hour"));
    assert_eq!(
        graph_info::connection_key_remote_ip("10|tcp|44332|192.0.2.8|443"),
        Some("192.0.2.8")
    );
    assert_eq!(graph_info::connection_key_remote_ip("bad"), None);

    let mut manual_positions = BTreeMap::new();
    manual_positions.insert(
        printer.id.clone(),
        graph::GraphPosition { x: 12.0, y: 24.0 },
    );
    let request = graph::GraphLayoutRequest {
        revision: 7,
        devices: inventory.devices.clone(),
        manual_positions: manual_positions.clone(),
        include_internet: true,
        virtual_nodes: vec![graph::GraphVirtualNodeInput {
            id: "app:cov04".into(),
            parent_id: "internet".into(),
            kind: graph::GraphVirtualKind::Application,
            rank: 1,
        }],
    };
    let layout = graph::compute_layout(&request);
    assert_eq!(layout.revision, 7);
    assert!(!layout.nodes.is_empty());
    assert!(
        layout
            .nodes
            .iter()
            .any(|node| node.virtual_kind == graph::GraphVirtualKind::Application)
    );
    let signature = graph::layout_device_signature(&inventory.devices, true);
    assert!(!signature.is_empty());
    assert!(!graph::virtual_layout_signature(&request.virtual_nodes).is_empty());
    assert_ne!(
        graph::graph_input_signature(&signature, &manual_positions, true, &request.virtual_nodes),
        0
    );
    assert!(graph::should_request_layout(
        graph::NETWORK_GRAPH_TAB_ID,
        true,
        2,
        1,
        false
    ));
    assert!(!graph::should_request_layout(
        graph::NETWORK_GRAPH_TAB_ID,
        false,
        2,
        1,
        false
    ));
    let edge = graph::edge_geometry(0.0, 0.0, 3.0, 4.0);
    assert_eq!(edge.length, 5.0);
    assert_eq!(edge.center_x, 1.5);
    assert!(graph::traffic_thickness(2, 4096) > graph::traffic_thickness(2, 0));
    let (zoom, _center_x, _center_y) = graph::fit_view(&layout.nodes, 800.0, 600.0);
    assert!(zoom.is_finite());
    assert!(graph::node_visuals(false).opacity > graph::node_visuals(true).opacity);
    assert!(graph::node_visible_in_viewport(
        0.0, 0.0, 0.0, 0.0, 1.0, 800.0, 600.0
    ));
    assert_eq!(graph::settings_category_or_zero(99, 3), 0);
    assert!(graph::is_virtual_graph_node_id("app:cov04"));
    assert!(
        graph::decode_positions(&serde_json::to_string(&manual_positions).expect("positions json"))
            .contains_key(&printer.id)
    );
}

#[test]
fn firewall_and_adblock_client_errors_are_hermetic_when_daemon_is_absent() {
    let namespace = format!("snm-cov04-missing-daemon-{}", std::process::id());
    let previous_namespace = std::env::var_os("SNM_IPC_NAMESPACE");
    unsafe {
        std::env::set_var("SNM_IPC_NAMESPACE", &namespace);
    }

    let first = firewall_client::status().expect_err("daemon must be absent");
    assert!(first.contains("cannot connect to spacenetmond"));
    assert!(firewall_client::set_enabled(true).is_err());
    assert!(firewall_client::set_input_policy("drop").is_err());
    assert!(firewall_client::set_mode("enforce").is_err());
    assert!(firewall_client::set_prompt_fail_open(false).is_err());
    assert!(firewall_client::set_prompt_timeout_seconds(30).is_err());
    assert!(firewall_client::create_rule_group("cov04".into()).is_err());
    assert!(firewall_client::rename_rule_group("cov04".into(), "new".into()).is_err());
    assert!(firewall_client::set_rule_group_enabled("cov04".into(), true).is_err());
    assert!(firewall_client::delete_rule_group("cov04".into()).is_err());
    assert!(
        firewall_client::replace_inbound_services(snm_core::inbound_service_presets()).is_err()
    );
    assert!(firewall_client::replace_rules(vec![snm_core::FirewallRule::default()]).is_err());
    assert!(
        firewall_client::set_forwarding_config(snm_core::FirewallForwardingConfig::default())
            .is_err()
    );
    assert!(
        firewall_client::replace_forwarded_device_rules(vec![
            snm_core::ForwardedDeviceRule::default(),
        ])
        .is_err()
    );
    assert!(firewall_client::set_threat_intel(snm_core::ThreatFirewallConfig::default()).is_err());
    assert!(firewall_client::set_dns_bypass(snm_core::DnsBypassConfig::default()).is_err());
    assert!(firewall_client::set_lan_dns_config(snm_core::LanDnsConfig::default()).is_err());
    assert!(firewall_client::confirm_apply().is_err());
    assert!(firewall_client::rollback_apply().is_err());
    assert!(firewall_client::disable_all().is_err());
    assert!(firewall_client::prompts().is_err());
    assert!(
        firewall_client::decide_prompt(
            "prompt".into(),
            snm_core::FirewallPromptDecision::once(true),
        )
        .is_err()
    );
    assert!(firewall_client::tls_status().is_err());
    assert!(firewall_client::set_tls_config(snm_core::TlsInspectionConfig::default()).is_err());
    assert!(firewall_client::rotate_tls_ca().is_err());
    assert!(firewall_client::export_tls_ca().is_err());

    assert!(adblock_client::status().is_err());
    assert!(adblock_client::set_enabled(true).is_err());
    assert!(adblock_client::test_domain("example.com".into()).is_err());
    assert!(
        adblock_client::replace_list(
            1,
            "coverage list",
            "MIT",
            "ads",
            None,
            "example.com\n".into(),
        )
        .is_err()
    );
    assert!(adblock_client::remove_list(1).is_err());
    assert!(adblock_client::set_list_enabled(1, true).is_err());
    assert!(
        adblock_client::set_encrypted_dns_config(snm_core::EncryptedDnsConfig::default()).is_err()
    );
    assert!(adblock_client::set_encrypted_captive_portal(false).is_err());
    assert!(adblock_client::test_encrypted_dns().is_err());
    assert!(adblock_client::set_resolver_options(None, None).is_err());
    assert!(adblock_client::set_paused_until(0).is_err());
    assert!(adblock_client::set_personal_list(false, String::new()).is_err());

    unsafe {
        match previous_namespace {
            Some(value) => std::env::set_var("SNM_IPC_NAMESPACE", value),
            None => std::env::remove_var("SNM_IPC_NAMESPACE"),
        }
    }
}
