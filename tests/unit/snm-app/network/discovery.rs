use super::*;

fn input(name: &str, addr: IpAddr, prefix: u8) -> InterfaceScanInput {
    InterfaceScanInput {
        name: name.into(),
        networks: vec![(addr, prefix)],
        scope_id: 7,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn unix_netmask_prefixes_require_contiguous_bits() {
    assert_eq!(ipv4_mask_prefix(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
    assert_eq!(
        ipv4_mask_prefix(Ipv4Addr::new(255, 255, 255, 255)),
        Some(32)
    );
    assert_eq!(ipv4_mask_prefix(Ipv4Addr::new(255, 0, 255, 0)), None);
    assert_eq!(
        ipv6_mask_prefix(Ipv6Addr::new(0xffff, 0xffff, 0xffff, 0, 0, 0, 0, 0)),
        Some(48)
    );
    assert_eq!(
        ipv6_mask_prefix(Ipv6Addr::new(0xffff, 0xff00, 0xffff, 0, 0, 0, 0, 0)),
        None
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn unix_interface_inputs_expose_addressed_interfaces() {
    let inputs = unix_interface_inputs();
    assert!(
        inputs.iter().any(|input| !input.networks.is_empty()),
        "getifaddrs should expose at least the loopback interface addresses"
    );
}

#[test]
fn ipv4_private_network_is_bounded_to_containing_slash24() {
    let targets = targets_for_network("eth0", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 16, 0)
        .expect("RFC1918 target range");
    assert_eq!(targets.len(), 253);
    assert!(targets.iter().all(|target| {
        matches!(target.ip, IpAddr::V4(ip) if ip.octets()[..3] == [192, 168, 1])
    }));
    assert!(
        !targets
            .iter()
            .any(|target| target.ip == IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)))
    );
}

#[test]
fn scan_target_validation_property_refuses_non_local_ranges() {
    let mut state = 0x9e3779b97f4a7c15u64;
    for _ in 0..2048 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let octets = state.to_be_bytes();
        let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
        if ip.is_private()
            || ip.is_link_local()
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_unspecified()
        {
            continue;
        }
        assert_eq!(
            validate_scan_network(IpAddr::V4(ip), 24),
            Err(ScanTargetRejection::NotPrivateLocalRange),
            "public/non-local {ip} must never be scanned"
        );
    }
    for ip in [
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 10),
        Ipv4Addr::new(203, 0, 113, 10),
    ] {
        assert!(validate_scan_network(IpAddr::V4(ip), 24).is_err());
    }
}

#[test]
fn ipv6_scanning_allows_only_ula_or_link_local_and_is_small() {
    for ip in [
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 5),
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 5),
    ] {
        let targets =
            targets_for_network("eth0", IpAddr::V6(ip), 64, 9).expect("private IPv6 scan range");
        assert!(targets.len() <= MAX_TARGETS_PER_INTERFACE);
        assert!(targets.iter().all(|target| target.scope_id == 9));
    }
    assert_eq!(
        validate_scan_network(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            64,
        ),
        Err(ScanTargetRejection::NotPrivateLocalRange)
    );
}

#[test]
fn interface_selection_supports_default_all_none_and_explicit_switches() {
    assert!(scan_interface_enabled("", "eth0"));
    assert!(scan_interface_enabled("*", "eth0"));
    assert!(!scan_interface_enabled("<none>", "eth0"));
    assert!(scan_interface_enabled("eth0\nwlan0", "wlan0"));
    assert!(!scan_interface_enabled("eth0\nwlan0", "docker0"));
    let selected = BTreeSet::from(["eth0".to_string(), "wlan0".to_string()]);
    assert_eq!(encode_scan_interface_selection(&selected, 2), "*");
    assert_eq!(
        encode_scan_interface_selection(&BTreeSet::new(), 2),
        "<none>"
    );
}

#[test]
fn scan_plan_keeps_public_interface_notes_separate_from_private_targets() {
    let public = input("eth0", IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 24);
    let private = input("wlan0", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 24);
    let plan = plan_scan(&[public, private], "");
    assert_eq!(plan.interfaces.len(), 2);
    assert!(plan.interfaces[0].targets.is_empty());
    assert!(
        plan.interfaces[0]
            .notes
            .iter()
            .any(|note| note.contains("RFC1918"))
    );
    assert_eq!(plan.interfaces[1].targets.len(), 253);
}

#[test]
fn scan_plan_interface_cap_applies_after_interface_selection() {
    let inputs = (0..=8)
        .map(|index| {
            input(
                &format!("if{index}"),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                24,
            )
        })
        .collect::<Vec<_>>();
    let selected = plan_scan(&inputs, "if8");
    assert_eq!(selected.interfaces.len(), 1);
    assert_eq!(selected.interfaces[0].interface, "if8");
    assert_eq!(selected.truncated_interfaces, 0);

    let all = plan_scan(&inputs, "*");
    assert_eq!(all.interfaces.len(), MAX_SCAN_INTERFACES);
    assert_eq!(all.truncated_interfaces, 1);
}

#[test]
fn settings_wait_times_out_and_wakes_on_notification() {
    let shared = Arc::new(LanDiscoveryState::new());
    let generation = shared.settings_generation.load(Ordering::Relaxed);
    assert!(!shared.wait_for_settings_change(generation, Some(Duration::from_millis(10))));

    let waiter = {
        let shared = Arc::clone(&shared);
        thread::spawn(move || shared.wait_for_settings_change(generation, None))
    };
    thread::sleep(Duration::from_millis(20));
    shared.notify_settings_changed();
    assert!(waiter.join().expect("settings waiter"));
}

#[test]
fn probe_budget_enforces_concurrency_and_rate_caps() {
    let start = Instant::now();
    let mut budget = ProbeBudget::new(MAX_PROBES_IN_FLIGHT, 1_000_000);
    for index in 0..MAX_PROBES_IN_FLIGHT {
        assert!(budget.try_acquire_at(start + Duration::from_micros(index as u64)));
    }
    assert!(!budget.try_acquire_at(start + Duration::from_millis(1)));
    budget.release();
    assert!(budget.try_acquire_at(start + Duration::from_millis(1)));

    let mut rate = ProbeBudget::new(MAX_PROBES_IN_FLIGHT, MAX_PROBES_PER_SECOND);
    assert!(rate.try_acquire_at(start));
    rate.release();
    assert!(!rate.try_acquire_at(start + Duration::from_millis(4)));
    assert!(rate.try_acquire_at(start + Duration::from_millis(5)));
    rate.release();
    assert!(!rate.try_acquire_at(start + Duration::from_millis(9)));
    assert!(rate.try_acquire_at(start + Duration::from_millis(10)));
}

#[test]
fn discovery_settings_default_to_off_consentless_and_thirty_day_retention() {
    let db = Db::open_in_memory().expect("in-memory db");
    let settings = load_settings(&db);
    assert!(!settings.enabled);
    assert!(!settings.consent);
    assert_eq!(settings.scan_interval_minutes, 0);
    assert_eq!(settings.retention_days, 30);
    db.set_setting("lan_discovery_enabled", "1");
    db.set_setting("lan_discovery_consent", "1");
    db.set_setting("lan_discovery_interval_minutes", "15");
    db.set_setting("lan_device_retention_days", "7");
    db.set_setting("lan_discovery_interfaces", "eth0\nwlan0");
    let settings = load_settings(&db);
    assert!(settings.enabled);
    assert!(settings.consent);
    assert_eq!(settings.scan_interval_minutes, 15);
    assert_eq!(settings.retention_days, 7);
    assert_eq!(settings.interface_selection, "eth0\nwlan0");
}

#[test]
fn ssdp_headers_are_parsed_case_insensitively() {
    let text =
        "HTTP/1.1 200 OK\r\nSERVER: Linux/5 UPnP/1.0 Example/1\r\nST: urn:example:device:1\r\n\r\n";
    assert_eq!(ssdp_header(text, "server"), "Linux/5 UPnP/1.0 Example/1");
    assert_eq!(ssdp_header(text, "st"), "urn:example:device:1");
}

#[test]
fn completed_scan_replaces_stale_target_evidence_without_touching_unscanned() {
    let shared = Arc::new(LanDiscoveryState::new());
    let scanned_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 44));
    let unscanned_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 2, 44));
    {
        let mut evidence = shared
            .evidence
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        evidence.insert(
            scanned_ip,
            ActiveEvidence {
                ip: scanned_ip,
                interface: "eth0".into(),
                open_ports: vec![9100],
                tcp_reachable: true,
                last_seen: 100,
                ..Default::default()
            },
        );
        evidence.insert(
            unscanned_ip,
            ActiveEvidence {
                ip: unscanned_ip,
                interface: "eth1".into(),
                open_ports: vec![445],
                tcp_reachable: true,
                last_seen: 100,
                ..Default::default()
            },
        );
    }
    let scanned_targets = BTreeSet::from([scanned_ip]);
    let mut merged = BTreeMap::new();
    merged.insert(
        scanned_ip,
        ActiveEvidence {
            ip: scanned_ip,
            interface: "eth0".into(),
            open_ports: vec![80],
            tcp_reachable: true,
            last_seen: 200,
            ..Default::default()
        },
    );
    merge_shared_evidence(&shared, merged, &scanned_targets, true);
    let evidence = shared.evidence();
    let scanned = evidence
        .iter()
        .find(|item| item.ip == scanned_ip)
        .expect("scanned evidence remains when responsive");
    assert_eq!(scanned.open_ports, [80]);
    assert_eq!(scanned.last_seen, 200);
    assert!(
        evidence
            .iter()
            .any(|item| item.ip == unscanned_ip && item.open_ports == vec![445])
    );

    merge_shared_evidence(&shared, BTreeMap::new(), &scanned_targets, true);
    assert!(
        !shared.evidence().iter().any(|item| item.ip == scanned_ip),
        "completed scans must not keep non-responsive targets online forever"
    );

    merge_shared_evidence(
        &shared,
        BTreeMap::from([(
            scanned_ip,
            ActiveEvidence {
                ip: scanned_ip,
                interface: "eth0".into(),
                tcp_reachable: true,
                last_seen: 300,
                ..Default::default()
            },
        )]),
        &BTreeSet::new(),
        false,
    );
    merge_shared_evidence(&shared, BTreeMap::new(), &scanned_targets, false);
    assert!(
        shared.evidence().iter().any(|item| item.ip == scanned_ip),
        "cancelled scans must not be treated as negative evidence"
    );
}

#[test]
fn slash24_probe_shape_meets_thirty_second_rate_budget() {
    let slash24_other_hosts = 253usize;
    let probes = slash24_other_hosts * (TCP_SCAN_PORTS.len() + 1) + 1;
    assert!(probes <= MAX_PROBES_PER_SECOND as usize * 28);
}

#[test]
fn scan_memory_shape_stays_inside_budget() {
    let evidence_entry = std::mem::size_of::<ActiveEvidence>() + 32 * 2 + 160 + 160;
    let planned_targets =
        MAX_SCAN_INTERFACES * MAX_TARGETS_PER_INTERFACE * (std::mem::size_of::<ScanTarget>() + 32);
    let queued_tasks = MAX_PROBES_IN_FLIGHT * (std::mem::size_of::<ProbeTask>() + 32);
    let worst_case_estimate = planned_targets
        + queued_tasks
        + 2 * MAX_ACTIVE_EVIDENCE * evidence_entry
        + SCAN_WORKER_THREADS * 16 * 1024;
    assert!(worst_case_estimate < SCAN_MEMORY_BUDGET_BYTES);
}

#[test]
fn state_control_methods_update_generations_status_and_snapshots() {
    let shared = Arc::new(LanDiscoveryState::new());
    let manual = shared.manual_generation.load(Ordering::Relaxed);
    let stop = shared.stop_generation.load(Ordering::Relaxed);
    let settings = shared.settings_generation.load(Ordering::Relaxed);
    shared.request_scan();
    assert_eq!(shared.manual_generation.load(Ordering::Relaxed), manual + 1);
    assert!(shared.settings_generation.load(Ordering::Relaxed) > settings);
    shared.stop_scan();
    assert_eq!(shared.stop_generation.load(Ordering::Relaxed), stop + 1);

    shared.set_status(|status| {
        status.running = true;
        status.targets = 3;
        status.text = "testing".into();
    });
    let status = shared.status();
    assert!(status.running);
    assert_eq!(status.targets, 3);
    assert_eq!(status.text, "testing");

    let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
    merge_shared_evidence(
        &shared,
        BTreeMap::from([(
            ip,
            ActiveEvidence {
                ip,
                interface: "eth0".into(),
                tcp_reachable: true,
                last_seen: 10,
                ..Default::default()
            },
        )]),
        &BTreeSet::new(),
        false,
    );
    assert_eq!(shared.evidence().len(), 1);
    assert!(shared.evidence()[0].tcp_reachable);
    shared.clear_evidence();
    assert!(shared.evidence().is_empty());
}

#[test]
fn scan_tasks_are_ordered_bounded_and_skip_ipv6_icmp() {
    let v4 = ScanTarget {
        interface: "eth0".into(),
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
        source_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        scope_id: 0,
    };
    let v6 = ScanTarget {
        interface: "eth0".into(),
        ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 20)),
        source_ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 10)),
        scope_id: 7,
    };
    let plan = ScanPlan {
        interfaces: vec![InterfaceScanPlan {
            interface: "eth0".into(),
            targets: vec![v4.clone(), v6.clone()],
            notes: Vec::new(),
            ssdp_bind: Some(Ipv4Addr::new(192, 168, 1, 10)),
        }],
        truncated_interfaces: 0,
    };
    let tasks = scan_tasks(&plan).collect::<Vec<_>>();
    assert!(
        matches!(tasks.first(), Some(ProbeTask::Ssdp { interface, bind }) if interface == "eth0" && *bind == Ipv4Addr::new(192, 168, 1, 10))
    );
    assert_eq!(
        tasks
            .iter()
            .filter(|task| matches!(task, ProbeTask::Icmp { .. }))
            .count(),
        1,
        "IPv4 targets receive ICMP probes but IPv6 targets deliberately do not"
    );
    assert_eq!(
        tasks
            .iter()
            .filter(|task| matches!(task, ProbeTask::Tcp { .. }))
            .count(),
        TCP_SCAN_PORTS.len() * 2
    );
    let first_tcp_port = tasks
        .iter()
        .filter_map(|task| match task {
            ProbeTask::Tcp { port, .. } => Some(*port),
            _ => None,
        })
        .next();
    assert_eq!(first_tcp_port, Some(TCP_SCAN_PORTS[0]));
}

#[test]
fn tcp_probe_distinguishes_open_loopback_service_and_closed_port() {
    let listener =
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback listener");
    let port = listener.local_addr().expect("listener address").port();
    let target = ScanTarget {
        interface: "lo".into(),
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        scope_id: 0,
    };
    let open = tcp_probe(&target, port);
    assert!(open.open);
    assert!(open.reachable);
    let output = execute_probe(ProbeTask::Tcp {
        target: target.clone(),
        port,
    });
    assert_eq!(output.evidence.len(), 1);
    assert_eq!(output.evidence[0].open_ports, vec![port]);
    assert!(output.evidence[0].tcp_reachable);
    assert!(output.evidence[0].last_seen > 0);

    drop(listener);
    let closed = tcp_probe(&target, port);
    assert!(!closed.open);
    assert!(
        closed.reachable,
        "loopback connection refusal still proves the host is reachable"
    );
    assert!(matches!(
        socket_addr(target.ip, port, 0),
        SocketAddr::V4(addr) if addr.port() == port
    ));
}

#[test]
fn icmp_helpers_validate_checksums_and_both_reply_packet_shapes() {
    let mut packet = [0u8; 20];
    packet[0] = 8;
    packet[4..6].copy_from_slice(&1234u16.to_be_bytes());
    packet[8..].copy_from_slice(b"snm-lan-scan");
    #[cfg(not(target_os = "windows"))]
    {
        let checksum = icmp_checksum(&packet);
        packet[2..4].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(
            icmp_checksum(&packet),
            0,
            "valid ICMP checksums sum to zero"
        );
    }
    assert!(icmp_packet_is_echo_reply(&[0, 0, 0, 0, 0, 0, 0, 0]));
    let mut raw_shape = [1u8; 28];
    raw_shape[20] = 0;
    assert!(icmp_packet_is_echo_reply(&raw_shape));
    raw_shape[20] = 8;
    assert!(!icmp_packet_is_echo_reply(&raw_shape));
    assert!(!icmp_packet_is_echo_reply(&[0, 0]));
}

#[test]
fn scan_status_suffix_and_evidence_merge_preserve_bounded_facts() {
    let plan = ScanPlan {
        interfaces: vec![InterfaceScanPlan {
            interface: "eth0".into(),
            targets: Vec::new(),
            notes: vec!["public address skipped".into()],
            ssdp_bind: None,
        }],
        truncated_interfaces: 2,
    };
    let suffix = scan_rejection_suffix(&plan);
    assert!(suffix.contains("public address skipped"));
    assert!(suffix.contains("2 additional interface(s)"));

    let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 60));
    let mut map = BTreeMap::new();
    for ports in [vec![445, 80], vec![80, 22]] {
        merge_evidence_entry(
            &mut map,
            ActiveEvidence {
                ip,
                interface: "eth0".into(),
                open_ports: ports,
                tcp_reachable: true,
                ssdp_server: "server".into(),
                last_seen: 20,
                ..Default::default()
            },
        );
    }
    let merged = map.get(&ip).expect("merged evidence");
    assert_eq!(merged.open_ports, vec![22, 80, 445]);
    assert_eq!(merged.ssdp_server, "server");
    assert_eq!(merged.last_seen, 20);
    merge_evidence_entry(
        &mut map,
        ActiveEvidence {
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            tcp_reachable: true,
            ..Default::default()
        },
    );
    assert_eq!(
        map.len(),
        1,
        "unspecified addresses are not device evidence"
    );

    let zero = ProbeBudget::new(1, 0);
    assert_eq!(zero.in_flight(), 0);
    let mut one = ProbeBudget::new(1, MAX_PROBES_PER_SECOND);
    assert!(one.try_acquire());
    assert_eq!(one.in_flight(), 1);
    one.release();
    assert_eq!(one.in_flight(), 0);
}

#[test]
fn interface_index_and_socket_address_helpers_are_explicit() {
    #[cfg(target_os = "linux")]
    assert!(interface_index("lo") > 0);
    #[cfg(target_os = "macos")]
    assert!(interface_index("lo0") > 0);
    assert_eq!(interface_index("definitely-no-such-interface-snm"), 0);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        assert!(sockaddr_ip(std::ptr::null()).is_none());
        assert!(
            ip_mask_prefix(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            )
            .is_none()
        );
    }
    assert_eq!(bounded_text("  abcdefghij  ", 4), "abcd");
    assert!(unix_now() > 0);
}
