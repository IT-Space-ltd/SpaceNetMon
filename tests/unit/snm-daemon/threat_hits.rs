use super::*;

#[test]
fn index_attributes_exact_ip_ipport_and_all_covering_cidrs() {
    let threat = ThreatFirewallConfig {
        enabled: true,
        ips: vec!["192.0.2.10".into()],
        cidrs: vec![
            "192.0.2.0/24".into(),
            "192.0.0.0/16".into(),
            "10.0.0.0/8".into(),
        ],
        ipports: vec!["192.0.2.10:443".into()],
        ..Default::default()
    };
    let index = ThreatIndicatorIndex::build(&threat);
    let found = index.covering("192.0.2.10".parse().unwrap(), 443);
    assert_eq!(
        found,
        vec![
            ("ipport", "192.0.2.10:443".to_string()),
            ("ip", "192.0.2.10".to_string()),
            ("cidr", "192.0.2.0/24".to_string()),
            ("cidr", "192.0.0.0/16".to_string()),
        ]
    );
    // A different destination port only loses the ipport attribution.
    let found = index.covering("192.0.2.10".parse().unwrap(), 80);
    assert_eq!(found.len(), 3);
    assert!(found.iter().all(|(kind, _)| *kind != "ipport"));
    // Non-TCP/UDP packets have no port but still attribute addresses.
    let found = index.covering("192.0.2.10".parse().unwrap(), 0);
    assert_eq!(found.len(), 3);
    // Uncovered addresses report nothing.
    assert!(
        index
            .covering("203.0.113.1".parse().unwrap(), 443)
            .is_empty()
    );
}

#[test]
fn index_reports_host_network_cidrs_in_synced_canonical_form() {
    let threat = ThreatFirewallConfig {
        enabled: true,
        cidrs: vec!["10.9.9.9/32".into(), "2001:db8::5/128".into()],
        ..Default::default()
    };
    let index = ThreatIndicatorIndex::build(&threat);
    let found = index.covering("10.9.9.9".parse().unwrap(), 0);
    assert_eq!(found, vec![("cidr", "10.9.9.9".to_string())]);
    let found = index.covering("2001:db8::5".parse().unwrap(), 0);
    assert_eq!(found, vec![("cidr", "2001:db8::5".to_string())]);
}

#[test]
fn threat_event_log_cache_has_incremental_cap() {
    let now = Instant::now();
    let mut logged = LruCache::new(MAX_THREAT_LOG_KEYS);
    for index in 0..MAX_THREAT_LOG_KEYS + 2 {
        assert!(threat_log_insert(&mut logged, format!("flow-{index}"), now));
    }
    assert_eq!(logged.len(), MAX_THREAT_LOG_KEYS);
    assert!(logged.peek("flow-0").is_none());
    assert!(logged.peek("flow-1").is_none());
    assert!(
        logged
            .peek(&format!("flow-{}", MAX_THREAT_LOG_KEYS + 1))
            .is_some()
    );
}

#[test]
fn non_tcp_udp_packets_parse_with_zero_ports() {
    let mut packet = vec![0_u8; 20];
    packet[0] = 0x45;
    packet[9] = 1; // icmp
    packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
    packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
    let flow = parse_threat_flow(&packet).unwrap();
    assert_eq!(flow.protocol_name(), "ip-protocol-1");
    assert_eq!(flow.destination_port, 0);
    assert_eq!(flow.source_port, 0);
}

fn test_flow(destination_port: u16) -> ThreatFlow {
    ThreatFlow {
        version: 4,
        protocol: 6,
        source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        source_port: 41000,
        destination_port,
    }
}

fn test_shared() -> ThreatHitShared {
    ThreatHitShared {
        index: Mutex::new(ThreatIndicatorIndex::build(&ThreatFirewallConfig::default())),
        hits: Mutex::new(HashMap::new()),
        events: Mutex::new(Vec::new()),
        logged: Mutex::new(LruCache::new(MAX_THREAT_LOG_KEYS)),
        next_event_id: AtomicU64::new(1),
    }
}

#[test]
fn threat_directions_queue_mapping_and_text_are_explicit() {
    let flow = test_flow(443);
    assert_eq!(flow.text(), "ip4:6:192.0.2.1:41000->198.51.100.2:443");
    assert_eq!(flow.protocol_name(), "tcp");
    assert_eq!(ThreatDirection::Outbound.label(), "outbound");
    assert_eq!(ThreatDirection::Inbound.label(), "inbound");
    assert_eq!(ThreatDirection::Forwarded.label(), "forwarded");
    assert_eq!(ThreatDirection::Outbound.title(), "Outbound");
    assert_eq!(ThreatDirection::Inbound.title(), "Inbound");
    assert_eq!(ThreatDirection::Forwarded.title(), "Forwarded");
    assert_eq!(
        queue_direction(THREAT_INPUT_QUEUE_NUM),
        ThreatDirection::Inbound
    );
    assert_eq!(
        queue_direction(THREAT_FORWARD_QUEUE_NUM),
        ThreatDirection::Forwarded
    );
    assert_eq!(
        queue_direction(THREAT_OUTPUT_QUEUE_NUM),
        ThreatDirection::Outbound
    );
    assert_eq!(queue_direction(999), ThreatDirection::Outbound);
}

#[test]
fn threat_events_are_attributed_throttled_bounded_and_direction_aware() {
    let shared = test_shared();
    let flow = test_flow(443);
    let covering = vec![
        ("ipport", "198.51.100.2:443".to_string()),
        ("ip", "198.51.100.2".to_string()),
        ("cidr", "198.51.100.0/24".to_string()),
        ("cidr", "198.51.0.0/16".to_string()),
        ("cidr", "198.0.0.0/8".to_string()),
    ];
    record_threat_event(&shared, ThreatDirection::Outbound, &flow, &covering);
    record_threat_event(&shared, ThreatDirection::Outbound, &flow, &covering);
    let events = shared.events.lock().unwrap();
    assert_eq!(events.len(), 1, "same flow/direction must be throttled");
    assert_eq!(events[0].direction, "outbound");
    assert_eq!(events[0].process_name, "unknown process");
    assert!(events[0].reason.contains("(+1 more covering indicators)"));
    assert!(events[0].decision_source.contains("bounded NFQUEUE"));
    assert_eq!(events[0].decision_kind, "threat_indicator");
    drop(events);

    record_threat_event(&shared, ThreatDirection::Inbound, &flow, &covering[..1]);
    record_threat_event(&shared, ThreatDirection::Forwarded, &flow, &covering[..1]);
    let events = shared.events.lock().unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[1].process_name, "inbound network peer");
    assert_eq!(events[2].process_name, "forwarded packet");
    assert_eq!(events[2].direction, "forwarded");
    drop(events);

    for port in 20_000..20_205 {
        let flow = test_flow(port);
        record_threat_event(&shared, ThreatDirection::Forwarded, &flow, &covering[..1]);
    }
    assert_eq!(shared.events.lock().unwrap().len(), MAX_BLOCKED_EVENTS);
}

#[test]
fn threat_hit_engine_state_methods_swap_index_and_drain_once() {
    let shared = Arc::new(test_shared());
    let mut engine = ThreatHitEngine {
        shared: Arc::clone(&shared),
        stop: Arc::new(AtomicBool::new(false)),
        shutdown_pipe: ShutdownPipe::new().unwrap(),
        worker: None,
    };
    let threat = ThreatFirewallConfig {
        enabled: true,
        ips: vec!["198.51.100.2".into()],
        ..Default::default()
    };
    engine.update_indicators(&threat);
    assert_eq!(
        shared
            .index
            .lock()
            .unwrap()
            .covering("198.51.100.2".parse().unwrap(), 0),
        vec![("ip", "198.51.100.2".to_string())]
    );
    shared
        .hits
        .lock()
        .unwrap()
        .insert(("ip", "198.51.100.2".into()), (3, 1234));
    let hits = engine.drain_indicator_hits();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].kind, "ip");
    assert_eq!(hits[0].value, "198.51.100.2");
    assert_eq!(hits[0].count, 3);
    assert_eq!(hits[0].last_unix_ms, 1234);
    assert!(engine.drain_indicator_hits().is_empty());

    record_threat_event(
        &shared,
        ThreatDirection::Inbound,
        &test_flow(443),
        &[("ip", "198.51.100.2".into())],
    );
    let events = engine.drain_blocked_events();
    assert_eq!(events.len(), 1);
    assert!(engine.drain_blocked_events().is_empty());
    engine.shutdown();
    assert!(engine.stop.load(Ordering::SeqCst));
}

#[test]
fn threat_log_insert_throttles_recent_and_discards_stale_keys() {
    let now = Instant::now();
    let mut logged = LruCache::new(8);
    assert!(threat_log_insert(&mut logged, "fresh".into(), now));
    assert!(!threat_log_insert(&mut logged, "fresh".into(), now));
    logged.insert(
        "old-minute".into(),
        now - Duration::from_secs(EVENT_THROTTLE_SECS + 1),
    );
    assert!(threat_log_insert(&mut logged, "old-minute".into(), now));
    logged.insert(
        "stale".into(),
        now - Duration::from_secs(EVENT_THROTTLE_KEEP_SECS + 1),
    );
    assert!(threat_log_insert(&mut logged, "another".into(), now));
    assert!(logged.peek("stale").is_none());
}
