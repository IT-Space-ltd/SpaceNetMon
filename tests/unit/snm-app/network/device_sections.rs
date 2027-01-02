use super::*;
use crate::models::{StoredConnectionActivityGroup, StoredDeviceConnectionActivity};

fn activity(
    app: &str,
    host: &str,
    port: u16,
    service: &str,
    connections: u64,
    last_seen: i64,
) -> StoredConnectionActivityGroup {
    StoredConnectionActivityGroup {
        app: app.to_string(),
        remote_host: host.to_string(),
        remote_ip: "192.0.2.20".to_string(),
        remote_port: port,
        proto: "tcp".to_string(),
        service: service.to_string(),
        connections,
        last_seen,
    }
}

fn device() -> NetworkDevice {
    NetworkDevice {
        id: "mac:aa:bb:cc:dd:ee:ff".into(),
        ipv4_addresses: vec!["192.0.2.20".into()],
        first_seen: 1_704_067_200,
        last_seen: 1_704_153_600,
        online: false,
        presence_since: 1_704_150_000,
        ..NetworkDevice::default()
    }
}

#[test]
fn empty_states_use_the_exact_required_text() {
    assert_eq!(TRAFFIC_NOTE, "Connections seen by this computer.");
    assert_eq!(TRAFFIC_EMPTY, "No connections seen in the last 24 hours.");
    let sections = build_device_sections(&device(), &DeviceSectionsInput::default());
    assert!(sections.applications.is_empty());
    assert!(sections.destinations.is_empty());
    assert!(sections.open_ports.is_empty());
    assert!(sections.mdns_services.is_empty());
    assert!(sections.findings.is_empty());
}

#[test]
fn traffic_entries_order_by_count_then_recency_then_label_and_cap_at_five() {
    let input = DeviceSectionsInput {
        activity_groups: StoredDeviceConnectionActivity {
            applications: vec![
                activity("z-last", "", 443, "https", 2, 10),
                activity("a-first", "", 443, "https", 2, 20),
                activity("middle", "", 80, "http", 3, 30),
                activity("four", "", 22, "ssh", 1, 40),
                activity("five", "", 445, "smb", 1, 30),
                activity("six", "", 139, "netbios", 1, 20),
                activity("seven", "", 53, "dns", 1, 10),
            ],
            destinations: vec![
                activity("z-last", "", 443, "https", 2, 10),
                activity("a-first", "", 443, "https", 2, 20),
                activity("middle", "", 80, "http", 3, 30),
                activity("four", "", 22, "ssh", 1, 40),
                activity("five", "", 445, "smb", 1, 30),
                activity("six", "", 139, "netbios", 1, 20),
                activity("seven", "", 53, "dns", 1, 10),
            ],
        },
        ..DeviceSectionsInput::default()
    };
    let sections = build_device_sections(&device(), &input);
    let apps = sections
        .applications
        .iter()
        .map(|entry| entry.text.as_str())
        .collect::<Vec<_>>();
    assert_eq!(apps.len(), 5);
    assert_eq!(apps[0], "middle · 3 connections");
    assert_eq!(apps[1], "a-first · 2 connections");
    assert_eq!(apps[2], "z-last · 2 connections");
    assert!(!apps.iter().any(|entry| entry.starts_with("six ·")));
    let destinations = sections
        .destinations
        .iter()
        .map(|entry| entry.text.as_str())
        .collect::<Vec<_>>();
    assert_eq!(destinations.len(), 5);
    assert!(destinations[0].contains("192.0.2.20:80/TCP · http · 3 connections"));

    let dash_only = DeviceSectionsInput {
        activity_groups: StoredDeviceConnectionActivity {
            applications: Vec::new(),
            destinations: vec![activity("app", "-", 443, "https", 1, 1)],
        },
        ..DeviceSectionsInput::default()
    };
    let sections = build_device_sections(&device(), &dash_only);
    assert!(
        sections.destinations[0]
            .text
            .starts_with("192.0.2.20:443/TCP")
    );
}

#[test]
fn visible_entries_truncates_to_five_and_expansion_is_bounded() {
    let entries = (0..60)
        .map(|index| DeviceSectionEntry::plain(format!("entry {index}")))
        .collect::<Vec<_>>();
    let (visible, hidden) = visible_entries(&entries, false);
    assert_eq!(visible.len(), 5);
    assert_eq!(hidden, 55);
    let (expanded, hidden) = visible_entries(&entries, true);
    assert_eq!(expanded.len(), 50);
    assert_eq!(hidden, 10);
}

#[test]
fn untrusted_display_values_are_sanitized_to_single_lines() {
    let mut test_device = device();
    test_device.mdns_services = vec!["bad\nservice\u{7}".into()];
    test_device.ssdp_server = "evil\nserver".into();
    test_device.ssdp_type = "evil\ttype".into();
    let input = DeviceSectionsInput {
        activity_groups: StoredDeviceConnectionActivity {
            applications: vec![activity(
                "bad\napp",
                "bad\r\nhost",
                443,
                "bad\nservice",
                1,
                1,
            )],
            destinations: vec![activity(
                "bad\napp",
                "bad\r\nhost",
                443,
                "bad\nservice",
                1,
                1,
            )],
        },
        ..DeviceSectionsInput::default()
    };
    let sections = build_device_sections(&test_device, &input);
    for entry in sections
        .applications
        .iter()
        .chain(sections.destinations.iter())
        .chain(sections.mdns_services.iter())
    {
        assert!(!entry.text.contains('\n'));
        assert!(!entry.text.contains('\r'));
        assert!(!entry.text.contains('\u{7}'));
    }
    assert!(!sections.ssdp_server.contains('\n'));
    assert!(!sections.ssdp_type.contains('\t'));
}

#[test]
fn forwarded_rows_are_summarized_without_inventing_application_or_destination_breakdowns() {
    let input = DeviceSectionsInput {
        forwarded_talkers: vec![ForwardedDeviceTrafficCounter {
            address: "192.0.2.20".into(),
            family: "ipv4".into(),
            packets: 3,
            bytes: 2048,
            expires_seconds: 20,
        }],
        forwarded_idle_timeout_seconds: 900,
        ..DeviceSectionsInput::default()
    };
    let sections = build_device_sections(&device(), &input);
    let summary = sections.forwarded_summary.expect("forwarded summary");
    assert!(summary.contains("3 pkt"));
    assert!(summary.contains("2.0 KiB"));
    let limit = sections.forwarded_limit.expect("forwarded limit");
    assert!(limit.contains("only the device address, family, packet/byte counters, and expiry"));
    assert!(limit.contains("not 24-hour history"));
    assert!(sections.applications.is_empty());
    assert!(sections.destinations.is_empty());
}

#[test]
fn history_is_honest_about_missing_transition_and_address_storage() {
    let sections = build_device_sections(&device(), &DeviceSectionsInput::default());
    assert_eq!(sections.first_seen, "2024-01-01 00:00:00 UTC");
    assert_eq!(sections.last_seen, "2024-01-02 00:00:00 UTC");
    assert_eq!(
        sections.online_offline_since,
        "offline since 2024-01-01 23:00:00 UTC"
    );
    assert!(sections.address_history.contains("needs new local storage"));
    let mut legacy = device();
    legacy.presence_since = 0;
    let sections = build_device_sections(&legacy, &DeviceSectionsInput::default());
    assert!(
        sections
            .online_offline_since
            .starts_with("unknown — currently offline")
    );
    assert!(sections.online_offline_since.contains("not stored"));
}

#[test]
fn findings_keep_case_keys_and_open_panel_availability() {
    let input = DeviceSectionsInput {
        findings_count: 2,
        findings_max_severity: "High".into(),
        findings: vec![
            DeviceFindingCase {
                open_key: "case-a".into(),
                severity_label: "High".into(),
                title: "Unsafe\nservice".into(),
                present_in_review_panel: true,
            },
            DeviceFindingCase {
                open_key: "case-b".into(),
                severity_label: "Low".into(),
                title: "hidden".into(),
                present_in_review_panel: false,
            },
        ],
        ..DeviceSectionsInput::default()
    };
    let sections = build_device_sections(&device(), &input);
    assert_eq!(
        sections.findings_summary.as_deref(),
        Some("2 open findings, highest severity High")
    );
    assert_eq!(sections.findings.len(), 2);
    assert_eq!(sections.findings[0].text, "High · Unsafe service");
    assert_eq!(
        sections.findings[0].assistant_case_key.as_deref(),
        Some("case-a")
    );
    assert_eq!(
        sections.findings[1].text,
        "Low · Assistant case outside the visible review cap"
    );
}

#[test]
fn traffic_ties_and_service_entries_have_deterministic_text() {
    let entries = sorted_traffic_entries(vec![("z-last".into(), 2, 10), ("a-first".into(), 2, 10)]);
    assert_eq!(entries[0].text, "a-first · 2 connections");
    assert_eq!(entries[1].text, "z-last · 2 connections");

    let device = NetworkDevice {
        open_ports: vec![80, 443],
        mdns_services: vec!["_http._tcp.local".into(), "   ".into()],
        ..NetworkDevice::default()
    };
    let input = DeviceSectionsInput {
        port_names: std::collections::BTreeMap::from([(80, "http service".into())]),
        ..DeviceSectionsInput::default()
    };
    let (open_ports, mdns_services) = service_entries(&device, &input);
    assert_eq!(
        open_ports
            .iter()
            .map(|entry| entry.text.as_str())
            .collect::<Vec<_>>(),
        vec!["80/TCP · http service", "443/TCP"]
    );
    assert_eq!(
        mdns_services
            .iter()
            .map(|entry| entry.text.as_str())
            .collect::<Vec<_>>(),
        vec!["_http._tcp.local"]
    );
}

#[test]
fn invalid_unix_timestamps_fall_back_to_the_raw_value() {
    assert_eq!(format_unix_time(i64::MAX), i64::MAX.to_string());
}
