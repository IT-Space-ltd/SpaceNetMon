use super::*;
use crate::network::DeviceKind;
use std::net::Ipv4Addr;

fn device(id: &str, ip: &str, mac: &str) -> NetworkDevice {
    NetworkDevice {
        id: id.into(),
        ipv4_addresses: vec![ip.into()],
        mac: mac.into(),
        interface: "enp3s0".into(),
        kind: DeviceKind::Unknown,
        first_seen: 10,
        last_seen: 20,
        online: true,
        ..Default::default()
    }
}

fn inventory(devices: Vec<NetworkDevice>) -> NetworkInventory {
    let mut all = vec![NetworkDevice {
        id: THIS_COMPUTER_ID.into(),
        online: true,
        ..Default::default()
    }];
    all.extend(devices);
    let mut observed_ids = all
        .iter()
        .map(|device| device.id.clone())
        .collect::<Vec<_>>();
    observed_ids.sort();
    NetworkInventory {
        devices: all,
        gateways: Vec::new(),
        observed_ids,
    }
}

#[test]
fn initial_inventory_is_a_baseline_without_join_events() {
    let mut tracker = NetworkDeviceJoinTracker::default();
    let inventory = inventory(vec![device(
        "mac:aa:bb:cc:00:00:01",
        "192.168.1.20",
        "aa:bb:cc:00:00:01",
    )]);
    assert!(tracker.observe_inventory(&inventory).is_empty());
    assert!(tracker.baseline_ready);
    assert!(tracker.observe_inventory(&inventory).is_empty());
}

#[test]
fn inventory_join_emits_once_and_does_not_repeat_on_offline_return() {
    let mut tracker = NetworkDeviceJoinTracker::default();
    assert!(tracker.observe_inventory(&inventory(Vec::new())).is_empty());
    let joined = device("mac:aa:bb:cc:00:00:02", "192.168.1.21", "aa:bb:cc:00:00:02");
    let events = tracker.observe_inventory(&inventory(vec![joined.clone()]));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].key, "network-device:mac:aa:bb:cc:00:00:02");
    assert!(events[0].notification_candidate);
    assert!(tracker.observe_inventory(&inventory(Vec::new())).is_empty());
    assert!(
        tracker
            .observe_inventory(&inventory(vec![joined]))
            .is_empty()
    );
}

#[test]
fn forwarded_observation_correlates_with_inventory_and_suppresses_duplicate_notification() {
    let mut tracker = NetworkDeviceJoinTracker::default();
    assert!(tracker.observe_inventory(&inventory(Vec::new())).is_empty());
    let forwarded = tracker
        .observe_forwarded("192.168.1.22", "ipv4", &[])
        .expect("valid forwarded address");
    assert!(forwarded.first_forwarded);
    assert!(forwarded.notification_candidate);
    assert_eq!(forwarded.key, "network-device:ip:192.168.1.22");
    tracker.mark_notification_sent(&forwarded.key);

    let joined = device("mac:aa:bb:cc:00:00:03", "192.168.1.22", "aa:bb:cc:00:00:03");
    let events = tracker.observe_inventory(&inventory(vec![joined.clone()]));
    assert_eq!(events.len(), 1);
    assert!(!events[0].notification_candidate);

    let repeated = tracker
        .observe_forwarded("192.168.1.22", "ipv4", &[joined])
        .expect("valid repeated forwarded address");
    assert!(!repeated.first_forwarded);
    assert!(!repeated.notification_candidate);
}

#[test]
fn unnotified_inventory_join_still_allows_later_forwarded_notification() {
    let mut tracker = NetworkDeviceJoinTracker::default();
    assert!(tracker.observe_inventory(&inventory(Vec::new())).is_empty());
    let joined = device("mac:aa:bb:cc:00:00:04", "192.168.1.23", "aa:bb:cc:00:00:04");
    let events = tracker.observe_inventory(&inventory(vec![joined.clone()]));
    assert_eq!(events.len(), 1);
    assert!(events[0].notification_candidate);

    let forwarded = tracker
        .observe_forwarded("192.168.1.23", "ipv4", &[joined])
        .expect("valid forwarded address");
    assert!(forwarded.first_forwarded);
    assert!(forwarded.notification_candidate);
    assert_eq!(forwarded.key, events[0].key);
}

#[test]
fn conflicting_mac_reusing_an_ip_is_a_distinct_join_candidate() {
    let mut tracker = NetworkDeviceJoinTracker::default();
    let first = device("mac:aa:bb:cc:00:00:05", "192.168.1.24", "aa:bb:cc:00:00:05");
    assert!(
        tracker
            .observe_inventory(&inventory(vec![first]))
            .is_empty()
    );
    let replacement = device("mac:aa:bb:cc:00:00:06", "192.168.1.24", "aa:bb:cc:00:00:06");
    let events = tracker.observe_inventory(&inventory(vec![replacement]));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].key, "network-device:mac:aa:bb:cc:00:00:06");
}

#[test]
fn tracker_identity_memory_is_bounded() {
    let mut tracker = NetworkDeviceJoinTracker::default();
    assert!(tracker.observe_inventory(&inventory(Vec::new())).is_empty());
    for index in 0..(MAX_TRACKED_NETWORK_DEVICE_IDENTITIES + 8) {
        let mac = format!(
            "02:00:{:02x}:{:02x}:{:02x}:{:02x}",
            (index >> 24) & 0xff,
            (index >> 16) & 0xff,
            (index >> 8) & 0xff,
            index & 0xff
        );
        let ip = Ipv4Addr::new(
            10,
            ((index >> 16) & 0xff) as u8,
            ((index >> 8) & 0xff) as u8,
            (index & 0xff) as u8,
        );
        let joined = device(&format!("mac:{mac}"), &ip.to_string(), &mac);
        let _ = tracker.observe_inventory(&inventory(vec![joined]));
    }
    assert!(tracker.identities.len() <= MAX_TRACKED_NETWORK_DEVICE_IDENTITIES);
}

#[test]
fn evidence_per_identity_is_bounded_across_address_churn() {
    let mut tracker = NetworkDeviceJoinTracker::default();
    assert!(tracker.observe_inventory(&inventory(Vec::new())).is_empty());
    for index in 0..32_u8 {
        let joined = device(
            "mac:aa:bb:cc:00:00:08",
            &format!("192.168.1.{index}"),
            "aa:bb:cc:00:00:08",
        );
        let _ = tracker.observe_inventory(&inventory(vec![joined]));
    }
    assert_eq!(tracker.identities.len(), 1);
    assert!(tracker.identities[0].evidence.ips.len() <= MAX_EVIDENCE_IPS_PER_IDENTITY);
    assert!(tracker.identities[0].evidence.ids.len() <= MAX_EVIDENCE_IDS_PER_IDENTITY);
    assert!(tracker.identities[0].evidence.macs.len() <= MAX_EVIDENCE_MACS_PER_IDENTITY);
}

#[test]
fn event_text_is_explicit_about_type_confidence_and_identity_limits() {
    let mut joined = device("mac:aa:bb:cc:00:00:07", "192.168.1.25", "aa:bb:cc:00:00:07");
    joined.hostname = "kitchen-camera".into();
    joined.kind = DeviceKind::Camera;
    joined.confidence = 82;
    let text = inventory_join_event_text(&joined);
    assert!(text.contains("kitchen-camera (192.168.1.25)"));
    assert!(text.contains("type guess camera (82% confidence)"));
    assert!(text.contains("not proof of physical device identity"));

    let forwarded = ForwardedDeviceJoinAssessment {
        key: "network-device:ip:192.168.1.25".into(),
        address: "192.168.1.25".into(),
        family: "ipv4".into(),
        label: "kitchen-camera (192.168.1.25)".into(),
        first_forwarded: true,
        notification_candidate: true,
    };
    let forwarded_text = forwarded_join_event_text(&forwarded);
    assert!(forwarded_text.contains("[ipv4]"));
    assert!(forwarded_text.contains("spoofable network-layer identifiers"));
}

#[test]
fn malformed_forwarded_address_is_rejected_explicitly() {
    let mut tracker = NetworkDeviceJoinTracker::default();
    assert!(
        tracker
            .observe_forwarded("not an ip", "ipv4", &[])
            .is_none()
    );
}

#[test]
fn primary_address_falls_back_to_ipv6_then_the_stable_id() {
    let ipv6_only = NetworkDevice {
        id: "ip:2001:db8::44".into(),
        ipv6_addresses: vec!["2001:db8::44".into()],
        ..NetworkDevice::default()
    };
    assert_eq!(primary_address(&ipv6_only), "2001:db8::44");
    let without_addresses = NetworkDevice {
        id: "device-stable-id".into(),
        ..NetworkDevice::default()
    };
    assert_eq!(primary_address(&without_addresses), "device-stable-id");
}

#[test]
fn absorbed_identity_merges_evidence_and_all_observation_flags() {
    let mut merged = TrackedNetworkIdentity {
        key: "first".into(),
        evidence: DeviceEvidence::default(),
        inventory_seen: true,
        forwarded_seen: false,
        notification_sent: false,
    };
    let mut other_evidence = DeviceEvidence::default();
    other_evidence.ids.insert("device-id".into());
    other_evidence
        .ips
        .insert("192.0.2.44".parse::<IpAddr>().expect("fixture IP"));
    let other = TrackedNetworkIdentity {
        key: "second".into(),
        evidence: other_evidence,
        inventory_seen: false,
        forwarded_seen: true,
        notification_sent: true,
    };
    merged.absorb_identity(other);
    assert!(merged.inventory_seen);
    assert!(merged.forwarded_seen);
    assert!(merged.notification_sent);
    assert!(merged.evidence.ids.contains("device-id"));
    assert!(
        merged
            .evidence
            .ips
            .contains(&"192.0.2.44".parse::<IpAddr>().expect("fixture IP"))
    );
}
