use super::*;

fn connection(key: &str, app: &str, host: &str, ip: &str, port: u16) -> Connection {
    Connection {
        key: key.to_string(),
        app: app.to_string(),
        exe: format!("/usr/bin/{app}"),
        pid: 10,
        proto: "TCP".to_string(),
        local_ip: "192.0.2.2".to_string(),
        local_port: 50000,
        remote_ip: ip.to_string(),
        remote_port: port,
        remote_host: host.to_string(),
        state: "ESTABLISHED".to_string(),
        is_local: false,
        service: String::new(),
        service_category: String::new(),
    }
}

#[test]
fn aggregates_connections_by_item_and_merges_duplicate_observations() {
    let first = connection("a", "Firefox", "Example.COM", "192.0.2.8", 443);
    let second = connection("b", "Firefox", "example.com", "192.0.2.9", 443);
    let observations = [
        ConnectionObservation {
            conn: &first,
            first_seen: 100,
            last_seen: 150,
            bytes: Some((10, 20)),
        },
        ConnectionObservation {
            conn: &first,
            first_seen: 90,
            last_seen: 160,
            bytes: Some((15, 25)),
        },
        ConnectionObservation {
            conn: &second,
            first_seen: 200,
            last_seen: 250,
            bytes: Some((5, 7)),
        },
    ];
    let baselines = HashMap::new();
    let start_series = HashMap::new();
    let feedback = HashMap::new();
    let prefetch = Prefetch {
        catalog: None,
        blacklist: None,
        geo: None,
        baselines: &baselines,
        start_series: &start_series,
        feedback: &feedback,
        learning_enabled: false,
    };
    let items = build_item_contexts(&observations, &prefetch);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].app_key, "firefox");
    assert_eq!(items[0].host_key, "example.com");
    assert_eq!(items[0].first_seen, 90);
    assert_eq!(items[0].last_seen, 250);
    assert_eq!(items[0].bytes_24h, Some((20, 32)));
    assert_eq!(items[0].remote_ports.len(), 1);
}

#[test]
fn listener_exposure_is_attached_to_application_items() {
    let listener = Connection {
        key: "listen".to_string(),
        state: "LISTEN".to_string(),
        local_ip: "0.0.0.0".to_string(),
        local_port: 8080,
        remote_port: 0,
        remote_ip: String::new(),
        remote_host: "-".to_string(),
        ..connection("x", "Firefox", "example.com", "192.0.2.8", 443)
    };
    let outbound = connection("out", "Firefox", "example.com", "192.0.2.8", 443);
    let observations = [
        ConnectionObservation {
            conn: &listener,
            first_seen: 1,
            last_seen: 2,
            bytes: None,
        },
        ConnectionObservation {
            conn: &outbound,
            first_seen: 3,
            last_seen: 4,
            bytes: None,
        },
    ];
    let baselines = HashMap::new();
    let start_series = HashMap::new();
    let feedback = HashMap::new();
    let prefetch = Prefetch {
        catalog: None,
        blacklist: None,
        geo: None,
        baselines: &baselines,
        start_series: &start_series,
        feedback: &feedback,
        learning_enabled: false,
    };
    let items = build_item_contexts(&observations, &prefetch);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].listen_all_endpoints, vec!["0.0.0.0:8080/tcp"]);
}

#[test]
fn context_uses_connection_key_tie_breaks_and_host_fallback() {
    let mut first = connection("z-key", "Firefox", "", "192.0.2.8", 443);
    first.app = "Zulu display name".to_string();
    let mut second = connection("a-key", "Firefox", "-", "192.0.2.8", 443);
    second.app = "Alpha display name".to_string();
    let observations = [
        ConnectionObservation {
            conn: &first,
            first_seen: 100,
            last_seen: 200,
            bytes: None,
        },
        ConnectionObservation {
            conn: &second,
            first_seen: 90,
            last_seen: 200,
            bytes: None,
        },
    ];
    let baselines = HashMap::new();
    let start_series = HashMap::new();
    let feedback = HashMap::new();
    let prefetch = Prefetch {
        catalog: None,
        blacklist: None,
        geo: None,
        baselines: &baselines,
        start_series: &start_series,
        feedback: &feedback,
        learning_enabled: false,
    };
    let items = build_item_contexts(&observations, &prefetch);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].app_name, "Alpha display name");
    assert_eq!(items[0].host_key, "192.0.2.0/24");
    assert_eq!(items[0].remote_host, "192.0.2.0/24");
}

#[test]
fn blacklist_context_prefers_lowest_id_then_stable_kind_and_value() {
    let domain_conn = connection("domain", "Firefox", "sub.bad.example", "192.0.2.8", 443);
    let mut ip_conn = connection("ip", "Firefox", "sub.bad.example", "192.0.2.9", 443);
    ip_conn.remote_port = 8443;
    let observations = [
        ConnectionObservation {
            conn: &domain_conn,
            first_seen: 100,
            last_seen: 200,
            bytes: None,
        },
        ConnectionObservation {
            conn: &ip_conn,
            first_seen: 90,
            last_seen: 210,
            bytes: None,
        },
    ];
    let mut matcher = BlacklistMatcher::default();
    for (kind, value) in [("domain", "bad.example"), ("ipport", "192.0.2.9:8443")] {
        matcher.add_entry(crate::models::BlacklistEntry {
            id: 9,
            kind: kind.into(),
            value: value.into(),
            source: "test".into(),
            enabled: true,
            usage_count: 0,
            last_used: 0,
        });
    }
    let matcher = matcher.finish();
    let baselines = HashMap::new();
    let start_series = HashMap::new();
    let feedback = HashMap::new();
    let prefetch = Prefetch {
        catalog: None,
        blacklist: Some(&matcher),
        geo: None,
        baselines: &baselines,
        start_series: &start_series,
        feedback: &feedback,
        learning_enabled: false,
    };
    let items = build_item_contexts(&observations, &prefetch);
    assert_eq!(items.len(), 1);
    let blacklist = items[0].blacklist.as_ref().expect("blacklist hit");
    assert_eq!(blacklist.id, 9);
    assert_eq!(blacklist.kind, "domain");
    assert_eq!(blacklist.value, "bad.example");
}
