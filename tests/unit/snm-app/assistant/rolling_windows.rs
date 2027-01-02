use super::*;

const BASE_MS: i64 = 1_700_000_000_000;

fn connection(key: &str, exe: &str, host: &str, remote_ip: &str) -> Connection {
    Connection {
        key: key.into(),
        app: "Example App".into(),
        exe: exe.into(),
        pid: 42,
        proto: "tcp".into(),
        local_ip: "192.168.1.10".into(),
        local_port: 50_000,
        remote_ip: remote_ip.into(),
        remote_port: 443,
        remote_host: host.into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "https".into(),
        service_category: "web".into(),
    }
}

#[test]
fn destination_window_counts_distinct_hosts_only_inside_ten_minutes() {
    let mut windows = AssistantRollingWindows::new();
    let rows = [
        connection("old", "/opt/example", "old.example.com", "192.0.2.10"),
        connection("one", "/opt/example", "one.example.com", "192.0.2.11"),
        connection("two", "/opt/example", "two.example.com", "192.0.2.12"),
        connection("repeat", "/opt/example", "one.example.com", "192.0.2.11"),
    ];
    observe_connections(
        &mut windows,
        &rows[..1],
        true,
        |_| Some((BASE_MS - 600_001) / 1000),
        BASE_MS - 1,
    );
    observe_connections(
        &mut windows,
        &rows[1..],
        true,
        |_| Some((BASE_MS - 60_000) / 1000),
        BASE_MS,
    );
    let snapshot = windows.snapshot(BASE_MS, 600_000);
    let app = snapshot.apps.get("example").expect("app row exists");
    assert_eq!(app.distinct_destinations, 2);
    assert_eq!(app.ring_entries, 4);
    assert_eq!(snapshot.window_covered_ms, 1);
}

#[test]
fn exact_ip_is_used_when_no_hostname_exists() {
    let mut windows = AssistantRollingWindows::new();
    let conn = connection("ip", "/opt/example", "", "2001:db8::10");
    observe_connections(
        &mut windows,
        std::slice::from_ref(&conn),
        true,
        |_| Some(BASE_MS / 1000),
        BASE_MS,
    );
    let snapshot = windows.snapshot(BASE_MS, 600_000);
    assert_eq!(snapshot.apps["example"].distinct_destinations, 1);
    assert_eq!(snapshot.apps["example"].newest_event_ms, Some(BASE_MS));
}

#[test]
fn destination_ring_is_capped_at_six_hundred_entries_per_app() {
    let mut windows = AssistantRollingWindows::new();
    for round in 0..10 {
        let rows = (0..70)
            .map(|index| {
                connection(
                    &format!("conn-{round}-{index}"),
                    "/opt/example",
                    &format!("host-{round}-{index}.example.com"),
                    "192.0.2.10",
                )
            })
            .collect::<Vec<_>>();
        observe_connections(
            &mut windows,
            &rows,
            true,
            |_| Some(BASE_MS / 1000),
            BASE_MS + round,
        );
    }
    let snapshot = windows.snapshot(BASE_MS + 10, 600_000);
    assert_eq!(snapshot.apps["example"].ring_entries, 600);
}

#[test]
fn least_recently_active_app_is_evicted_at_three_hundred_apps() {
    let mut windows = AssistantRollingWindows::new();
    for index in 0..ROLLING_DESTINATION_MAX_APPS {
        let rows = vec![connection(
            &format!("conn-{index}"),
            &format!("/opt/app{index}"),
            "host.example.com",
            "192.0.2.10",
        )];
        observe_connections(
            &mut windows,
            &rows,
            true,
            |_| Some(BASE_MS / 1000),
            BASE_MS + index as i64,
        );
    }
    let refresh = vec![connection(
        "conn-0",
        "/opt/app0",
        "host.example.com",
        "192.0.2.10",
    )];
    observe_connections(
        &mut windows,
        &refresh,
        true,
        |_| Some(BASE_MS / 1000),
        BASE_MS + 1_000,
    );
    let added = vec![connection(
        "conn-new",
        "/opt/newapp",
        "host.example.com",
        "192.0.2.10",
    )];
    observe_connections(
        &mut windows,
        &added,
        true,
        |_| Some(BASE_MS / 1000),
        BASE_MS + 1_001,
    );
    let snapshot = windows.snapshot(BASE_MS + 1_001, 600_000);
    assert_eq!(snapshot.apps.len(), ROLLING_DESTINATION_MAX_APPS);
    assert!(snapshot.apps.contains_key("app0"));
    assert!(!snapshot.apps.contains_key("app1"));
    assert!(snapshot.apps.contains_key("newapp"));
    assert_eq!(snapshot.evicted_apps, 1);
}

#[test]
fn active_connection_overflow_is_explicit_and_expires_after_the_window() {
    let mut windows = AssistantRollingWindows::new();
    let rows = (0..=MAX_ACTIVE_INGEST_CONNECTIONS)
        .map(|index| {
            connection(
                &format!("overflow-{index}"),
                "/opt/example",
                &format!("host-{index}.example.com"),
                "192.0.2.10",
            )
        })
        .collect::<Vec<_>>();
    observe_connections(&mut windows, &rows, true, |_| Some(BASE_MS / 1000), BASE_MS);
    assert!(
        windows
            .snapshot(BASE_MS, 600_000)
            .active_connection_overflow_recent
    );
    assert!(
        !windows
            .snapshot(BASE_MS + 600_000, 600_000)
            .active_connection_overflow_recent
    );
}

#[test]
fn learning_off_clears_destination_and_blocked_windows() {
    let mut windows = AssistantRollingWindows::new();
    let conn = connection("conn", "/opt/example", "host.example.com", "192.0.2.10");
    observe_connections(
        &mut windows,
        std::slice::from_ref(&conn),
        true,
        |_| Some(BASE_MS / 1000),
        BASE_MS,
    );
    assert!(!windows.is_empty());
    observe_connections(
        &mut windows,
        std::slice::from_ref(&conn),
        false,
        |_| Some(BASE_MS / 1000),
        BASE_MS + 1_000,
    );
    assert!(windows.is_empty());

    let mut blocked = BlockedAttemptWindows::new();
    assert!(blocked.record_blocked_attempt("example", "host.example.com", BASE_MS));
    blocked.clear();
    assert_eq!(blocked.started_ms(), None);
    assert_eq!(blocked.pair_count(), 0);
}

#[test]
fn restart_honesty_starts_with_zero_coverage_after_clear() {
    let mut windows = AssistantRollingWindows::new();
    let conn = connection("conn", "/opt/example", "host.example.com", "192.0.2.10");
    observe_connections(
        &mut windows,
        std::slice::from_ref(&conn),
        true,
        |_| Some(BASE_MS / 1000),
        BASE_MS,
    );
    assert_eq!(
        windows
            .snapshot(BASE_MS + 599_999, 600_000)
            .window_covered_ms,
        599_999
    );
    windows.clear();
    observe_connections(
        &mut windows,
        std::slice::from_ref(&conn),
        true,
        |_| Some(BASE_MS / 1000),
        BASE_MS + 600_000,
    );
    assert_eq!(
        windows
            .snapshot(BASE_MS + 600_000, 600_000)
            .window_covered_ms,
        0
    );
}

#[test]
fn blocked_window_counts_exact_sixty_one_minute_buckets() {
    let mut windows = BlockedAttemptWindows::new();
    windows.record_blocked_attempt("example", "host.example.com", BASE_MS - 3_600_001);
    for index in 0..20 {
        assert!(windows.record_blocked_attempt(
            "example",
            "host.example.com",
            BASE_MS - index * 1_000
        ));
    }
    assert_eq!(windows.count("example", "host.example.com", BASE_MS), 20);
    assert_eq!(windows.count("example", "other.example.com", BASE_MS), 0);
    assert_eq!(windows.window_covered_ms(BASE_MS), 3_600_001);
}

#[test]
fn blocked_window_evicts_least_recent_pair_at_two_thousand_pairs() {
    let mut windows = BlockedAttemptWindows::new();
    for index in 0..ROLLING_BLOCKED_ATTEMPT_MAX_PAIRS {
        assert!(windows.record_blocked_attempt(
            &format!("app{index}"),
            "host.example.com",
            BASE_MS + index as i64,
        ));
    }
    assert!(windows.record_blocked_attempt("app0", "host.example.com", BASE_MS + 10_000));
    assert!(windows.record_blocked_attempt("newapp", "host.example.com", BASE_MS + 10_001));
    assert_eq!(windows.pair_count(), ROLLING_BLOCKED_ATTEMPT_MAX_PAIRS);
    assert_eq!(windows.evicted_pairs(), 1);
    assert!(windows.count("app0", "host.example.com", BASE_MS + 10_001) >= 1);
    assert_eq!(
        windows.count("app1", "host.example.com", BASE_MS + 10_001),
        0
    );
}
impl AssistantRollingWindows {
    pub(crate) fn clear_active_connections_for_hot_path_test(&mut self) {
        self.active_connections.clear();
    }
}
