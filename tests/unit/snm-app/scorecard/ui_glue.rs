use super::*;
use crate::scorecard::ScoreBand;

fn item(key: &str, app: &str, destination: &str, score: i32) -> ScoredItem {
    let band = crate::scorecard::band(score);
    ScoredItem {
        item_key: key.into(),
        app_key: app.to_lowercase(),
        host_key: destination.into(),
        app_name: app.into(),
        exe: format!("/usr/bin/{app}"),
        destination: destination.into(),
        remote_ip: "192.0.2.10".into(),
        proto: "tcp".into(),
        ports: vec![443],
        country: "DE".into(),
        asn: "AS64500 Example".into(),
        service: "https".into(),
        catalog_category: String::new(),
        catalog_entry_name: String::new(),
        catalog_expected_domain_suffixes: Vec::new(),
        catalog_linked_service_domain_suffixes: Default::default(),
        catalog_protected_path: false,
        catalog_file_name_match: false,
        catalog_dual_use: false,
        catalog_install_folders: Vec::new(),
        catalog_location_hint_count: 0,
        catalog_unresolved_location_hint_count: 0,
        catalog_background_class: String::new(),
        catalog_domain_purpose_tags: Vec::new(),
        active_now: false,
        active_leaves_computer: false,
        active_outbound_initiation_observed: false,
        is_local: false,
        first_seen: 10,
        last_seen: 20,
        conn: Connection {
            key: key.into(),
            app: app.into(),
            exe: format!("/usr/bin/{app}"),
            pid: 1,
            proto: "TCP".into(),
            local_ip: "192.0.2.2".into(),
            local_port: 40000,
            remote_ip: "192.0.2.10".into(),
            remote_port: 443,
            remote_host: destination.into(),
            state: "ESTABLISHED".into(),
            is_local: false,
            service: "https".into(),
            service_category: "web".into(),
        },
        result: ScoreResult {
            rule_score: score,
            attention_score: score,
            band,
            hits: vec![crate::scorecard::FactorHit {
                id: "T",
                points: score,
                text: format!("reason {score}"),
                link: None,
                inactive: false,
            }],
            not_checked: Vec::new(),
            unusualness: None,
        },
        learning_status: "Learning active for this application".into(),
        decision: -1,
        decision_source: None,
        mark_not_applied_text: String::new(),
        suggestion: "-".into(),
        features: [0.0; crate::scorecard::PREFERENCE_FEATURE_COUNT],
        context_facts: crate::scorecard::ContextFacts::default(),
        history: Vec::new(),
    }
}

fn item_keys(items: &[ScoredItem]) -> Vec<&str> {
    items.iter().map(|item| item.item_key.as_str()).collect()
}

fn feedback_test_connection(port: u16, host: &str) -> Connection {
    Connection {
        key: format!("feedback-{host}-{port}"),
        app: "Firefox".into(),
        exe: "/usr/bin/firefox".into(),
        pid: 42,
        proto: "tcp".into(),
        local_ip: "192.0.2.2".into(),
        local_port: 40_000,
        remote_ip: "192.0.2.10".into(),
        remote_port: port,
        remote_host: host.into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "test".into(),
        service_category: "test".into(),
    }
}

fn feedback_observation(conn: &Connection) -> ConnectionObservation<'_> {
    ConnectionObservation {
        conn,
        first_seen: 10,
        last_seen: 20,
        bytes: None,
    }
}

fn fine_mark(scope: store::ScorecardMarkScope, key: &str) -> store::ScorecardMark {
    store::ScorecardMark {
        scope,
        key: key.into(),
        decision: 0,
        expires_at: None,
        created_at: 10,
    }
}

#[test]
fn resolved_feedback_maps_apply_precedence_per_item() {
    let conn = feedback_test_connection(443, "example.com");
    let observations = [feedback_observation(&conn)];
    let mut item_feedback = HashMap::new();
    item_feedback.insert("firefox|example.com".to_string(), 1);
    let marks = [
        fine_mark(store::ScorecardMarkScope::App, "firefox"),
        fine_mark(store::ScorecardMarkScope::Destination, "example.com"),
    ];
    let resolved = resolve_feedback_maps(&observations, &item_feedback, &marks, None, 100);
    assert_eq!(resolved.feedback.get("firefox|example.com"), Some(&1));
    assert_eq!(
        resolved.sources.get("firefox|example.com"),
        Some(&store::ScorecardFeedbackSource::Item)
    );

    let resolved = resolve_feedback_maps(&observations, &HashMap::new(), &marks, None, 100);
    assert_eq!(resolved.feedback.get("firefox|example.com"), Some(&0));
    assert_eq!(
        resolved.sources.get("firefox|example.com"),
        Some(&store::ScorecardFeedbackSource::App)
    );

    let destination_only = [fine_mark(
        store::ScorecardMarkScope::Destination,
        "example.com",
    )];
    let resolved =
        resolve_feedback_maps(&observations, &HashMap::new(), &destination_only, None, 100);
    assert_eq!(
        resolved.sources.get("firefox|example.com"),
        Some(&store::ScorecardFeedbackSource::Destination)
    );
}

#[test]
fn resolved_feedback_maps_block_scoped_fine_marks_for_s01_and_s02_with_exact_text() {
    let malware_conn = feedback_test_connection(135, "example.com");
    let observations = [feedback_observation(&malware_conn)];
    let marks = [fine_mark(store::ScorecardMarkScope::App, "firefox")];
    let resolved = resolve_feedback_maps(&observations, &HashMap::new(), &marks, None, 100);
    assert!(!resolved.feedback.contains_key("firefox|example.com"));
    assert_eq!(
        resolved
            .blocked_texts
            .get("firefox|example.com")
            .map(String::as_str),
        Some("Your mark is not applied because: Port linked to malware.")
    );

    let listed_conn = feedback_test_connection(443, "bad.example");
    let observations = [feedback_observation(&listed_conn)];
    let mut matcher = BlacklistMatcher::default();
    matcher.add_entry(crate::models::BlacklistEntry {
        id: 1,
        kind: "domain".into(),
        value: "bad.example".into(),
        source: "test".into(),
        enabled: true,
        usage_count: 0,
        last_used: 0,
    });
    let matcher = matcher.finish();
    let marks = [fine_mark(
        store::ScorecardMarkScope::Destination,
        "bad.example",
    )];
    let resolved =
        resolve_feedback_maps(&observations, &HashMap::new(), &marks, Some(&matcher), 100);
    assert!(!resolved.feedback.contains_key("firefox|bad.example"));
    assert_eq!(
        resolved
            .blocked_texts
            .get("firefox|bad.example")
            .map(String::as_str),
        Some("Your mark is not applied because: Listed by a blocklist.")
    );
}

#[test]
fn outbound_initiation_evidence_is_positive_only_and_does_not_cross_row_lifetime() {
    let mut evidence = HashSet::new();
    let mut rows = HashMap::new();
    let conn = Connection {
        key: "inbound".into(),
        proto: "TCP".into(),
        local_ip: "192.0.2.10".into(),
        local_port: 443,
        remote_ip: "198.51.100.20".into(),
        remote_port: 51_234,
        state: "ESTABLISHED".into(),
        ..Connection::default()
    };
    rows.insert(conn.key.clone(), conn.clone());
    refresh_outbound_initiation_evidence(&mut evidence, &rows);
    assert!(
        evidence.is_empty(),
        "an accepted inbound-shaped established socket is not outbound-initiation evidence"
    );

    let mut syn_received = conn.clone();
    syn_received.key = "inbound-syn-received".into();
    syn_received.state = "SYN_RECEIVED".into();
    rows.insert(syn_received.key.clone(), syn_received);
    refresh_outbound_initiation_evidence(&mut evidence, &rows);
    assert!(
        evidence.is_empty(),
        "SYN_RECEIVED is the passive side of a TCP open, not outbound initiation"
    );

    let mut outbound = conn.clone();
    outbound.key = "outbound".into();
    outbound.local_port = 51_234;
    outbound.remote_port = 443;
    outbound.state = "SYN_SENT".into();
    rows.insert(outbound.key.clone(), outbound.clone());
    refresh_outbound_initiation_evidence(&mut evidence, &rows);
    assert!(evidence.contains("outbound"));

    let mut established = outbound;
    established.state = "ESTABLISHED".into();
    rows.insert(established.key.clone(), established);
    refresh_outbound_initiation_evidence(&mut evidence, &rows);
    assert!(
        evidence.contains("outbound"),
        "positive evidence remains valid while the same row stays active after connect"
    );

    rows.remove("outbound");
    refresh_outbound_initiation_evidence(&mut evidence, &rows);
    assert!(
        !evidence.contains("outbound"),
        "evidence ends with the active row and cannot leak onto a reused key"
    );

    let mut udp = conn.clone();
    udp.key = "udp".into();
    udp.proto = "UDP".into();
    udp.state = "SYN_SENT".into();
    rows.insert(udp.key.clone(), udp);
    refresh_outbound_initiation_evidence(&mut evidence, &rows);
    assert!(
        !evidence.contains("udp"),
        "UDP socket tables do not expose outbound-initiation proof"
    );

    let mut reused = conn;
    reused.key = "outbound".into();
    rows.insert(reused.key.clone(), reused);
    refresh_outbound_initiation_evidence(&mut evidence, &rows);
    assert!(!evidence.contains("outbound"));
}

#[test]
fn outbound_initiation_evidence_is_bounded_fail_closed() {
    let mut evidence = HashSet::new();
    let mut rows = HashMap::new();
    for index in 0..MAX_OUTBOUND_INITIATION_EVIDENCE_KEYS {
        let key = format!("outbound-{index}");
        rows.insert(
            key.clone(),
            Connection {
                key,
                proto: "TCP".into(),
                remote_ip: "198.51.100.20".into(),
                remote_port: 443,
                state: "SYN_SENT".into(),
                ..Connection::default()
            },
        );
    }
    refresh_outbound_initiation_evidence(&mut evidence, &rows);
    assert_eq!(evidence.len(), MAX_OUTBOUND_INITIATION_EVIDENCE_KEYS);

    rows.insert(
        "overflow".into(),
        Connection {
            key: "overflow".into(),
            proto: "TCP".into(),
            remote_ip: "198.51.100.21".into(),
            remote_port: 443,
            state: "SYN_SENT".into(),
            ..Connection::default()
        },
    );
    refresh_outbound_initiation_evidence(&mut evidence, &rows);
    assert_eq!(evidence.len(), MAX_OUTBOUND_INITIATION_EVIDENCE_KEYS);
    assert!(
        !evidence.contains("overflow"),
        "once the bounded evidence set is full, unproven rows fail closed"
    );
}

#[test]
fn same_computer_detection_is_ip_based_and_does_not_treat_lan_as_localhost() {
    let mut conn = Connection {
        local_ip: "192.168.1.20".into(),
        remote_ip: "192.168.1.20".into(),
        remote_port: 443,
        ..Connection::default()
    };
    assert!(
        !live_connection_leaves_this_computer(&conn),
        "an exact local interface address is this computer"
    );

    conn.remote_ip = "127.0.0.1".into();
    assert!(!live_connection_leaves_this_computer(&conn));
    conn.remote_ip = "::1".into();
    assert!(!live_connection_leaves_this_computer(&conn));
    conn.remote_ip = "::ffff:127.0.0.1".into();
    assert!(
        !live_connection_leaves_this_computer(&conn),
        "IPv4-mapped loopback is normalized before comparison"
    );

    conn.remote_ip = "192.168.1.30".into();
    assert!(
        live_connection_leaves_this_computer(&conn),
        "another private LAN address leaves this computer"
    );
    conn.remote_ip = "198.51.100.30".into();
    assert!(live_connection_leaves_this_computer(&conn));

    conn.remote_port = 0;
    assert!(
        !live_connection_leaves_this_computer(&conn),
        "endpoint-less listener rows are not outbound connections"
    );
}

#[test]
fn filter_tokens_band_and_score_parse() {
    let high = item("a", "Firefox", "example.com", 60);
    let low = item("b", "Firefox", "low.example.com", 10);
    assert!(item_matches_filter(&high, "band:high"));
    assert!(!item_matches_filter(&low, "band:high"));
    assert!(item_matches_filter(&high, "score:>=60"));
    assert!(!item_matches_filter(&high, "score:>60"));
    assert!(item_matches_filter(&low, "score:<25"));
    assert!(item_matches_filter(
        &high,
        "app:fire host:example port:443 proto:tcp"
    ));
}

#[test]
fn stable_order_survives_refresh_without_resort() {
    let first = item("first", "One", "one.example", 20);
    let second = item("second", "Two", "two.example", 80);
    let initial = merge_stable_order(
        &[],
        vec![first.clone(), second.clone()],
        true,
        ScoreSort::Score,
    );
    assert_eq!(initial[0].item_key, "second");
    let reordered = merge_stable_order(
        &initial,
        vec![
            item("second", "Two", "two.example", 10),
            item("first", "One", "one.example", 90),
            item("third", "Three", "three.example", 100),
        ],
        false,
        ScoreSort::Score,
    );
    assert_eq!(
        reordered
            .iter()
            .map(|row| row.item_key.as_str())
            .collect::<Vec<_>>(),
        vec!["second", "first", "third"]
    );
    assert_eq!(reordered[0].result.attention_score, 10);
    let resorted = merge_stable_order(&reordered, reordered.clone(), true, ScoreSort::Score);
    assert_eq!(resorted[0].item_key, "third");
}

#[test]
fn rows_are_capped_and_report_total() {
    let items = (0..1005)
        .map(|index| item(&format!("k{index}"), "App", &format!("h{index}.example"), 1))
        .collect::<Vec<_>>();
    let (rows, total) = build_table_rows(
        &items,
        "",
        0,
        false,
        false,
        0,
        PresentationMode::Destinations,
    );
    assert_eq!(rows.len(), MAX_SCORECARD_ROWS);
    assert_eq!(total, 1005);
}

#[test]
fn ranged_rows_are_exact_contiguous_slices_of_the_unchanged_capped_order() {
    let items = (0..1005)
        .map(|index| item(&format!("k{index}"), "App", &format!("h{index}.example"), 1))
        .collect::<Vec<_>>();
    let args = |start, end| {
        build_table_rows_range(
            &items,
            "",
            0,
            false,
            false,
            0,
            PresentationMode::Destinations,
            start,
            end,
        )
    };
    let (first, total) = args(0, 50);
    assert_eq!(total, 1005);
    assert_eq!(first.len(), 50);
    assert_eq!(first.first().map(|row| row.item_key.as_str()), Some("k0"));
    assert_eq!(first.last().map(|row| row.item_key.as_str()), Some("k49"));
    let (second, _) = args(50, 150);
    assert_eq!(second.len(), 100);
    assert_eq!(second.first().map(|row| row.item_key.as_str()), Some("k50"));
    assert_eq!(second.last().map(|row| row.item_key.as_str()), Some("k149"));
    let (last, _) = args(950, 1000);
    assert_eq!(last.len(), 50);
    assert_eq!(last.first().map(|row| row.item_key.as_str()), Some("k950"));
    assert_eq!(last.last().map(|row| row.item_key.as_str()), Some("k999"));
    let (beyond_cap, _) = args(1000, 1100);
    assert!(beyond_cap.is_empty());
}

#[test]
fn planned_publication_chunks_concatenate_to_the_complete_capped_order() {
    let items = (0..1005)
        .map(|index| item(&format!("k{index}"), "App", &format!("h{index}.example"), 1))
        .collect::<Vec<_>>();
    let plan = plan_table_rows(
        &items,
        "",
        0,
        false,
        false,
        0,
        PresentationMode::Destinations,
    );
    assert_eq!(plan.total_rows(), 1005);
    assert_eq!(plan.publication_rows(), MAX_SCORECARD_ROWS);
    let (complete, total) = build_table_rows(
        &items,
        "",
        0,
        false,
        false,
        0,
        PresentationMode::Destinations,
    );
    assert_eq!(total, 1005);
    let mut chunked = Vec::new();
    let mut next = 0;
    while let Some((start, end)) = super::super::next_publication_chunk(MAX_SCORECARD_ROWS, next) {
        chunked.extend(build_table_rows_from_plan(&items, &plan, start, end));
        next = end;
    }
    assert_eq!(chunked, complete);
}

fn capture_state_with_minutes(minutes: &[(u64, (u64, u64))]) -> SharedCaptureState {
    let state = crate::capture::new_shared_state();
    let mut capture = state.lock().expect("capture state locks");
    capture.conn_bytes.insert(
        "conn-a".to_string(),
        crate::capture::ByteCounts { rx: 1, tx: 1 },
    );
    capture.conn_minute_activity.insert(
        "conn-a".to_string(),
        minutes
            .iter()
            .map(|(minute, (rx, tx))| (*minute, crate::capture::ByteCounts { rx: *rx, tx: *tx }))
            .collect(),
    );
    drop(capture);
    state
}

fn one_item_capture_keys() -> HashMap<String, Vec<String>> {
    HashMap::from([("app|host".to_string(), vec!["conn-a".to_string()])])
}

#[test]
fn capture_traffic_24h_filters_lazy_stale_buckets_at_read_time() {
    // now=100_000 makes the exact cutoff 13_600, inside minute bucket 226.
    // Bucket 225 is wholly outside the window and must be excluded even
    // when lazy capture maintenance has not pruned it yet. Because no
    // traffic exists in boundary bucket 226, the whole-minute sum is exact.
    let state = capture_state_with_minutes(&[(225, (10, 10)), (227, (20, 30))]);
    let totals = capture_traffic_24h_for_items(&state, &one_item_capture_keys(), 100_000);
    assert_eq!(totals.get("app|host"), Some(&(20, 30)));
}

#[test]
fn capture_traffic_24h_hides_when_the_boundary_minute_cannot_be_split() {
    // The same cutoff straddles minute bucket 226 (13_560..13_619). Any
    // bytes in that bucket cannot be divided exactly across 13_600, so the
    // display fact is unavailable rather than over- or under-counted.
    let state = capture_state_with_minutes(&[(226, (1, 1)), (227, (20, 30))]);
    let totals = capture_traffic_24h_for_items(&state, &one_item_capture_keys(), 100_000);
    assert!(!totals.contains_key("app|host"));
}

#[test]
fn capture_traffic_24h_includes_an_exactly_aligned_boundary_minute() {
    // At now=100_020 the cutoff is exactly 13_620, the start of minute
    // bucket 227, so that whole bucket belongs to the trailing 24 hours.
    let state = capture_state_with_minutes(&[(226, (10, 10)), (227, (20, 30))]);
    let totals = capture_traffic_24h_for_items(&state, &one_item_capture_keys(), 100_020);
    assert_eq!(totals.get("app|host"), Some(&(20, 30)));
}

#[test]
fn capture_traffic_24h_hides_incomplete_capture_attribution() {
    let state = capture_state_with_minutes(&[(227, (20, 30))]);
    let mut keys = one_item_capture_keys();
    keys.insert(
        "app|missing".to_string(),
        vec!["conn-without-capture-evidence".to_string()],
    );
    let totals = capture_traffic_24h_for_items(&state, &keys, 100_000);
    assert_eq!(totals.get("app|host"), Some(&(20, 30)));
    assert!(!totals.contains_key("app|missing"));
}

#[test]
fn details_rows_explain_missing_score_and_score() {
    let missing = score_detail_rows(None, false);
    assert!(
        missing
            .iter()
            .any(|row| row.value == "Score not calculated yet")
    );
    assert!(
        missing
            .iter()
            .any(|row| row.value.contains("Learning is off"))
    );
    let scored = score_detail_rows(Some(&item("a", "Firefox", "example.com", 60)), false);
    assert!(
        scored
            .iter()
            .any(|row| row.label == "Why this score" && row.is_section)
    );
    assert!(scored.iter().any(|row| row.value.contains("60 of 100")));
    assert!(scored.iter().any(|row| row.value.contains("not a verdict")));
}

#[test]
fn details_history_section_shows_exact_trend_text_and_points() {
    let mut scored = item("app|host", "App", "host.example", 80);
    scored.history = vec![
        ScoreHistoryPoint {
            day: 20_440,
            score: 10,
            band: ScoreBand::Low,
        },
        ScoreHistoryPoint {
            day: 20_441,
            score: 40,
            band: ScoreBand::Review,
        },
        ScoreHistoryPoint {
            day: 20_442,
            score: 70,
            band: ScoreBand::HighAttention,
        },
        ScoreHistoryPoint {
            day: 20_443,
            score: 80,
            band: ScoreBand::HighAttention,
        },
    ];
    let rows = score_detail_rows(Some(&scored), true);
    assert!(
        rows.iter()
            .any(|row| row.is_section && row.label == "Last 30 days")
    );
    let trend = rows
        .iter()
        .find(|row| row.label == "Trend")
        .expect("trend row is visible");
    assert_eq!(
        trend.value,
        "Score 10 to 80. High attention since 2025-12-20."
    );
    assert_eq!(trend.history.len(), 4);
    assert_eq!(trend.history[0].score, 10);
    assert_eq!(trend.history[3].score, 80);
}

#[test]
fn details_history_section_shows_not_enough_history_below_three_points() {
    let mut scored = item("app|host", "App", "host.example", 30);
    scored.history = vec![
        ScoreHistoryPoint {
            day: 20_440,
            score: 10,
            band: ScoreBand::Low,
        },
        ScoreHistoryPoint {
            day: 20_441,
            score: 30,
            band: ScoreBand::Review,
        },
    ];
    let rows = score_detail_rows(Some(&scored), true);
    assert!(
        rows.iter()
            .any(|row| row.is_section && row.label == "Last 30 days")
    );
    assert!(
        rows.iter()
            .any(|row| row.value == "Not enough history yet.")
    );
    assert!(rows.iter().all(|row| row.history.is_empty()));
}

#[test]
fn details_context_section_shows_at_most_nine_lines_with_exact_note() {
    let mut scored = item("app|host", "App", "host.example", 30);
    scored.catalog_entry_name = "example-entry".into();
    scored.catalog_category = "security".into();
    scored.asn = "AS64500 Example Cloud Services".into();
    scored.context_facts = crate::scorecard::ContextFacts {
        expected_destination: Some(true),
        destination_purposes: vec!["update".into()],
        dual_use: true,
        remote_access: false,
        security_program: true,
        install_folder_usual: Some(false),
        program_file_changed: Some(false),
        other_apps_same_destination: Some(2),
        days_seen: Some(4),
        traffic_24h: Some((1024 * 1024, 2048 * 1024)),
    };
    let rows = score_detail_rows(Some(&scored), false);
    let section = rows
        .iter()
        .position(|row| row.is_section && row.label == "Context (not scored)")
        .expect("context section is visible");
    let labels = rows[section + 1..section + 11]
        .iter()
        .map(|row| row.label.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        labels,
        vec![
            "Expected destinations",
            "Destination purpose",
            "Program type",
            "Install folder",
            "Program file",
            "Shared destination",
            "Application history",
            "Traffic in the last 24 hours",
            "Network owner type",
            "",
        ]
    );
    assert!(labels.len() <= crate::scorecard::MAX_CONTEXT_LINES + 1);
    assert!(
        rows.iter()
            .any(|row| row.value == crate::scorecard::CONTEXT_LINES_NOTE)
    );
    assert!(
        rows.iter()
            .any(|row| row.value == "Information only. These lines do not change the score.")
    );
}

#[test]
fn details_context_section_is_hidden_when_no_context_facts_are_known() {
    let scored = item("app|host", "App", "host.example", 30);
    let rows = score_detail_rows(Some(&scored), false);
    assert!(
        !rows
            .iter()
            .any(|row| row.is_section && row.label == "Context (not scored)")
    );
    assert!(
        !rows
            .iter()
            .any(|row| row.value == crate::scorecard::CONTEXT_LINES_NOTE)
    );
}

#[test]
fn control_filters_and_application_presentation() {
    let low = item("app|low", "App", "low.example", 5);
    let review = item("app|review", "App", "review.example", 30);
    assert!(presentation_control_filter(
        &review, None, 0, true, false, 1_000
    ));
    assert!(!presentation_control_filter(
        &low, None, 0, true, false, 1_000
    ));
    assert!(presentation_control_filter(
        &review, None, 1, false, false, 1_000
    ));
    assert!(!presentation_control_filter(
        &low, None, 1, false, false, 1_000
    ));
    assert!(presentation_control_filter(
        &low, None, 3, false, false, 1_000
    ));
    let items = [low, review];
    let presented = application_presentations(&items);
    assert_eq!(presented.len(), 1);
    assert_eq!(presented[0].destination(), "2 scored destinations");
    assert_eq!(presented[0].item.result.attention_score, 30);
}

#[test]
fn newest_sort_is_newest_first_with_item_key_tiebreak_and_deterministic() {
    let mut old = item("z-old", "App", "old.example", 10);
    old.first_seen = 100;
    let mut tie_a = item("a-tie", "App", "tie-a.example", 20);
    tie_a.first_seen = 200;
    let mut tie_b = item("b-tie", "App", "tie-b.example", 30);
    tie_b.first_seen = 200;
    let input = vec![tie_b, old, tie_a];
    let first = merge_stable_order(&[], input.clone(), true, ScoreSort::Newest);
    let second = merge_stable_order(
        &[],
        input.into_iter().rev().collect(),
        true,
        ScoreSort::Newest,
    );
    assert_eq!(item_keys(&first), vec!["a-tie", "b-tie", "z-old"]);
    assert_eq!(item_keys(&second), item_keys(&first));
}

#[test]
fn application_rollup_rows_show_counts_highest_band_new_and_combine_filters() {
    let now = 1_000_000;
    let mut new_review = item("app|new", "App", "new.example", 30);
    new_review.first_seen = now - 3_600;
    new_review.last_seen = now - 60;
    let mut old_high = item("app|high", "App", "high.example", 80);
    old_high.first_seen = now - ((crate::scorecard::NEW_ITEM_DAYS + 1) * 24 * 60 * 60);
    old_high.last_seen = now - 30;
    let mut other_low = item("other|low", "Other", "other.example", 5);
    other_low.first_seen = now - 60;
    other_low.last_seen = now - 10;
    let items = vec![old_high, new_review, other_low];

    let (rows, total) = build_table_rows(
        &items,
        "",
        0,
        false,
        false,
        now,
        PresentationMode::Applications,
    );
    assert_eq!(total, 2);
    assert_eq!(rows.len(), 2);
    let app_row = rows
        .iter()
        .find(|row| row.app == "App")
        .expect("application rollup row exists");
    assert_eq!(app_row.destination, "2 scored destinations");
    assert_eq!(app_row.score, 80);
    assert_eq!(app_row.band, 2);
    assert_eq!(app_row.review_text, "2 to review");
    assert!(app_row.is_new);
    let other_row = rows
        .iter()
        .find(|row| row.app == "Other")
        .expect("second application rollup row exists");
    assert_eq!(other_row.review_text, "0 to review");
    assert!(other_row.is_new);

    let (new_rows, _) = build_table_rows(
        &items,
        "",
        0,
        false,
        true,
        now,
        PresentationMode::Applications,
    );
    assert_eq!(new_rows.len(), 2);
    let (high_new_rows, _) = build_table_rows(
        &items,
        "",
        2,
        false,
        true,
        now,
        PresentationMode::Applications,
    );
    assert_eq!(high_new_rows.len(), 1);
    assert_eq!(high_new_rows[0].app, "App");
    let (low_new_rows, _) = build_table_rows(
        &items,
        "",
        3,
        false,
        true,
        now,
        PresentationMode::Applications,
    );
    assert_eq!(low_new_rows.len(), 1);
    assert_eq!(low_new_rows[0].app, "Other");
    let (low_review_new_rows, _) = build_table_rows(
        &items,
        "",
        3,
        true,
        true,
        now,
        PresentationMode::Applications,
    );
    assert!(low_review_new_rows.is_empty());

    let (destination_rows, _) = build_table_rows(
        &items,
        "",
        0,
        false,
        true,
        now,
        PresentationMode::Destinations,
    );
    assert_eq!(destination_rows.len(), 2);
    assert!(
        destination_rows
            .iter()
            .all(|row| row.item_key != "app|high")
    );
    assert!(
        destination_rows
            .iter()
            .all(|row| row.review_text.is_empty() && !row.is_new)
    );
}

#[test]
fn application_filtering_uses_the_presented_group_destination_text() {
    let first = item("app|one", "App", "one.example", 30);
    let second = item("app|two", "App", "two.example", 40);
    let items = vec![first, second];

    let (application_rows, application_total) = build_table_rows(
        &items,
        "host:scored",
        0,
        false,
        false,
        10,
        PresentationMode::Applications,
    );
    assert_eq!(application_total, 1);
    assert_eq!(application_rows.len(), 1);
    assert_eq!(application_rows[0].destination, "2 scored destinations");

    let (destination_rows, destination_total) = build_table_rows(
        &items,
        "host:scored",
        0,
        false,
        false,
        10,
        PresentationMode::Destinations,
    );
    assert_eq!(destination_total, 0);
    assert!(destination_rows.is_empty());
}

#[test]
fn application_rollups_handle_one_thousand_scored_rows() {
    let items = (0..1000)
        .map(|index| {
            let key = format!("app{}|host{}", index % 25, index);
            let app = format!("App{}", index % 25);
            let host = format!("host{index}.example");
            item(&key, &app, &host, index % 100)
        })
        .collect::<Vec<_>>();
    let (rows, total) = build_table_rows(
        &items,
        "",
        0,
        false,
        false,
        10,
        PresentationMode::Applications,
    );
    assert_eq!(total, 25);
    assert_eq!(rows.len(), 25);
    assert!(rows.iter().all(|row| !row.review_text.is_empty()));
    assert!(
        rows.iter()
            .any(|row| row.destination == "40 scored destinations")
    );
}

#[test]
fn help_rows_cover_meaning_storage_learning_and_clearing() {
    let rows = scorecard_help_rows();
    let text = rows
        .iter()
        .map(|row| format!("{} {}", row.label, row.value))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("does not block anything"));
    assert!(text.contains("What is stored when on"));
    assert!(text.contains("Learning state"));
    assert!(text.contains("Scale cap"));
    assert!(text.contains("at most 1000 rows"));
    assert!(text.contains("Clear learned data"));
    assert!(text.contains("Connection-open duration is not shown"));
    assert!(text.contains("capture attribution is complete"));
    assert!(text.contains("What would change this score"));
}

#[test]
fn settings_lookup_is_correct_for_every_index() {
    assert_eq!(settings_title(0), "General");
    assert_eq!(settings_title(1), "Network");
    assert_eq!(settings_title(2), "Threat intelligence");
    assert_eq!(settings_title(3), "Adblock lists");
    assert_eq!(settings_title(4), "Data & storage");
    assert_eq!(settings_title(5), "Scorecard");
    assert_eq!(
        settings_subtitle(5),
        "Local learning, retention, and advisory scorecard behavior"
    );
    assert_eq!(settings_title(99), "Settings");
}

#[test]
fn warmup_control_never_displaces_a_real_scoring_request() {
    assert!(newer_request_replaces_coalesced(false, false));
    assert!(!newer_request_replaces_coalesced(false, true));
    assert!(newer_request_replaces_coalesced(true, false));
    assert!(newer_request_replaces_coalesced(true, true));
}

#[test]
fn warmup_is_read_only_bounded_and_does_not_permit_hidden_scoring() {
    let db = crate::db::Db::open_in_memory().expect("in-memory database opens");
    warm_scoring_inputs(&db);
    assert_eq!(SCORECARD_WARMUP_ROWS_PER_TABLE, 512);
    assert!(db.events(1).is_empty());
    assert!(!should_request_run_with_notifications(
        SCORECARD_TAB_ID,
        false,
        false,
        false
    ));
}

#[test]
fn worker_visibility_and_staleness_predicates() {
    assert!(should_request_run(10, true, false));
    assert!(!should_request_run(10, false, false));
    assert!(should_request_run(1, true, true));
    assert!(should_request_run_with_notifications(1, false, false, true));
    assert!(!should_request_run_with_notifications(
        1, false, false, false
    ));
    assert!(is_stale_run(2, 3));
    assert!(!is_stale_run(3, 3));
}

#[test]
fn attention_escalation_requires_review_or_higher_and_progression() {
    assert!(attention_escalated(None, ScoreBand::Review));
    assert!(attention_escalated(None, ScoreBand::HighAttention));
    assert!(!attention_escalated(None, ScoreBand::Low));
    assert!(!attention_escalated(
        Some(ScoreBand::Review),
        ScoreBand::Review
    ));
    assert!(attention_escalated(
        Some(ScoreBand::Review),
        ScoreBand::HighAttention
    ));
    assert!(!attention_escalated(
        Some(ScoreBand::HighAttention),
        ScoreBand::Review
    ));
    assert!(!attention_escalated(Some(ScoreBand::Low), ScoreBand::Low));
    assert!(attention_escalated(Some(ScoreBand::Low), ScoreBand::Review));
}

#[test]
fn needs_review_count_includes_high_attention_rows() {
    assert_eq!(needs_review_count(2, 3), 5);
    assert_eq!(needs_review_count(usize::MAX, 1), usize::MAX);
}

#[test]
fn notification_message_is_advice_and_not_a_verdict() {
    let row = item("app|host", "ExampleApp", "notify.example", 72);
    let message = scorecard_notification_message(&row);
    assert!(message.contains("ExampleApp → notify.example"));
    assert!(message.contains("score 72/100 (High attention)"));
    assert!(message.contains("Worth a look"));
    assert!(message.contains("does not block anything"));
    assert!(message.contains("Open the Scorecard tab"));
    assert!(!message.contains("reason 72"));
    assert!(!message.contains("malicious"));
    assert!(!message.contains("safe"));
}

#[test]
fn notification_message_is_written_verbatim_to_events() {
    let db = crate::db::Db::open_in_memory().expect("in-memory database opens");
    let row = item("app|host", "ExampleApp", "notify.example", 72);
    let message = scorecard_notification_message(&row);
    db.log_event("scorecard", &message);
    let events = db.events(1);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "scorecard");
    assert_eq!(events[0].text, message);
}

#[test]
fn application_presentation_preserves_input_order_and_uses_worst_score() {
    let first_low = item("app|low", "App", "alow.example", 5);
    let first_high = item("app|high", "App", "ahigh.example", 30);
    let second_app = item("other|host", "Other", "other.example", 10);
    let items = [first_low, first_high, second_app];
    let presented = application_presentations(&items);
    assert_eq!(presented.len(), 2);
    assert_eq!(presented[0].item.app_name, "App");
    assert_eq!(presented[0].item.result.attention_score, 30);
    assert_eq!(presented[0].destination(), "2 scored destinations");
    assert_eq!(presented[0].rollup.as_ref().unwrap().items, 2);
    assert_eq!(presented[1].item.app_name, "Other");
}

#[test]
fn app_score_rows_have_a_section_header() {
    let scored = item("app|host", "App", "host.example", 30);
    let rows = app_score_rows(&[&scored], false, 100);
    assert!(rows[0].is_section);
    assert_eq!(rows[0].label, "Why this score");
    assert!(rows.iter().any(
            |row| row.label == "Top scored destinations" && row.value.contains("host.example")
        ));
}

#[test]
fn app_summary_line_uses_rollup_band_counts_and_new_window() {
    let mut new_review = item("app|new", "App", "new.example", 30);
    new_review.first_seen = 90;
    let mut old_high = item("app|old", "App", "old.example", 70);
    old_high.first_seen = 10;
    let rows = app_score_rows(&[&new_review, &old_high], false, 100);
    let summary = rows
        .iter()
        .find(|row| row.label == "Application summary")
        .expect("summary line exists above the roll-up");
    assert_eq!(
        summary.value,
        "Highest band: High attention — 2 to review — 2 new this week"
    );
    let score_position = rows
        .iter()
        .position(|row| row.label == "Application score")
        .expect("application score row exists");
    let summary_position = rows
        .iter()
        .position(|row| row.label == "Application summary")
        .expect("summary row exists");
    let rollup_position = rows
        .iter()
        .position(|row| row.label == "Top scored destinations")
        .expect("roll-up row exists");
    assert!(score_position < summary_position);
    assert!(summary_position < rollup_position);

    let later = app_score_rows(
        &[&new_review, &old_high],
        false,
        100 + crate::scorecard::rollup::NEW_ITEM_SECONDS + 1,
    );
    let expired = later
        .iter()
        .find(|row| row.label == "Application summary")
        .expect("summary line exists");
    assert_eq!(
        expired.value, "Highest band: High attention — 2 to review — 0 new this week",
        "the inclusive seven-day new window expires deterministically"
    );
}

#[test]
fn rollup_summary_keyed_strings_are_registered() {
    assert_eq!(
        scorecard_rollup_text(APP_SUMMARY_LABEL_KEY),
        Some("Application summary")
    );
    assert!(scorecard_rollup_text(APP_SUMMARY_VALUE_KEY).is_some());
    assert_eq!(scorecard_rollup_text("scorecard.rollup.unknown"), None);
}

#[test]
fn table_and_details_surface_unusualness_and_evidence() {
    let mut scored = item("app|host", "App", "host.example", 30);
    scored.result.unusualness = Some(crate::scorecard::Unusualness {
        value: 63,
        bonus: 9,
        host_count: 0,
        port_count: 3,
        asn_count: Some(8),
        hour_count: 2.0,
        total_conns: 412,
        port: 443,
        hour: 12,
        components: vec![
            crate::scorecard::UnusualnessComponent {
                id: "host",
                label: "Destination",
                surprise: 4.0,
                share_percent: 55,
            },
            crate::scorecard::UnusualnessComponent {
                id: "port",
                label: "Port",
                surprise: 2.0,
                share_percent: 15,
            },
            crate::scorecard::UnusualnessComponent {
                id: "asn",
                label: "Network owner",
                surprise: 1.0,
                share_percent: 5,
            },
            crate::scorecard::UnusualnessComponent {
                id: "hour",
                label: "Hour of day",
                surprise: 3.0,
                share_percent: 25,
            },
        ],
    });
    let (rows, _) = build_table_rows(
        std::slice::from_ref(&scored),
        "",
        0,
        false,
        false,
        0,
        PresentationMode::Destinations,
    );
    assert_eq!(rows[0].unusual, "63");
    let details = score_detail_rows(Some(&scored), true);
    assert!(details.iter().any(|row| row.label == "Unusualness"
        && row.value.contains("63 of 100")
        && row.value.contains("+9")));
    assert!(details.iter().any(|row| {
        row.label == "Unusualness evidence"
            && row.value.contains("destination seen 0 times before")
            && row
                .value
                .contains("3 of 412 learned connections used port 443")
            && row.value.contains("started in hour 12")
    }));
    assert!(details.iter().any(|row| {
        row.label == "Unusualness breakdown"
            && row.value == "Mostly from: Destination 55%, Hour of day 25%, Port 15%."
    }));
    assert!(
        details
            .iter()
            .any(|row| row.label == "Learning" && row.value.contains("Learning active"))
    );
}

#[test]
fn table_and_details_surface_suggestion_and_decision_without_changing_band() {
    let mut scored = item("app|host", "App", "host.example", 30);
    scored.suggestion =
        "Similar to items you marked suspicious. Based on 30 of your decisions.".into();
    scored.decision = 0;
    let band_before = scored.band_index();
    let (rows, _) = build_table_rows(
        std::slice::from_ref(&scored),
        "",
        0,
        false,
        false,
        0,
        PresentationMode::Destinations,
    );
    assert_eq!(rows[0].suggestion, scored.suggestion);
    assert_eq!(rows[0].decided, 0);
    assert_eq!(rows[0].band, band_before);
    let details = score_detail_rows(Some(&scored), true);
    assert!(details.iter().any(
        |row| row.label == "Suggestion" && row.value.contains("Based on 30 of your decisions")
    ));
    assert!(
        details
            .iter()
            .any(|row| row.label == "Your decision" && row.value == "Marked: looks fine")
    );
}

#[test]
fn details_show_scoped_decision_source_and_exact_security_mark_text() {
    let mut scored = item("app|host", "App", "host.example", 30);
    scored.decision = 0;
    scored.decision_source = Some(store::ScorecardFeedbackSource::Destination);
    scored.mark_not_applied_text =
        "Your mark is not applied because: Port linked to malware.".into();
    let details = score_detail_rows(Some(&scored), true);
    assert!(details.iter().any(|row| {
        row.label == "Your decision" && row.value == "Marked: looks fine (this destination)"
    }));
    assert!(details.iter().any(|row| {
        row.label == "Your mark"
            && row.value == "Your mark is not applied because: Port linked to malware."
    }));
}

#[test]
fn learning_status_helpers_describe_off_not_ready_and_ready_states() {
    assert_eq!(
        computer_learning_status(false, &HashMap::new()),
        "Learning is off: scores use rules only"
    );
    assert_eq!(
        computer_learning_status(true, &HashMap::new()),
        "Learning: no local baseline rows yet"
    );
    let mut baselines = HashMap::new();
    baselines.insert(
        "learning".to_string(),
        crate::scorecard::Baseline {
            days_observed: 3,
            total_conns: 20,
            ..crate::scorecard::Baseline::default()
        },
    );
    baselines.insert(
        "ready".to_string(),
        crate::scorecard::Baseline {
            days_observed: 7,
            total_conns: 50,
            ..crate::scorecard::Baseline::default()
        },
    );
    let status = computer_learning_status(true, &baselines);
    assert!(status.contains("1 of 2 application baselines ready"));
    assert!(status.contains("Learning: 3 of 7 days"));
    baselines.insert(
        "learning".to_string(),
        crate::scorecard::Baseline {
            days_observed: 8,
            total_conns: 80,
            ..crate::scorecard::Baseline::default()
        },
    );
    assert_eq!(
        computer_learning_status(true, &baselines),
        "Learning on: local baseline and unusualness active for 2 applications"
    );
}

#[test]
fn band_index_mapping_matches_ui_contract() {
    assert_eq!(band_index(ScoreBand::Low), 0);
    assert_eq!(band_index(ScoreBand::Review), 1);
    assert_eq!(band_index(ScoreBand::HighAttention), 2);
}
#[test]
fn shared_blacklist_snapshot_is_reused_until_revision_changes() {
    let db = crate::db::Db::open_in_memory().expect("in-memory database opens");
    let shared: SharedBlacklistMatcher = Arc::new(Mutex::new(None));
    assert_eq!(
        db.add_blacklist_entries(
            &[("domain".to_string(), "example.com".to_string())],
            "fixture"
        ),
        1
    );
    let first = shared_blacklist_for_revision(&db, &shared);
    let second = shared_blacklist_for_revision(&db, &shared);
    assert!(Arc::ptr_eq(&first, &second));
    let conn = Connection {
        remote_host: "www.example.com".into(),
        ..Default::default()
    };
    assert_eq!(
        first.match_entry(&conn).map(|hit| hit.value),
        Some("example.com".to_string())
    );
    assert_eq!(
        db.add_blacklist_entries(
            &[("domain".to_string(), "example.net".to_string())],
            "fixture"
        ),
        1
    );
    let third = shared_blacklist_for_revision(&db, &shared);
    assert!(!Arc::ptr_eq(&first, &third));
    let fourth = shared_blacklist_for_revision(&db, &shared);
    assert!(Arc::ptr_eq(&third, &fourth));
}

#[test]
fn score_sorting_tie_breakers_are_deterministic_across_all_modes() {
    let mut first = item("b-key", "SameApp", "same.example", 40);
    let mut second = item("a-key", "sameapp", "SAME.EXAMPLE", 40);
    first.first_seen = 10;
    first.last_seen = 100;
    second.first_seen = 10;
    second.last_seen = 100;
    for sort in [
        ScoreSort::Score,
        ScoreSort::Name,
        ScoreSort::LastSeen,
        ScoreSort::Newest,
    ] {
        let sorted = sorted_items(vec![first.clone(), second.clone()], sort);
        assert_eq!(item_keys(&sorted), vec!["a-key", "b-key"]);
    }
}

#[test]
fn score_filter_comparator_tokens_use_exact_numeric_comparisons() {
    assert!(parse_score_token(">=40", 40));
    assert!(!parse_score_token(">=41", 40));
    assert!(parse_score_token("<=40", 40));
    assert!(!parse_score_token("<=39", 40));
    assert!(parse_score_token(">39", 40));
    assert!(!parse_score_token(">40", 40));
    assert!(parse_score_token("<41", 40));
    assert!(!parse_score_token("<40", 40));
    assert!(parse_score_token("=40", 40));
    assert!(parse_score_token("40", 40));
    assert!(!parse_score_token("not-a-number", 40));
}

#[test]
fn details_strip_not_checked_prefix_and_application_rows_break_equal_scores_by_key() {
    let mut scored = item("b-key", "Firefox", "example.com", 50);
    scored.result.not_checked = vec![
        crate::scorecard::FactorHit {
            id: "N1".into(),
            points: 0,
            text: "Not checked: exact evidence".into(),
            link: None,
            inactive: false,
        },
        crate::scorecard::FactorHit {
            id: "N2".into(),
            points: 0,
            text: "already plain".into(),
            link: None,
            inactive: false,
        },
    ];
    let rows = score_detail_rows(Some(&scored), false);
    let not_checked = rows
        .iter()
        .find(|row| row.label == "Not checked")
        .expect("not checked detail row");
    assert_eq!(not_checked.value, "exact evidence\nalready plain");

    let other = item("a-key", "Firefox", "other.example", 50);
    let app_rows = app_score_rows(&[&scored, &other], true, 200);
    assert!(
        app_rows.iter().any(|row| row.label == "Application score"
            && row.value.contains("2 scored destination rows"))
    );
}

#[test]
fn capture_bytes_reader_returns_only_attributed_connection_keys() {
    let state = capture_state_with_minutes(&[]);
    let mut present = feedback_test_connection(443, "example.com");
    present.key = "conn-a".into();
    let mut missing = present.clone();
    missing.key = "conn-missing".into();
    let bytes = capture_bytes_for(&state, &[present, missing]);
    assert_eq!(bytes.get("conn-a"), Some(&(1, 1)));
    assert!(!bytes.contains_key("conn-missing"));
}

#[test]
fn run_scoring_end_to_end_scores_live_rows_with_empty_local_history() {
    let db = crate::db::Db::open_in_memory().expect("in-memory scorecard db");
    let state = capture_state_with_minutes(&[]);
    let mut conn = feedback_test_connection(443, "example.com");
    conn.key = "conn-a".into();
    conn.app = "Firefox".into();
    conn.exe = "/usr/bin/firefox".into();
    conn.proto = "TCP".into();
    conn.state = "ESTABLISHED".into();
    conn.local_ip = "192.0.2.2".into();
    conn.remote_ip = "198.51.100.10".into();
    let request = ScorecardRunRequest {
        run_id: 7,
        cutoff_unix: 0,
        now_unix: 100_020,
        live_connections: vec![LiveScorecardConnection {
            conn,
            first_seen: 99_000,
            last_seen: 100_000,
            outbound_initiation_observed: true,
        }],
        blacklist: Arc::new(Mutex::new(None)),
        geo: Arc::new(crate::geo::GeoResolver::empty()),
        resort: false,
        warmup_only: false,
    };
    let resources = WorkerResources {
        catalog: Catalog::loading(),
    };
    let result = run_scoring(&db, &state, &resources, &request);
    assert_eq!(result.run_id, 7);
    assert_eq!(result.items.len(), 1);
    let scored = &result.items[0];
    assert_eq!(scored.app_name, "Firefox");
    assert_eq!(scored.destination, "example.com");
    assert!(scored.active_now);
    assert!(scored.active_leaves_computer);
    assert!(scored.active_outbound_initiation_observed);
    assert_eq!(scored.history, Vec::new());
    assert!(result.low_count + result.review_count + result.high_count == 1);
    assert!(!result.learning_status.is_empty());
}
