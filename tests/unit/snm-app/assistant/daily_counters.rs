use super::*;
use std::time::Instant;

fn ms(y: i32, mo: u8, d: u8, h: u8) -> i64 {
    time::Date::from_calendar_date(y, time::Month::try_from(mo).unwrap(), d)
        .unwrap()
        .with_hms(h, 0, 0)
        .unwrap()
        .assume_utc()
        .unix_timestamp()
        * 1000
}

fn count_domain(db: &Db, domain: &str) -> (i64, i64, i64) {
    db.with_connection(|conn| {
        conn.query_row(
            "SELECT total,blocked,listed FROM assistant_domain_daily WHERE domain=?1",
            params![domain],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
    })
}

#[test]
fn count_integrity_flush_and_restart_persistence() {
    let db = Db::open_in_memory().unwrap();
    db.set_setting(super::super::settings::LEARN_NORMAL_SETTING, "1");
    let now = ms(2025, 1, 3, 12);
    let mut ingestor = AssistantDailyCounterIngestor::default();
    for _ in 0..501 {
        ingestor.observe_query(now, "Example.COM.", "blocked", Some(7), true);
    }
    ingestor.observe_query(now, "other.example", "allowed", None, true);
    ingestor.observe_query(now, "personal.example", "blocked", Some(0), true);
    assert_eq!(ingestor.flush(&db, now).unwrap(), 3);
    assert_eq!(count_domain(&db, "example.com"), (501, 501, 501));
    assert_eq!(count_domain(&db, "other.example"), (1, 0, 0));
    assert_eq!(count_domain(&db, "personal.example"), (1, 1, 0));
    drop(ingestor);
    let snapshot = daily_counter_snapshot(&db, now).unwrap();
    let row = snapshot
        .domains
        .iter()
        .find(|row| row.domain == "example.com")
        .unwrap();
    assert_eq!(row.blocked_24h, 501);
    assert_eq!(row.listed_7d, 501);
    assert_eq!(snapshot.history_since_ms, Some(now));
}

#[test]
fn threat_count_integrity_canonicalizes_owner_schema_shape() {
    let db = Db::open_in_memory().unwrap();
    db.set_setting(super::super::settings::LEARN_NORMAL_SETTING, "1");
    let now = ms(2025, 1, 3, 12);
    let mut ingestor = AssistantDailyCounterIngestor::default();
    for _ in 0..3 {
        ingestor.observe_outbound_threat_hit(
            now,
            "browser",
            "192.0.2.10",
            "cidr",
            "Threat List",
            true,
        );
    }
    ingestor.observe_threat_hit_count(ThreatHitCount {
        unix_ms: now,
        outbound: false,
        subject: "",
        metadata: ThreatHitMetadata {
            target: "198.51.100.20",
            kind: "ip",
            list_name: "Threat List",
        },
        count: 2,
        learning_enabled: true,
    });
    assert_eq!(ingestor.flush(&db, now).unwrap(), 2);
    db.with_connection(|conn| {
            let outbound = conn
                .query_row(
                    "SELECT direction,kind,list_name,subject,target,count FROM assistant_threat_daily WHERE target='192.0.2.10'",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, i64>(5)?,
                        ))
                    },
                )
                .unwrap();
            assert_eq!(
                outbound,
                (
                    "out".into(),
                    "ip".into(),
                    "Threat List".into(),
                    "browser".into(),
                    "192.0.2.10".into(),
                    3
                )
            );
            let inbound = conn
                .query_row(
                    "SELECT direction,kind,subject,count FROM assistant_threat_daily WHERE target='198.51.100.20'",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    },
                )
                .unwrap();
            assert_eq!(inbound, ("in".into(), "ip".into(), String::new(), 2));
        });
}

fn adblock_status_with_queries(
    queries_total: u64,
    blocked_total: u64,
    rows: Vec<snm_core::AdblockQueryLogEntry>,
) -> snm_core::AdblockStatus {
    snm_core::AdblockStatus {
        enabled: true,
        resolver_running: true,
        paused_until_unix_ms: 0,
        listen_port: 53,
        bound_addresses: Vec::new(),
        upstreams: Vec::new(),
        blocked_answer: "refused".into(),
        query_log_mode: "Full".into(),
        encrypted_dns: snm_core::EncryptedDnsConfig::default(),
        encrypted_dns_status: snm_core::EncryptedDnsRuntimeStatus::default(),
        lan_dns: snm_core::LanDnsRuntimeStatus::default(),
        domain_rule_count: 0,
        network_rule_count: 0,
        unsupported_lines: 0,
        lists: Vec::new(),
        stats: snm_core::AdblockStats {
            queries_total,
            blocked_total,
            ..snm_core::AdblockStats::default()
        },
        recent_queries: rows,
        personal_allow_content: String::new(),
        personal_block_content: String::new(),
        last_error: None,
    }
}

fn query_row(time_unix_ms: u64, name: &str) -> snm_core::AdblockQueryLogEntry {
    snm_core::AdblockQueryLogEntry {
        time_unix_ms,
        name: name.into(),
        query_type: "A".into(),
        result: "blocked".into(),
        matched_pattern: Some("blocked.example".into()),
        list_id: Some(1),
        client_addr: None,
        client_pid: None,
        client_process_name: None,
        client_exe: None,
    }
}

#[test]
fn query_counter_ingestion_baselines_first_snapshot_counts_duplicate_events_and_skips_gaps() {
    let now = ms(2025, 1, 3, 12);
    let mut ingestor = AssistantDailyCounterIngestor::default();
    let first = adblock_status_with_queries(10, 5, vec![query_row(now as u64 - 2, "a.example")]);
    ingestor.observe_adblock_status(&first, true);
    assert!(
        ingestor.pending_domains.is_empty(),
        "first snapshot is only a baseline"
    );

    let second = adblock_status_with_queries(
        12,
        6,
        vec![
            query_row(now as u64 - 2, "a.example"),
            query_row(now as u64 - 1, "a.example"),
            query_row(now as u64, "a.example"),
        ],
    );
    ingestor.observe_adblock_status(&second, true);
    let count = ingestor
        .pending_domains
        .values()
        .map(|row| row.total)
        .sum::<u64>();
    assert_eq!(count, 2, "two exact duplicate new rows are distinct events");

    let evicted =
        adblock_status_with_queries(20, 9, vec![query_row(now as u64 + 1, "new.example")]);
    ingestor.observe_adblock_status(&evicted, true);
    let count = ingestor
        .pending_domains
        .values()
        .map(|row| row.total)
        .sum::<u64>();
    assert_eq!(
        count, 2,
        "a bounded-log eviction gap is skipped rather than double-counted"
    );
}

#[test]
fn query_counter_reset_counts_exposed_new_epoch_tail_without_double_counting() {
    let now = ms(2025, 1, 4, 0);
    let mut ingestor = AssistantDailyCounterIngestor::default();
    let before = adblock_status_with_queries(
        100,
        50,
        vec![query_row(now as u64 - 10_000, "before.example")],
    );
    ingestor.observe_adblock_status(&before, true);
    let after = adblock_status_with_queries(
        2,
        2,
        vec![
            query_row(now as u64 - 10_000, "before.example"),
            query_row(now as u64, "after-a.example"),
            query_row(now as u64 + 1, "after-b.example"),
        ],
    );
    ingestor.observe_adblock_status(&after, true);
    assert_eq!(
        ingestor
            .pending_domains
            .values()
            .map(|row| row.total)
            .sum::<u64>(),
        2,
        "the two post-reset events are exact even though pre-reset log rows remain"
    );
    assert!(
        ingestor
            .pending_domains
            .keys()
            .all(|key| key.day == utc_day_key(now))
    );
}

#[test]
fn utc_day_rollover_uses_current_and_previous_day_for_24h_and_seven_days_for_7d() {
    assert_eq!(utc_day_key(ms(2025, 1, 3, 0)), 20250103);
    let db = Db::open_in_memory().unwrap();
    db.set_setting(super::super::settings::LEARN_NORMAL_SETTING, "1");
    let mut ingestor = AssistantDailyCounterIngestor::default();
    ingestor.observe_query(ms(2025, 1, 1, 12), "a.example", "blocked", Some(1), true);
    ingestor.observe_query(ms(2024, 12, 27, 12), "a.example", "blocked", Some(1), true);
    ingestor.flush(&db, ms(2025, 1, 2, 1)).unwrap();
    let snapshot = daily_counter_snapshot(&db, ms(2025, 1, 2, 1)).unwrap();
    assert_eq!(snapshot.domains[0].blocked_24h, 1);
    assert_eq!(snapshot.domains[0].listed_7d, 2);
}

#[test]
fn learning_off_discards_pending_and_clear_empties_tables() {
    let db = Db::open_in_memory().unwrap();
    db.set_setting(super::super::settings::LEARN_NORMAL_SETTING, "1");
    let now = ms(2025, 1, 3, 12);
    let mut ingestor = AssistantDailyCounterIngestor::default();
    ingestor.observe_query(now, "a.example", "blocked", Some(1), true);
    ingestor.observe_query(now, "off.example", "blocked", Some(1), false);
    ingestor.flush(&db, now).unwrap();
    assert!(daily_counter_snapshot(&db, now).unwrap().domains.is_empty());
    ingestor.observe_query(now, "a.example", "blocked", Some(1), true);
    ingestor.flush(&db, now).unwrap();
    assert!(!daily_counter_snapshot(&db, now).unwrap().domains.is_empty());
    db.with_connection(|conn| {
        let tx = conn.transaction().unwrap();
        let stats = clear_daily_counters_transaction(&tx).unwrap();
        tx.commit().unwrap();
        assert_eq!(stats.domain_rows, 1);
    });
    assert!(daily_counter_snapshot(&db, now).unwrap().domains.is_empty());
}

fn inbound_row(id: &str, time_unix_ms: i64, count: u32) -> snm_core::FirewallBlockedConnection {
    snm_core::FirewallBlockedConnection {
        id: id.into(),
        time_unix_ms: time_unix_ms.max(0) as u64,
        process_name: "inbound network peer".into(),
        pid: None,
        process_path: None,
        source: "198.51.100.20".into(),
        source_port: Some(4430),
        destination: "192.0.2.5".into(),
        destination_port: Some(443),
        protocol: "tcp".into(),
        direction: "inbound".into(),
        rule_id: None,
        reason: "inbound connection blocked by threat indicator".into(),
        decision_source: "test".into(),
        decision_kind: "threat_indicator".into(),
        decision_subject: "cidr:198.51.100.0/24".into(),
        decision_rule_action: String::new(),
        decision_rule_group: String::new(),
        count,
    }
}

fn inbound_sources() -> crate::security::ThreatIndicatorSourceMap {
    let mut sources = crate::security::ThreatIndicatorSourceMap::new();
    sources.insert(
        ("cidr".into(), "198.51.100.0/24".into()),
        crate::security::ThreatIndicatorInfo {
            row_ids: vec![1],
            sources: vec![std::sync::Arc::from("Threat List")],
        },
    );
    sources
}

#[test]
fn outbound_connection_app_key_matches_scorecard_normalization() {
    let conn = crate::models::Connection {
        exe: "C:\\Tools\\Browser.EXE".into(),
        app: "fallback".into(),
        ..crate::models::Connection::default()
    };
    assert_eq!(
        app_key_text(&conn.exe, &conn.app).as_str(),
        crate::scorecard::app_key(&conn)
    );
    let fallback = crate::models::Connection {
        exe: String::new(),
        app: "Mail.EXE".into(),
        ..crate::models::Connection::default()
    };
    assert_eq!(
        app_key_text(&fallback.exe, &fallback.app).as_str(),
        crate::scorecard::app_key(&fallback)
    );
}

#[test]
fn inbound_delta_counting_baselines_and_skips_utc_day_boundary_gaps() {
    let db = Db::open_in_memory().unwrap();
    db.set_setting(super::super::settings::LEARN_NORMAL_SETTING, "1");
    let day = ms(2025, 1, 3, 12);
    let sources = inbound_sources();
    let mut ingestor = AssistantDailyCounterIngestor::default();
    ingestor.observe_inbound_blocked_history(&[inbound_row("row", day, 10)], &sources, true, day);
    assert!(ingestor.pending_threats.is_empty());
    ingestor.observe_inbound_blocked_history(
        &[inbound_row("row", day + 1_000, 12)],
        &sources,
        true,
        day + 1_000,
    );
    assert_eq!(ingestor.pending_threats.values().sum::<u64>(), 2);
    ingestor.flush(&db, day + 1_000).unwrap();
    let stored = db.with_connection(|conn| {
        conn.query_row(
            "SELECT direction,kind,subject,target,count FROM assistant_threat_daily",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .unwrap()
    });
    assert_eq!(
        stored,
        (
            "in".into(),
            "ip".into(),
            String::new(),
            "198.51.100.20".into(),
            2
        )
    );

    let before_midnight = ms(2025, 1, 3, 23);
    let after_midnight = ms(2025, 1, 4, 0);
    let mut crossing = AssistantDailyCounterIngestor::default();
    crossing.observe_inbound_blocked_history(
        &[inbound_row("row", before_midnight, 20)],
        &sources,
        true,
        before_midnight,
    );
    crossing.observe_inbound_blocked_history(
        &[inbound_row("row", after_midnight, 22)],
        &sources,
        true,
        after_midnight,
    );
    assert!(
        crossing.pending_threats.is_empty(),
        "aggregate rows cannot split a count delta across UTC midnight"
    );
}

#[test]
fn inbound_multi_indicator_rows_count_once_or_suppress_divergent_lists() {
    let day = ms(2025, 1, 3, 12);
    let mut sources = inbound_sources();
    sources.insert(
        ("ip".into(), "198.51.100.20".into()),
        crate::security::ThreatIndicatorInfo {
            row_ids: vec![2],
            sources: vec![std::sync::Arc::from("Threat List")],
        },
    );
    let mut baseline = inbound_row("row", day, 10);
    baseline.decision_subject = "cidr:198.51.100.0/24,ip:198.51.100.20".into();
    let mut row = inbound_row("row", day + 1_000, 12);
    row.decision_subject = baseline.decision_subject.clone();
    let mut ingestor = AssistantDailyCounterIngestor::default();
    ingestor.observe_inbound_blocked_history(&[baseline], &sources, true, day);
    ingestor.observe_inbound_blocked_history(&[row], &sources, true, day + 1_000);
    assert_eq!(
        ingestor.pending_threats.values().sum::<u64>(),
        2,
        "matching indicators in one row describe one blocked-attempt aggregate"
    );

    sources.insert(
        ("ip".into(), "198.51.100.20".into()),
        crate::security::ThreatIndicatorInfo {
            row_ids: vec![3],
            sources: vec![std::sync::Arc::from("Other List")],
        },
    );
    let mut divergent = AssistantDailyCounterIngestor::default();
    let baseline = inbound_row("row", day, 10);
    let mut row = inbound_row("row", day + 1_000, 12);
    row.decision_subject = "cidr:198.51.100.0/24,ip:198.51.100.20".into();
    divergent.observe_inbound_blocked_history(&[baseline], &sources, true, day);
    divergent.observe_inbound_blocked_history(&[row], &sources, true, day + 1_000);
    assert!(
        divergent.pending_threats.is_empty(),
        "divergent list attribution cannot be chosen honestly"
    );
}

#[test]
fn day_cap_eviction_is_deterministic() {
    let db = Db::open_in_memory().unwrap();
    let now = ms(2025, 1, 3, 12);
    let day = utc_day_key(now);
    db.with_connection(|conn| {
            for index in 0..20_005 {
                conn.execute(
                    "INSERT INTO assistant_domain_daily (day,domain,total,blocked,listed) VALUES (?1,?2,?3,?3,?3)",
                    params![day, format!("d{index}.example"), index],
                ).unwrap();
            }
        });
    prune_daily_counters(&db, now).unwrap();
    let count = db.with_connection(|conn| {
        conn.query_row("SELECT COUNT(*) FROM assistant_domain_daily", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    });
    assert_eq!(count, 20_000);
    let lowest_retained = db.with_connection(|conn| {
            conn.query_row(
                "SELECT MIN(CAST(SUBSTR(domain,2,LENGTH(domain)-9) AS INTEGER)) FROM assistant_domain_daily",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        });
    assert_eq!(
        lowest_retained, 5,
        "the five lowest-total rows were evicted"
    );

    db.with_connection(|conn| {
            for index in 0..5_005 {
                conn.execute(
                    "INSERT INTO assistant_threat_daily (day,direction,kind,list_name,subject,target,count) VALUES (?1,'out','ip','list','app',?2,?3)",
                    params![day, format!("192.0.2.{index}"), index],
                ).unwrap();
            }
        });
    prune_daily_counters(&db, now).unwrap();
    let threat_count = db.with_connection(|conn| {
        conn.query_row("SELECT COUNT(*) FROM assistant_threat_daily", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    });
    assert_eq!(threat_count, 5_000);
}

#[test]
fn observation_hot_path_is_bounded_and_fast() {
    let mut ingestor = AssistantDailyCounterIngestor::default();
    let now = ms(2025, 1, 3, 12);
    ingestor.observe_query(now, "hot.example", "blocked", Some(1), true);
    let start = Instant::now();
    for _ in 0..20_000 {
        ingestor.observe_query(now, "hot.example", "blocked", Some(1), true);
    }
    let average_nanos = start.elapsed().as_nanos() / 20_000;
    assert!(
        average_nanos <= 5_000,
        "average observation cost {average_nanos} ns exceeds 5 us"
    );
    assert!(ingestor.pending_domains.len() <= 20_000);
}
#[test]
fn repeated_query_observation_is_allocation_free_after_bounded_insert() {
    let mut ingestor = AssistantDailyCounterIngestor::default();
    let now = ms(2025, 1, 3, 12);
    ingestor.observe_query(now, "alloc-hot.example", "blocked", Some(1), true);
    super::super::network_history::tests::reset_test_allocation_count();
    ingestor.observe_query(now, "alloc-hot.example", "blocked", Some(1), true);
    assert_eq!(
        super::super::network_history::tests::test_allocation_count(),
        0,
        "incrementing an already inserted daily-domain key must not allocate"
    );
}

#[test]
#[ignore = "release-only DT22 timing evidence; run through verify-task after the release build"]
fn dt22_release_hot_path_budget_repeated_queries() {
    let mut ingestor = AssistantDailyCounterIngestor::default();
    let now = ms(2025, 1, 3, 12);
    ingestor.observe_query(now, "hot.example", "blocked", Some(1), true);
    let iterations = 20_000_usize;
    super::super::network_history::tests::reset_test_allocation_count();
    let start = Instant::now();
    for _ in 0..iterations {
        ingestor.observe_query(now, "hot.example", "blocked", Some(1), true);
    }
    std::hint::black_box(&mut ingestor);
    let elapsed = start.elapsed();
    let allocations = super::super::network_history::tests::test_allocation_count();
    let average_ns = elapsed.as_nanos() as usize / iterations;
    ingestor.observe_outbound_connection_threat_hit(
        now,
        "/opt/browser/browser",
        "browser",
        ThreatHitMetadata {
            target: "192.0.2.10",
            kind: "ip",
            list_name: "Threat List",
        },
        true,
    );
    super::super::network_history::tests::reset_test_allocation_count();
    let threat_start = Instant::now();
    for _ in 0..iterations {
        ingestor.observe_outbound_connection_threat_hit(
            now,
            "/opt/browser/browser",
            "browser",
            ThreatHitMetadata {
                target: "192.0.2.10",
                kind: "ip",
                list_name: "Threat List",
            },
            true,
        );
    }
    std::hint::black_box(&mut ingestor);
    let threat_elapsed = threat_start.elapsed();
    let threat_allocations = super::super::network_history::tests::test_allocation_count();
    let threat_average_ns = threat_elapsed.as_nanos() as usize / iterations;
    println!(
        "DT22_HOT_PATH existing_avg_ns={average_ns} allocations={allocations} threat_avg_ns={threat_average_ns} threat_allocations={threat_allocations}"
    );
    assert_eq!(allocations, 0);
    assert_eq!(threat_allocations, 0);
    assert!(
        average_ns < 5_000,
        "existing-query hot path average {average_ns} ns exceeds 5 us"
    );
    assert!(
        threat_average_ns < 5_000,
        "existing-threat hot path average {threat_average_ns} ns exceeds 5 us"
    );
}
