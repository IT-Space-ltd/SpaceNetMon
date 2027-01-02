use super::*;
use crate::assistant::facts::{
    AppHealthReviewInput, CaptureHealthEvidence, FactCollectorInput, collect_facts,
};
use crate::assistant::settings::AssistantSensitivity;
use crate::assistant::status_history::test_support::status_history_snapshot_for_test;
use crate::assistant::status_history::{
    StatusHistoryRow, StatusHistorySource, StatusReasonCode, status_history_snapshot,
};
use crate::catalog::CatalogBuildDateEvidence;

const NOW_MS: i64 = 1_800_000_000_000;

fn healthy_input() -> AppHealthReviewInput {
    AppHealthReviewInput {
        capture: CaptureHealthEvidence {
            capture_available: Some(true),
            kernel_dropped_packets: Some(0),
            interface_dropped_packets: Some(0),
        },
        geoip_database_file: TimestampEvidence::Present {
            timestamp_unix_ms: NOW_MS - DAY_MS as i64,
        },
        catalog_build: Some(CatalogBuildDateEvidence::Present {
            timestamp_unix_ms: NOW_MS - DAY_MS as i64,
        }),
        assistant_used_bytes: Some(0),
        assistant_limit_bytes: Some(100),
        data_dir_free_bytes: Some(600_000_000),
    }
}

fn snapshot_for(
    input: &AppHealthReviewInput,
    history: Option<&StatusHistorySnapshot>,
) -> FactSnapshot {
    collect_facts(
        FactCollectorInput {
            app_health: Some(input),
            status_history: history,
            app_uptime_ms: Some(120_000),
            ..Default::default()
        },
        UnixMillis(NOW_MS),
    )
}

fn evaluate(snapshot: &FactSnapshot, sensitivity: AssistantSensitivity) -> Vec<Finding> {
    evaluate_app_health(
        snapshot,
        AppHealthEvalContext {
            prior_first_seen: None,
            sensitivity,
        },
    )
    .findings
}

fn finding_for<'a>(findings: &'a [Finding], kind: &str) -> Option<&'a Finding> {
    findings
        .iter()
        .find(|finding| finding.kind.as_str() == kind)
}

fn fact_text(finding: &Finding, name: &str) -> String {
    let key = FactKey::new(name).expect("valid fact key");
    match finding.facts.get(&key) {
        Some(FactValue::Text(text)) => text.clone(),
        other => panic!("expected text fact {name}, got {other:?}"),
    }
}

fn fact_integer(finding: &Finding, name: &str) -> i64 {
    let key = FactKey::new(name).expect("valid fact key");
    match finding.facts.get(&key) {
        Some(FactValue::Integer(value)) => *value,
        other => panic!("expected integer fact {name}, got {other:?}"),
    }
}

#[test]
fn capture_unavailable_missing_counters_and_drop_boundaries_are_explicit() {
    let mut input = healthy_input();
    input.capture.capture_available = Some(false);
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    let finding = finding_for(&findings, "PB-H01").expect("unavailable capture fires");
    assert_eq!(
        fact_text(finding, "problem"),
        "Packet capture is not available."
    );

    input.capture.capture_available = Some(true);
    input.capture.kernel_dropped_packets = None;
    input.capture.interface_dropped_packets = Some(0);
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    assert!(finding_for(&findings, "PB-H01").is_none());

    input.capture.kernel_dropped_packets = Some(3);
    input.capture.interface_dropped_packets = Some(4);
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    let finding = finding_for(&findings, "PB-H01").expect("positive drops fire");
    assert_eq!(
        fact_text(finding, "problem"),
        "The capture reports 7 dropped packets."
    );
    assert_eq!(finding.severity, Severity::Medium);

    input.capture.capture_available = None;
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    assert!(finding_for(&findings, "PB-H01").is_none());
}

#[test]
fn geoip_missing_and_file_age_boundaries_follow_direct_sensitivity() {
    let mut input = healthy_input();
    input.geoip_database_file = TimestampEvidence::Missing;
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    let finding = finding_for(&findings, "PB-H02").expect("missing GeoIP file fires");
    assert_eq!(fact_text(finding, "state"), "is missing");
    assert_eq!(finding.severity, Severity::Low);

    input.geoip_database_file = TimestampEvidence::Present {
        timestamp_unix_ms: NOW_MS - GEOIP_DATABASE_OLDER_THAN_MS,
    };
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    assert!(finding_for(&findings, "PB-H02").is_none());

    input.geoip_database_file = TimestampEvidence::Present {
        timestamp_unix_ms: NOW_MS - GEOIP_DATABASE_OLDER_THAN_MS - 1,
    };
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    assert_eq!(
        fact_text(
            finding_for(&findings, "PB-H02").expect("old GeoIP file fires"),
            "state"
        ),
        "is 180 days old"
    );

    input.geoip_database_file = TimestampEvidence::Present {
        timestamp_unix_ms: NOW_MS - GEOIP_DATABASE_OLDER_THAN_MS / 2 - 1,
    };
    assert!(
        finding_for(
            &evaluate(&snapshot_for(&input, None), AssistantSensitivity::High),
            "PB-H02"
        )
        .is_some()
    );
    input.geoip_database_file = TimestampEvidence::Present {
        timestamp_unix_ms: NOW_MS - GEOIP_DATABASE_OLDER_THAN_MS,
    };
    assert!(
        finding_for(
            &evaluate(&snapshot_for(&input, None), AssistantSensitivity::Low),
            "PB-H02"
        )
        .is_none()
    );
}

#[test]
fn catalog_age_uses_inclusive_threshold_and_missing_state_never_guesses() {
    let mut input = healthy_input();
    input.catalog_build = Some(CatalogBuildDateEvidence::Missing);
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    assert!(finding_for(&findings, "PB-H03").is_none());

    input.catalog_build = Some(CatalogBuildDateEvidence::Present {
        timestamp_unix_ms: NOW_MS - CATALOG_BUILD_OLDER_THAN_MS,
    });
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    let finding = finding_for(&findings, "PB-H03").expect("inclusive catalog age fires");
    assert_eq!(fact_integer(finding, "age_days"), 180);

    input.catalog_build = Some(CatalogBuildDateEvidence::Present {
        timestamp_unix_ms: NOW_MS - CATALOG_BUILD_OLDER_THAN_MS + 1,
    });
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    assert!(finding_for(&findings, "PB-H03").is_none());

    input.catalog_build = Some(CatalogBuildDateEvidence::Present {
        timestamp_unix_ms: NOW_MS - CATALOG_BUILD_OLDER_THAN_MS / 2 - 1,
    });
    assert!(
        finding_for(
            &evaluate(&snapshot_for(&input, None), AssistantSensitivity::High),
            "PB-H03"
        )
        .is_some()
    );
    input.catalog_build = Some(CatalogBuildDateEvidence::Present {
        timestamp_unix_ms: NOW_MS - CATALOG_BUILD_OLDER_THAN_MS,
    });
    assert!(
        finding_for(
            &evaluate(&snapshot_for(&input, None), AssistantSensitivity::Low),
            "PB-H03"
        )
        .is_none()
    );
}

#[test]
fn assistant_storage_hits_exact_percent_boundary_and_scales_directly() {
    let mut input = healthy_input();
    input.assistant_used_bytes = Some(89);
    input.assistant_limit_bytes = Some(100);
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    assert!(finding_for(&findings, "PB-H04").is_none());

    input.assistant_used_bytes = Some(90);
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    let finding = finding_for(&findings, "PB-H04").expect("90 percent fires");
    assert_eq!(fact_text(finding, "used"), "90 B");
    assert_eq!(fact_text(finding, "limit"), "100 B");

    input.assistant_used_bytes = Some(100);
    assert!(
        finding_for(
            &evaluate(&snapshot_for(&input, None), AssistantSensitivity::Low),
            "PB-H04"
        )
        .is_none()
    );
    input.assistant_used_bytes = Some(45);
    assert!(
        finding_for(
            &evaluate(&snapshot_for(&input, None), AssistantSensitivity::High),
            "PB-H04"
        )
        .is_some()
    );

    input.assistant_used_bytes = None;
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    assert!(finding_for(&findings, "PB-H04").is_none());
}

fn integrity_history(state: StatusHistoryState, checked_at_ms: i64) -> StatusHistorySnapshot {
    status_history_snapshot_for_test(vec![StatusHistoryRow {
        ts_ms: checked_at_ms,
        source: StatusHistorySource::IntegrityCheck,
        subject: "app".into(),
        state,
        reason_code: StatusReasonCode::QuickCheck,
        detail_int: None,
    }])
}

#[test]
fn integrity_failure_uses_fresh_rows_and_staleness_scales_inverse() {
    let input = healthy_input();
    let missing = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    assert!(finding_for(&missing, "PB-H05").is_none());

    let pass = integrity_history(StatusHistoryState::Ok, NOW_MS - 1_000);
    let findings = evaluate(
        &snapshot_for(&input, Some(&pass)),
        AssistantSensitivity::Normal,
    );
    assert!(finding_for(&findings, "PB-H05").is_none());

    let checked_at_ms = NOW_MS - 60_000;
    let fail = integrity_history(StatusHistoryState::Fail, checked_at_ms);
    let findings = evaluate(
        &snapshot_for(&input, Some(&fail)),
        AssistantSensitivity::Normal,
    );
    let finding = finding_for(&findings, "PB-H05").expect("fresh failure fires");
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(
        fact_text(finding, "checked_at"),
        crate::assistant::facts::format_unix_ms_minutes(checked_at_ms)
    );

    let stale = integrity_history(
        StatusHistoryState::Fail,
        NOW_MS - INTEGRITY_CHECK_INTERVAL_MS - 1,
    );
    let findings = evaluate(
        &snapshot_for(&input, Some(&stale)),
        AssistantSensitivity::Normal,
    );
    assert!(finding_for(&findings, "PB-H05").is_none());
    let findings = evaluate(
        &snapshot_for(&input, Some(&stale)),
        AssistantSensitivity::High,
    );
    assert!(finding_for(&findings, "PB-H05").is_some());
}

#[test]
fn free_space_boundary_is_strict_and_scales_inverse() {
    let mut input = healthy_input();
    input.data_dir_free_bytes = Some(LOW_DISK_SPACE_THRESHOLD_BYTES as u64);
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    assert!(finding_for(&findings, "PB-H06").is_none());

    input.data_dir_free_bytes = Some(LOW_DISK_SPACE_THRESHOLD_BYTES as u64 - 1);
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    let finding = finding_for(&findings, "PB-H06").expect("strictly low space fires");
    assert_eq!(fact_text(finding, "free"), "476.8 MiB");
    assert_eq!(finding.severity, Severity::Medium);

    input.data_dir_free_bytes = Some(750_000_000);
    assert!(
        finding_for(
            &evaluate(&snapshot_for(&input, None), AssistantSensitivity::High),
            "PB-H06"
        )
        .is_some()
    );
    input.data_dir_free_bytes = Some(300_000_000);
    assert!(
        finding_for(
            &evaluate(&snapshot_for(&input, None), AssistantSensitivity::Low),
            "PB-H06"
        )
        .is_none()
    );

    input.data_dir_free_bytes = None;
    let findings = evaluate(&snapshot_for(&input, None), AssistantSensitivity::Normal);
    assert!(finding_for(&findings, "PB-H06").is_none());
}

#[test]
fn fact_projection_emits_explicit_app_health_and_integrity_keys() {
    let mut input = healthy_input();
    input.capture.kernel_dropped_packets = Some(2);
    input.catalog_build = Some(CatalogBuildDateEvidence::Unavailable);
    input.geoip_database_file = TimestampEvidence::Unavailable;
    let checked_at_ms = NOW_MS - 1_000;
    let history = integrity_history(StatusHistoryState::Fail, checked_at_ms);
    let snapshot = snapshot_for(&input, Some(&history));
    for key in [
        "app_health.status.capture_available",
        "app_health.status.kernel_dropped_packets",
        "app_health.status.interface_dropped_packets",
        "app_health.status.geoip_file_state",
        "app_health.status.catalog_build_state",
        "app_health.status.assistant_used_bytes",
        "app_health.status.assistant_limit_bytes",
        "app_health.status.data_dir_free_bytes",
        "status.integrity_check.state",
        "status.integrity_check.checked_at_ms",
    ] {
        assert!(
            snapshot.facts.iter().any(|fact| fact.key.as_str() == key),
            "missing projected fact {key}"
        );
    }
    assert!(
        !snapshot
            .facts
            .iter()
            .any(|fact| fact.key.as_str() == "app_health.status.catalog_build_timestamp")
    );
}

#[test]
fn file_timestamp_evidence_distinguishes_present_and_missing_files() {
    let path = std::env::temp_dir().join(format!(
        "snm-dt28b-file-time-{}-{}",
        std::process::id(),
        NOW_MS
    ));
    assert_eq!(
        file_timestamp_evidence(Some(&path)),
        TimestampEvidence::Missing
    );
    std::fs::write(&path, b"fixture").expect("write timestamp fixture");
    let evidence = file_timestamp_evidence(Some(&path));
    let _ = std::fs::remove_file(&path);
    let TimestampEvidence::Present { timestamp_unix_ms } = evidence else {
        panic!("fixture metadata is present");
    };
    assert!(timestamp_unix_ms > 0);
}

#[test]
fn integrity_cadence_is_manual_idle_weekly_and_failure_injectable() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let empty = StatusHistorySnapshot::default();
    let mut invoked = false;
    assert!(
        !perform_due_integrity_check_with(&db, true, true, &empty, NOW_MS, |_| {
            invoked = true;
            true
        })
        .expect("startup skip succeeds")
    );
    assert!(!invoked);

    assert!(
        perform_due_integrity_check_with(&db, false, true, &empty, NOW_MS, |_| false)
            .expect("first idle manual check runs")
    );
    let (state, count) = db
        .with_connection(|conn| {
            conn.query_row(
                "SELECT state, COUNT(*) FROM assistant_status_history
                     WHERE source='integrity_check' AND subject='app'",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
        })
        .expect("integrity row is durable");
    assert_eq!((state.as_str(), count), ("fail", 1));

    let after = status_history_snapshot(&db).expect("snapshot loads");
    assert!(
        !perform_due_integrity_check_with(&db, false, true, &after, NOW_MS + 1, |_| panic!(
            "fresh row must suppress another check"
        ))
        .expect("fresh cadence skip succeeds")
    );
    assert!(
        !perform_due_integrity_check_with(
            &db,
            false,
            false,
            &empty,
            NOW_MS + INTEGRITY_CHECK_INTERVAL_MS,
            |_| panic!("busy application must suppress the check")
        )
        .expect("busy skip succeeds")
    );

    let due = integrity_history(StatusHistoryState::Ok, NOW_MS - INTEGRITY_CHECK_INTERVAL_MS);
    let separate = Db::open_in_memory().expect("second in-memory database opens");
    assert!(
        perform_due_integrity_check_with(&separate, false, true, &due, NOW_MS, |_| true)
            .expect("exact weekly boundary is due")
    );
}

#[test]
fn sqlite_quick_check_passes_on_an_in_memory_database() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    assert!(quick_check_passes(&db).expect("quick_check executes"));
}
