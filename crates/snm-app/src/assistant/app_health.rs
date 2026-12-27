use super::app_health_detectors::{
    CaptureHealthAssessment, CaptureHealthInput, FileAgeAssessment, FileAgeInput,
    FreeSpaceAssessment, FreeSpaceInput, IntegrityCheckAssessment, IntegrityCheckInput,
    IntegrityCheckRecord, IntegrityCheckResult, StorageRatioAssessment, StorageRatioInput,
    VersionBuildAgeAssessment, VersionBuildAgeInput, assess_capture_health, assess_file_age,
    assess_free_space, assess_integrity_check, assess_storage_ratio, assess_version_build_age,
};
use super::facts::{FactKey, FactMap, FactSnapshot, FactValue, TimestampEvidence, UnixMillis};
use super::findings::{Finding, FindingKind, Severity, StableKey, Subject, SubjectKind};
use super::playbooks::playbook_reference_for_finding;
use super::review::ordered_findings;
use super::settings::{AssistantSensitivity, format_bytes};
use super::status_history::{StatusHistorySnapshot, StatusHistoryState};
use super::thresholds::{
    ASSISTANT_DATA_NEAR_LIMIT_PERCENT, CATALOG_BUILD_OLDER_THAN_MS, GEOIP_DATABASE_OLDER_THAN_MS,
    INTEGRITY_CHECK_INTERVAL_MS, LOW_DISK_SPACE_THRESHOLD_BYTES, scale_direct, scale_inverse,
};
use crate::db::Db;
use std::collections::BTreeMap;
use std::path::Path;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const INTEGRITY_CHECK_SUBJECT: &str = "app";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppHealthEvaluation {
    pub findings: Vec<Finding>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct AppHealthEvalContext<'a> {
    pub prior_first_seen: Option<&'a BTreeMap<StableKey, UnixMillis>>,
    /// Sensitivity scales the centralized app-health thresholds. It changes
    /// evaluator firing only; facts, severity ordering, and card wording are
    /// unaffected.
    pub sensitivity: AssistantSensitivity,
}

pub fn evaluate_app_health(
    snapshot: &FactSnapshot,
    context: AppHealthEvalContext<'_>,
) -> AppHealthEvaluation {
    let mut findings = Vec::new();
    evaluate_capture_health(snapshot, &mut findings);
    evaluate_geoip_age(snapshot, context.sensitivity, &mut findings);
    evaluate_catalog_build_age(snapshot, context.sensitivity, &mut findings);
    evaluate_assistant_storage(snapshot, context.sensitivity, &mut findings);
    evaluate_integrity_failure(snapshot, context.sensitivity, &mut findings);
    evaluate_data_drive_space(snapshot, context.sensitivity, &mut findings);

    let mut unique = BTreeMap::new();
    for mut finding in findings {
        let stable_key = finding.stable_key();
        if let Some(prior) = context
            .prior_first_seen
            .and_then(|prior| prior.get(&stable_key))
        {
            finding.first_seen = *prior;
        }
        unique.entry(stable_key).or_insert(finding);
    }
    AppHealthEvaluation {
        findings: ordered_findings(unique.into_values()),
    }
}

fn key(name: &str) -> Option<FactKey> {
    FactKey::new(name).ok()
}

fn put_fact(facts: &mut FactMap, name: &str, value: FactValue) {
    if let Some(key) = key(name) {
        facts.insert(key, value);
    }
}

fn make_system_finding(
    kind: &str,
    severity: Severity,
    subject_id: &'static str,
    facts: FactMap,
    observed_at: UnixMillis,
) -> Option<Finding> {
    let kind = FindingKind::new(kind).ok()?;
    let subject = Subject::new(SubjectKind::System, subject_id).ok()?;
    let playbook = playbook_reference_for_finding(&kind)?;
    Some(Finding::new(
        kind,
        severity,
        subject,
        facts,
        observed_at,
        playbook,
    ))
}

fn exact_value<'a>(snapshot: &'a FactSnapshot, name: &str) -> Option<&'a FactValue> {
    let key = FactKey::new(name).ok()?;
    snapshot
        .facts
        .iter()
        .find(|fact| fact.key == key)
        .map(|fact| &fact.value)
}

fn app_health_value<'a>(snapshot: &'a FactSnapshot, field: &str) -> Option<&'a FactValue> {
    exact_value(snapshot, &format!("app_health.status.{field}"))
}

fn app_health_text<'a>(snapshot: &'a FactSnapshot, field: &str) -> Option<&'a str> {
    match app_health_value(snapshot, field) {
        Some(FactValue::Text(value)) => Some(value.as_str()),
        _ => None,
    }
}

fn app_health_bool(snapshot: &FactSnapshot, field: &str) -> Option<bool> {
    match app_health_value(snapshot, field) {
        Some(FactValue::Boolean(value)) => Some(*value),
        _ => None,
    }
}

fn app_health_integer(snapshot: &FactSnapshot, field: &str) -> Option<i64> {
    match app_health_value(snapshot, field) {
        Some(FactValue::Integer(value) | FactValue::TimestampUnixMs(value)) => Some(*value),
        _ => None,
    }
}

fn exact_integer(snapshot: &FactSnapshot, name: &str) -> Option<i64> {
    match exact_value(snapshot, name) {
        Some(FactValue::Integer(value) | FactValue::TimestampUnixMs(value)) => Some(*value),
        _ => None,
    }
}

fn exact_text<'a>(snapshot: &'a FactSnapshot, name: &str) -> Option<&'a str> {
    match exact_value(snapshot, name) {
        Some(FactValue::Text(value)) => Some(value.as_str()),
        _ => None,
    }
}

fn nonnegative_u64(value: i64) -> Option<u64> {
    u64::try_from(value).ok()
}

fn scaled_direct_u64(value: i64, sensitivity: AssistantSensitivity) -> u64 {
    scale_direct(value, sensitivity).max(0) as u64
}

fn scaled_inverse_u64(value: i64, sensitivity: AssistantSensitivity) -> u64 {
    scale_inverse(value, sensitivity).max(0) as u64
}

fn evaluate_capture_health(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    let Some(capture_available) = app_health_bool(snapshot, "capture_available") else {
        return;
    };
    let kernel_dropped_packets =
        app_health_integer(snapshot, "kernel_dropped_packets").and_then(nonnegative_u64);
    let interface_dropped_packets =
        app_health_integer(snapshot, "interface_dropped_packets").and_then(nonnegative_u64);
    let problem = match assess_capture_health(CaptureHealthInput {
        capture_available,
        kernel_dropped_packets,
        interface_dropped_packets,
    }) {
        CaptureHealthAssessment::CaptureUnavailable => {
            "Packet capture is not available.".to_string()
        }
        CaptureHealthAssessment::Dropping { dropped_packets } => {
            if dropped_packets == 1 {
                "The capture reports 1 dropped packet.".to_string()
            } else {
                format!("The capture reports {dropped_packets} dropped packets.")
            }
        }
        CaptureHealthAssessment::DropCountersUnavailable | CaptureHealthAssessment::Working => {
            return;
        }
    };
    let mut facts = FactMap::new();
    put_fact(&mut facts, "problem", FactValue::Text(problem));
    if let Some(finding) = make_system_finding(
        "PB-H01",
        Severity::Medium,
        "capture",
        facts,
        snapshot.collected_at,
    ) {
        findings.push(finding);
    }
}

fn evaluate_geoip_age(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let state = app_health_text(snapshot, "geoip_file_state");
    let timestamp = app_health_integer(snapshot, "geoip_file_timestamp");
    let input = match state {
        Some("missing") => FileAgeInput {
            file_timestamp_ms: None,
            now_ms: snapshot.collected_at.0,
            older_than_ms: scaled_direct_u64(GEOIP_DATABASE_OLDER_THAN_MS, sensitivity),
        },
        Some("present") => {
            let Some(timestamp) = timestamp else {
                return;
            };
            FileAgeInput {
                file_timestamp_ms: Some(timestamp),
                now_ms: snapshot.collected_at.0,
                older_than_ms: scaled_direct_u64(GEOIP_DATABASE_OLDER_THAN_MS, sensitivity),
            }
        }
        _ => return,
    };
    let state = match assess_file_age(input) {
        FileAgeAssessment::Missing => "is missing".to_string(),
        FileAgeAssessment::OlderThanThreshold { age_ms } => {
            format!("is {} days old", age_ms / DAY_MS)
        }
        FileAgeAssessment::Current { .. } => return,
    };
    let mut facts = FactMap::new();
    put_fact(&mut facts, "state", FactValue::Text(state));
    if let Some(finding) = make_system_finding(
        "PB-H02",
        Severity::Low,
        "geoip",
        facts,
        snapshot.collected_at,
    ) {
        findings.push(finding);
    }
}

fn evaluate_catalog_build_age(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    if app_health_text(snapshot, "catalog_build_state") != Some("present") {
        return;
    }
    let Some(build_timestamp_ms) = app_health_integer(snapshot, "catalog_build_timestamp") else {
        return;
    };
    let assessment = assess_version_build_age(VersionBuildAgeInput {
        build_timestamp_ms: Some(build_timestamp_ms),
        now_ms: snapshot.collected_at.0,
        min_age_ms: scaled_direct_u64(CATALOG_BUILD_OLDER_THAN_MS, sensitivity),
    });
    let VersionBuildAgeAssessment::ReachesThreshold { age_ms } = assessment else {
        return;
    };
    let mut facts = FactMap::new();
    put_fact(
        &mut facts,
        "age_days",
        FactValue::Integer((age_ms / DAY_MS).min(i64::MAX as u64) as i64),
    );
    if let Some(finding) = make_system_finding(
        "PB-H03",
        Severity::Low,
        "catalog",
        facts,
        snapshot.collected_at,
    ) {
        findings.push(finding);
    }
}

fn evaluate_assistant_storage(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let Some(used_bytes) =
        app_health_integer(snapshot, "assistant_used_bytes").and_then(nonnegative_u64)
    else {
        return;
    };
    let Some(limit_bytes) =
        app_health_integer(snapshot, "assistant_limit_bytes").and_then(nonnegative_u64)
    else {
        return;
    };
    let threshold_percent = scaled_direct_u64(ASSISTANT_DATA_NEAR_LIMIT_PERCENT, sensitivity)
        .min(u64::from(u32::MAX)) as u32;
    let assessment = assess_storage_ratio(StorageRatioInput {
        used_bytes: Some(used_bytes),
        limit_bytes: Some(limit_bytes),
        threshold_percent,
    });
    let StorageRatioAssessment::ReachesThreshold { .. } = assessment else {
        return;
    };
    let mut facts = FactMap::new();
    put_fact(
        &mut facts,
        "used",
        FactValue::Text(format_bytes(used_bytes)),
    );
    put_fact(
        &mut facts,
        "limit",
        FactValue::Text(format_bytes(limit_bytes)),
    );
    if let Some(finding) = make_system_finding(
        "PB-H04",
        Severity::Low,
        "assistant-data",
        facts,
        snapshot.collected_at,
    ) {
        findings.push(finding);
    }
}

fn evaluate_integrity_failure(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let result = match exact_text(snapshot, "status.integrity_check.state") {
        Some(state) if state == StatusHistoryState::Ok.as_str() => IntegrityCheckResult::Pass,
        Some(state) if state == StatusHistoryState::Fail.as_str() => IntegrityCheckResult::Fail,
        _ => return,
    };
    let Some(checked_at_ms) = exact_integer(snapshot, "status.integrity_check.checked_at_ms")
    else {
        return;
    };
    let assessment = assess_integrity_check(IntegrityCheckInput {
        record: Some(IntegrityCheckRecord {
            result,
            checked_at_ms,
        }),
        now_ms: snapshot.collected_at.0,
        max_record_age_ms: scaled_inverse_u64(INTEGRITY_CHECK_INTERVAL_MS, sensitivity),
    });
    let IntegrityCheckAssessment::Fail { checked_at_ms } = assessment else {
        return;
    };
    let mut facts = FactMap::new();
    put_fact(
        &mut facts,
        "checked_at",
        FactValue::Text(super::facts::format_unix_ms_minutes(checked_at_ms)),
    );
    if let Some(finding) = make_system_finding(
        "PB-H05",
        Severity::High,
        "database",
        facts,
        snapshot.collected_at,
    ) {
        findings.push(finding);
    }
}

fn evaluate_data_drive_space(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let Some(free_bytes) =
        app_health_integer(snapshot, "data_dir_free_bytes").and_then(nonnegative_u64)
    else {
        return;
    };
    let assessment = assess_free_space(FreeSpaceInput {
        free_bytes: Some(free_bytes),
        threshold_bytes: scaled_inverse_u64(LOW_DISK_SPACE_THRESHOLD_BYTES, sensitivity),
    });
    let FreeSpaceAssessment::BelowThreshold { free_bytes } = assessment else {
        return;
    };
    let mut facts = FactMap::new();
    put_fact(
        &mut facts,
        "free",
        FactValue::Text(format_bytes(free_bytes)),
    );
    if let Some(finding) = make_system_finding(
        "PB-H06",
        Severity::Medium,
        "data-drive",
        facts,
        snapshot.collected_at,
    ) {
        findings.push(finding);
    }
}

/// Metadata evidence for a file selected by an existing loader. Permission or
/// metadata errors are explicit unavailability; they are never mapped to the
/// owner-visible missing-file trigger.
pub(crate) fn file_timestamp_evidence(path: Option<&Path>) -> TimestampEvidence {
    let Some(path) = path else {
        return TimestampEvidence::Missing;
    };
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return TimestampEvidence::Missing;
        }
        Err(_) => return TimestampEvidence::Unavailable,
    };
    let modified = match metadata.modified() {
        Ok(modified) => modified,
        Err(_) => return TimestampEvidence::Unavailable,
    };
    let timestamp_unix_ms = match modified.duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => duration.as_millis().min(i64::MAX as u128) as i64,
        Err(_) => 0,
    };
    TimestampEvidence::Present { timestamp_unix_ms }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
fn free_space_bytes_for_path(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;

    fn statvfs_count_to_u64<T>(value: T) -> u64
    where
        T: Into<u64>,
    {
        value.into()
    }

    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    let result = unsafe { libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) };
    if result != 0 {
        return None;
    }
    let stats = unsafe { stats.assume_init() };
    let fragment_size = statvfs_count_to_u64(stats.f_frsize);
    let fragment_size = if fragment_size > 0 {
        Some(fragment_size)
    } else {
        let block_size = statvfs_count_to_u64(stats.f_bsize);
        (block_size > 0).then_some(block_size)
    }?;
    statvfs_count_to_u64(stats.f_bavail).checked_mul(fragment_size)
}

#[cfg(target_os = "windows")]
fn free_space_bytes_for_path(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut free_to_caller = 0_u64;
    let result = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_to_caller,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (result != 0).then_some(free_to_caller)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "windows"
)))]
fn free_space_bytes_for_path(_path: &Path) -> Option<u64> {
    None
}

/// Free bytes on the filesystem containing the primary local data directory.
/// This uses libc/statvfs and windows-sys, both already present for supported
/// platforms; unsupported platforms return explicit unavailability instead of
/// gaining a new dependency or guessing.
pub(crate) fn data_folder_free_bytes() -> Option<u64> {
    let database_path = crate::db::db_path();
    let directory = database_path.parent().unwrap_or_else(|| Path::new("."));
    free_space_bytes_for_path(directory)
}

pub(crate) fn quick_check_passes(db: &Db) -> rusqlite::Result<bool> {
    db.with_connection(|conn| {
        let mut statement = conn.prepare("PRAGMA quick_check")?;
        let mut rows = statement.query([])?;
        let mut row_count = 0_usize;
        let mut first_text = String::new();
        while let Some(row) = rows.next()? {
            if row_count == 0 {
                first_text = row.get::<_, String>(0)?;
            }
            row_count = row_count.saturating_add(1);
        }
        Ok(row_count == 1 && first_text == "ok")
    })
}

fn quick_check_passed_or_failed(db: &Db) -> bool {
    quick_check_passes(db).unwrap_or(false)
}

fn latest_integrity_check_due(
    history: &StatusHistorySnapshot,
    now_ms: i64,
    interval_ms: i64,
) -> bool {
    history
        .latest_integrity_check(INTEGRITY_CHECK_SUBJECT)
        .is_none_or(|row| now_ms.saturating_sub(row.ts_ms) >= interval_ms)
}

/// Runs the bounded Store A integrity cadence when a review-worker event finds
/// the application idle. The injected check keeps failure behavior testable
/// without corrupting a real SQLite file; production passes `PRAGMA
/// quick_check`. A run is force-flushed immediately because the seven-day
/// cadence is meaningful only when its timestamp is durable. That is still one
/// bounded transaction on the existing worker and never a timer or thread.
pub(crate) fn perform_due_integrity_check_with(
    db: &Db,
    startup_trigger: bool,
    app_idle: bool,
    history: &StatusHistorySnapshot,
    now_ms: i64,
    run_check: impl FnOnce(&Db) -> bool,
) -> rusqlite::Result<bool> {
    if startup_trigger
        || !app_idle
        || !latest_integrity_check_due(history, now_ms, INTEGRITY_CHECK_INTERVAL_MS)
    {
        return Ok(false);
    }
    let passed = run_check(db);
    super::status_history::record_integrity_check_result(
        db,
        now_ms,
        if passed {
            IntegrityCheckResult::Pass
        } else {
            IntegrityCheckResult::Fail
        },
    )?;
    super::status_history::flush_status_history_now(db, now_ms)?;
    Ok(true)
}

pub(crate) fn perform_due_integrity_check(
    db: &Db,
    startup_trigger: bool,
    app_idle: bool,
    history: &StatusHistorySnapshot,
    now_ms: i64,
) -> rusqlite::Result<bool> {
    perform_due_integrity_check_with(
        db,
        startup_trigger,
        app_idle,
        history,
        now_ms,
        quick_check_passed_or_failed,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::facts::{
        AppHealthReviewInput, CaptureHealthEvidence, FactCollectorInput, collect_facts,
    };
    use crate::assistant::settings::AssistantSensitivity;
    use crate::assistant::status_history::{
        StatusHistoryRow, StatusHistorySource, StatusReasonCode, status_history_snapshot,
        status_history_snapshot_for_test,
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
}
