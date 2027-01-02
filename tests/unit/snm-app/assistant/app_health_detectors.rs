use super::*;

fn capture_input(
    capture_available: bool,
    kernel_dropped_packets: Option<u64>,
    interface_dropped_packets: Option<u64>,
) -> CaptureHealthInput {
    CaptureHealthInput {
        capture_available,
        kernel_dropped_packets,
        interface_dropped_packets,
    }
}

#[test]
fn capture_unavailable_wins_over_counter_values() {
    assert_eq!(
        assess_capture_health(capture_input(false, Some(8), Some(4))),
        CaptureHealthAssessment::CaptureUnavailable
    );
    assert_eq!(
        assess_capture_health(capture_input(false, None, None)),
        CaptureHealthAssessment::CaptureUnavailable
    );
}

#[test]
fn capture_is_working_only_when_both_drop_counters_are_present_and_zero() {
    assert_eq!(
        assess_capture_health(capture_input(true, Some(0), Some(0))),
        CaptureHealthAssessment::Working
    );
    assert!(!assess_capture_health(capture_input(true, Some(0), Some(0))).capture_has_problem());
}

#[test]
fn capture_missing_or_incomplete_drop_counters_are_explicitly_unavailable() {
    for input in [
        capture_input(true, None, None),
        capture_input(true, Some(0), None),
        capture_input(true, None, Some(0)),
    ] {
        assert_eq!(
            assess_capture_health(input),
            CaptureHealthAssessment::DropCountersUnavailable
        );
        assert!(!assess_capture_health(input).capture_has_problem());
    }
}

#[test]
fn capture_positive_drop_evidence_fires_even_when_the_other_counter_is_missing() {
    for input in [
        capture_input(true, Some(3), Some(4)),
        capture_input(true, Some(3), None),
        capture_input(true, None, Some(4)),
    ] {
        let assessment = assess_capture_health(input);
        assert!(matches!(
            assessment,
            CaptureHealthAssessment::Dropping { .. }
        ));
        assert!(assessment.capture_has_problem());
    }
    assert_eq!(
        assess_capture_health(capture_input(true, Some(u64::MAX), Some(1))),
        CaptureHealthAssessment::Dropping {
            dropped_packets: u64::MAX,
        }
    );
}

#[test]
fn file_age_uses_the_strict_older_than_boundary() {
    for (now_ms, expected) in [
        (10_999, FileAgeAssessment::Current { age_ms: 9_999 }),
        (11_000, FileAgeAssessment::Current { age_ms: 10_000 }),
        (
            11_001,
            FileAgeAssessment::OlderThanThreshold { age_ms: 10_001 },
        ),
    ] {
        assert_eq!(
            assess_file_age(FileAgeInput {
                file_timestamp_ms: Some(1_000),
                now_ms,
                older_than_ms: 10_000,
            }),
            expected
        );
    }
}

#[test]
fn file_age_handles_missing_future_and_extreme_timestamps() {
    assert!(FileAgeAssessment::Missing.missing_or_too_old());
    assert!(FileAgeAssessment::OlderThanThreshold { age_ms: 1 }.missing_or_too_old());
    assert!(!FileAgeAssessment::Current { age_ms: 1 }.missing_or_too_old());
    assert_eq!(
        assess_file_age(FileAgeInput {
            file_timestamp_ms: None,
            now_ms: 11_000,
            older_than_ms: 10_000,
        }),
        FileAgeAssessment::Missing
    );
    assert_eq!(
        assess_file_age(FileAgeInput {
            file_timestamp_ms: Some(20_000),
            now_ms: 11_000,
            older_than_ms: 10_000,
        }),
        FileAgeAssessment::Current { age_ms: 0 }
    );
    assert_eq!(
        assess_file_age(FileAgeInput {
            file_timestamp_ms: Some(i64::MIN),
            now_ms: i64::MAX,
            older_than_ms: 10_000,
        }),
        FileAgeAssessment::OlderThanThreshold { age_ms: u64::MAX }
    );
}

#[test]
fn version_build_age_uses_the_inclusive_threshold_boundary() {
    for (now_ms, expected) in [
        (10_999, VersionBuildAgeAssessment::Current { age_ms: 9_999 }),
        (
            11_000,
            VersionBuildAgeAssessment::ReachesThreshold { age_ms: 10_000 },
        ),
        (
            11_001,
            VersionBuildAgeAssessment::ReachesThreshold { age_ms: 10_001 },
        ),
    ] {
        assert_eq!(
            assess_version_build_age(VersionBuildAgeInput {
                build_timestamp_ms: Some(1_000),
                now_ms,
                min_age_ms: 10_000,
            }),
            expected
        );
    }
}

#[test]
fn version_build_age_handles_missing_and_future_inputs() {
    assert!(VersionBuildAgeAssessment::ReachesThreshold { age_ms: 1 }.reaches_threshold());
    assert!(!VersionBuildAgeAssessment::Current { age_ms: 1 }.reaches_threshold());
    assert!(!VersionBuildAgeAssessment::Missing.reaches_threshold());
    assert_eq!(
        assess_version_build_age(VersionBuildAgeInput {
            build_timestamp_ms: None,
            now_ms: 11_000,
            min_age_ms: 10_000,
        }),
        VersionBuildAgeAssessment::Missing
    );
    assert_eq!(
        assess_version_build_age(VersionBuildAgeInput {
            build_timestamp_ms: Some(20_000),
            now_ms: 11_000,
            min_age_ms: 0,
        }),
        VersionBuildAgeAssessment::ReachesThreshold { age_ms: 0 }
    );
}

#[test]
fn storage_ratio_uses_exact_integer_math_at_the_inclusive_boundary() {
    for (used_bytes, reaches) in [(74, false), (75, true), (76, true)] {
        let assessment = assess_storage_ratio(StorageRatioInput {
            used_bytes: Some(used_bytes),
            limit_bytes: Some(100),
            threshold_percent: 75,
        });
        assert_eq!(assessment.reaches_threshold(), reaches);
    }
    assert_eq!(
        assess_storage_ratio(StorageRatioInput {
            used_bytes: Some(74),
            limit_bytes: Some(100),
            threshold_percent: 75,
        }),
        StorageRatioAssessment::BelowThreshold {
            used_bytes: 74,
            limit_bytes: 100,
        }
    );
}

#[test]
fn storage_ratio_handles_missing_zero_and_large_inputs_without_overflow() {
    for input in [
        StorageRatioInput {
            used_bytes: None,
            limit_bytes: Some(100),
            threshold_percent: 75,
        },
        StorageRatioInput {
            used_bytes: Some(75),
            limit_bytes: None,
            threshold_percent: 75,
        },
        StorageRatioInput {
            used_bytes: None,
            limit_bytes: None,
            threshold_percent: 75,
        },
    ] {
        assert_eq!(
            assess_storage_ratio(input),
            StorageRatioAssessment::MissingInput
        );
    }
    assert_eq!(
        assess_storage_ratio(StorageRatioInput {
            used_bytes: Some(1),
            limit_bytes: Some(0),
            threshold_percent: 75,
        }),
        StorageRatioAssessment::ZeroLimit
    );
    assert_eq!(
        assess_storage_ratio(StorageRatioInput {
            used_bytes: Some(u64::MAX),
            limit_bytes: Some(u64::MAX),
            threshold_percent: 100,
        }),
        StorageRatioAssessment::ReachesThreshold {
            used_bytes: u64::MAX,
            limit_bytes: u64::MAX,
        }
    );
}

#[test]
fn integrity_check_pass_and_injected_failure_are_preserved_when_fresh() {
    assert_eq!(
        assess_integrity_check(IntegrityCheckInput {
            record: Some(IntegrityCheckRecord {
                result: IntegrityCheckResult::Pass,
                checked_at_ms: 1_000,
            }),
            now_ms: 2_000,
            max_record_age_ms: 10_000,
        }),
        IntegrityCheckAssessment::Pass {
            checked_at_ms: 1_000,
        }
    );
    let failing = assess_integrity_check(IntegrityCheckInput {
        record: Some(IntegrityCheckRecord {
            result: IntegrityCheckResult::Fail,
            checked_at_ms: 1_000,
        }),
        now_ms: 2_000,
        max_record_age_ms: 10_000,
    });
    assert_eq!(
        failing,
        IntegrityCheckAssessment::Fail {
            checked_at_ms: 1_000,
        }
    );
    assert!(failing.is_failure());
}

#[test]
fn integrity_record_is_stale_only_after_the_maximum_age_boundary() {
    for (now_ms, stale) in [(11_000, false), (11_001, true)] {
        let assessment = assess_integrity_check(IntegrityCheckInput {
            record: Some(IntegrityCheckRecord {
                result: IntegrityCheckResult::Fail,
                checked_at_ms: 1_000,
            }),
            now_ms,
            max_record_age_ms: 10_000,
        });
        if stale {
            assert_eq!(
                assessment,
                IntegrityCheckAssessment::StaleRecord {
                    result: IntegrityCheckResult::Fail,
                    age_ms: 10_001,
                }
            );
        } else {
            assert_eq!(
                assessment,
                IntegrityCheckAssessment::Fail {
                    checked_at_ms: 1_000,
                }
            );
        }
    }
}

#[test]
fn integrity_check_handles_missing_and_future_records() {
    assert_eq!(
        assess_integrity_check(IntegrityCheckInput {
            record: None,
            now_ms: 2_000,
            max_record_age_ms: 10_000,
        }),
        IntegrityCheckAssessment::MissingRecord
    );
    assert_eq!(
        assess_integrity_check(IntegrityCheckInput {
            record: Some(IntegrityCheckRecord {
                result: IntegrityCheckResult::Pass,
                checked_at_ms: 20_000,
            }),
            now_ms: 2_000,
            max_record_age_ms: 0,
        }),
        IntegrityCheckAssessment::Pass {
            checked_at_ms: 20_000,
        }
    );
}

#[test]
fn free_space_uses_a_strictly_below_threshold_boundary() {
    for (free_bytes, expected) in [
        (999, FreeSpaceAssessment::BelowThreshold { free_bytes: 999 }),
        (
            1_000,
            FreeSpaceAssessment::AtOrAboveThreshold { free_bytes: 1_000 },
        ),
        (
            1_001,
            FreeSpaceAssessment::AtOrAboveThreshold { free_bytes: 1_001 },
        ),
    ] {
        assert_eq!(
            assess_free_space(FreeSpaceInput {
                free_bytes: Some(free_bytes),
                threshold_bytes: 1_000,
            }),
            expected
        );
    }
}

#[test]
fn free_space_handles_missing_and_zero_threshold_inputs() {
    assert_eq!(
        assess_free_space(FreeSpaceInput {
            free_bytes: None,
            threshold_bytes: 1_000,
        }),
        FreeSpaceAssessment::Missing
    );
    assert_eq!(
        assess_free_space(FreeSpaceInput {
            free_bytes: Some(0),
            threshold_bytes: 0,
        }),
        FreeSpaceAssessment::AtOrAboveThreshold { free_bytes: 0 }
    );
    assert!(
        assess_free_space(FreeSpaceInput {
            free_bytes: Some(0),
            threshold_bytes: 1,
        })
        .is_below_threshold()
    );
}
