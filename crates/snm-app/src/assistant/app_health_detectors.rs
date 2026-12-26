fn elapsed_since_ms(now_ms: i64, since_ms: i64) -> u64 {
    let elapsed = i128::from(now_ms) - i128::from(since_ms);
    if elapsed <= 0 {
        0
    } else {
        elapsed.min(i128::from(u64::MAX)) as u64
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureHealthInput {
    pub capture_available: bool,
    pub kernel_dropped_packets: Option<u64>,
    pub interface_dropped_packets: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureHealthAssessment {
    CaptureUnavailable,
    DropCountersUnavailable,
    Working,
    Dropping { dropped_packets: u64 },
}

impl CaptureHealthAssessment {
    pub fn capture_has_problem(self) -> bool {
        matches!(self, Self::CaptureUnavailable | Self::Dropping { .. })
    }
}

pub fn assess_capture_health(input: CaptureHealthInput) -> CaptureHealthAssessment {
    if !input.capture_available {
        return CaptureHealthAssessment::CaptureUnavailable;
    }
    let known_drops = input
        .kernel_dropped_packets
        .unwrap_or(0)
        .saturating_add(input.interface_dropped_packets.unwrap_or(0));
    if known_drops > 0 {
        return CaptureHealthAssessment::Dropping {
            dropped_packets: known_drops,
        };
    }
    if input.kernel_dropped_packets.is_some() && input.interface_dropped_packets.is_some() {
        CaptureHealthAssessment::Working
    } else {
        CaptureHealthAssessment::DropCountersUnavailable
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileAgeInput {
    pub file_timestamp_ms: Option<i64>,
    pub now_ms: i64,
    pub older_than_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileAgeAssessment {
    Missing,
    Current { age_ms: u64 },
    OlderThanThreshold { age_ms: u64 },
}

impl FileAgeAssessment {
    pub fn missing_or_too_old(self) -> bool {
        matches!(self, Self::Missing | Self::OlderThanThreshold { .. })
    }
}

pub fn assess_file_age(input: FileAgeInput) -> FileAgeAssessment {
    let Some(file_timestamp_ms) = input.file_timestamp_ms else {
        return FileAgeAssessment::Missing;
    };
    let age_ms = elapsed_since_ms(input.now_ms, file_timestamp_ms);
    if age_ms > input.older_than_ms {
        FileAgeAssessment::OlderThanThreshold { age_ms }
    } else {
        FileAgeAssessment::Current { age_ms }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionBuildAgeInput {
    pub build_timestamp_ms: Option<i64>,
    pub now_ms: i64,
    pub min_age_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionBuildAgeAssessment {
    Missing,
    Current { age_ms: u64 },
    ReachesThreshold { age_ms: u64 },
}

impl VersionBuildAgeAssessment {
    pub fn reaches_threshold(self) -> bool {
        matches!(self, Self::ReachesThreshold { .. })
    }
}

pub fn assess_version_build_age(input: VersionBuildAgeInput) -> VersionBuildAgeAssessment {
    let Some(build_timestamp_ms) = input.build_timestamp_ms else {
        return VersionBuildAgeAssessment::Missing;
    };
    let age_ms = elapsed_since_ms(input.now_ms, build_timestamp_ms);
    if age_ms >= input.min_age_ms {
        VersionBuildAgeAssessment::ReachesThreshold { age_ms }
    } else {
        VersionBuildAgeAssessment::Current { age_ms }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageRatioInput {
    pub used_bytes: Option<u64>,
    pub limit_bytes: Option<u64>,
    pub threshold_percent: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageRatioAssessment {
    MissingInput,
    ZeroLimit,
    BelowThreshold { used_bytes: u64, limit_bytes: u64 },
    ReachesThreshold { used_bytes: u64, limit_bytes: u64 },
}

impl StorageRatioAssessment {
    pub fn reaches_threshold(self) -> bool {
        matches!(self, Self::ReachesThreshold { .. })
    }
}

pub fn assess_storage_ratio(input: StorageRatioInput) -> StorageRatioAssessment {
    let (Some(used_bytes), Some(limit_bytes)) = (input.used_bytes, input.limit_bytes) else {
        return StorageRatioAssessment::MissingInput;
    };
    if limit_bytes == 0 {
        return StorageRatioAssessment::ZeroLimit;
    }
    let reaches = u128::from(used_bytes) * 100
        >= u128::from(limit_bytes) * u128::from(input.threshold_percent);
    if reaches {
        StorageRatioAssessment::ReachesThreshold {
            used_bytes,
            limit_bytes,
        }
    } else {
        StorageRatioAssessment::BelowThreshold {
            used_bytes,
            limit_bytes,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegrityCheckResult {
    Pass,
    Fail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntegrityCheckRecord {
    pub result: IntegrityCheckResult,
    pub checked_at_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntegrityCheckInput {
    pub record: Option<IntegrityCheckRecord>,
    pub now_ms: i64,
    pub max_record_age_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegrityCheckAssessment {
    MissingRecord,
    StaleRecord {
        result: IntegrityCheckResult,
        age_ms: u64,
    },
    Pass {
        checked_at_ms: i64,
    },
    Fail {
        checked_at_ms: i64,
    },
}

impl IntegrityCheckAssessment {
    pub fn is_failure(self) -> bool {
        matches!(self, Self::Fail { .. })
    }
}

pub fn assess_integrity_check(input: IntegrityCheckInput) -> IntegrityCheckAssessment {
    let Some(record) = input.record else {
        return IntegrityCheckAssessment::MissingRecord;
    };
    let age_ms = elapsed_since_ms(input.now_ms, record.checked_at_ms);
    if age_ms > input.max_record_age_ms {
        return IntegrityCheckAssessment::StaleRecord {
            result: record.result,
            age_ms,
        };
    }
    match record.result {
        IntegrityCheckResult::Pass => IntegrityCheckAssessment::Pass {
            checked_at_ms: record.checked_at_ms,
        },
        IntegrityCheckResult::Fail => IntegrityCheckAssessment::Fail {
            checked_at_ms: record.checked_at_ms,
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeSpaceInput {
    pub free_bytes: Option<u64>,
    pub threshold_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreeSpaceAssessment {
    Missing,
    BelowThreshold { free_bytes: u64 },
    AtOrAboveThreshold { free_bytes: u64 },
}

impl FreeSpaceAssessment {
    pub fn is_below_threshold(self) -> bool {
        matches!(self, Self::BelowThreshold { .. })
    }
}

pub fn assess_free_space(input: FreeSpaceInput) -> FreeSpaceAssessment {
    let Some(free_bytes) = input.free_bytes else {
        return FreeSpaceAssessment::Missing;
    };
    if free_bytes < input.threshold_bytes {
        FreeSpaceAssessment::BelowThreshold { free_bytes }
    } else {
        FreeSpaceAssessment::AtOrAboveThreshold { free_bytes }
    }
}

#[cfg(test)]
mod tests {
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
        assert!(
            !assess_capture_health(capture_input(true, Some(0), Some(0))).capture_has_problem()
        );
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
}
