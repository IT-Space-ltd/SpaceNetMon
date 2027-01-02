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
#[path = "../../../../tests/unit/snm-app/assistant/app_health_detectors.rs"]
mod tests;
