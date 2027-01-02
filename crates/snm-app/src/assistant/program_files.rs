//! Bounded review-worker filesystem metadata checks for firewall-rule program
//! paths. This module deliberately performs no hashing, file-content reads,
//! network access, or daemon IPC; `std::fs::metadata` is the only filesystem
//! operation and it runs on the existing Assistant review worker.

use super::facts::{Fact, FactSource, FactValue, UnixMillis, scoped_fact_key};
use super::thresholds::{RULE_PROGRAM_METADATA_BUDGET_MS, RULE_PROGRAM_METADATA_MAX_PATHS};
use snm_core::FirewallRule;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramFileState {
    Present,
    NotFound,
    PermissionDenied,
    Unknown,
    ExcludedStorage,
}

impl ProgramFileState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::NotFound => "not_found",
            Self::PermissionDenied => "permission_denied",
            Self::Unknown => "unknown",
            Self::ExcludedStorage => "excluded_storage",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProgramPathCheckReport {
    /// Exact metadata outcomes keyed by the rule program path text. Paths not
    /// present here were not checked and must be treated as unknown.
    pub results: BTreeMap<String, ProgramFileState>,
    pub candidate_path_count: usize,
    pub checked_path_count: usize,
    pub cap_overflow_path_count: usize,
    pub budget_overflow_path_count: usize,
    pub budget_exhausted: bool,
}

fn sorted_rule_program_paths(rules: &[FirewallRule]) -> Vec<String> {
    let mut sorted_rules = rules.iter().collect::<Vec<_>>();
    sorted_rules.sort_by(|left, right| left.id.cmp(&right.id));
    let mut seen = BTreeSet::new();
    let mut paths = Vec::new();
    for rule in sorted_rules {
        let Some(path) = rule.program.as_deref() else {
            continue;
        };
        if path.trim().is_empty() {
            continue;
        }
        if seen.insert(path.to_string()) {
            paths.push(path.to_string());
        }
    }
    paths
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn path_has_prefix(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(target_os = "linux")]
fn fixed_local_path_candidate(path: &str) -> Option<bool> {
    if !std::path::Path::new(path).is_absolute() {
        return None;
    }
    for prefix in ["/media", "/mnt", "/run/media"] {
        if path_has_prefix(path, prefix) {
            return Some(false);
        }
    }
    Some(true)
}

#[cfg(target_os = "macos")]
fn fixed_local_path_candidate(path: &str) -> Option<bool> {
    if !std::path::Path::new(path).is_absolute() {
        return None;
    }
    Some(!path_has_prefix(path, "/Volumes"))
}

#[cfg(target_os = "windows")]
fn fixed_local_path_candidate(path: &str) -> Option<bool> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

    let normalized = path.replace('/', "\\");
    let mut local = normalized.as_str();
    let ascii_upper = local.to_ascii_uppercase();
    if ascii_upper.starts_with("\\\\?\\UNC\\") {
        return Some(false);
    }
    if ascii_upper.starts_with("\\\\?\\") {
        local = &local[4..];
    }
    if local.starts_with("\\\\") {
        return Some(false);
    }
    let bytes = local.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    let root = format!("{}\\", &local[..2]);
    let wide = OsStr::new(&root)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
    Some(drive_type == DRIVE_FIXED)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn fixed_local_path_candidate(_path: &str) -> Option<bool> {
    None
}

fn metadata_state(path: &str) -> ProgramFileState {
    match fixed_local_path_candidate(path) {
        Some(false) => return ProgramFileState::ExcludedStorage,
        None => return ProgramFileState::Unknown,
        Some(true) => {}
    }
    match std::fs::metadata(path) {
        Ok(_) => ProgramFileState::Present,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => ProgramFileState::NotFound,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            ProgramFileState::PermissionDenied
        }
        Err(_) => ProgramFileState::Unknown,
    }
}

/// Check unique non-empty rule `program` paths in deterministic rule-id order.
/// At most `max_paths` metadata calls are started and no further call starts
/// once `budget` has elapsed. Unchecked paths are absent from `results` and are
/// projected as unknown facts; an individual blocking metadata syscall cannot
/// be preempted, so the budget is a work-start bound rather than a hard real-
/// time guarantee.
pub(crate) fn check_rule_program_paths_with(
    rules: &[FirewallRule],
    max_paths: usize,
    budget: Duration,
    mut metadata: impl FnMut(&str) -> ProgramFileState,
) -> ProgramPathCheckReport {
    let candidates = sorted_rule_program_paths(rules);
    let cap_retained = candidates.len().min(max_paths);
    let cap_overflow_path_count = candidates.len().saturating_sub(cap_retained);
    let started = Instant::now();
    let mut report = ProgramPathCheckReport {
        candidate_path_count: candidates.len(),
        cap_overflow_path_count,
        ..ProgramPathCheckReport::default()
    };
    for path in candidates.into_iter().take(cap_retained) {
        if started.elapsed() >= budget {
            report.budget_exhausted = true;
            report.budget_overflow_path_count += 1;
            continue;
        }
        let state = metadata(&path);
        report.checked_path_count += 1;
        report.results.insert(path, state);
    }
    report
}

pub fn check_rule_program_paths(rules: &[FirewallRule]) -> ProgramPathCheckReport {
    check_rule_program_paths_with(
        rules,
        RULE_PROGRAM_METADATA_MAX_PATHS,
        Duration::from_millis(RULE_PROGRAM_METADATA_BUDGET_MS),
        metadata_state,
    )
}

fn push_fact(
    facts: &mut Vec<Fact>,
    key: super::facts::FactKey,
    value: FactValue,
    observed_at: UnixMillis,
) {
    facts.push(Fact::new(
        key,
        value,
        FactSource::ProgramFileMetadata,
        observed_at,
    ));
}

fn push_singleton(facts: &mut Vec<Fact>, field: &str, value: FactValue, observed_at: UnixMillis) {
    if let Ok(key) = super::facts::FactKey::new(format!("firewall.status.{field}")) {
        push_fact(facts, key, value, observed_at);
    }
}

fn integer(value: usize) -> FactValue {
    FactValue::Integer(value.min(i64::MAX as usize) as i64)
}

/// Append explicit filesystem metadata facts for rule program paths. Rules
/// whose path was not checked because of the path cap, elapsed budget, or an
/// inconclusive platform/storage result remain `unknown`; only the exact
/// `not_found` state is positive evidence for PB-R14.
pub fn append_program_file_facts(
    facts: &mut Vec<Fact>,
    rules: &[FirewallRule],
    report: &ProgramPathCheckReport,
    observed_at: UnixMillis,
) {
    for (field, value) in [
        (
            "program_file_candidate_path_count",
            integer(report.candidate_path_count),
        ),
        (
            "program_file_checked_path_count",
            integer(report.checked_path_count),
        ),
        (
            "program_file_cap_overflow_path_count",
            integer(report.cap_overflow_path_count),
        ),
        (
            "program_file_budget_overflow_path_count",
            integer(report.budget_overflow_path_count),
        ),
        (
            "program_file_budget_exhausted",
            FactValue::Boolean(report.budget_exhausted),
        ),
    ] {
        push_singleton(facts, field, value, observed_at);
    }

    let mut sorted_rules = rules.iter().collect::<Vec<_>>();
    sorted_rules.sort_by(|left, right| left.id.cmp(&right.id));
    for rule in sorted_rules {
        let Some(path) = rule.program.as_deref() else {
            continue;
        };
        if path.trim().is_empty() {
            continue;
        }
        let state = report
            .results
            .get(path)
            .copied()
            .unwrap_or(ProgramFileState::Unknown);
        for (field, value) in [
            (
                "program_file_state",
                FactValue::Text(state.as_str().to_string()),
            ),
            (
                "program_file_fixed_local",
                FactValue::Boolean(matches!(
                    state,
                    ProgramFileState::Present
                        | ProgramFileState::NotFound
                        | ProgramFileState::PermissionDenied
                )),
            ),
            (
                "program_file_permission_denied",
                FactValue::Boolean(state == ProgramFileState::PermissionDenied),
            ),
            (
                "program_file_excluded_storage",
                FactValue::Boolean(state == ProgramFileState::ExcludedStorage),
            ),
        ] {
            if let Ok(key) = scoped_fact_key("firewall_rule", &rule.id, field) {
                push_fact(facts, key, value, observed_at);
            }
        }
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/assistant/program_files.rs"]
mod tests;
