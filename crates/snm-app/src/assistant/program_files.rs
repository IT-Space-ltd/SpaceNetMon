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
mod tests {
    use super::*;
    use snm_core::FirewallRule;

    fn rule_with_program(id: &str, path: String) -> FirewallRule {
        FirewallRule {
            id: id.into(),
            program: Some(path),
            ..FirewallRule::default()
        }
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "snm-dt23-{}-{}-{name}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ))
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn temporary_file_present_and_missing_fixed_paths_are_exact() {
        let path = temp_path("present");
        std::fs::write(&path, b"test").expect("create temporary fixture");
        let missing = temp_path("missing");
        let rules = vec![
            rule_with_program("present", path.to_string_lossy().into_owned()),
            rule_with_program("missing", missing.to_string_lossy().into_owned()),
        ];
        let report = check_rule_program_paths(&rules);
        assert_eq!(
            report.results.get(&path.to_string_lossy().into_owned()),
            Some(&ProgramFileState::Present)
        );
        assert_eq!(
            report.results.get(&missing.to_string_lossy().into_owned()),
            Some(&ProgramFileState::NotFound)
        );
        let _ = std::fs::remove_file(path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_removable_mount_prefixes_are_excluded_before_metadata() {
        assert_eq!(fixed_local_path_candidate("/media/usb/app"), Some(false));
        assert_eq!(fixed_local_path_candidate("/mnt/nfs/app"), Some(false));
        assert_eq!(
            fixed_local_path_candidate("/run/media/u/d/app"),
            Some(false)
        );
        assert_eq!(fixed_local_path_candidate("/media-other/app"), Some(true));
        assert_eq!(fixed_local_path_candidate("/opt/app"), Some(true));
        assert_eq!(fixed_local_path_candidate("relative/app"), None);
    }

    #[test]
    fn cap_leaves_overflow_paths_unknown() {
        let rules = (0..3)
            .map(|index| rule_with_program(&format!("rule-{index}"), format!("/app-{index}")))
            .collect::<Vec<_>>();
        let report = check_rule_program_paths_with(&rules, 2, Duration::from_secs(60), |_| {
            ProgramFileState::Present
        });
        assert_eq!(report.candidate_path_count, 3);
        assert_eq!(report.checked_path_count, 2);
        assert_eq!(report.cap_overflow_path_count, 1);
        assert!(!report.results.contains_key("/app-2"));
    }

    #[test]
    fn zero_budget_checks_no_paths_and_marks_all_retained_paths_unknown() {
        let rules = vec![
            rule_with_program("a", "/a".into()),
            rule_with_program("b", "/b".into()),
        ];
        let report = check_rule_program_paths_with(&rules, 200, Duration::ZERO, |_| {
            panic!("metadata must not start after the budget is exhausted")
        });
        assert!(report.budget_exhausted);
        assert_eq!(report.checked_path_count, 0);
        assert_eq!(report.budget_overflow_path_count, 2);
        assert!(report.results.is_empty());
    }
}
