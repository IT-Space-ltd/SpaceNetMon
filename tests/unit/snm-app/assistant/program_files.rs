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
