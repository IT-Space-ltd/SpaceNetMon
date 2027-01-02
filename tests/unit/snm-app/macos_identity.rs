use super::*;
use std::cell::RefCell;
use std::rc::Rc;

type RecordedCalls = Rc<RefCell<Vec<(String, Vec<String>)>>>;

fn key(path: &str, modified_secs: u64, size: u64) -> MacosExecutableFileKey {
    MacosExecutableFileKey::new(
        path,
        Some(SystemTime::UNIX_EPOCH + Duration::from_secs(modified_secs)),
        size,
    )
}

fn signed_output() -> IdentityCommandOutput {
    IdentityCommandOutput {
        success: true,
        stdout: String::new(),
        stderr: "Identifier=com.example.app\nTeamIdentifier=ABCDE12345\n".into(),
    }
}

fn recording_runner(
    output: IdentityCommandOutput,
) -> (
    RecordedCalls,
    impl FnMut(&str, &[String]) -> Result<IdentityCommandOutput, String>,
) {
    let calls = Rc::new(RefCell::new(Vec::new()));
    let recorded = Rc::clone(&calls);
    let runner = move |program: &str, args: &[String]| {
        recorded
            .borrow_mut()
            .push((program.to_string(), args.to_vec()));
        Ok(output.clone())
    };
    (calls, runner)
}

#[test]
fn identity_command_spec_wraps_with_taskpolicy_only_when_available() {
    assert_eq!(
        identity_command_spec("codesign", &["-dv", "/tmp/example"], true),
        (
            "taskpolicy".to_string(),
            vec![
                "-b".to_string(),
                "codesign".to_string(),
                "-dv".to_string(),
                "/tmp/example".to_string()
            ]
        )
    );
    assert_eq!(
        identity_command_spec("codesign", &["-dv", "/tmp/example"], false),
        (
            "codesign".to_string(),
            vec!["-dv".to_string(), "/tmp/example".to_string()]
        )
    );
}

#[test]
fn signing_cache_same_key_calls_fake_command_once() {
    let mut cache = MacosSigningIdentityCache::new();
    let key = key(
        "/Applications/Example.app/Contents/MacOS/Example",
        1_700_000_000,
        1234,
    );
    let now = Instant::now();
    let (calls, mut runner) = recording_runner(signed_output());
    let first = cache
        .lookup_with_runner(&key, now, true, &mut runner)
        .expect("signed identity");
    let second = cache
        .lookup_with_runner(&key, now + Duration::from_secs(1), true, &mut runner)
        .expect("cached signed identity");
    assert_eq!(first, second);
    assert_eq!(first.signing_identity, "com.example.app");
    assert_eq!(first.publisher, "ABCDE12345");
    let calls = calls.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "taskpolicy");
    assert_eq!(
        calls[0].1,
        vec![
            "-b".to_string(),
            "codesign".to_string(),
            "-dv".to_string(),
            "--verbose=4".to_string(),
            "/Applications/Example.app/Contents/MacOS/Example".to_string()
        ]
    );
}

#[test]
fn signing_cache_changed_modified_time_calls_fake_command_again() {
    let mut cache = MacosSigningIdentityCache::new();
    let path = "/Applications/Example.app/Contents/MacOS/Example";
    let first_key = key(path, 1_700_000_000, 1234);
    let changed_key = key(path, 1_700_000_100, 1234);
    let now = Instant::now();
    let (calls, mut runner) = recording_runner(signed_output());
    assert!(
        cache
            .lookup_with_runner(&first_key, now, false, &mut runner)
            .is_some()
    );
    assert!(
        cache
            .lookup_with_runner(
                &changed_key,
                now + Duration::from_secs(1),
                false,
                &mut runner
            )
            .is_some()
    );
    let changed_size_key = key(path, 1_700_000_100, 1235);
    assert!(
        cache
            .lookup_with_runner(
                &changed_size_key,
                now + Duration::from_secs(2),
                false,
                &mut runner
            )
            .is_some()
    );
    assert_eq!(calls.borrow().len(), 3);
}

#[test]
fn signing_cache_failure_is_not_retried_inside_ten_minutes() {
    let mut cache = MacosSigningIdentityCache::new();
    let key = key("/tmp/unsigned-example", 1_700_000_000, 1234);
    let now = Instant::now();
    let unsigned = IdentityCommandOutput {
        success: false,
        stdout: String::new(),
        stderr: "/tmp/unsigned-example: code object is not signed at all\n".into(),
    };
    let (calls, mut runner) = recording_runner(unsigned);
    assert!(
        cache
            .lookup_with_runner(&key, now, false, &mut runner)
            .is_none()
    );
    assert!(
        cache
            .lookup_with_runner(
                &key,
                now + MACOS_IDENTITY_FAILURE_TTL - Duration::from_secs(1),
                false,
                &mut runner,
            )
            .is_none()
    );
    assert_eq!(calls.borrow().len(), 1);
    assert!(
        cache
            .lookup_with_runner(&key, now + MACOS_IDENTITY_FAILURE_TTL, false, &mut runner,)
            .is_none()
    );
    assert_eq!(calls.borrow().len(), 2);
}

#[test]
fn metadata_failure_recorded_in_cache_is_not_retried_inside_ten_minutes() {
    let mut cache = MacosSigningIdentityCache::new();
    let key = key("/definitely/missing/example", 0, 0);
    let now = Instant::now();
    cache.record_failure(key.clone(), now);
    let (calls, mut runner) = recording_runner(signed_output());
    assert!(
        cache
            .lookup_with_runner(
                &key,
                now + MACOS_IDENTITY_FAILURE_TTL - Duration::from_secs(1),
                false,
                &mut runner,
            )
            .is_none()
    );
    assert!(calls.borrow().is_empty());
}

#[test]
fn missing_file_probe_has_a_stable_failure_key_without_metadata() {
    let path = format!(
        "/definitely/missing/spacenetmon-mac07-probe-{}",
        std::process::id()
    );
    let (first, first_available) = probe_executable_file_key(&path);
    let (second, second_available) = probe_executable_file_key(&path);
    assert!(!first_available);
    assert!(!second_available);
    assert_eq!(first, second);
    assert_eq!(first.size, 0);
    assert_eq!(first.modified_unix_nanos, i128::MIN);
}

#[test]
fn signing_cache_has_owner_required_capacity() {
    let cache = MacosSigningIdentityCache::new();
    assert_eq!(cache.entries.capacity(), 512);
}

#[test]
fn codesign_output_parser_preserves_existing_identifier_publisher_and_apple_rules() {
    let parsed = parse_macos_codesign_identity(
        "Identifier=com.example.app\nTeamIdentifier=TEAMID\nAuthority=Apple Root CA\n",
    )
    .expect("signed output");
    assert_eq!(parsed.signing_identity, "com.example.app");
    assert_eq!(parsed.publisher, "Apple");
    assert!(parse_macos_codesign_identity("code object is not signed at all").is_none());
}
