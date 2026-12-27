//! Platform-independent support for the expensive identity helper commands used
//! on macOS. The command execution itself is reached only from macOS cfg'd
//! callers, while this logic stays compiled everywhere so Linux tests can
//! exercise the cache, keying, parsing, and command-construction behavior.

use snm_core::cache::LruCache;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

pub const MACOS_IDENTITY_CACHE_ENTRIES: usize = 512;
pub const MACOS_IDENTITY_FAILURE_TTL: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct MacosExecutableFileKey {
    executable_path: String,
    modified_unix_nanos: i128,
    size: u64,
}

impl MacosExecutableFileKey {
    pub fn new(executable_path: &str, modified: Option<SystemTime>, size: u64) -> Self {
        Self {
            executable_path: executable_path.to_string(),
            modified_unix_nanos: modified.map(system_time_unix_nanos).unwrap_or(i128::MIN),
            size,
        }
    }
}

fn system_time_unix_nanos(time: SystemTime) -> i128 {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(duration) => i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX),
        Err(error) => -i128::try_from(error.duration().as_nanos()).unwrap_or(i128::MAX),
    }
}

/// Return the exact executable-file cache key and whether metadata for the
/// path could be stat'ed at all. A missing/unreadable metadata result still
/// has a stable failure key instead of bypassing the cache on every lookup.
pub fn probe_executable_file_key(executable_path: &str) -> (MacosExecutableFileKey, bool) {
    match std::fs::metadata(executable_path) {
        Ok(metadata) => (
            MacosExecutableFileKey::new(executable_path, metadata.modified().ok(), metadata.len()),
            true,
        ),
        Err(_) => (MacosExecutableFileKey::new(executable_path, None, 0), false),
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MacosSigningIdentity {
    pub signing_identity: String,
    pub publisher: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityCommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

pub fn parse_macos_codesign_identity(text: &str) -> Option<MacosSigningIdentity> {
    let mut parsed = MacosSigningIdentity::default();
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("Identifier=") {
            parsed.signing_identity = value.trim().into();
        }
        if let Some(value) = line.strip_prefix("TeamIdentifier=") {
            parsed.publisher = value.trim().into();
        }
        if let Some(value) = line.strip_prefix("Authority=")
            && value.contains("Apple")
        {
            parsed.publisher = "Apple".into();
        }
    }
    if parsed.signing_identity.is_empty() && parsed.publisher.is_empty() {
        None
    } else {
        Some(parsed)
    }
}

/// Build the executable and arguments for an identity helper. When available,
/// macOS `taskpolicy -b` owns demoting the helper command to background
/// priority; otherwise the original command runs unchanged.
pub fn identity_command_spec(
    program: &str,
    args: &[&str],
    use_taskpolicy: bool,
) -> (String, Vec<String>) {
    if !use_taskpolicy {
        return (
            program.to_string(),
            args.iter().map(|arg| (*arg).to_string()).collect(),
        );
    }
    let mut wrapped = Vec::with_capacity(args.len() + 2);
    wrapped.push("-b".to_string());
    wrapped.push(program.to_string());
    wrapped.extend(args.iter().map(|arg| (*arg).to_string()));
    ("taskpolicy".to_string(), wrapped)
}

pub fn taskpolicy_available() -> bool {
    executable_in_path("taskpolicy")
}

fn executable_in_path(name: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|directory| executable_file(&directory.join(name)))
}

fn executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

static MACOS_IDENTITY_COMMAND_MUTEX: Mutex<()> = Mutex::new(());

fn run_serialized_command_output(
    program: &str,
    args: &[String],
) -> Result<IdentityCommandOutput, String> {
    // `Command::output` waits for the child. Holding the mutex for the whole
    // call is intentional: at most one identity helper process is active at a
    // time, rather than merely serializing the spawn syscall itself.
    let _guard = MACOS_IDENTITY_COMMAND_MUTEX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Command::new(program)
        .args(args.iter().map(String::as_str))
        .output()
        .map(|output| IdentityCommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
        .map_err(|error| format!("failed to run {program}: {error}"))
}

/// Run a raw identity helper command through the one-at-a-time mutex and,
/// when present, `taskpolicy -b`.
pub fn run_identity_command_output(
    program: &str,
    args: &[&str],
) -> Result<IdentityCommandOutput, String> {
    let (program, args) = identity_command_spec(program, args, taskpolicy_available());
    run_serialized_command_output(&program, &args)
}

fn run_codesign_lookup(
    key: &MacosExecutableFileKey,
    use_taskpolicy: bool,
    mut run_command: impl FnMut(&str, &[String]) -> Result<IdentityCommandOutput, String>,
) -> Option<MacosSigningIdentity> {
    let raw_args = ["-dv", "--verbose=4", key.executable_path.as_str()];
    let (program, args) = identity_command_spec("codesign", &raw_args, use_taskpolicy);
    match run_command(&program, &args) {
        Ok(output) if output.success => {
            parse_macos_codesign_identity(&format!("{}{}", output.stdout, output.stderr))
        }
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct SigningCacheEntry {
    result: Option<MacosSigningIdentity>,
    checked_at: Instant,
}

pub struct MacosSigningIdentityCache {
    entries: LruCache<MacosExecutableFileKey, SigningCacheEntry>,
}

impl MacosSigningIdentityCache {
    pub fn new() -> Self {
        Self {
            entries: LruCache::new(MACOS_IDENTITY_CACHE_ENTRIES),
        }
    }

    pub fn cached_result(
        &mut self,
        key: &MacosExecutableFileKey,
        now: Instant,
    ) -> Option<Option<MacosSigningIdentity>> {
        let entry = self.entries.get(key)?;
        if entry.result.is_some() {
            return Some(entry.result.clone());
        }
        let failure_is_fresh = now
            .checked_duration_since(entry.checked_at)
            .is_some_and(|elapsed| elapsed < MACOS_IDENTITY_FAILURE_TTL);
        if failure_is_fresh { Some(None) } else { None }
    }

    pub fn record_failure(&mut self, key: MacosExecutableFileKey, now: Instant) {
        if self.cached_result(&key, now).is_some() {
            return;
        }
        self.entries.insert(
            key,
            SigningCacheEntry {
                result: None,
                checked_at: now,
            },
        );
    }

    fn insert_result(
        &mut self,
        key: MacosExecutableFileKey,
        result: Option<MacosSigningIdentity>,
        checked_at: Instant,
    ) {
        self.entries
            .insert(key, SigningCacheEntry { result, checked_at });
    }

    pub fn lookup_with_runner(
        &mut self,
        key: &MacosExecutableFileKey,
        now: Instant,
        use_taskpolicy: bool,
        run_command: impl FnMut(&str, &[String]) -> Result<IdentityCommandOutput, String>,
    ) -> Option<MacosSigningIdentity> {
        if let Some(result) = self.cached_result(key, now) {
            return result;
        }
        let result = run_codesign_lookup(key, use_taskpolicy, run_command);
        self.insert_result(key.clone(), result.clone(), now);
        result
    }
}

impl Default for MacosSigningIdentityCache {
    fn default() -> Self {
        Self::new()
    }
}

fn global_signing_cache() -> &'static Mutex<MacosSigningIdentityCache> {
    static CACHE: OnceLock<Mutex<MacosSigningIdentityCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(MacosSigningIdentityCache::new()))
}

/// Look up code-signing display metadata through the process-wide executable
/// file cache. Positive results live until mtime/size changes the key;
/// unsigned/unreadable failures are retained for ten minutes.
pub fn signing_identity_for_path(executable_path: &str) -> Option<MacosSigningIdentity> {
    if executable_path.trim().is_empty() {
        return None;
    }
    let now = Instant::now();
    let (key, metadata_available) = probe_executable_file_key(executable_path);
    let cached = {
        let mut cache = global_signing_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !metadata_available {
            cache.record_failure(key, now);
            return None;
        }
        cache.cached_result(&key, now)
    };
    if let Some(result) = cached {
        return result;
    }

    // Never hold the cache mutex across the helper subprocess. The command
    // mutex still serializes concurrent helpers; a rare overlapping lookup is
    // idempotent local work and the fresh cache is preferred before insertion.
    let result = run_codesign_lookup(&key, taskpolicy_available(), run_serialized_command_output);
    let completed_at = Instant::now();
    let mut cache = global_signing_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(fresh) = cache.cached_result(&key, completed_at) {
        return fresh;
    }
    cache.insert_result(key, result.clone(), completed_at);
    result
}

#[cfg(test)]
mod tests {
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
}
