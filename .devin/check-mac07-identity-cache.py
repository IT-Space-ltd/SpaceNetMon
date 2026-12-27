#!/usr/bin/env python3
"""Read-only MAC07 static gate for the macOS identity subprocess cache."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "crates" / "snm-app" / "src" / "macos_identity.rs"
IDENTIFY = ROOT / "crates" / "snm-app" / "src" / "identify.rs"
LIB = ROOT / "crates" / "snm-app" / "src" / "lib.rs"
README = ROOT / "README.md"
REQUIREMENTS = ROOT / "REQUIREMENTS.md"
ENERGY = ROOT / "docs" / "macos-energy-measurement.md"
VERIFY = ROOT / ".devin" / "verify-task.sh"

failures = []


def require(condition: bool, message: str) -> None:
    if not condition:
        failures.append(message)


module = MODULE.read_text(encoding="utf-8") if MODULE.exists() else ""
identify = IDENTIFY.read_text(encoding="utf-8")
lib = LIB.read_text(encoding="utf-8")
readme = README.read_text(encoding="utf-8")
requirements = REQUIREMENTS.read_text(encoding="utf-8")
energy = ENERGY.read_text(encoding="utf-8")
verify = VERIFY.read_text(encoding="utf-8")

require("pub mod macos_identity;" in lib, "snm-app library does not compile the platform-independent macOS identity module")
for needle, message in [
    ("pub const MACOS_IDENTITY_CACHE_ENTRIES: usize = 512;", "owner-required 512-entry cache capacity missing"),
    ("pub const MACOS_IDENTITY_FAILURE_TTL: Duration = Duration::from_secs(10 * 60);", "ten-minute failure TTL missing"),
    ("entries: LruCache::new(MACOS_IDENTITY_CACHE_ENTRIES)", "signing cache does not use snm_core LruCache at capacity 512"),
    ("executable_path: String,", "cache key lacks executable path"),
    ("modified_unix_nanos: i128,", "cache key lacks modified time"),
    ("size: u64,", "cache key lacks file size"),
    ("pub struct MacosSigningIdentity", "signing identity/publisher result type missing"),
    ("pub signing_identity: String,", "signing result does not store signing_identity"),
    ("pub publisher: String,", "signing result does not store publisher"),
    ("pub fn probe_executable_file_key", "executable metadata key probe missing"),
    ("pub fn signing_identity_for_path", "production signing cache entry point missing"),
    ("pub fn lookup_with_runner", "fake-command-runner injection point missing"),
    ("static MACOS_IDENTITY_COMMAND_MUTEX: Mutex<()> = Mutex::new(());", "one-at-a-time subprocess mutex missing"),
    ("Command::new(program)", "serialized command spawn missing"),
    ("wrapped.push(\"-b\".to_string());", "taskpolicy -b argument missing"),
    ("wrapped.push(program.to_string());", "taskpolicy does not wrap the original helper program"),
    ("(\"taskpolicy\".to_string(), wrapped)", "taskpolicy command construction missing"),
    ("pub fn taskpolicy_available() -> bool", "taskpolicy existence check missing"),
    ("executable_in_path(\"taskpolicy\")", "taskpolicy PATH probe missing"),
    ("parse_macos_codesign_identity", "platform-independent codesign parser missing"),
]:
    require(needle in module, message)

# The cache must hold the mutex only for in-memory cache access, while the
# separate command mutex serializes the child process for its whole lifetime.
require(
    "Never hold the cache mutex across the helper subprocess" in module,
    "production lookup must not hold the cache mutex across subprocess execution",
)
run_serialized = re.search(
    r"fn run_serialized_command_output[\s\S]*?\n}\n\n/// Run a raw identity helper",
    module,
)
require(run_serialized is not None, "serialized command helper body not found")
if run_serialized:
    body = run_serialized.group(0)
    require(
        body.index("MACOS_IDENTITY_COMMAND_MUTEX") < body.index("Command::new(program)") < body.index(".output()"),
        "command mutex must be held across spawn and output wait",
    )

for needle, message in [
    ("fn identity_command_spec_wraps_with_taskpolicy_only_when_available", "taskpolicy/no-taskpolicy command test missing"),
    ("fn signing_cache_same_key_calls_fake_command_once", "same-key single-subprocess fake-runner test missing"),
    ("fn signing_cache_changed_modified_time_calls_fake_command_again", "changed-mtime retry test missing"),
    ("fn signing_cache_failure_is_not_retried_inside_ten_minutes", "negative-cache TTL test missing"),
    ("fn metadata_failure_recorded_in_cache_is_not_retried_inside_ten_minutes", "unreadable/missing-file negative-cache test missing"),
    ("fn missing_file_probe_has_a_stable_failure_key_without_metadata", "metadata failure key test missing"),
    ("fn signing_cache_has_owner_required_capacity", "capacity test missing"),
]:
    require(needle in module, message)

for forbidden in ["std::thread::spawn", "thread::spawn", "Timer::start", "set_interval"]:
    require(forbidden not in module, f"MAC07 must not add a thread or polling timer ({forbidden})")

require(
    'crate::macos_identity::signing_identity_for_path(&identity.exe_path)' in identify,
    "collect_signing_identity is not wired to the executable-file cache",
)
require(
    'crate::macos_identity::run_identity_command_output("launchctl", &["procinfo", &pid])' in identify,
    "macos_service_identity is not wired through the serialized/taskpolicy command path",
)
require(
    'std::process::Command::new("codesign")' not in identify
    and 'std::process::Command::new("launchctl")' not in identify,
    "identify.rs still spawns codesign/launchctl directly",
)

macos_signing = re.search(
    r"#\[cfg\(target_os = \"macos\"\)\][\s\S]{0,700}?signing_identity_for_path",
    identify,
)
require(macos_signing is not None, "production signing cache call is not reached from cfg(target_os = \"macos\") code")
macos_service = re.search(
    r"#\[cfg\(target_os = \"macos\"\)\]\nfn macos_service_identity[\s\S]{0,900}?run_identity_command_output",
    identify,
)
require(macos_service is not None, "launchctl wiring is not inside the cfg(target_os = \"macos\") service identity function")

for text, name in [(readme, "README.md"), (requirements, "REQUIREMENTS.md"), (energy, "docs/macos-energy-measurement.md")]:
    require("512-entry LRU" in text, f"{name} does not document the bounded identity cache")
    require("ten minutes" in text, f"{name} does not document the failure TTL")
    require("taskpolicy -b" in text, f"{name} does not document background-priority helper execution")
require(
    "not macOS runtime evidence" in readme and "compile/unit-test evidence only" in requirements and "not runtime evidence" in energy,
    "documentation does not preserve the Linux-only evidence boundary",
)
require(
    'if [ "$ID" = "MAC07" ]; then' in verify and "check-mac07-identity-cache.py" in verify,
    "verify-task.sh lacks the MAC07 verification block",
)

if failures:
    print("MAC07 static gate FAILED:", file=sys.stderr)
    for failure in failures:
        print(f"- {failure}", file=sys.stderr)
    sys.exit(1)
print("MAC07 identity subprocess cache static gate PASS")
