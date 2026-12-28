#!/usr/bin/env python3
"""Read-only PF15 documentation/source-shape audit."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
failures: list[str] = []


def read(relative: str) -> str:
    path = ROOT / relative
    if not path.is_file():
        failures.append(f"missing {relative}")
        return ""
    return path.read_text(encoding="utf-8")


def require(text: str, needle: str, where: str) -> None:
    if needle not in text:
        failures.append(f"{where} missing required text: {needle}")


def forbid(text: str, needle: str, where: str) -> None:
    if needle in text:
        failures.append(f"{where} contains forbidden text: {needle}")


control = read("crates/snm-app/src/control.rs")
for needle in [
    '#[cfg(target_os = "linux")]',
    "libc::setpriority(libc::PRIO_PROCESS, 0, 5)",
    '#[cfg(target_os = "macos")]',
    "pthread_set_qos_class_self_np",
    "libc::qos_class_t::QOS_CLASS_UTILITY",
    "linux-per-thread-nice+5",
    "macos-pthread-qos-utility",
    "normal-priority-no-platform-thread-api",
    "linux_background_priority_applies_to_the_calling_thread",
    "priority_mechanism_names_the_platform_contract",
]:
    require(control, needle, "control.rs")
if control.count("libc::qos_class_t::QOS_CLASS_BACKGROUND") != 1:
    failures.append("control.rs must contain exactly one QOS_CLASS_BACKGROUND mapping for the reverse-DNS writer class")
collector = read("crates/snm-app/src/collector.rs")
firewall = read("crates/snm-app/src/firewall_ui.rs")
require(collector, "crate::background_worker_priority()", "collector worker")
if firewall.count("background_worker_priority()") < 3:
    failures.append("firewall status/threat/DNS workers do not all use background_worker_priority")

lib = read("crates/snm-app/src/lib.rs")
require(lib, "background_worker_priority_mechanism", "snm-app library exports")

doc = read("docs/macos-energy-measurement.md")
for needle in [
    "manual measurement procedure",
    "not** runtime evidence",
    "QOS_CLASS_UTILITY",
    "pthread_set_qos_class_self_np",
    "not Grand Central Dispatch",
    "not POSIX/process-wide nice",
    "QOS_CLASS_BACKGROUND` was deliberately not selected for the collector",
    "Network-quiet system baseline",
    "Visible idle",
    "Hidden idle",
    "exactly **120 seconds** (`120000 ms`)",
    "Activity Monitor",
    "Energy Impact",
    "sudo powermetrics --samplers cpu_power,tasks --show-process-energy --show-process-samp-norm -r wakeups -i 120000 -n 1",
    "sudo spindump <PID> 3 10 -onlyTarget -o pf15-CASE-spindump.txt",
    "SPACENETMON_PHASE_PROFILE=1",
    "subject=collector",
    "subject=fw-status",
    "subject=threat-sync",
    "subject=dns-bypass",
    "Privacy cautions",
    "macOS version/build",
    "Power state",
    "Package/CPU power",
    "Thread wakeup breakdown",
    "pre-PF09 reference commit `721e46c`",
    "post-PF14 reference commit `79d8da3`",
    "Exact command output summaries",
    "no macOS energy or CPU result is claimed",
]:
    require(doc, needle, "macOS energy measurement documentation")
for forbidden in [
    "runtime-validated on macOS",
    "proven macOS energy improvement",
    "measured on a MacBook by Devin",
]:
    forbid(doc, forbidden, "macOS energy measurement documentation")

probe_manifest = read(".devin/pf15-qos-probe/Cargo.toml")
probe_lib = read(".devin/pf15-qos-probe/src/lib.rs")
probe_lock = read(".devin/pf15-qos-probe/Cargo.lock")
root_lock = read("Cargo.lock")
root_match = re.search(r'\[\[package\]\]\nname = "libc"\nversion = "([^"]+)"', root_lock)
probe_match = re.search(r'\[\[package\]\]\nname = "libc"\nversion = "([^"]+)"', probe_lock)
if not root_match:
    failures.append("root Cargo.lock libc version not found")
elif f'libc = "={root_match.group(1)}"' not in probe_manifest:
    failures.append(f"probe does not pin the root lock libc version {root_match.group(1)}")
if not probe_match:
    failures.append("probe Cargo.lock libc version not found")
elif root_match and probe_match.group(1) != root_match.group(1):
    failures.append(
        f"probe libc {probe_match.group(1)} does not match root lock libc {root_match.group(1)}"
    )
require(probe_lib, '#[path = "../../../crates/snm-app/src/control.rs"]', "PF15 probe")
require(read(".gitignore"), ".devin/pf15-qos-probe/target/", ".gitignore")

for relative, needles in {
    "README.md": [
        "macOS pthread Utility QoS",
        "docs/macos-energy-measurement.md",
        "no macOS energy numbers are claimed",
    ],
    "REQUIREMENTS.md": [
        "macOS pthread Utility QoS",
        "compile-prepared and not runtime-validated",
        "normal priority rather than using process-wide demotion",
    ],
    "CHANGELOG.md": [
        "macOS pthread Utility QoS",
        "docs/macos-energy-measurement.md",
        "no macOS energy numbers are claimed yet",
    ],
    "AGENTS.md": [
        "QOS_CLASS_UTILITY",
        "not runtime-validated",
        "Windows/FreeBSD remain normal priority",
    ],
    "HANDOVER.md": ["PF15 implementation state"],
}.items():
    text = read(relative)
    for needle in needles:
        require(text, needle, relative)

verify = read(".devin/verify-task.sh")
for needle in [
    'if [ "$ID" = "PF15" ]; then',
    "check-pf15-macos-energy.py",
    "pf15-qos-probe",
    "x86_64-apple-darwin",
]:
    require(verify, needle, "verify-task.sh")

if failures:
    print("PF15 audit FAIL")
    for failure in failures:
        print(f"- {failure}")
    sys.exit(1)

print("PF15 audit PASS")
print("- macOS latency/correctness-sensitive worker QoS uses per-thread pthread Utility, not GCD/process-wide priority; Background is limited to reverse-DNS cache writers")
print("- measurement kit covers baseline/visible/hidden 120-second Activity Monitor and powermetrics evidence")
print("- probe pins the application lockfile libc version and includes the real control.rs implementation")
print("- documentation keeps macOS runtime validation/manual-measurement boundaries explicit")
