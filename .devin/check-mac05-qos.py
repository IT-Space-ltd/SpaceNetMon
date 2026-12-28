#!/usr/bin/env python3
"""Read-only MAC05 static gate for macOS worker QoS wiring."""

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


def require(condition: bool, message: str) -> None:
    if not condition:
        failures.append(message)


def require_text(text: str, needle: str, where: str) -> None:
    if needle not in text:
        failures.append(f"{where} missing required text: {needle}")


control = read("crates/snm-app/src/control.rs")
collector = read("crates/snm-app/src/collector.rs")
scorecard = read("crates/snm-app/src/scorecard/ui_glue.rs")
lib = read("crates/snm-app/src/lib.rs")
energy = read("docs/macos-energy-measurement.md")
readme = read("README.md")
requirements = read("REQUIREMENTS.md")
changelog = read("CHANGELOG.md")
agents = read("AGENTS.md")
handover = read("HANDOVER.md")
verify = read(".devin/verify-task.sh")
ci = read(".github/workflows/ci.yml")

for needle, message in [
    ("pub enum WorkerQosClass", "platform-independent worker QoS class type missing"),
    ("Utility,", "WorkerQosClass::Utility missing"),
    ("Background,", "WorkerQosClass::Background missing"),
    ('#[cfg(target_os = "macos")]\npub fn set_background_qos', "macOS set_background_qos implementation missing"),
    ("WorkerQosClass::Utility => libc::qos_class_t::QOS_CLASS_UTILITY", "Utility mapping missing"),
    ("WorkerQosClass::Background => libc::qos_class_t::QOS_CLASS_BACKGROUND", "Background mapping missing"),
    ("pthread_set_qos_class_self_np(class, 0)", "thread-local pthread QoS call with relative priority 0 missing"),
    ('#[cfg(not(target_os = "macos"))]\npub fn set_background_qos', "non-macOS set_background_qos no-op missing"),
    ("set_background_qos(WorkerQosClass::Utility)", "existing macOS worker-priority path does not delegate Utility selection to the small hook"),
    ("libc::setpriority(libc::PRIO_PROCESS, 0, 5)", "existing Linux per-thread nice +5 mechanism changed or missing"),
    ("linux_macos_qos_hook_is_a_noop", "Linux regression test proving the QoS hook is a no-op is missing"),
]:
    require_text(control, needle, "control.rs")

background_total = 0
for path in (ROOT / "crates").rglob("*.rs"):
    background_total += path.read_text(encoding="utf-8").count("QOS_CLASS_BACKGROUND")
require(background_total == 1, "QOS_CLASS_BACKGROUND must have exactly one mapping in workspace Rust sources")
require(
    re.search(
        r'#\[cfg\(not\(target_os = "macos"\)\)\]\npub fn set_background_qos\(_class: WorkerQosClass\) \{\}',
        control,
    )
    is not None,
    "non-macOS set_background_qos body is not empty as owner-required",
)

require_text(
    lib,
    "WorkerQosClass",
    "snm-app library exports",
)
require_text(
    lib,
    "set_background_qos",
    "snm-app library exports",
)

require_text(
    collector,
    "crate::background_worker_priority()",
    "collector worker",
)
reverse_match = re.search(
    r'\.name\("snm-dns-reverse"\.into\(\)\)\s*\.spawn\(move \|\| \{\s*crate::set_background_qos\(crate::WorkerQosClass::Background\);\s*while let Ok\(ip\) = rx\.recv\(\)',
    collector,
)
require(
    reverse_match is not None,
    "reverse-DNS cache writer does not request Background QoS as the first worker action",
)

scorecard_match = re.search(
    r'\.name\("snm-scorecard"\.into\(\)\)\s*\.spawn\(move \|\| \{\s*crate::set_background_qos\(crate::WorkerQosClass::Utility\);\s*let mut resources',
    scorecard,
)
require(
    scorecard_match is not None,
    "Scorecard worker does not request Utility QoS as the first worker action",
)

for text, name in [
    (energy, "docs/macos-energy-measurement.md"),
    (readme, "README.md"),
    (requirements, "REQUIREMENTS.md"),
    (changelog, "CHANGELOG.md"),
]:
    require_text(text, "energy benefit is unmeasured", name)
    require_text(text, "no runtime benefit", name)

for needle in [
    "QOS_CLASS_UTILITY",
    "QOS_CLASS_BACKGROUND",
    "pthread_set_qos_class_self_np",
    "not Grand Central Dispatch",
    "owner decided on 2026-12-28 to skip the MAC05 before/after measurement",
    "no separate writer thread",
    "reverse-DNS cache writer",
    "no-op outside macOS",
]:
    require_text(energy, needle, "docs/macos-energy-measurement.md")

for forbidden, name in [
    ("proven macOS energy improvement", "documentation"),
    ("measured runtime benefit", "documentation"),
    ("runtime-validated on macOS", "documentation"),
]:
    for text in [energy, readme, requirements, changelog, agents, handover]:
        require(forbidden not in text, f"{name} contains forbidden claim: {forbidden}")

require_text(agents, "QOS_CLASS_BACKGROUND` remains intentionally too aggressive", "AGENTS.md")
require_text(agents, "non-macOS hook is a no-op", "AGENTS.md")
require_text(handover, "MAC05 implementation state", "HANDOVER.md")
require_text(handover, "no separate daemon query-log writer thread", "HANDOVER.md")
require_text(verify, 'if [ "$ID" = "MAC05" ]; then', "verify-task.sh")
require_text(verify, "check-mac05-qos.py", "verify-task.sh")
require_text(verify, "pf15-qos-probe", "verify-task.sh")
require_text(ci, "runs-on: macos-latest", "GitHub Actions macOS job")
require_text(ci, "cargo check --workspace", "GitHub Actions macOS job")
require_text(ci, "cargo test -p snm-fw -p snm-daemon -p snm-dns -p snm-core -p snm-app", "GitHub Actions macOS job")

if failures:
    print("MAC05 QoS static gate FAILED:", file=sys.stderr)
    for failure in failures:
        print(f"- {failure}", file=sys.stderr)
    sys.exit(1)

print("MAC05 QoS static gate PASS")
print("- collector/firewall/sync workers keep the existing Utility path")
print("- Scorecard requests macOS Utility QoS and reverse-DNS cache writers request Background QoS")
print("- non-macOS behavior is documented and tested as a no-op; no energy benefit is claimed")
