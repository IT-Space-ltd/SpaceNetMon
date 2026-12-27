#!/usr/bin/env python3
"""Read-only MAC00 static gate for the GitHub Actions macOS CI contract."""

from pathlib import Path
import re
import sys

try:
    import yaml
except ImportError as exc:  # PyYAML is present in the task verification image.
    raise SystemExit(f"PyYAML is required to parse ci.yml: {exc}")

ROOT = Path(__file__).resolve().parent.parent
CI = ROOT / ".github" / "workflows" / "ci.yml"
HANDOVER = ROOT / "HANDOVER.md"
DOC = ROOT / "docs" / "macos-ci.md"

failures = []


def fail(message: str) -> None:
    failures.append(message)


def require(condition: bool, message: str) -> None:
    if not condition:
        fail(message)


text = CI.read_text(encoding="utf-8")
try:
    workflow = yaml.safe_load(text)
except yaml.YAMLError as exc:
    raise SystemExit(f"ci.yml is not valid YAML: {exc}")

require(isinstance(workflow, dict), "ci.yml must parse as a mapping")
require(
    re.search(r"^on:\s*\[\s*push\s*,\s*pull_request\s*\]\s*$", text, re.MULTILINE)
    is not None,
    "CI must trigger on every push and on pull_request without a branch filter",
)
trigger_text = text.split("\n\npermissions:", 1)[0]
require(
    "branches:" not in trigger_text and "tags:" not in trigger_text,
    "the push trigger must not be restricted to selected branches or tags",
)

env = workflow.get("env", {}) if isinstance(workflow, dict) else {}
require(str(env.get("GIT_DEFAULT_HASH")) == "sha256", "CI must keep GIT_DEFAULT_HASH=sha256")

jobs = workflow.get("jobs", {}) if isinstance(workflow, dict) else {}
for job_name, runner in (("linux", "ubuntu-latest"), ("macos", "macos-latest")):
    job = jobs.get(job_name)
    require(isinstance(job, dict), f"ci.yml must define a {job_name} job")
    if not isinstance(job, dict):
        continue
    require(job.get("runs-on") == runner, f"{job_name} must run on {runner}")

linux = jobs.get("linux", {})
macos = jobs.get("macos", {})
if isinstance(linux, dict) and isinstance(macos, dict):
    linux_timeout = linux.get("timeout-minutes")
    macos_timeout = macos.get("timeout-minutes")
    require(
        isinstance(linux_timeout, int) and linux_timeout > 0,
        "linux must declare a positive timeout-minutes value",
    )
    require(
        linux_timeout == macos_timeout,
        "macos must use the same timeout-minutes value as linux",
    )

    def steps(job):
        return [step for step in job.get("steps", []) if isinstance(step, dict)]

    def run_list(job):
        return [str(step.get("run", "")).strip() for step in steps(job)]

    for job_name, job in (("linux", linux), ("macos", macos)):
        checkout = None
        for step in steps(job):
            if step.get("uses") == "actions/checkout@v4":
                checkout = step
                break
        require(checkout is not None, f"{job_name} must use actions/checkout@v4")
        if checkout is not None:
            require(
                str((checkout.get("with") or {}).get("fetch-depth")) == "0",
                f"{job_name} checkout must keep fetch-depth: 0 for the SHA-256 repository",
            )

    linux_cache_steps = [
        step for step in steps(linux) if "rust-cache" in str(step.get("uses", ""))
    ]
    macos_cache_steps = [
        step for step in steps(macos) if "rust-cache" in str(step.get("uses", ""))
    ]
    require(len(linux_cache_steps) == 1, "linux must declare one shared Rust cache step")
    require(len(macos_cache_steps) == 1, "macos must declare one shared Rust cache step")
    if linux_cache_steps and macos_cache_steps:
        require(
            linux_cache_steps[0].get("uses") == macos_cache_steps[0].get("uses")
            and linux_cache_steps[0].get("with", {}) == macos_cache_steps[0].get("with", {}),
            "macos must use the same Rust cache action/configuration as linux",
        )

    linux_runs = run_list(linux)
    macos_runs = run_list(macos)
    clippy = "cargo clippy --workspace --all-targets -- -D warnings"
    require(clippy in linux_runs, "linux must run the reference clippy command")
    require(clippy in macos_runs, "macos must run the same clippy command as linux")

    required_macos = [
        "cargo check --workspace",
        clippy,
        "cargo test -p snm-fw -p snm-daemon -p snm-dns -p snm-core -p snm-app --no-fail-fast",
        "rustup target add x86_64-apple-darwin",
        "cargo check --target x86_64-apple-darwin",
    ]
    positions = []
    for command in required_macos:
        try:
            positions.append(macos_runs.index(command))
        except ValueError:
            fail(f"macos job is missing required command: {command}")
    if len(positions) == len(required_macos):
        require(
            positions == sorted(positions),
            "macos commands must run in the owner-specified check/clippy/test/target order",
        )

combined_ci = text
require(
    "quality-gate.sh" not in combined_ci,
    "the macOS CI job must not be folded into the Linux-local quality-gate.sh",
)

handover = HANDOVER.read_text(encoding="utf-8")
require(
    "The GitHub Actions macOS job is the gate for macOS code." in handover,
    "HANDOVER.md must state that the GitHub Actions macOS job is the gate for macOS code",
)

require(DOC.is_file(), "docs/macos-ci.md must document the macOS CI gate")
if DOC.is_file():
    doc = DOC.read_text(encoding="utf-8")
    for needle in (
        "cargo check --workspace",
        "cargo clippy --workspace --all-targets -- -D warnings",
        "cargo test -p snm-fw -p snm-daemon -p snm-dns -p snm-core -p snm-app --no-fail-fast",
        "cargo check --target x86_64-apple-darwin",
        "not runtime validation",
    ):
        require(needle in doc, f"docs/macos-ci.md must document: {needle}")

# Regression locks for the exact clippy parity failures observed in the first
# post-MAC00 Linux/macOS CI runs. These are source-shape checks only; they do
# not replace the real cross-platform clippy steps in GitHub Actions.
app_health = ROOT / "crates" / "snm-app" / "src" / "assistant" / "app_health.rs"
facts = ROOT / "crates" / "snm-app" / "src" / "assistant" / "facts.rs"
evaluator = ROOT / "crates" / "snm-app" / "src" / "assistant" / "threats_dns_network_tls.rs"
for path in (app_health, facts, evaluator):
    require(path.is_file(), f"expected clippy regression source is missing: {path}")
if app_health.is_file():
    text = app_health.read_text(encoding="utf-8")
    require(
        "u64::try_from(stats.f_" not in text,
        "app_health statvfs conversion must not repeat the Linux same-type u64 clippy failure",
    )
    require(
        "fn statvfs_count_to_u64<T>" in text and "T: Into<u64>" in text,
        "app_health statvfs conversion must stay portable through the generic integer helper",
    )
if facts.is_file():
    text = facts.read_text(encoding="utf-8")
    require(
        "impl Default for TimestampEvidence" not in text,
        "TimestampEvidence must use the derived Default implementation required by clippy",
    )
    require(
        "#[default]" in text and "Missing," in text,
        "TimestampEvidence::Missing must remain the derived default variant",
    )
if evaluator.is_file():
    text = evaluator.read_text(encoding="utf-8")
    require(
        "named.iter().map(|ip| *ip)" not in text,
        "PB-K04 reverse-DNS input iteration must use copied() rather than map_clone",
    )
    require(
        "named.iter().copied()" in text,
        "PB-K04 reverse-DNS input iteration regression lock is missing copied()",
    )
    require(
        "struct DnsBehaviorEvalContext" in text
        and "context: DnsBehaviorEvalContext<'_>" in text,
        "PB-Y finding emission must keep the grouped context below the clippy argument limit",
    )
    require(
        '.then(|| format!("{app_key}-entry"))' not in text,
        "test catalog-entry construction must not repeat the obfuscated if/else clippy failure",
    )
    require(
        "catalog_entry_name: if !category.is_empty() || !expected.is_empty()" in text,
        "test catalog-entry construction regression lock is missing the explicit if/else",
    )

if failures:
    print("MAC00 CI static gate: FAIL")
    for failure in failures:
        print(f"- {failure}")
    sys.exit(1)

print("MAC00 CI static gate: PASS")
print("- every-push trigger without a branch filter")
print("- macos-latest job check/clippy/selected tests/x86_64 target check")
print("- shared Linux/macOS cache action and timeout")
print("- SHA-256 checkout settings preserved")
print("- HANDOVER.md and docs/macos-ci.md documentation present")
print("- exact observed clippy regression source shapes locked")
