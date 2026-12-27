#!/usr/bin/env python3
"""Read-only MAC08 static gate for unsigned macOS install docs and ad-hoc signing."""

from pathlib import Path
import sys

try:
    import yaml
except ImportError as exc:  # PyYAML is present in the task verification image.
    raise SystemExit(f"PyYAML is required to parse release.yml: {exc}")

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"
VALIDATION = ROOT / "docs" / "platform-validation.md"
VERIFY = ROOT / ".devin" / "verify-task.sh"
APPROVAL = ROOT / ".devin" / "task-inputs" / "macos" / "02-MAC-STRINGS-APPROVAL.md"

failures = []


def require(condition: bool, message: str) -> None:
    if not condition:
        failures.append(message)


readme = README.read_text(encoding="utf-8")
release = RELEASE.read_text(encoding="utf-8")
try:
    release_workflow = yaml.safe_load(release)
except yaml.YAMLError as exc:
    raise SystemExit(f"release.yml is not valid YAML: {exc}")
validation = VALIDATION.read_text(encoding="utf-8")
verify = VERIFY.read_text(encoding="utf-8")
approval = APPROVAL.read_text(encoding="utf-8")
try:
    section_start = approval.index("### Installing on macOS (unsigned build)")
    section_end = approval.index("Add a test or gate", section_start)
    EXPECTED_SECTION = approval[section_start:section_end]
except ValueError:
    EXPECTED_SECTION = ""
    failures.append("owner approval file does not contain the complete frozen MAC08 README section")

require(
    readme.count(EXPECTED_SECTION) == 1,
    "README.md does not contain the exact frozen MAC08 unsigned-install section exactly once",
)
require(
    readme.count("### Installing on macOS (unsigned build)") == 1,
    "README.md must contain the exact MAC08 section heading exactly once",
)
if EXPECTED_SECTION in readme:
    section_at = readme.index(EXPECTED_SECTION)
    macos_at = readme.find("### macOS")
    linux_at = readme.find("### Linux")
    require(
        macos_at != -1 and macos_at < section_at,
        "the frozen MAC08 section is not positioned under the macOS install heading",
    )
    require(
        linux_at != -1 and section_at < linux_at,
        "the frozen MAC08 section is not positioned before the Linux install section",
    )
require(
    "Because the bundle is unsigned, the first launch may require right-click" not in readme,
    "README.md still carries the superseded vague unsigned-launch sentence",
)
require(
    "Developer ID" not in readme,
    "README.md must not add Developer ID instructions",
)

sign_daemon = 'codesign --force --sign - "$app/Contents/MacOS/spacenetmond"'
sign_app_binary = 'codesign --force --sign - "$app/Contents/MacOS/spacenetmon"'
sign_bundle = 'codesign --force --sign - "$app"'
verify_bundle = 'codesign --verify --strict --verbose=2 "$app"'
require(isinstance(release_workflow, dict), "release.yml must parse as a mapping")
jobs = release_workflow.get("jobs", {}) if isinstance(release_workflow, dict) else {}
macos_build = jobs.get("macos-build", {}) if isinstance(jobs, dict) else {}
macos_steps = macos_build.get("steps", []) if isinstance(macos_build, dict) else []
bundle_steps = [
    step
    for step in macos_steps
    if isinstance(step, dict) and step.get("name") == "Create universal app bundle and DMG"
]
require(len(bundle_steps) == 1, "release workflow must have exactly one macOS bundle packaging step")
bundle_step = bundle_steps[0].get("run", "") if len(bundle_steps) == 1 else ""
require(isinstance(bundle_step, str) and bool(bundle_step), "macOS bundle packaging step must have a run script")
if not isinstance(bundle_step, str):
    bundle_step = ""
for needle, message in [
    (sign_daemon, "bundle step does not ad-hoc sign the daemon payload"),
    (sign_app_binary, "bundle step does not ad-hoc sign the GUI executable"),
    (sign_bundle, "bundle step does not ad-hoc sign the app bundle without --deep"),
    (verify_bundle, "bundle step lacks the strict bundle verification command"),
]:
    require(needle in bundle_step, message)
positions = [bundle_step.find(needle) for needle in [sign_daemon, sign_app_binary, sign_bundle, verify_bundle]]
require(
    all(position != -1 for position in positions)
    and positions[0] < positions[1] < positions[2] < positions[3],
    "release workflow must sign both binaries, then sign the bundle, then verify it in that order",
)
require(
    'codesign --force --deep --sign - "$app"' not in release and "--deep" not in bundle_step,
    "release workflow still uses forbidden codesign --deep bundle signing",
)
for forbidden in ["notarytool", "xcrun notarytool", "stapler staple", "Developer ID"]:
    require(
        forbidden.lower() not in release.lower(),
        f"release workflow contains forbidden Developer ID/notarization machinery: {forbidden}",
    )
verify_prefix = bundle_step.split(verify_bundle, 1)[0] if verify_bundle in bundle_step else ""
require(
    bool(verify_prefix) and "set -euo pipefail" in verify_prefix,
    "strict codesign verification is not inside the fail-fast bundle packaging step",
)

require(
    "Current release artifacts are ad-hoc signed and are not notarized by Apple." in validation,
    "docs/platform-validation.md does not disclose the ad-hoc unsigned-release evidence boundary",
)
require(
    "use properly signed/notarized artifacts" not in validation,
    "docs/platform-validation.md still requires unavailable signed/notarized release artifacts",
)
require(
    "codesign --verify --strict --verbose=2" in validation,
    "docs/platform-validation.md does not require recording strict codesign verification",
)
require(
    "M-01-gatekeeper.txt" in validation and "rather than disabling Gatekeeper" in validation,
    "docs/platform-validation.md does not preserve the manual unsigned-build Gatekeeper oracle",
)
require(
    'if [ "$ID" = "MAC08" ]; then' in verify and "check-mac08-signing.py" in verify,
    "verify-task.sh lacks the MAC08 verification block",
)

if failures:
    print("MAC08 static gate FAILED:", file=sys.stderr)
    for failure in failures:
        print(f"- {failure}", file=sys.stderr)
    sys.exit(1)
print("MAC08 unsigned-install/signing static gate PASS")
