#!/usr/bin/env python3
"""Read-only CAT11 catalog refresh-cadence, release-asset, and import-validation gate."""

import re
import sqlite3
import sys
from pathlib import Path

try:
    import yaml
except ImportError as exc:
    raise SystemExit(f"PyYAML is required to parse release.yml: {exc}")

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/release.yml"
README = ROOT / "README.md"
HANDOVER = ROOT / "HANDOVER.md"
CONTRIBUTING = ROOT / "docs/catalog-contributing.md"
CATALOG_RS = ROOT / "crates/snm-app/src/catalog.rs"
CATALOG = ROOT / "crates/snm-app/assets/catalog.sqlite"
CCBYSA = ROOT / "crates/snm-app/assets/catalog-ccbysa.sqlite"
TASKS = ROOT / ".devin/SpaceNetMon-Task.md"

errors = []


def fail(message):
    errors.append(message)


def require_text(path, needle, label):
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as err:
        fail(f"{label}: cannot read {path.relative_to(ROOT)}: {err}")
        return ""
    if needle not in text:
        fail(f"{label}: missing required text {needle!r}")
    return text


workflow = require_text(WORKFLOW, "catalog_version: ${{ steps.meta.outputs.catalog_version }}", "release workflow")
for needle in (
    "SELECT value FROM meta WHERE key='catalog_version'",
    "printf 'catalog_version=%s\\n' \"$catalog_version\" >> \"$GITHUB_OUTPUT\"",
    'catalog_version="${{ needs.prepare.outputs.catalog_version }}"',
    'catalog_asset="catalog-${catalog_version}.sqlite"',
    'cp crates/snm-app/assets/catalog.sqlite "final-assets/${catalog_asset}"',
    'sha256sum "${catalog_asset}" > "${catalog_asset}.sha256"',
    'sha256sum -c "${catalog_asset}.sha256"',
    'sha256sum NetMoninstall.exe spacenetmon-* catalog-*.sqlite > SHA256SUMS.txt',
    '`catalog-${{ needs.prepare.outputs.catalog_version }}.sqlite` plus `catalog-${{ needs.prepare.outputs.catalog_version }}.sqlite.sha256`',
    'final-assets/* \\',
):
    if needle not in workflow:
        fail(f"release workflow: missing required catalog asset wiring {needle!r}")

if "\t" in workflow:
    fail("release workflow: tab characters are not valid YAML indentation")
try:
    release_workflow = yaml.safe_load(workflow)
except yaml.YAMLError as exc:
    release_workflow = None
    fail(f"release workflow: invalid YAML: {exc}")
if not isinstance(release_workflow, dict):
    fail("release workflow: top-level YAML value is not a mapping")
    jobs = {}
else:
    jobs = release_workflow.get("jobs", {})
prepare = jobs.get("prepare", {}) if isinstance(jobs, dict) else {}
publish = jobs.get("publish", {}) if isinstance(jobs, dict) else {}
prepare_outputs = prepare.get("outputs", {}) if isinstance(prepare, dict) else {}
if prepare_outputs.get("catalog_version") != "${{ steps.meta.outputs.catalog_version }}":
    fail("release workflow: prepare job does not output catalog_version")
prepare_steps = prepare.get("steps", []) if isinstance(prepare, dict) else []
meta_runs = [
    step.get("run", "")
    for step in prepare_steps
    if isinstance(step, dict) and step.get("name") == "Resolve and validate release version"
]
if len(meta_runs) != 1:
    fail("release workflow: expected exactly one release-version metadata step")
    meta_script = ""
else:
    meta_script = meta_runs[0]
for needle in (
    "SELECT value FROM meta WHERE key='catalog_version'",
    "printf 'catalog_version=%s\\n' \"$catalog_version\" >> \"$GITHUB_OUTPUT\"",
):
    if needle not in meta_script:
        fail(f"release workflow: metadata step lacks {needle!r}")
publish_steps = publish.get("steps", []) if isinstance(publish, dict) else []
assemble_runs = [
    step.get("run", "")
    for step in publish_steps
    if isinstance(step, dict) and step.get("name") == "Assemble final release assets"
]
if len(assemble_runs) != 1:
    fail("release workflow: expected exactly one final release asset assembly step")
    assemble_script = ""
else:
    assemble_script = assemble_runs[0]
for needle in (
    'catalog_version="${{ needs.prepare.outputs.catalog_version }}"',
    'catalog_asset="catalog-${catalog_version}.sqlite"',
    'cp crates/snm-app/assets/catalog.sqlite "final-assets/${catalog_asset}"',
    'sha256sum "${catalog_asset}" > "${catalog_asset}.sha256"',
    'sha256sum -c "${catalog_asset}.sha256"',
):
    if needle not in assemble_script:
        fail(f"release workflow: asset assembly step lacks {needle!r}")

readme = require_text(README, "Release automation publishes the primary catalog as a standalone `catalog-<version-date>.sqlite` asset", "README")
for needle in (
    "sha256sum -c catalog-<version-date>.sqlite.sha256",
    "shasum -a 256 -c catalog-<version-date>.sqlite.sha256",
    "Get-FileHash .\\catalog-<version-date>.sqlite -Algorithm SHA256",
    "**Settings → Data & storage → Import offline catalog**",
    "unknown schema is refused before anything is copied",
    "imported-catalog.sqlite",
    "does not upload data",
):
    if needle not in readme:
        fail(f"README: missing import instruction/safety text {needle!r}")

for path, label in ((HANDOVER, "HANDOVER"), (CONTRIBUTING, "catalog contributing guide")):
    text = require_text(path, "refresh checklist", label)
    if "Quarterly" not in text:
        fail(f"{label}: missing quarterly refresh heading")
    for needle in (
        "180-day",
        "catalog_version",
        "cargo run -p snm-app --bin catalog-builder",
        ".devin/check-catalog-final.sh",
        "catalog-<version-date>.sqlite",
        "catalog-<version-date>.sqlite.sha256",
    ):
        if needle not in text:
            fail(f"{label}: quarterly checklist lacks {needle!r}")

tasks = require_text(
    TASKS,
    "all seven expected assets present (NetMoninstall.exe, macos-universal.dmg, linux-universal.zip, freebsd zip, catalog-<version-date>.sqlite, catalog-<version-date>.sqlite.sha256, SHA256SUMS.txt)",
    "task queue RELEASE02 detail",
)
if "all five artifacts present (NetMoninstall.exe, macos-universal.dmg" in tasks:
    fail("task queue RELEASE02 detail still expects the pre-CAT11 five-asset release shape")

source = require_text(CATALOG_RS, "fn copy_validated_catalog_file", "catalog import source")
match = re.search(
    r"fn copy_validated_catalog_file\(.*?\n}\n\npub fn import_catalog_file",
    source,
    re.DOTALL,
)
if not match:
    fail("catalog import source: cannot isolate copy_validated_catalog_file body")
else:
    body = match.group(0)
    validate_at = body.find("validate_catalog_file(path)?;")
    copy_at = body.find("std::fs::copy(path, destination)")
    if validate_at < 0 or copy_at < 0 or validate_at > copy_at:
        fail("catalog import source: validation does not precede the destination copy")
for needle in (
    "import_catalog_file_rejects_unknown_schema_before_copying",
    "import_catalog_file_rejects_checksum_corruption_before_copying",
    "assert!(!destination.exists());",
):
    if needle not in source:
        fail(f"catalog import source: missing regression-test marker {needle!r}")

version_values = []
for label, path in (("primary", CATALOG), ("CC BY-SA", CCBYSA)):
    if not path.is_file():
        fail(f"{label} catalog artifact is missing")
        continue
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            row = conn.execute("SELECT value FROM meta WHERE key='catalog_version'").fetchone()
        finally:
            conn.close()
    except sqlite3.Error as err:
        fail(f"{label} catalog artifact metadata cannot be read: {err}")
        continue
    value = row[0] if row else ""
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        fail(f"{label} catalog_version is {value!r}, expected YYYY-MM-DD")
    version_values.append(value)
if len(version_values) == 2 and version_values[0] != version_values[1]:
    fail(
        "primary and CC BY-SA catalog_version values differ: "
        f"{version_values[0]!r} versus {version_values[1]!r}"
    )

if errors:
    print("CAT11 gate FAIL", file=sys.stderr)
    for message in errors:
        print(f"- {message}", file=sys.stderr)
    sys.exit(1)

print(
    "CAT11 gate PASS: quarterly checklist, release asset/checksum wiring, "
    "import instructions, validation-before-copy tests, and catalog version metadata"
)
