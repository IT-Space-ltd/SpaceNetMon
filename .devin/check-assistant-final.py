#!/usr/bin/env python3
"""QL07 deterministic Assistant final-gate preflight and artifact audits.

The checks in this file are deliberately read-only. They do not replace the
compile/test/runtime steps in assistant-final-quality-gate.sh; they prove that
queue state, documentation, packaging wiring, offline payloads, and the removed
model surface are explicit and consistent before/after those heavyweight steps.
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNNABLE_STATUSES = {"pending", "in_progress", "verify", "finalize"}
ASSISTANT_ROW = re.compile(r"^(?:AI-GATE|AI\d+|DT\d+)$")


class Audit:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.notes: list[str] = []

    def fail(self, message: str) -> None:
        self.errors.append(message)

    def note(self, message: str) -> None:
        self.notes.append(message)

    def finish(self, label: str) -> int:
        if self.errors:
            print(f"{label}: FAIL", file=sys.stderr)
            for item in self.errors:
                print(f"- {item}", file=sys.stderr)
            return 1
        print(f"{label}: PASS")
        for item in self.notes:
            print(item)
        return 0


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def task_rows() -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    for line in read(".devin/SpaceNetMon-Task.md").splitlines():
        if line.startswith("## Task details"):
            break
        text = line.strip()
        if not (text.startswith("|") and text.endswith("|")):
            continue
        cells = [cell.strip() for cell in text.strip("|").split("|")]
        if len(cells) == 5 and cells[0] not in {"ID", "----"} and not cells[0].startswith("---"):
            rows[cells[0]] = cells
    return rows


def queue_preflight(audit: Audit) -> None:
    rows = task_rows()
    ql07 = rows.get("QL07")
    if ql07 is None:
        audit.fail("QL07 row is missing")
    elif ql07[2] not in {"in_progress", "verify", "finalize"}:
        audit.fail(f"QL07 has unexpected verification-time status {ql07[2]!r}")

    for row_id, cells in sorted(rows.items()):
        if ASSISTANT_ROW.fullmatch(row_id) and cells[2] in RUNNABLE_STATUSES:
            audit.fail(f"runnable Assistant row {row_id} remains {cells[2]}")

    if rows.get("AI-GATE", [None, None, "missing"])[2] != "done":
        audit.fail("AI-GATE owner decision row is not done")
    if rows.get("AI16", [None, None, "missing"])[2] != "done":
        audit.fail("AI16 deterministic closeout row is not done")

    required_done = [f"DT{number:02d}" for number in range(1, 14)] + ["DT18"]
    for row_id in required_done:
        status = rows.get(row_id, [None, None, "missing"])[2]
        if status != "done":
            audit.fail(f"mandatory deterministic Assistant prerequisite {row_id} is {status}, not done")

    explicit_terminal_gaps: list[str] = []
    for row_id in ("DT14", "DT15", "DT16", "DT17"):
        cells = rows.get(row_id)
        if cells is None:
            audit.fail(f"{row_id} row is missing")
            continue
        status, notes = cells[2], cells[4]
        if status == "done":
            audit.note(f"assistant-terminal-row {row_id}=done")
            continue
        if status not in {"blocked", "blocked-manual"}:
            audit.fail(f"{row_id} is neither done nor an explicit terminal blocked state (status {status})")
            continue
        lowered = notes.lower()
        if len(notes) < 120 or "owner" not in lowered or "wording" not in lowered:
            audit.fail(f"{row_id} terminal notes do not preserve the exact owner-wording blocker")
        if row_id == "DT14":
            if status != "blocked-manual" or "dt14-review" not in lowered:
                audit.fail("DT14 must remain blocked-manual with the exact dt14-review owner package identified")
        elif "dt14" not in lowered:
            audit.fail(f"{row_id} terminal notes do not identify the DT14 dependency")
        explicit_terminal_gaps.append(f"{row_id}={status}")
    if explicit_terminal_gaps:
        audit.note(
            "explicit-terminal-assistant-gaps: "
            + ", ".join(explicit_terminal_gaps)
            + " (terminal owner-wording blockers; not hidden and not runnable queue rows)"
        )


def no_model_surface(audit: Audit) -> None:
    forbidden_packages = {
        "candle",
        "candle-core",
        "candle-nn",
        "candle-transformers",
        "tokenizers",
        "snm-ai",
        "snm-ai-helper",
        "assistant-engine",
        "hf-hub",
        "ort",
        "tch",
    }
    lock_names = set(re.findall(r'(?m)^name = "([^"]+)"', read("Cargo.lock")))
    present = sorted(lock_names & forbidden_packages)
    if present:
        audit.fail(f"forbidden model/runtime packages remain in Cargo.lock: {', '.join(present)}")

    dependency_key = re.compile(
        r"(?m)^\s*(candle(?:-[\w]+)?|tokenizers|snm-ai|snm-ai-helper|assistant-engine|hf-hub|ort|tch)\s*="
    )
    for manifest in sorted(ROOT.glob("crates/*/Cargo.toml")) + [ROOT / "Cargo.toml"]:
        if not manifest.is_file():
            continue
        match = dependency_key.search(manifest.read_text(encoding="utf-8"))
        if match:
            audit.fail(f"forbidden model/runtime dependency key remains in {manifest.relative_to(ROOT)}: {match.group(1)}")

    assistant_runtime = re.compile(
        r"\b(?:ureq|reqwest|tokio|TcpStream|UdpSocket|download_model|candle|tokenizers)\b",
        re.IGNORECASE,
    )
    assistant_dir = ROOT / "crates/snm-app/src/assistant"
    for path in sorted(assistant_dir.rglob("*.rs")):
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if assistant_runtime.search(line):
                audit.fail(f"forbidden runtime/network reference in {path.relative_to(ROOT)}:{line_number}")

    for relative in (
        "models",
        "models.json",
        "tools/quantize-model.sh",
        "crates/snm-ai",
        "crates/snm-ai-helper",
    ):
        if (ROOT / relative).exists():
            audit.fail(f"removed model/helper path still exists: {relative}")

    archive = read("docs/archive/model-evaluation/README.md")
    for needle in (
        "historical evidence only",
        "not application runtime code",
        "not part of CI",
        "model path was closed",
        "Deterministic playbook cards are therefore the only source",
    ):
        if needle not in archive:
            audit.fail(f"model-evaluation archive is missing explicit historical-boundary text: {needle}")


def documentation_consistency(audit: Audit) -> None:
    requirements = {
        "docs/assistant.md": (
            "does not use a cloud service, language model, helper inference process, model package, or model download",
            "There is no telemetry or upload channel",
            "Eight original cards remain deferred after DT24, while PB-T08 and PB-T11 are retired duplicates rather than deferred gaps; after DT26b the six PB-Y01 through PB-Y06 batch-3 DNS cards are implemented, while the other 13 batch-3 cards remain pending evaluator wiring rather than implemented coverage. The Catalog group is active for the five DT15 cards, the Baseline group for two DT16 cards, and the Purpose group for three DT16 informational cards; Protocol/Hygiene settings groups remain honest no-op filters",
            "Linux compile/unit/Xvfb evidence",
        ),
        "README.md": (
            "179 embedded owner-approved cards: 156 implemented deterministic kinds, 2 retired duplicates, 13 batch-3 cards pending evaluator wiring, and 8 original cards still deferred",
            "There is no helper executable, inference runtime, model download/removal control",
            "Historical FLAN-T5 evaluation evidence is archived in `docs/archive/model-evaluation/`",
        ),
        "REQUIREMENTS.md": (
            "no telemetry, chat, cloud assistance, language-model runtime, helper process, model download",
            "exactly 179 embedded owner-approved cards, 156 implemented deterministic evaluator kinds, 2 retired duplicates, 13 batch-3 cards pending evaluator wiring, and the 8 original cards still deferred",
            "Linux Xvfb Assistant budget evidence",
        ),
        "crates/snm-app/src/help_format.rs": (
            "179 embedded owner-approved cards: 156 implemented deterministic kinds, 2 retired duplicates, 13 batch-3 cards pending evaluator wiring, and 8 original cards still deferred",
            "does not start a model helper, infer with a language model, download model files, use a network service",
        ),
    }
    for relative, needles in requirements.items():
        text = read(relative)
        for needle in needles:
            if needle not in text:
                audit.fail(f"{relative} is missing required deterministic-Assistant documentation text: {needle}")

    coverage = read("docs/assistant-coverage-report.md")
    expected_counts = {
        "Embedded owner-approved cards": 179,
        "Implemented deterministic evaluator kinds": 156,
        "Retired duplicate cards not evaluated": 2,
        "Deferred cards with exact missing facts": 8,
        "Batch-3 cards pending evaluator wiring": 13,
    }
    for label, expected in expected_counts.items():
        match = re.search(r"\| " + re.escape(label) + r" \| (\d+) \|", coverage)
        if not match:
            audit.fail(f"coverage report is missing count row: {label}")
        elif int(match.group(1)) != expected:
            audit.fail(f"coverage report count for {label} is {match.group(1)}, expected {expected}")
    if "The Baseline group contains PB-B03/PB-B04 and the Purpose group contains PB-U01/PB-U02/PB-U03 from DT16" not in coverage:
        audit.fail("coverage report does not expose the implemented DT16 baseline/purpose inventory")
    if "hygiene row DT17 is done as deferred" not in coverage:
        audit.fail("coverage report does not expose the DT17 done-as-deferred boundary")
    audit.note("coverage-summary: cards=179 implemented_kinds=156 retired_duplicates=2 deferred_original_cards=8 batch3_pending_wiring=13")


def release_workflow_audit(audit: Audit) -> None:
    release = read(".github/workflows/release.yml")

    def section(start: str, end: str) -> str:
        start_token = f"\n  {start}:"
        end_token = f"\n  {end}:"
        try:
            begin = release.index(start_token)
            finish = release.index(end_token, begin + len(start_token))
        except ValueError:
            audit.fail(f"release workflow section missing or unordered: {start}")
            return ""
        return release[begin:finish]

    linux = section("package-linux", "windows-build")
    for needle in (
        'catalog.sqlite crates/snm-app/assets/catalog-ccbysa.sqlite "$stage/catalog/"',
        'crates/snm-app/assets/catalog-licenses/* "$stage/catalog-licenses/"',
        "grep -F 'catalog/catalog.sqlite'",
        "grep -F 'catalog/catalog-ccbysa.sqlite'",
        'test -s "$outdir/spacenetmon-${version}-linux-universal.zip"',
    ):
        if needle not in linux:
            audit.fail(f"Linux release packaging is missing catalog/artifact assertion: {needle}")

    windows = section("windows-build", "macos-build")
    for needle in (
        'Copy-Item crates/snm-app/assets/catalog.sqlite "$payload/assets/catalog.sqlite"',
        'Copy-Item crates/snm-app/assets/catalog-ccbysa.sqlite "$payload/assets/catalog-ccbysa.sqlite"',
        'Copy-Item crates/snm-app/assets/catalog-licenses/* "$payload/catalog-licenses/"',
        'if (!(Test-Path "$payload/assets/catalog.sqlite"))',
        'if (!(Test-Path "$payload/assets/catalog-ccbysa.sqlite"))',
        "Get-Item dist/windows/NetMoninstall.exe | Format-List Name,Length,FullName",
    ):
        if needle not in windows:
            audit.fail(f"Windows release packaging is missing catalog/artifact assertion: {needle}")

    macos = section("macos-build", "freebsd-build")
    for needle in (
        'catalog.sqlite crates/snm-app/assets/catalog-ccbysa.sqlite "$app/Contents/Resources/catalog/"',
        'crates/snm-app/assets/catalog-licenses/* "$app/Contents/Resources/catalog-licenses/"',
        'test -s "$app/Contents/Resources/catalog/catalog.sqlite"',
        'test -s "$app/Contents/Resources/catalog/catalog-ccbysa.sqlite"',
        'test -s "$root/release/spacenetmon-${version}-macos-universal.dmg"',
    ):
        if needle not in macos:
            audit.fail(f"macOS release packaging is missing catalog/artifact assertion: {needle}")

    freebsd = section("freebsd-build", "publish")
    for needle in (
        'catalog.sqlite crates/snm-app/assets/catalog-ccbysa.sqlite "$stage/catalog/"',
        'crates/snm-app/assets/catalog-licenses/* "$stage/catalog-licenses/"',
        "grep -F 'catalog/catalog.sqlite'",
        "grep -F 'catalog/catalog-ccbysa.sqlite'",
        'test -s "$outdir/spacenetmon-${version}-freebsd-x86_64.zip"',
    ):
        if needle not in freebsd:
            audit.fail(f"FreeBSD release packaging is missing catalog/artifact assertion: {needle}")

    packaging_and_ci = [ROOT / ".github/workflows/release.yml", ROOT / ".github/workflows/ci.yml"]
    packaging_and_ci.extend(path for path in (ROOT / "packaging").rglob("*") if path.is_file())
    artifact_reference = re.compile(r"\b(?:spacenetmon-ai|snm-ai|assistant-engine|models\.json|flan-t5)\b", re.IGNORECASE)
    for path in packaging_and_ci:
        if not path.is_file():
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            continue
        for line_number, line in enumerate(lines, 1):
            if artifact_reference.search(line):
                audit.fail(f"model/helper artifact reference in CI/packaging file {path.relative_to(ROOT)}:{line_number}")

    for installer in ("packaging/linux/install.sh", "packaging/freebsd/install.sh"):
        text = read(installer)
        for filename in ("catalog.sqlite", "catalog-ccbysa.sqlite"):
            if filename not in text:
                audit.fail(f"{installer} does not install {filename}")
    nsis = read("packaging/windows/spacenetmon-installer.nsi")
    if 'File /r "${PAYLOAD_DIR}\\*.*"' not in nsis:
        audit.fail("Windows NSIS installer no longer recursively installs the explicitly staged payload")
    audit.note("packaging-static: linux/windows/macos/freebsd catalog payload, license payload, artifact-existence, and no-model-artifact checks present")


def artifact_sizes(audit: Audit) -> None:
    required_files = [
        "target/release/spacenetmon",
        "target/release/spacenetmond",
        "crates/snm-app/assets/catalog.sqlite",
        "crates/snm-app/assets/catalog-ccbysa.sqlite",
        "crates/snm-app/assets/icons/icons.pack",
    ]
    for relative in required_files:
        path = ROOT / relative
        if not path.is_file():
            audit.fail(f"required release/local artifact is missing: {relative}")
            continue
        size = path.stat().st_size
        if size <= 0:
            audit.fail(f"required release/local artifact is empty: {relative}")
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        audit.note(f"artifact-size {relative} bytes={size} sha256={digest}")

    license_dir = ROOT / "crates/snm-app/assets/catalog-licenses"
    licenses = sorted(path for path in license_dir.iterdir() if path.is_file()) if license_dir.is_dir() else []
    if len(licenses) < 4:
        audit.fail("catalog license payload is missing or unexpectedly small")
    for path in licenses:
        if path.stat().st_size <= 0:
            audit.fail(f"catalog license file is empty: {path.relative_to(ROOT)}")
    audit.note(f"artifact-size catalog-licenses files={len(licenses)} bytes={sum(path.stat().st_size for path in licenses)}")


def preflight() -> int:
    audit = Audit()
    queue_preflight(audit)
    no_model_surface(audit)
    documentation_consistency(audit)
    release_workflow_audit(audit)
    return audit.finish("assistant-final-preflight")


def artifacts() -> int:
    audit = Audit()
    release_workflow_audit(audit)
    artifact_sizes(audit)
    return audit.finish("assistant-final-artifacts")


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"preflight", "artifacts"}:
        print("usage: check-assistant-final.py preflight|artifacts", file=sys.stderr)
        return 64
    return preflight() if sys.argv[1] == "preflight" else artifacts()


if __name__ == "__main__":
    raise SystemExit(main())
