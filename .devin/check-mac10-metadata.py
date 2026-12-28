#!/usr/bin/env python3
"""Read-only MAC10 static gate for macOS bundle metadata and version consistency."""

from pathlib import Path
import plistlib
import re
import sys
import tomllib

ROOT = Path(__file__).resolve().parent.parent
INFO_PLIST = ROOT / "packaging" / "macos" / "Info.plist"
LICENSE = ROOT / "LICENSE"
SNM_APP_MANIFEST = ROOT / "crates" / "snm-app" / "Cargo.toml"
NSIS = ROOT / "packaging" / "windows" / "spacenetmon-installer.nsi"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"
README = ROOT / "README.md"
REQUIREMENTS = ROOT / "REQUIREMENTS.md"
VALIDATION = ROOT / "docs" / "platform-validation.md"
CHANGELOG = ROOT / "CHANGELOG.md"
VERIFY = ROOT / ".devin" / "verify-task.sh"
AUTOMATION_README = ROOT / ".devin" / "README.md"

SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
NSIS_VERSION_RE = re.compile(r'(?m)^!define\s+VERSION\s+"([^"\r\n]+)"\s*$')
WORKFLOW_DEFAULT_RE = re.compile(r'(?m)^\s+default:\s+"([0-9]+\.[0-9]+\.[0-9]+)"\s*$')


def license_copyright_line(license_text: str) -> str:
    """Return the single exact copyright line from license text."""
    lines = [line for line in license_text.splitlines() if line.startswith("Copyright")]
    if len(lines) != 1:
        raise ValueError(f"expected exactly one copyright line, found {len(lines)}")
    return lines[0]


def read_xml_plist(plist_bytes: bytes) -> dict:
    """Parse an XML property list with Python's format validator."""
    value = plistlib.loads(plist_bytes)
    if not isinstance(value, dict):
        raise ValueError("top-level plist value is not a dictionary")
    return value


def cargo_package_version(manifest_text: str) -> str:
    """Extract [package].version from a Cargo manifest."""
    data = tomllib.loads(manifest_text)
    version = data.get("package", {}).get("version")
    if not isinstance(version, str) or not version:
        raise ValueError("Cargo manifest lacks a string package version")
    return version


def nsis_default_version(nsis_text: str) -> str:
    """Extract the fallback VERSION definition from an NSIS script."""
    matches = NSIS_VERSION_RE.findall(nsis_text)
    if len(matches) != 1:
        raise ValueError(f"expected exactly one NSIS VERSION definition, found {len(matches)}")
    return matches[0]


def workflow_manual_default(release_text: str) -> str:
    """Extract the release workflow's manual dispatch default version."""
    matches = WORKFLOW_DEFAULT_RE.findall(release_text)
    if len(matches) != 1:
        raise ValueError(f"expected exactly one semantic workflow default version, found {len(matches)}")
    return matches[0]


def version_consistency_failures(plist: dict, cargo_version: str, nsis_version: str) -> list[str]:
    """Return consistency failures for the three owner-named version sources."""
    failures = []
    short_version = plist.get("CFBundleShortVersionString")
    bundle_version = plist.get("CFBundleVersion")
    for label, version in [
        ("CFBundleShortVersionString", short_version),
        ("CFBundleVersion", bundle_version),
        ("crates/snm-app/Cargo.toml", cargo_version),
        ("NSIS fallback VERSION", nsis_version),
    ]:
        if not isinstance(version, str) or not SEMVER_RE.fullmatch(version):
            failures.append(f"{label} is not a semantic major.minor.patch version: {version!r}")
    if isinstance(short_version, str) and isinstance(bundle_version, str) and short_version != bundle_version:
        failures.append(
            f"CFBundleShortVersionString {short_version!r} differs from CFBundleVersion {bundle_version!r}"
        )
    if isinstance(short_version, str) and cargo_version != short_version:
        failures.append(
            f"crates/snm-app/Cargo.toml version {cargo_version!r} differs from Info.plist {short_version!r}"
        )
    if isinstance(short_version, str) and nsis_version != short_version:
        failures.append(
            f"NSIS fallback VERSION {nsis_version!r} differs from Info.plist {short_version!r}"
        )
    return failures


def self_test() -> None:
    copyright_line = license_copyright_line("MIT License\n\nCopyright (c) 2026 It-Space\n")
    assert copyright_line == "Copyright (c) 2026 It-Space"

    plist = read_xml_plist(
        b'''<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleShortVersionString</key><string>2.0.0</string>
<key>CFBundleVersion</key><string>2.0.0</string>
<key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
<key>NSHumanReadableCopyright</key><string>Copyright (c) 2026 It-Space</string>
</dict></plist>'''
    )
    cargo = cargo_package_version('[package]\nname = "snm-app"\nversion = "2.0.0"\n')
    nsis = nsis_default_version('!ifndef VERSION\n!define VERSION "2.0.0"\n!endif\n')
    manual_default = workflow_manual_default('      version:\n        default: "2.0.0"\n')
    assert cargo == "2.0.0"
    assert nsis == "2.0.0"
    assert manual_default == "2.0.0"
    assert version_consistency_failures(plist, cargo, nsis) == []
    assert version_consistency_failures(plist, "1.0.2", nsis)
    assert version_consistency_failures(plist, cargo, "1.0.2")
    mismatched_bundle = dict(plist)
    mismatched_bundle["CFBundleVersion"] = "1.0.2"
    assert version_consistency_failures(mismatched_bundle, cargo, nsis)
    print("MAC10 metadata extraction self-test PASS")


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        self_test()
        return 0

    failures = []

    def require(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    try:
        plist = read_xml_plist(INFO_PLIST.read_bytes())
    except (OSError, ValueError, plistlib.InvalidFileException) as exc:
        print(f"MAC10 gate failure: Info.plist is not valid XML plist data: {exc}", file=sys.stderr)
        return 1

    try:
        copyright_line = license_copyright_line(LICENSE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"MAC10 gate failure: cannot verify LICENSE copyright line: {exc}", file=sys.stderr)
        return 1

    try:
        cargo_version = cargo_package_version(SNM_APP_MANIFEST.read_text(encoding="utf-8"))
    except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
        print(f"MAC10 gate failure: cannot read snm-app package version: {exc}", file=sys.stderr)
        return 1

    try:
        nsis_version = nsis_default_version(NSIS.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"MAC10 gate failure: cannot read NSIS fallback version: {exc}", file=sys.stderr)
        return 1

    require(
        plist.get("LSApplicationCategoryType") == "public.app-category.utilities",
        "Info.plist LSApplicationCategoryType is not exactly public.app-category.utilities",
    )
    require(
        plist.get("NSHumanReadableCopyright") == copyright_line,
        "Info.plist NSHumanReadableCopyright does not use the LICENSE copyright line unchanged",
    )
    require(
        "LSUIElement" not in INFO_PLIST.read_text(encoding="utf-8"),
        "MAC10 must not change regular-application Dock behavior by adding LSUIElement",
    )
    failures.extend(version_consistency_failures(plist, cargo_version, nsis_version))
    for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
        try:
            workspace_version = cargo_package_version(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
            failures.append(f"cannot read workspace crate version from {manifest.relative_to(ROOT)}: {exc}")
            continue
        require(
            workspace_version == cargo_version,
            f"{manifest.relative_to(ROOT)} version {workspace_version!r} differs from snm-app {cargo_version!r}",
        )

    crate_text_parts = []
    for source in (ROOT / "crates").rglob("*.rs"):
        crate_text_parts.append(source.read_text(encoding="utf-8", errors="replace"))
    crate_text = "".join(crate_text_parts)
    for forbidden in ["ActivationPolicy", "with_activation_policy", "setActivationPolicy"]:
        require(
            forbidden not in crate_text,
            f"MAC10 must not change macOS Dock behavior through {forbidden}",
        )

    release = RELEASE.read_text(encoding="utf-8")
    try:
        manual_default = workflow_manual_default(release)
        require(
            manual_default == plist.get("CFBundleShortVersionString"),
            "release workflow manual default version differs from the consistent packaging version",
        )
    except ValueError as exc:
        failures.append(str(exc))
    require(
        "### Fixed and improved in 1.0.2" not in release,
        "release notes template still uses the stale 1.0.2 patch-release frame",
    )
    if plist.get("CFBundleShortVersionString") == "2.0.0":
        require(
            "### New in 2.0.0" in release,
            "release notes template lacks the 2.0.0 major-release section",
        )
    for needle, message in [
        ("plist_bundle_version=$(sed -n '/CFBundleVersion/{n;s/.*<string>\\(.*\\)<\\/string>.*/\\1/p}' packaging/macos/Info.plist)", "release workflow does not extract CFBundleVersion"),
        ("packaging/macos/Info.plist CFBundleVersion '$plist_bundle_version' does not match release version '$version'", "release workflow does not compare CFBundleVersion to the release version"),
        ("nsis_version=$(sed -n 's/^!define VERSION \"\\(.*\\)\"$/\\1/p' packaging/windows/spacenetmon-installer.nsi | head -n 1)", "release workflow does not extract the NSIS fallback version"),
        ("packaging/windows/spacenetmon-installer.nsi version '$nsis_version' does not match release version '$version'", "release workflow does not compare the NSIS fallback version to the release version"),
    ]:
        require(needle in release, message)

    readme = README.read_text(encoding="utf-8")
    requirements = REQUIREMENTS.read_text(encoding="utf-8")
    validation = VALIDATION.read_text(encoding="utf-8")
    changelog = CHANGELOG.read_text(encoding="utf-8")
    verify = VERIFY.read_text(encoding="utf-8")
    automation = AUTOMATION_README.read_text(encoding="utf-8")

    for text, name in [
        (readme, "README.md"),
        (requirements, "REQUIREMENTS.md"),
        (validation, "docs/platform-validation.md"),
    ]:
        require("public.app-category.utilities" in text, f"{name} does not document the macOS bundle category")
        require("NSIS" in text and "CFBundleShortVersionString" in text, f"{name} does not document version consistency")
    require(
        "Copyright (c) 2026 It-Space" in validation,
        "docs/platform-validation.md does not record the exact LICENSE copyright line oracle",
    )
    require(
        "Owner decision 2026-12-28: the Dock icon staying visible while the window is hidden to the tray IS the intended 2.0.0 behavior" in validation,
        "docs/platform-validation.md does not preserve the owner Dock-behavior decision",
    )
    require(
        "click the Dock icon and record whether the window comes back" in validation
        and "launch it again" in validation
        and "existing window comes to the front" in validation,
        "docs/platform-validation.md does not preserve the owner-directed M-01 Dock runtime checks",
    )
    require(
        "macOS bundle metadata" in changelog and "version consistency" in changelog,
        "CHANGELOG.md does not disclose the MAC10 bundle metadata/version consistency change",
    )
    require(
        'if [ "$ID" = "MAC10" ]; then' in verify and "check-mac10-metadata.py" in verify,
        "verify-task.sh lacks the MAC10 verification block",
    )
    require(
        "check-mac10-metadata.py" in automation,
        ".devin/README.md does not document the MAC10 static gate",
    )

    if failures:
        print("MAC10 metadata/version static gate FAILED:", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        return 1
    print("MAC10 metadata/version static gate PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
