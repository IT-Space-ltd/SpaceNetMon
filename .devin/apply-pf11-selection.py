#!/usr/bin/env python3
"""Apply the analyzer-selected PF11 package profile overrides to Cargo.toml."""
import json
import sys
from pathlib import Path

if len(sys.argv) != 4:
    raise SystemExit("usage: apply-pf11-selection.py <selection.json> <Cargo.toml> <status-file>")

selection_path = Path(sys.argv[1])
manifest_path = Path(sys.argv[2])
status_path = Path(sys.argv[3])
selection = json.loads(selection_path.read_text(encoding="utf-8"))
selected = selection.get("selected_variant", "none")
selected_levels = selection.get("selected_levels") or {}
packages = ["snm-dns", "snm-fw", "snm-daemon"]
text = manifest_path.read_text(encoding="utf-8")

headings = {f"[profile.release.package.{package}]" for package in packages}
lines = text.splitlines(keepends=True)
without = []
skipping = False
for line in lines:
    stripped = line.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        skipping = stripped in headings
        if skipping:
            continue
    if not skipping:
        without.append(line)
updated = "".join(without)

if selected != "none":
    if not selected_levels:
        raise SystemExit(f"selected variant {selected} has no package levels")
    snippet = ""
    for package in packages:
        level = selected_levels.get(package)
        if level is None:
            continue
        if level not in {"s", "3", 3}:
            raise SystemExit(f"package {package} has invalid opt_level {level!r}")
        literal = '"s"' if level == "s" else "3"
        snippet += f"\n[profile.release.package.{package}]\nopt-level = {literal}\nstrip = true\n"
    core_block = "[profile.release.package.snm-core]\nopt-level = 3\nstrip = true\n"
    if core_block in updated:
        updated = updated.replace(core_block, core_block + snippet, 1)
    elif "[profile.release]\n" in updated:
        updated = updated.replace("[profile.release]\n", snippet + "\n[profile.release]\n", 1)
    else:
        raise SystemExit("could not find release profile insertion point")

if selected != "none":
    for package, level in selected_levels.items():
        literal = '"s"' if level == "s" else "3"
        block = f"[profile.release.package.{package}]\nopt-level = {literal}\nstrip = true"
        if block not in updated:
            raise SystemExit(f"selected profile block for {package} is absent or malformed")
if "[profile.release.package.snm-core]\nopt-level = 3\nstrip = true" not in updated:
    raise SystemExit("the protected snm-core opt-level/strip invariant is absent")

changed = updated != text
if changed:
    manifest_path.write_text(updated, encoding="utf-8")
status_path.write_text(f"selected={selected}\nchanged={1 if changed else 0}\n", encoding="utf-8")
print(f"pf11-apply: selected={selected} packages={len(selected_levels)} changed={1 if changed else 0}")
