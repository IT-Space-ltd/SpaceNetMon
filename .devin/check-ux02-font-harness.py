#!/usr/bin/env python3
"""Validate UX02 role-parity font-harness rendered glyph measurements."""

import json
import re
import sys
from pathlib import Path


def fail(errors, message):
    errors.append(message)


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".devin/ux02-font-harness/evidence/latest")
    errors = []
    stdout_path = out / "harness.stdout"
    measurements_path = out / "measurements.json"
    screenshot_path = out / "harness.png"
    for path in (stdout_path, measurements_path, screenshot_path):
        if not path.is_file() or path.stat().st_size == 0:
            fail(errors, f"missing or empty harness evidence file: {path}")
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1

    stdout = stdout_path.read_text()
    match = re.search(
        r"ROLES row_body=14 secondary_status=13 dense_caption=12 action_chip=12 navigation=14",
        stdout,
    )
    if not match:
        fail(errors, "missing logical role-size line in harness stdout")
    measurements = json.loads(measurements_path.read_text()).get("measurements", {})
    expected_roles = {"row_body", "secondary_status", "dense_caption", "action_chip", "navigation"}
    targets = ("settings", "assistant", "firewall")

    print("UX02 rendered glyph heights (validated / settings / assistant / firewall):")
    for role in sorted(expected_roles):
        row = measurements.get(role)
        if not isinstance(row, dict):
            fail(errors, f"missing measurement role {role}")
            continue
        reference = row.get("validated")
        if reference is None:
            fail(errors, f"missing validated glyph pixels for {role}")
            continue
        ref_height = reference["height"]
        values = [str(ref_height)]
        for target in targets:
            measured = row.get(target)
            if measured is None:
                fail(errors, f"missing {target} glyph pixels for {role}")
                values.append("missing")
                continue
            values.append(str(measured["height"]))
            if measured["height"] != ref_height:
                fail(
                    errors,
                    f"{role} {target} rendered glyph height {measured['height']} != validated {ref_height}",
                )
            if measured["pixels"] < 25:
                fail(errors, f"{role} {target} has too few glyph pixels ({measured['pixels']})")
        print(f"  {role}: {' / '.join(values)}px")

    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1
    print("PASS: UX02 side-by-side rendered glyph heights match validated role sizes exactly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
