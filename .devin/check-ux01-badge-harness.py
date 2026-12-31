#!/usr/bin/env python3
"""Validate UX01 badge-harness geometry and rendered pixel measurements."""

import json
import re
import sys
from pathlib import Path


def fail(errors, message):
    errors.append(message)


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".devin/ux01-badge-harness/evidence/latest")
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

    geometry = {}
    pattern = re.compile(
        r"^(INITIAL_)?GEOMETRY (\S+) container=(-?[0-9.]+) button=(-?[0-9.]+) pill_x=(-?[0-9.]+) "
        r"pill_width=(-?[0-9.]+) text_preferred=(-?[0-9.]+) interface_x=(-?[0-9.]+) "
        r"pill_right=(-?[0-9.]+) clearance=(-?[0-9.]+)$"
    )
    for line in stdout_path.read_text().splitlines():
        match = pattern.match(line)
        if match:
            key = ("initial_" if match.group(1) else "") + match.group(2)
            geometry[key] = {
                "container": float(match.group(3)),
                "button": float(match.group(4)),
                "pill_x": float(match.group(5)),
                "pill_width": float(match.group(6)),
                "text_preferred": float(match.group(7)),
                "interface_x": float(match.group(8)),
                "pill_right": float(match.group(9)),
                "clearance": float(match.group(10)),
            }
    measurements = json.loads(measurements_path.read_text())
    visual = measurements.get("measurements", {})

    expected_minimums = {"new1": 24.0, "new2": 30.0, "new3": 37.0}
    for name, minimum in expected_minimums.items():
        geo = geometry.get(name)
        pix = visual.get(name)
        if geo is None:
            fail(errors, f"missing geometry row for {name}")
            continue
        if pix is None:
            fail(errors, f"missing visual measurement row for {name}")
            continue
        if geo["pill_x"] < geo["button"] + 3.5:
            fail(
                errors,
                f"{name} pill is not fully beside the button: x={geo['pill_x']} button={geo['button']}",
            )
        if abs((geo["pill_x"] + geo["pill_width"]) - geo["container"]) > 0.75:
            fail(
                errors,
                f"{name} pill right edge is not contained at the nested-layout edge: "
                f"right={geo['pill_x'] + geo['pill_width']} container={geo['container']}",
            )
        if geo["clearance"] < 6.0:
            fail(errors, f"{name} interface selector clearance too small: {geo['clearance']}")
        if geo["pill_width"] < minimum:
            fail(errors, f"{name} pill width {geo['pill_width']} below fixed floor {minimum}")
        if geo["pill_width"] < geo["text_preferred"] + 17.0:
            fail(
                errors,
                f"{name} pill width {geo['pill_width']} does not preserve about 18px slack over measured text {geo['text_preferred']}",
            )
        initial = geometry.get("initial_" + name)
        if initial is None:
            fail(errors, f"missing initial hidden geometry row for {name}")
        else:
            if abs(initial["container"] - initial["button"]) > 0.75:
                fail(
                    errors,
                    f"{name} hidden layout does not collapse to the button width: container={initial['container']} button={initial['button']}",
                )
            hidden_outer_gap = initial["interface_x"] - initial["container"]
            if abs(hidden_outer_gap - 7.0) > 0.75:
                fail(errors, f"{name} hidden layout leaves a residual badge gap: outer gap={hidden_outer_gap}")

        bbox = pix.get("pink_bbox") or {}
        white = pix.get("white_bbox") or {}
        if not bbox or not white:
            fail(errors, f"{name} missing pink or white bounding box")
            continue
        pink_width = float(pix.get("pink_bbox_width", 0))
        pink_height = float(pix.get("pink_bbox_height", 0))
        width_delta = geo["pill_width"] - pink_width
        if width_delta < 1.0 or width_delta > 3.25:
            fail(
                errors,
                f"{name} rendered fill width {pink_width} does not match logical pill width {geo['pill_width']} within border tolerance (delta {width_delta})",
            )
        height_delta = 18.0 - pink_height
        if height_delta < 1.0 or height_delta > 3.25:
            fail(errors, f"{name} rendered fill height {pink_height} outside border tolerance")
        left_margin = white["x0"] - bbox["x0"]
        right_margin = bbox["x1"] - white["x1"]
        if left_margin < 4 or right_margin < 4:
            fail(
                errors,
                f"{name} white digit pixels too close to pill edge: left={left_margin} right={right_margin}",
            )
        if white["x0"] < bbox["x0"] or white["x1"] > bbox["x1"] or white["y0"] < bbox["y0"] or white["y1"] > bbox["y1"]:
            fail(errors, f"{name} white digit pixels escape the pink pill bounding box")

    print("UX01 badge harness control geometry:")
    for name in ("old1", "old2", "old3"):
        geo = geometry.get(name)
        if geo:
            print(
                f"  {name}: container={geo['container']:.3f} pill={geo['pill_width']:.3f} "
                f"right={geo['pill_right']:.3f} interface_x={geo['interface_x']:.3f} clearance={geo['clearance']:.3f}"
            )
    print("UX01 non-overlapping candidate measurements:")
    for name in ("new1", "new2", "new3"):
        geo = geometry.get(name)
        pix = visual.get(name) or {}
        bbox = pix.get("pink_bbox") or {}
        white = pix.get("white_bbox") or {}
        if geo and bbox and white:
            print(
                f"  {name}: logical container={geo['container']:.3f}px pill={geo['pill_width']:.3f}px "
                f"clearance={geo['clearance']:.3f}px; rendered fill={pix.get('pink_bbox_width')}x{pix.get('pink_bbox_height')}px "
                f"at x={bbox['x0']}..{bbox['x1']}; white digit x={white['x0']}..{white['x1']} "
                f"margins={white['x0'] - bbox['x0']}/{bbox['x1'] - white['x1']}px"
            )

    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1
    print("PASS: UX01 non-overlapping badge layout and rendered 1/2/3-digit pixels satisfy structural margins")
    return 0


if __name__ == "__main__":
    sys.exit(main())
