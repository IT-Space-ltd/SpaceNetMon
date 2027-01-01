#!/usr/bin/env python3
"""Validate UX03 Xvfb rendered-pixel layout evidence."""

import json
import sys
from pathlib import Path

if len(sys.argv) > 1:
    evidence_dir = Path(sys.argv[1])
else:
    evidence_dir = Path(__file__).parent / "evidence" / "latest"

measurements_path = evidence_dir / "measurements.json"
stdout_path = evidence_dir / "harness.stdout"
errors = []

if not measurements_path.exists():
    errors.append(f"missing rendered-pixel measurements: {measurements_path}")
    data = {"measurements": {}, "window": {}}
else:
    data = json.loads(measurements_path.read_text())

stdout = stdout_path.read_text(errors="replace") if stdout_path.exists() else ""
for needle in [
    "UX03_SPACING panel_padding=11 panel_right_margin=14 panel_spacing=7 paragraph_spacing=5 column_gap=8 row_horizontal_padding=10 suggested_row_height=36 license_column=164 toggle_width_policy=max320/preferred+58 text_panel_height=auto assistant_meta=13 assistant_status=13 assistant_card_subtitle=14",
    "UX03_VALIDATED_REFERENCE connections_row_padding=10 scorecard_row_padding=10 table_gap=8 settings_panel_padding=11 settings_panel_spacing=7 ordinary_secondary=13 body=14",
]:
    if needle not in stdout:
        errors.append(f"missing logical UX03 inventory line: {needle}")

if data.get("window", {}).get("width") != 1120 or data.get("window", {}).get("height") != 660:
    errors.append(f"unexpected harness window geometry: {data.get('window')}")

measurements = data.get("measurements", {})

def require(name):
    value = measurements.get(name)
    if not value:
        errors.append(f"missing or empty measurement {name}")
    return value or {}

def compare_pair(reference, fixed, label, width_tolerance=2, height_tolerance=1):
    ref = require(reference)
    got = require(fixed)
    if not ref or not got:
        return
    if abs(ref["width"] - got["width"]) > width_tolerance:
        errors.append(
            f"{label} width mismatch: reference={ref['width']} fixed={got['width']}"
        )
    if abs(ref["height"] - got["height"]) > height_tolerance:
        errors.append(
            f"{label} height mismatch: reference={ref['height']} fixed={got['height']}"
        )
    ratio = got["pixels"] / max(ref["pixels"], 1)
    if not 0.90 <= ratio <= 1.10:
        errors.append(
            f"{label} ink-pixel mismatch: reference={ref['pixels']} fixed={got['pixels']} ratio={ratio:.3f}"
        )

compare_pair("meta13_reference", "meta13_fixed", "ordinary Assistant meta 13px")
compare_pair("meta14_reference", "meta14_fixed", "Assistant card subtitle 14px")
compare_pair("toggle_reference", "toggle_control_text", "long Settings toggle label")
compare_pair("license_reference", "license_column_text", "community licence column")

meta13 = require("meta13_fixed")
meta14 = require("meta14_fixed")
if meta13 and meta14 and meta14["height"] < meta13["height"]:
    errors.append(
        f"14px card subtitle renders shorter than 13px meta role: {meta14['height']} < {meta13['height']}"
    )

description = require("description_column_text")
if description:
    # Specimen x=32 + horizontal padding 10 + list 210 + gap 8 + category 118
    # + gap 8 + licence allocation 164 + gap 8 = absolute x 558.
    if not 554 <= description["x0"] <= 562:
        errors.append(f"description column starts at x={description['x0']}, expected about 558")
license_text = require("license_column_text")
if license_text and description and license_text["x1"] >= description["x0"]:
    errors.append(
        f"licence/description columns overlap: licence x1={license_text['x1']} description x0={description['x0']}"
    )

row = measurements.get("suggested_row_background_run", {})
if not 34 <= row.get("longest_exact_color_run", 0) <= 36:
    errors.append(f"suggested-table row height run is not 34..36px: {row}")

first_panel_run = measurements.get("spacing_panel_first_background_run", {})
copy_panel_run = measurements.get("spacing_panel_copy_background_run", {})
for label, run in [("first", first_panel_run), ("copied", copy_panel_run)]:
    if not 70 <= run.get("longest_exact_color_run", 0) <= 130:
        errors.append(f"{label} auto-height spacing panel background run is implausible: {run}")
if first_panel_run and copy_panel_run:
    if abs(first_panel_run.get("longest_exact_color_run", 0) - copy_panel_run.get("longest_exact_color_run", 0)) > 2:
        errors.append(
            f"auto-height spacing panel copies diverge: first={first_panel_run} copy={copy_panel_run}"
        )

paragraph = require("settings_paragraph")
if paragraph:
    # Text starts at x=560 and has a 500px allocation; the panel keeps a real
    # right margin rather than letting glyphs bleed into the next column.
    if paragraph["x1"] > 1060:
        errors.append(f"settings paragraph overflows its right margin: x1={paragraph['x1']}")
    if paragraph["height"] < 45:
        errors.append(f"settings paragraph did not wrap into multiple lines: height={paragraph['height']}")

first_heading = require("spacing_panel_first_heading")
first_body = require("spacing_panel_first_body")
copy_heading = require("spacing_panel_copy_heading")
copy_body = require("spacing_panel_copy_body")
for label, heading, body in [
    ("first spacing panel", first_heading, first_body),
    ("copied spacing panel", copy_heading, copy_body),
]:
    if not heading or not body:
        continue
    # Both separated paragraphs must align to the 11px panel content inset:
    # specimen x=560 + padding-left 11 = x=571.
    if not 569 <= heading["x0"] <= 573 or not 569 <= body["x0"] <= 573:
        errors.append(
            f"{label} paragraph alignment mismatch: heading x0={heading['x0']} body x0={body['x0']}"
        )
    # Specimen right edge is x=1060 and padding-right is 14, so glyphs must end
    # by x=1046. Antialiased edge pixels get two pixels of tolerance.
    if body["x1"] > 1048:
        errors.append(f"{label} body exceeds right padding: x1={body['x1']}")
    if body["height"] < 28:
        errors.append(f"{label} body did not wrap into multiple lines: height={body['height']}")
if first_body and copy_body:
    if abs(first_body["width"] - copy_body["width"]) > 2 or abs(first_body["height"] - copy_body["height"]) > 1:
        errors.append(
            f"spacing panel copies diverge: first={first_body} copy={copy_body}"
        )
for label, body, run in [
    ("first spacing panel", first_body, first_panel_run),
    ("copied spacing panel", copy_body, copy_panel_run),
]:
    if body and run.get("y1") is not None and body["y1"] > run["y1"] + 1:
        errors.append(
            f"{label} wrapped body extends beyond the auto-sized panel background: body y1={body['y1']} panel run y1={run['y1']}"
        )

if errors:
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    sys.exit(1)

print("UX03 Xvfb rendered-pixel layout evidence checks passed")
