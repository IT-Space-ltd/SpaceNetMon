#!/usr/bin/env python3
"""X11 driver for the QL08 populated Scorecard/Network graph scale harness."""

import argparse
import atexit
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from PIL import Image, ImageChops, ImageStat
from Xlib import X, display
from Xlib.ext import xinput, xtest

REPO = Path(__file__).resolve().parents[1]
POPULATED_GRAPH_MIN_UNIQUE_COLORS = 1000
POPULATED_GRAPH_MIN_EDGE_DENSITY = 0.12


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tmp", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--pid", required=True, type=int)
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--seed-json", required=True)
    return parser.parse_args()


def main():
    args = parse_args()
    tmp = Path(args.tmp)
    out = Path(args.out)
    app_pid = args.pid
    evidence = []
    measurements = {
        "schema": 1,
        "started_unix": int(time.time()),
        "fixture_is_synthetic_offline": True,
        "memory_scope": "whole measured spacenetmon process; includes allocator retention and unrelated integrated application state",
        "visual_wall_clock_scope": "upper-bound X11/Xvfb detection latency from synthetic click release to post-model-update repaint observation; not a renderer frame-time guarantee",
    }

    def write_evidence_snapshot():
        try:
            with open(tmp / "evidence.txt", "w", encoding="utf-8") as handle:
                handle.write("\n".join(evidence) + "\n")
        except Exception:
            pass

    def write_measurements_snapshot():
        try:
            (tmp / "scale-measurements.json").write_text(
                json.dumps(measurements, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        except Exception:
            pass

    atexit.register(write_evidence_snapshot)
    atexit.register(write_measurements_snapshot)

    gui_log = tmp / "gui.log"

    def benchmark_metrics():
        if not gui_log.exists():
            return []
        result = []
        try:
            lines = gui_log.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        for index, line in enumerate(lines):
            parts = line.split()
            if len(parts) < 3 or parts[0] != "benchmark" or not parts[1].startswith("metric="):
                continue
            values = {"line_index": index, "metric": parts[1].split("=", 1)[1]}
            for token in parts[2:]:
                if "=" not in token:
                    continue
                key, value = token.split("=", 1)
                try:
                    values[key] = int(value)
                except ValueError:
                    try:
                        values[key] = float(value)
                    except ValueError:
                        values[key] = value
            result.append(values)
        return result

    def wait_metric(metric, predicate, after_line=-1, timeout=30, context=""):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for item in benchmark_metrics():
                if item["metric"] != metric or item["line_index"] <= after_line:
                    continue
                if predicate(item):
                    return item
            time.sleep(0.025)
        raise SystemExit(f"ql08-scale: timed out waiting for {metric} during {context}")

    def render_notifier_available():
        return any(
            item["metric"] == "render_notifier" and item.get("state") == "installed"
            for item in benchmark_metrics()
        )

    def wait_post_update_frame(after_line, timeout=2.0):
        return wait_metric(
            "render_frame",
            lambda item: item.get("state") == "after_rendering",
            after_line,
            timeout=timeout,
            context="post-update rendered frame",
        )

    def process_memory(pid):
        values = {}
        try:
            for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
                if line.startswith(("VmRSS:", "VmHWM:", "RssAnon:", "VmSwap:")):
                    parts = line.split()
                    values[parts[0].rstrip(":")] = int(parts[1])
        except (OSError, ValueError, IndexError) as exc:
            raise SystemExit(f"ql08-scale: could not read process memory for pid {pid}: {exc}")
        return values

    def memory_delta(after, before):
        return {
            key + "_delta_kib": after.get(key, 0) - before.get(key, 0)
            for key in ("VmRSS", "VmHWM", "RssAnon", "VmSwap")
        }

    def process_cpu_ticks(pid):
        try:
            stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            rest = stat[stat.rfind(")") + 2:].split()
            return int(rest[11]) + int(rest[12])
        except (OSError, ValueError, IndexError) as exc:
            raise SystemExit(f"ql08-scale: could not read process CPU ticks for pid {pid}: {exc}")

    disp = display.Display()
    root = disp.screen().root

    def window_name(win):
        try:
            return win.get_wm_name() or ""
        except Exception:
            return ""

    def find_window():
        try:
            children = root.query_tree().children
        except Exception:
            return None
        for win in children:
            if window_name(win) == "Space Net Monitor":
                return win
        return None

    deadline = time.time() + 15
    win = None
    while time.time() < deadline:
        win = find_window()
        if win is not None:
            break
        time.sleep(0.2)
    if win is None:
        raise SystemExit("ql08-scale: could not find the Space Net Monitor X11 window")

    def wait_until_viewable(context, timeout=30):
        started = time.time()
        map_state = None
        while time.time() - started < timeout:
            try:
                map_state = win.get_attributes().map_state
            except Exception as exc:
                raise SystemExit(f"ql08-scale: could not query window map state while waiting for {context}: {exc}")
            if map_state == X.IsViewable:
                evidence.append(f"window viewable for {context}: map_state={map_state} after {time.time() - started:.2f}s")
                return
            time.sleep(0.2)
        raise SystemExit(f"ql08-scale: window did not become viewable for {context} within {timeout}s")

    def focus_main_window(context):
        disp.set_input_focus(win, X.RevertToParent, X.CurrentTime)
        disp.sync()
        time.sleep(0.1)
        focused_window = disp.get_input_focus().focus
        focused_xid = focused_window.id if hasattr(focused_window, "id") else focused_window
        if focused_xid != win.id:
            raise SystemExit(f"ql08-scale: could not focus application window for {context}")

    win.configure(x=0, y=0, width=1280, height=720)
    disp.sync()
    wait_until_viewable("initial show")
    focus_main_window("scale harness")
    settle_started = time.monotonic()
    warmup_memory_before = process_memory(app_pid)
    warmup_cpu_before = process_cpu_ticks(app_pid)
    warmup_already_logged = any(item["metric"] == "scorecard_warmup" for item in benchmark_metrics())
    warmup_metric = wait_metric(
        "scorecard_warmup",
        lambda item: "duration_ms" in item,
        timeout=15,
        context="one-shot startup Scorecard resource warm-up",
    )
    icon_index_metric = wait_metric(
        "icon_index_build",
        lambda item: item.get("state") == "ready" and "duration_ms" in item,
        timeout=15,
        context="shared Linux icon index warm-up",
    )
    warmup_memory_after = process_memory(app_pid)
    warmup_cpu_after = process_cpu_ticks(app_pid)
    warmup_memory_delta = memory_delta(warmup_memory_after, warmup_memory_before)
    warmup_cpu_ticks = warmup_cpu_after - warmup_cpu_before
    evidence.append(
        "startup warmup evidence: "
        f"duration_ms={warmup_metric.get('duration_ms')} icon_index_ms={icon_index_metric.get('duration_ms')} "
        f"cpu_ticks={warmup_cpu_ticks} memory_delta={warmup_memory_delta} before_sample_overlap={warmup_already_logged}"
    )
    remaining_settle = max(0.0, 4.0 - (time.monotonic() - settle_started))
    time.sleep(remaining_settle)
    geom = win.get_geometry()
    evidence.append(f"window title: {window_name(win)}")
    evidence.append(f"window geometry: {geom.width}x{geom.height}+{geom.x}+{geom.y}")
    if geom.width != 1280 or geom.height != 720:
        raise SystemExit(f"ql08-scale: expected 1280x720 window, got {geom.width}x{geom.height}")

    def visual_for_depth(depth, visual_id):
        for depth_info in disp.screen().allowed_depths:
            if depth_info.depth != depth:
                continue
            for visual in depth_info.visuals:
                if visual["visual_id"] == visual_id:
                    return visual
        return None

    def mask_to_8bit(pixel, mask):
        if not mask:
            return 0
        shift = (mask & -mask).bit_length() - 1
        bits = mask.bit_count()
        maximum = (1 << bits) - 1
        return ((pixel & mask) >> shift) * 255 // maximum

    def image_geometry():
        now = win.get_geometry()
        return now.width, now.height

    def decode_x11_image(image_reply, width, height):
        depth = image_reply.depth
        visual = visual_for_depth(depth, image_reply.visual)
        pixmap_format = next((item for item in disp.display.info.pixmap_formats if item["depth"] == depth), None)
        if visual is None or pixmap_format is None:
            raise SystemExit(f"ql08-scale: unsupported X11 visual/depth {image_reply.visual}/{depth}")
        bpp = pixmap_format["bits_per_pixel"]
        if bpp not in (16, 24, 32):
            raise SystemExit(f"ql08-scale: unsupported X11 bits-per-pixel {bpp}")
        pad = disp.display.info.bitmap_format_scanline_pad
        stride_bits = ((width * bpp + pad - 1) // pad) * pad
        stride = stride_bits // 8
        pixel_bytes = (bpp + 7) // 8
        raw = bytes(image_reply.data)
        if len(raw) < stride * height:
            raise SystemExit(f"ql08-scale: short X11 image reply ({len(raw)} bytes)")
        byteorder = "little" if disp.display.info.image_byte_order == 0 else "big"
        truecolor_masks = (
            visual["red_mask"] == 0xFF0000
            and visual["green_mask"] == 0xFF00
            and visual["blue_mask"] == 0xFF
        )
        if truecolor_masks and bpp == 32:
            raw_mode = "BGRX" if byteorder == "little" else "XRGB"
            return Image.frombytes("RGB", (width, height), raw, "raw", raw_mode, stride, 1)
        if truecolor_masks and bpp == 24:
            raw_mode = "BGR" if byteorder == "little" else "RGB"
            return Image.frombytes("RGB", (width, height), raw, "raw", raw_mode, stride, 1)
        pixels = bytearray(width * height * 3)
        write = 0
        for row in range(height):
            base = row * stride
            for col in range(width):
                start = base + col * pixel_bytes
                value = int.from_bytes(raw[start:start + pixel_bytes], byteorder)
                pixels[write] = mask_to_8bit(value, visual["red_mask"])
                pixels[write + 1] = mask_to_8bit(value, visual["green_mask"])
                pixels[write + 2] = mask_to_8bit(value, visual["blue_mask"])
                write += 3
        return Image.frombytes("RGB", (width, height), bytes(pixels))

    def raw_capture_region(x=0, y=100, width=1280, height=620):
        width = min(width, geom.width - x)
        height = min(height, geom.height - y)
        reply = win.get_image(x, y, width, height, X.ZPixmap, 0xFFFFFFFF)
        return bytes(reply.data)

    def capture_visual_state(x=0, y=100, width=1280, height=620):
        width = min(width, geom.width - x)
        height = min(height, geom.height - y)
        reply = win.get_image(x, y, width, height, X.ZPixmap, 0xFFFFFFFF)
        return bytes(reply.data), decode_x11_image(reply, width, height)

    def sampled_difference_ratio(first, second, stride=127):
        length = min(len(first), len(second))
        if length == 0:
            return 0.0
        a = first[:length:stride]
        b = second[:length:stride]
        if not a:
            return 0.0
        changed = sum(1 for left, right in zip(a, b) if left != right)
        return changed / len(a)

    def wait_visual_change(reference, timeout=2.0):
        deadline = time.monotonic() + timeout
        best = 0.0
        while time.monotonic() < deadline:
            current = raw_capture_region()
            ratio = sampled_difference_ratio(reference, current)
            best = max(best, ratio)
            if ratio > 0.03:
                return ratio
            time.sleep(0.03)
        return best if best > 0.03 else 0.0

    def populated_graph_complexity(image):
        graph_crop = image.crop((8, 110, 1272, 590)).resize((316, 120), Image.NEAREST)
        color_entries = graph_crop.getcolors(1000000)
        color_count = len(color_entries) if color_entries is not None else 1000000
        gray = graph_crop.convert("L")
        pixels = gray.load()
        edges = 0
        total = 0
        for row in range(gray.height):
            for col in range(gray.width - 1):
                total += 1
                if abs(pixels[col, row] - pixels[col + 1, row]) > 12:
                    edges += 1
        return color_count, edges / total if total else 0.0

    def wait_populated_graph_visual(reference, timeout=2.0):
        deadline = time.monotonic() + timeout
        best_ratio = 0.0
        color_count = 0
        edge_density = 0.0
        while time.monotonic() < deadline:
            current, image = capture_visual_state()
            ratio = sampled_difference_ratio(reference, current)
            best_ratio = max(best_ratio, ratio)
            color_count, edge_density = populated_graph_complexity(image)
            if color_count >= POPULATED_GRAPH_MIN_UNIQUE_COLORS and edge_density >= POPULATED_GRAPH_MIN_EDGE_DENSITY:
                return ratio, color_count, edge_density, True
            time.sleep(0.03)
        return best_ratio if best_ratio > 0.03 else 0.0, color_count, edge_density, False

    def capture_png(label):
        png_path = out / f"{label}.png"
        wait_until_viewable(f"{label} capture", timeout=5)
        width, height = image_geometry()
        image_reply = win.get_image(0, 0, width, height, X.ZPixmap, 0xFFFFFFFF)
        rgb = decode_x11_image(image_reply, width, height)
        rgb.save(png_path)
        probe = rgb.resize((160, 90))
        colors = len(set(probe.getdata()))
        mean = tuple(round(value, 2) for value in ImageStat.Stat(probe).mean)
        evidence.append(f"screenshot: {png_path} colors={colors} mean_rgb={mean}")
        if colors < 16:
            raise SystemExit(f"ql08-scale: {label} appears blank or uniform (colors={colors})")
        return rgb

    root.xinput_select_events([
        (
            xinput.AllMasterDevices,
            xinput.RawMotionMask | xinput.RawButtonPressMask | xinput.RawButtonReleaseMask,
        )
    ])
    disp.sync()

    def drain_raw_input_events():
        disp.sync()
        observed = []
        while disp.pending_events():
            event = disp.next_event()
            if event.type == 35 and hasattr(event, "evtype"):
                observed.append(event.evtype)
        return observed

    def raw_event_names(events):
        names = {
            xinput.RawMotion: "RawMotion",
            xinput.RawButtonPress: "RawButtonPress",
            xinput.RawButtonRelease: "RawButtonRelease",
        }
        return [names.get(event, f"XI2-{event}") for event in events]

    def click_relative(rel_x, rel_y, context):
        abs_x = geom.x + rel_x
        abs_y = geom.y + rel_y
        focus_main_window(context)
        drain_raw_input_events()
        xtest.fake_input(disp, X.MotionNotify, x=abs_x, y=abs_y)
        disp.sync()
        time.sleep(0.15)
        pointer = root.query_pointer()
        motion_events = drain_raw_input_events()
        xtest.fake_input(disp, X.ButtonPress, detail=1)
        disp.sync()
        time.sleep(0.12)
        release_started = time.monotonic()
        xtest.fake_input(disp, X.ButtonRelease, detail=1)
        disp.sync()
        time.sleep(0.15)
        button_events = drain_raw_input_events()
        observed = motion_events + button_events
        evidence.append(f"click target: root {abs_x},{abs_y} (window-relative {rel_x},{rel_y}, {context})")
        evidence.append(f"raw injected input observed: {','.join(raw_event_names(observed)) or 'none'}")
        if pointer.root_x != abs_x or pointer.root_y != abs_y:
            raise SystemExit(f"ql08-scale: synthetic pointer motion missed {context}")
        if xinput.RawButtonPress not in button_events or xinput.RawButtonRelease not in button_events:
            raise SystemExit(f"ql08-scale: XTEST button injection was not observed for {context}")
        return release_started

    def metric_line_count():
        items = benchmark_metrics()
        return items[-1]["line_index"] if items else -1

    notifier_available = render_notifier_available()
    evidence.append(f"Slint post-render notifier available: {notifier_available}")

    # First populate the Scorecard model. This warm-up starts the asynchronous
    # scoring worker and verifies that the fixture produces the full visible cap.
    overview = capture_png("01-overview-before-scale")
    initial_marker = metric_line_count()
    initial_click_started = click_relative(950, 73, "initial Scorecard population")
    initial_first_table = wait_metric(
        "scorecard_table_update",
        lambda item: item.get("rows", 0) >= 1 and item.get("chunk_start") == 0 and item.get("state") == "visible",
        initial_marker,
        timeout=90,
        context="initial first-chunk table publication",
    )
    initial_first_model_ms = (time.monotonic() - initial_click_started) * 1000.0
    worker = wait_metric(
        "scorecard_worker",
        lambda item: item.get("items", 0) >= 1000,
        initial_marker,
        timeout=90,
        context="initial 1000-item scoring",
    )
    initial_table = wait_metric(
        "scorecard_table_update",
        lambda item: item.get("rows") == 1000 and item.get("state") == "visible",
        initial_marker,
        timeout=30,
        context="initial 1000-row table publication",
    )
    initial_full_model_ms = (time.monotonic() - initial_click_started) * 1000.0
    worker_phase_ms = {}
    for phase in (
        "scorecard_worker_catalog_load",
        "scorecard_warmup",
        "scorecard_worker_activity",
        "scorecard_worker_learning_inputs",
        "scorecard_worker_baseline_inputs",
        "scorecard_worker_feedback_inputs",
        "scorecard_worker_preference",
        "scorecard_worker_context_build",
        "scorecard_worker_assistant_inputs",
        "scorecard_worker_item_scoring",
        "scorecard_worker_history_inputs",
    ):
        matches = [
            item for item in benchmark_metrics()
            if item["metric"] == phase
            and item["line_index"] <= worker["line_index"]
            and "duration_ms" in item
        ]
        if matches:
            worker_phase_ms[phase] = float(matches[-1]["duration_ms"])
    lookup_matches = [
        item for item in benchmark_metrics()
        if item["metric"] == "scorecard_worker_context_lookups"
        and item["line_index"] <= worker["line_index"]
    ]
    context_lookup_us = {}
    if lookup_matches:
        latest_lookup = lookup_matches[-1]
        context_lookup_us = {
            "catalog_lookup_us": int(latest_lookup.get("catalog_lookup_us", 0)),
            "geo_lookup_us": int(latest_lookup.get("geo_lookup_us", 0)),
        }
    evidence.append(
        "initial worker phase attribution: "
        + " ".join(f"{name}={value:.3f}ms" for name, value in sorted(worker_phase_ms.items()))
        + f" catalog_lookup_us={context_lookup_us.get('catalog_lookup_us', 0)} geo_lookup_us={context_lookup_us.get('geo_lookup_us', 0)}"
    )
    evidence.append(
        "initial fixture population: "
        f"scorecard worker items={worker.get('items')} duration_ms={worker.get('duration_ms')} ; "
        f"first rows={initial_first_table.get('rows')} first_chunk_ms={initial_first_table.get('duration_ms')} "
        f"first_click_to_model_upper_ms={initial_first_model_ms:.3f} ; "
        f"table rows={initial_table.get('rows')} final_chunk_ms={initial_table.get('duration_ms')} "
        f"full_click_to_model_upper_ms={initial_full_model_ms:.3f}"
    )
    scorecard_initial = capture_png("02-scorecard-initial-1000-rows")

    # Hide Scorecard long enough for the bounded UI rows to be dropped. The
    # measured second open is therefore a real model rebuild rather than a no-op.
    hide_marker = metric_line_count()
    click_relative(65, 73, "hide Scorecard before return measurement")
    hidden = wait_metric(
        "scorecard_table_update",
        lambda item: item.get("rows") == 0 and item.get("state") == "hidden",
        hide_marker,
        timeout=20,
        context="hidden Scorecard row invalidation",
    )
    evidence.append(f"scorecard hidden invalidation rows={hidden.get('rows')} duration_ms={hidden.get('duration_ms')}")
    time.sleep(1.0)

    pre_scorecard_memory = process_memory(app_pid)
    pre_scorecard_raw = raw_capture_region()
    scorecard_marker = metric_line_count()
    scorecard_click_started = click_relative(950, 73, "measured Scorecard 1000-row reopen")
    scorecard_first_table = wait_metric(
        "scorecard_table_update",
        lambda item: item.get("rows", 0) >= 1 and item.get("chunk_start") == 0 and item.get("state") == "visible",
        scorecard_marker,
        timeout=30,
        context="measured first-chunk table publication",
    )
    first_model_ms = (time.monotonic() - scorecard_click_started) * 1000.0
    scorecard_table = wait_metric(
        "scorecard_table_update",
        lambda item: item.get("rows") == 1000 and item.get("state") == "visible",
        scorecard_marker,
        timeout=30,
        context="measured 1000-row table publication",
    )
    model_ms = (time.monotonic() - scorecard_click_started) * 1000.0
    scorecard_chunk_chain = []
    current_chain = []
    for item in benchmark_metrics():
        if item["metric"] != "scorecard_table_update":
            continue
        if item["line_index"] <= scorecard_marker or item["line_index"] > scorecard_table["line_index"]:
            continue
        if item.get("state") != "visible":
            continue
        if item.get("chunk_start") == 0:
            current_chain = [item]
        elif current_chain and item.get("chunk_start") == current_chain[-1].get("rows"):
            current_chain.append(item)
        else:
            current_chain = []
        if item.get("rows") == 1000 and current_chain:
            scorecard_chunk_chain = list(current_chain)
    if not scorecard_chunk_chain:
        raise SystemExit("ql08-scale: no contiguous Scorecard chunk chain reached the 1000-row cap")
    expected_rows = [50, 150, 250, 350, 450, 550, 650, 750, 850, 950, 1000]
    actual_rows = [int(item["rows"]) for item in scorecard_chunk_chain]
    actual_starts = [int(item["chunk_start"]) for item in scorecard_chunk_chain]
    if actual_rows != expected_rows or actual_starts != [0] + expected_rows[:-1]:
        raise SystemExit(
            "ql08-scale: Scorecard chunk progression mismatch "
            f"starts={actual_starts} rows={actual_rows}"
        )
    chunk_durations = [float(item["duration_ms"]) for item in scorecard_chunk_chain]
    evidence.append(
        "scorecard reopen chunk progression: "
        f"chunks={len(scorecard_chunk_chain)} rows={actual_rows} "
        f"chunk_ms={','.join(f'{value:.3f}' for value in chunk_durations)}"
    )
    scorecard_frame_ms = None
    if notifier_available:
        wait_post_update_frame(scorecard_table["line_index"])
        scorecard_frame_ms = (time.monotonic() - scorecard_click_started) * 1000.0
    visual_ratio = wait_visual_change(pre_scorecard_raw, timeout=2.0)
    visible_ms = (time.monotonic() - scorecard_click_started) * 1000.0
    if visual_ratio <= 0.0 and scorecard_frame_ms is None:
        raise SystemExit("ql08-scale: populated Scorecard repaint/frame completion was not detected")
    post_scorecard_memory = process_memory(app_pid)
    scorecard_populated = capture_png("03-scorecard-return-1000-rows")

    width = min(scorecard_initial.width, scorecard_populated.width)
    height = min(scorecard_initial.height, scorecard_populated.height)
    diff = ImageChops.difference(scorecard_initial.crop((0, 100, width, height)), scorecard_populated.crop((0, 100, width, height)))
    similar_pixels = sum(1 for pixel in diff.getdata() if max(pixel) <= 20)
    evidence.append(
        f"scorecard initial/reopen content similarity: {similar_pixels / (diff.width * diff.height):.4f} pixels within threshold"
    )

    # Reopening Scorecard intentionally starts the product's normal fresh scoring
    # run. Let that integrated background work finish before using the process as
    # the graph memory baseline; the render measurement above remains realistic
    # because it was taken while that normal run was active.
    reopen_worker = wait_metric(
        "scorecard_worker",
        lambda item: item.get("items", 0) >= 1000,
        scorecard_marker,
        timeout=90,
        context="scorecard reopen scoring quiescence",
    )
    evidence.append(
        f"scorecard reopen worker items={reopen_worker.get('items')} duration_ms={reopen_worker.get('duration_ms')}"
    )

    # Release the measured Scorecard row model before the graph memory baseline;
    # otherwise the graph delta would be understated by simultaneous Scorecard
    # row destruction rather than representing the integrated populated-graph state.
    graph_hide_marker = metric_line_count()
    click_relative(65, 73, "hide Scorecard before Network graph measurement")
    wait_metric(
        "scorecard_table_update",
        lambda item: item.get("rows") == 0 and item.get("state") == "hidden",
        graph_hide_marker,
        timeout=20,
        context="pre-graph Scorecard row invalidation",
    )
    time.sleep(1.0)

    # The measured graph open intentionally saturates the inventory cap. The
    # deterministic layout truncates inventory entries as needed and reserves
    # one slot for the default logical Internet overlay, yielding 500 nodes.
    pre_graph_memory = process_memory(app_pid)
    pre_graph_raw = raw_capture_region()
    graph_marker = metric_line_count()
    graph_click_started = click_relative(275, 73, "measured Network graph 500-node open")
    pending_graph_update = wait_metric(
        "network_graph_update",
        lambda item: item.get("nodes") == 0 and item.get("state") == "layout-pending",
        graph_marker,
        timeout=15,
        context="initial Network graph layout-pending publication",
    )
    placeholder_ratio = wait_visual_change(pre_graph_raw, timeout=2.0)
    if placeholder_ratio <= 0.0 and not notifier_available:
        raise SystemExit("ql08-scale: initial Network graph tab repaint was not visibly detected")
    graph_placeholder_raw = raw_capture_region()
    layout = wait_metric(
        "network_graph_layout",
        lambda item: item.get("nodes") == 500,
        graph_marker,
        timeout=45,
        context="500-node layout",
    )
    graph_update = wait_metric(
        "network_graph_update",
        lambda item: item.get("nodes") == 500 and item.get("state") == "visible",
        graph_marker,
        timeout=30,
        context="500-node graph model publication",
    )
    graph_update_wall_ms = (time.monotonic() - graph_click_started) * 1000.0
    graph_frame_ms = None
    if notifier_available:
        wait_post_update_frame(graph_update["line_index"])
        graph_frame_ms = (time.monotonic() - graph_click_started) * 1000.0
    graph_visual_colors = None
    graph_visual_edge_density = None
    if notifier_available:
        graph_visual_ratio = wait_visual_change(graph_placeholder_raw, timeout=2.0)
        graph_visual_content = graph_visual_ratio > 0.0
    else:
        (
            graph_visual_ratio,
            graph_visual_colors,
            graph_visual_edge_density,
            graph_visual_content,
        ) = wait_populated_graph_visual(pre_graph_raw, timeout=2.0)
    graph_visible_ms = (time.monotonic() - graph_click_started) * 1000.0
    if not graph_visual_content and graph_frame_ms is None:
        raise SystemExit(
            "ql08-scale: populated Network graph repaint/frame completion was not detected "
            f"(visual_colors={graph_visual_colors} edge_density={graph_visual_edge_density})"
        )
    post_graph_memory = process_memory(app_pid)
    capture_png("04-network-graph-500-nodes")
    populated_update_line = graph_update["line_index"]

    # Collect collector-driven repeated updates for a bounded period. These are
    # ordinary graph-tab refreshes, not synthetic benchmark-only loops. The
    # click-initiated first publication is reported separately, so repeated
    # samples must have a later benchmark-log line.
    repeated_deadline = time.monotonic() + 14.0
    while True:
        update_items = [
            item
            for item in benchmark_metrics()
            if item["metric"] == "network_graph_update"
            and item.get("nodes") == 500
            and item.get("state") == "visible"
            and item["line_index"] > populated_update_line
        ]
        if update_items or time.monotonic() >= repeated_deadline:
            break
        time.sleep(0.1)
    update_durations = [float(item["duration_ms"]) for item in update_items]
    if not update_durations:
        raise SystemExit("ql08-scale: no collector-driven populated 500-node Network graph update durations were recorded")
    post_update_memory = process_memory(app_pid)
    if graph_visual_colors is not None:
        evidence.append(
            "network graph populated visual fallback: "
            f"colors={graph_visual_colors} edge_density={graph_visual_edge_density:.5f} "
            f"sample_difference_ratio={graph_visual_ratio:.5f}"
        )

    evidence.append(
        "network graph scale: "
        f"layout nodes={layout.get('nodes')} duration_ms={layout.get('duration_ms')} ; "
        f"updates={len(update_durations)} mean_ms={sum(update_durations) / len(update_durations):.3f} max_ms={max(update_durations):.3f}"
    )
    evidence.append(
        "scorecard scale: "
        f"rows=1000 first_rows={scorecard_first_table.get('rows')} first_chunk_ms={scorecard_first_table.get('duration_ms')} "
        f"first_click_to_model_upper_ms={first_model_ms:.3f} final_chunk_ms={scorecard_table.get('duration_ms')} "
        f"full_click_to_model_upper_ms={model_ms:.3f} click_to_visible_upper_ms={visible_ms:.3f} "
        f"post_update_frame_upper_ms={scorecard_frame_ms if scorecard_frame_ms is not None else 'unavailable'}"
    )

    measurements["startup_warmup"] = {
        "worker_warmup_ms": float(warmup_metric["duration_ms"]),
        "icon_index_ms": float(icon_index_metric["duration_ms"]),
        "whole_process_cpu_ticks_delta": warmup_cpu_ticks,
        "memory_before": warmup_memory_before,
        "memory_after": warmup_memory_after,
        "memory_delta": warmup_memory_delta,
        "before_sample_overlap": warmup_already_logged,
        "attribution": "coarse whole-process startup-window delta around the one-shot worker warm-up; concurrent startup settling/icon indexing may be included and some index work may precede the first sample",
    }

    measurements.update(
        {
            "scorecard": {
                "rows": int(scorecard_table["rows"]),
                "worker_items": int(worker["items"]),
                "worker_ms": float(worker["duration_ms"]),
                "worker_phase_ms": worker_phase_ms,
                "context_lookup_us": context_lookup_us,
                "hidden_invalidation_update_ms": float(hidden["duration_ms"]),
                "first_visible_rows": int(scorecard_first_table["rows"]),
                "first_chunk_update_ms": float(scorecard_first_table["duration_ms"]),
                "first_click_to_model_publication_upper_ms": round(first_model_ms, 3),
                "final_chunk_update_ms": float(scorecard_table["duration_ms"]),
                "chunk_count": len(scorecard_chunk_chain),
                "chunk_rows": [int(item["rows"]) for item in scorecard_chunk_chain],
                "chunk_starts": [int(item["chunk_start"]) for item in scorecard_chunk_chain],
                "chunk_update_ms": [round(value, 3) for value in chunk_durations],
                "chunk_update_total_ms": round(sum(chunk_durations), 3),
                "chunk_update_max_ms": round(max(chunk_durations), 3),
                "table_update_ms": float(scorecard_table["duration_ms"]),
                "click_to_model_publication_upper_ms": round(model_ms, 3),
                "click_to_visible_update_upper_ms": round(visible_ms, 3),
                "post_update_rendered_frame_upper_ms": None if scorecard_frame_ms is None else round(scorecard_frame_ms, 3),
                "frame_measurement_method": "slint-after-rendering" if scorecard_frame_ms is not None else "x11-visual-difference-fallback",
                "visual_sample_difference_ratio": round(visual_ratio, 5),
                "memory_before": pre_scorecard_memory,
                "initial_first_visible_rows": int(initial_first_table["rows"]),
                "initial_first_chunk_update_ms": float(initial_first_table["duration_ms"]),
                "initial_first_click_to_model_publication_upper_ms": round(initial_first_model_ms, 3),
                "initial_full_click_to_model_publication_upper_ms": round(initial_full_model_ms, 3),
                "memory_after": post_scorecard_memory,
                "memory_delta": memory_delta(post_scorecard_memory, pre_scorecard_memory),
            },
            "network_graph": {
                "displayed_nodes": int(graph_update["nodes"]),
                "device_rows_seeded": 550,
                "node_identity": "fixture intentionally saturates the cap; inventory devices are deterministically truncated to the layout cap and the default logical Internet overlay is enabled",
                "layout_ms": float(layout["duration_ms"]),
                "first_populated_update_ms": float(graph_update["duration_ms"]),
                "update_count_observed": len(update_durations),
                "update_mean_ms": round(sum(update_durations) / len(update_durations), 3),
                "update_max_ms": round(max(update_durations), 3),
                "update_durations_ms": [round(value, 3) for value in update_durations],
                "click_to_model_publication_upper_ms": round(graph_update_wall_ms, 3),
                "click_to_visible_update_upper_ms": round(graph_visible_ms, 3),
                "post_update_rendered_frame_upper_ms": None if graph_frame_ms is None else round(graph_frame_ms, 3),
                "frame_measurement_method": "slint-after-rendering" if graph_frame_ms is not None else "x11-populated-content-fallback",
                "visual_sample_difference_ratio": round(graph_visual_ratio, 5),
                "visual_unique_color_count": graph_visual_colors,
                "visual_edge_density": None if graph_visual_edge_density is None else round(graph_visual_edge_density, 5),
                "memory_before": pre_graph_memory,
                "memory_after": post_graph_memory,
                "memory_delta": memory_delta(post_graph_memory, pre_graph_memory),
                "memory_after_update_window": post_update_memory,
            },
        }
    )
    write_measurements_snapshot()

    if not process_alive(app_pid):
        raise SystemExit("ql08-scale: measured GUI exited before termination")
    os.kill(app_pid, signal.SIGTERM)
    deadline = time.time() + 8
    while time.time() < deadline and process_alive(app_pid):
        time.sleep(0.1)
    if process_alive(app_pid):
        os.kill(app_pid, signal.SIGKILL)
        time.sleep(0.3)
    subprocess.run(
        [
            sys.executable,
            str(REPO / ".devin/scale_fixture.py"),
            "finalize",
            args.data_dir,
            args.seed_json,
            str(tmp / "database-final.json"),
        ],
        check=True,
    )
    database_report = json.loads((tmp / "database-final.json").read_text(encoding="utf-8"))
    retention = database_report.get("network_device_retention", {})
    if retention:
        evidence.append(
            "database network-device retention: "
            f"seeded={retention.get('seeded_fixture_rows')} "
            f"final_total={retention.get('final_total_rows')} "
            f"capacity={retention.get('runtime_inventory_capacity')} "
            f"fixture_retained={retention.get('final_fixture_rows')} "
            f"fixture_not_retained_after_cap={retention.get('fixture_rows_not_retained_after_cap')} "
            f"ambient_or_this_computer={retention.get('final_nonfixture_rows')}"
        )
    measurements["database"] = database_report
    measurements["finished_unix"] = int(time.time())
    write_measurements_snapshot()

    with open(tmp / "evidence.txt", "w", encoding="utf-8") as handle:
        handle.write("\n".join(evidence) + "\n")
    with open(tmp / "window-id", "w", encoding="utf-8") as handle:
        handle.write(str(win.id))


def process_alive(pid):
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:
        state = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").split()[2]
    except (OSError, IndexError):
        return False
    return state != "Z"


if __name__ == "__main__":
    main()
