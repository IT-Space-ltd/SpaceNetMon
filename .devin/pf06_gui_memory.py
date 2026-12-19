#!/usr/bin/env python3
"""Drive the SpaceNetMon X11 GUI through the PF06 memory-measurement path.

The harness intentionally uses only XTEST, /proc, and PIL.  It does not inject
into or modify the measured application.  Output is machine-readable so the
same procedure can compare independent renderer/build variants.
"""
import json
import os
import re
import signal
import sys
import time
from pathlib import Path

from PIL import Image, ImageChops
from Xlib import X, display
from Xlib.ext import xtest

if len(sys.argv) < 4:
    raise SystemExit("usage: pf06_gui_memory.py <tmpdir> <outdir> <pid> [settle-scale]")

tmp = Path(sys.argv[1])
out = Path(sys.argv[2])
pid = int(sys.argv[3])
scale = float(sys.argv[4]) if len(sys.argv) > 4 else 1.0
out.mkdir(parents=True, exist_ok=True)
(out / "smaps").mkdir(exist_ok=True)
(out / "screenshots").mkdir(exist_ok=True)

clock = os.sysconf("SC_CLK_TCK")
started = time.monotonic()
samples = []
phase_events = []
evidence = []


def monotonic():
    return time.monotonic() - started


def read_status():
    result = {}
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            parts = value.strip().split()
            if parts and parts[0].lstrip("-").isdigit():
                result[key] = int(parts[0])
    except OSError:
        pass
    return result


def read_cpu_ticks():
    try:
        parts = Path(f"/proc/{pid}/stat").read_text().split()
        return int(parts[13]) + int(parts[14])
    except (OSError, IndexError, ValueError):
        return 0


def read_tasks():
    result = {}
    task_root = Path(f"/proc/{pid}/task")
    try:
        entries = list(task_root.iterdir())
    except OSError:
        return result
    for task in entries:
        tid = task.name
        try:
            sched = int((task / "schedstat").read_text().split()[2])
            stat_parts = (task / "stat").read_text().split()
            ticks = int(stat_parts[13]) + int(stat_parts[14])
            comm = (task / "comm").read_text().strip() or "unknown"
            result[tid] = (sched, ticks, comm)
        except (OSError, IndexError, ValueError):
            continue
    return result


def process_alive():
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def sample(phase):
    if not process_alive():
        raise RuntimeError(f"measured process {pid} exited during phase {phase}")
    status = read_status()
    item = {
        "time": monotonic(),
        "phase": phase,
        "cpu_ticks": read_cpu_ticks(),
        "tasks": read_tasks(),
        "vm_rss_kb": status.get("VmRSS", 0),
        "vm_size_kb": status.get("VmSize", 0),
        "rss_anon_kb": status.get("RssAnon", 0),
        "rss_file_kb": status.get("RssFile", 0),
        "rss_shmem_kb": status.get("RssShmem", 0),
        "vm_data_kb": status.get("VmData", 0),
    }
    samples.append(item)
    return item


def rollup():
    path = Path(f"/proc/{pid}/smaps_rollup")
    result = {}
    try:
        for line in path.read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(":") and parts[1].isdigit():
                result[parts[0][:-1]] = int(parts[1])
    except OSError:
        pass
    return result


def classify_mapping(pathname, perms):
    lower = pathname.lower()
    base = lower.rsplit("/", 1)[-1]
    if not pathname:
        return "anonymous non-heap mappings"
    if pathname == "[heap]":
        return "allocator heap"
    if pathname == "[stack]" or base.startswith("[stack"):
        return "thread/main stacks"
    if "spacenetmon-pf06" in base or base == "spacenetmon":
        return "application binary/static embedded pages"
    if "catalog.sqlite" in base or "catalog-ccbysa.sqlite" in base:
        return "catalog SQLite pages"
    if base.endswith((".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite-wal", ".sqlite-shm")):
        return "application/user SQLite files"
    if any(token in lower for token in ("/dri/", "libgallium", "libglx", "libgl.so", "libegl", "libglapi", "mesa")):
        return "OpenGL/Mesa renderer libraries and caches"
    if any(token in lower for token in ("libfreetype", "libfontconfig", "libharfbuzz", "fontconfig")):
        return "font/text libraries and caches"
    if any(token in lower for token in ("libx11", "libxcb", "libxkbcommon", "libwayland", "libgtk", "libglib", "libgio")):
        return "windowing/platform libraries"
    if base.startswith("lib"):
        return "other shared libraries"
    if "cache" in lower:
        return "file-backed caches"
    return "other file-backed mappings"


def smaps_profile(label):
    path = Path(f"/proc/{pid}/smaps")
    categories = {}
    segments = []
    current = None
    header_re = re.compile(r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+\S+\s+\S+\s+\S+\s*(.*)$")
    try:
        lines = path.read_text().splitlines()
    except OSError:
        lines = []
    for line in lines:
        match = header_re.match(line)
        if match:
            if current is not None:
                segments.append(current)
            start, end, perms, pathname = match.groups()
            current = {
                "start": start,
                "end": end,
                "perms": perms,
                "pathname": pathname.strip(),
                "fields": {},
            }
            continue
        if current is None or ":" not in line:
            continue
        key, value = line.split(":", 1)
        parts = value.strip().split()
        if parts and parts[0].isdigit():
            current["fields"][key] = int(parts[0])
    if current is not None:
        segments.append(current)

    for segment in segments:
        rss = segment["fields"].get("Rss", 0)
        if rss == 0:
            continue
        category = classify_mapping(segment["pathname"], segment["perms"])
        bucket = categories.setdefault(
            category,
            {"rss_kb": 0, "pss_kb": 0, "private_dirty_kb": 0, "anonymous_kb": 0, "file_backed_rss_kb": 0, "mappings": 0},
        )
        bucket["rss_kb"] += rss
        bucket["pss_kb"] += segment["fields"].get("Pss", 0)
        bucket["private_dirty_kb"] += segment["fields"].get("Private_Dirty", 0)
        bucket["anonymous_kb"] += segment["fields"].get("Anonymous", 0)
        bucket["mappings"] += 1
        if segment["pathname"]:
            bucket["file_backed_rss_kb"] += rss

    top = sorted(
        (
            {
                "rss_kb": segment["fields"].get("Rss", 0),
                "pss_kb": segment["fields"].get("Pss", 0),
                "private_dirty_kb": segment["fields"].get("Private_Dirty", 0),
                "anonymous_kb": segment["fields"].get("Anonymous", 0),
                "perms": segment["perms"],
                "pathname": segment["pathname"] or "<anonymous>",
            }
            for segment in segments
        ),
        key=lambda item: item["rss_kb"],
        reverse=True,
    )[:40]
    profile = {
        "label": label,
        "time": monotonic(),
        "rollup": rollup(),
        "categories": categories,
        "top_segments": top,
    }
    (out / "smaps" / f"{label}.json").write_text(json.dumps(profile, indent=2, sort_keys=True) + "\n")
    return profile


# X11 setup and helpers.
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


sample("process-start")
deadline = time.monotonic() + float(os.environ.get("PF06_WINDOW_TIMEOUT_SECONDS", str(20 * scale)))
win = None
while time.monotonic() < deadline:
    win = find_window()
    if win is not None:
        break
    sample("waiting-for-window")
    time.sleep(0.25)
if win is None:
    raise SystemExit("pf06-memory: could not find exact Space Net Monitor X11 window")

win.configure(x=0, y=0, width=1280, height=720)
disp.sync()
geom = win.get_geometry()
evidence.append(f"window title: {window_name(win)}")
evidence.append(f"window geometry: {geom.width}x{geom.height}+{geom.x}+{geom.y}")


def wait_map_state(viewable, context, timeout=8):
    end = time.monotonic() + timeout
    state = None
    while time.monotonic() < end:
        try:
            state = win.get_attributes().map_state
        except Exception:
            state = None
        if (state == X.IsViewable) == viewable:
            return state
        time.sleep(0.15)
    raise RuntimeError(f"window map state did not become {'viewable' if viewable else 'unviewable'} for {context}; last={state}")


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


def capture(label):
    wait_map_state(True, f"{label} capture", timeout=4)
    geom_now = win.get_geometry()
    reply = win.get_image(0, 0, geom_now.width, geom_now.height, X.ZPixmap, 0xFFFFFFFF)
    visual = visual_for_depth(reply.depth, reply.visual)
    pixmap_format = next((item for item in disp.display.info.pixmap_formats if item["depth"] == reply.depth), None)
    if visual is None or pixmap_format is None:
        raise RuntimeError(f"unsupported visual/depth {reply.visual}/{reply.depth}")
    bpp = pixmap_format["bits_per_pixel"]
    if bpp not in (16, 24, 32):
        raise RuntimeError(f"unsupported bits-per-pixel {bpp}")
    pad = disp.display.info.bitmap_format_scanline_pad
    stride_bits = ((geom_now.width * bpp + pad - 1) // pad) * pad
    stride = stride_bits // 8
    pixel_bytes = (bpp + 7) // 8
    raw = reply.data
    byteorder = "little" if disp.display.info.image_byte_order == 0 else "big"
    pixels = bytearray(geom_now.width * geom_now.height * 3)
    write = 0
    for row in range(geom_now.height):
        base = row * stride
        for col in range(geom_now.width):
            start = base + col * pixel_bytes
            value = int.from_bytes(raw[start:start + pixel_bytes], byteorder)
            pixels[write] = mask_to_8bit(value, visual["red_mask"])
            pixels[write + 1] = mask_to_8bit(value, visual["green_mask"])
            pixels[write + 2] = mask_to_8bit(value, visual["blue_mask"])
            write += 3
    image = Image.frombytes("RGB", (geom_now.width, geom_now.height), bytes(pixels))
    path = out / "screenshots" / f"{label}.png"
    image.save(path)
    return image


def click(rel_x, rel_y):
    geom_now = win.get_geometry()
    abs_x = geom_now.x + rel_x
    abs_y = geom_now.y + rel_y
    xtest.fake_input(disp, X.MotionNotify, x=abs_x, y=abs_y)
    disp.sync()
    time.sleep(0.1)
    xtest.fake_input(disp, X.ButtonPress, detail=1, x=abs_x, y=abs_y)
    disp.sync()
    time.sleep(0.08)
    xtest.fake_input(disp, X.ButtonRelease, detail=1, x=abs_x, y=abs_y)
    disp.sync()


def content_difference(before, after):
    if before is None or after is None:
        return 0.0
    width = min(before.width, after.width)
    height = min(before.height, after.height)
    box = (0, 100, width, height)
    diff = ImageChops.difference(before.crop(box), after.crop(box))
    changed = 0
    total = diff.width * diff.height
    for pixel in diff.getdata():
        if max(pixel) > 20:
            changed += 1
    return changed / total if total else 0.0


def settle(phase, seconds, capture_screenshot=True):
    end = time.monotonic() + seconds * scale
    sample(phase)
    while time.monotonic() < end:
        time.sleep(min(0.5, max(0.05, end - time.monotonic())))
        sample(phase)
    profile = smaps_profile(phase)
    image = capture(phase) if capture_screenshot else None
    return image, profile


phases = []
last_image = None

def run_tab_phase(phase, x, seconds):
    global last_image
    before = last_image
    click(x, 73)
    image, profile = settle(phase, seconds)
    ratio = content_difference(before, image)
    evidence.append(f"{phase}: click x={x} content-difference={ratio:.4f}")
    phase_events.append({"phase": phase, "click_x": x, "content_difference": ratio})
    last_image = image
    return image, profile


# Startup/overview baseline. The first-run isolated database can still be
# seeding offline feeds and downloading optional GeoIP data; the timeline makes
# that visible instead of hiding it in one aggregate number.
last_image, _ = settle("01-startup-overview", 7)

# Coordinates come from the static tab order and the retained 1280x720 smoke
# screenshot. Screenshots are retained as visual evidence for these selections.
run_tab_phase("02-connections", 169, 5)
run_tab_phase("03-applications", 390, 5)
run_tab_phase("04-network-graph", 296, 7)
run_tab_phase("05-scorecard", 945, 11)
run_tab_phase("06-return-overview", 67, 5)

# Hide through the real in-window Tray control so the application's hidden
# state machine, not just the X server map state, is exercised.
click(648, 27)
try:
    wait_map_state(False, "hidden-window measurement", timeout=5 * scale)
    evidence.append("hidden: main window became unviewable after Tray control")
except RuntimeError as exc:
    evidence.append(f"hidden: WARNING {exc}")

end = time.monotonic() + 10 * scale
while time.monotonic() < end:
    sample("07-hidden")
    time.sleep(0.5)
sample("07-hidden")
hidden_profile = smaps_profile("07-hidden")

# Analyze phase CPU, RSS, and scheduler-event rates. Positive per-TID deltas
# avoid treating thread exit as negative work. This intentionally matches the
# conservative PF05 accounting method rather than claiming exact CPU cycles.
summaries = []
phase_names = []
for item in samples:
    if item["phase"] not in phase_names:
        phase_names.append(item["phase"])
for phase in phase_names:
    indexes = [index for index, item in enumerate(samples) if item["phase"] == phase]
    if len(indexes) < 2:
        continue
    first = samples[indexes[0]]
    last = samples[indexes[-1]]
    elapsed = max(0.001, last["time"] - first["time"])
    cpu_percent = (last["cpu_ticks"] - first["cpu_ticks"]) / clock / elapsed * 100.0
    events = 0
    cpu_ticks_positive = 0
    threads = {}
    for before_index, after_index in zip(indexes, indexes[1:]):
        before = samples[before_index]["tasks"]
        after = samples[after_index]["tasks"]
        delta_time = max(0.001, samples[after_index]["time"] - samples[before_index]["time"])
        for tid, (sched, ticks, comm) in after.items():
            if tid not in before:
                continue
            delta_sched = sched - before[tid][0]
            delta_ticks = ticks - before[tid][1]
            if delta_sched > 0:
                events += delta_sched
                entry = threads.setdefault(comm, {"events": 0, "ticks": 0})
                entry["events"] += delta_sched
            if delta_ticks > 0:
                threads.setdefault(comm, {"events": 0, "ticks": 0})["ticks"] += delta_ticks
                cpu_ticks_positive += delta_ticks
    rss_values = [samples[index]["vm_rss_kb"] for index in indexes]
    top_threads = sorted(
        (
            {"thread": comm, "events_per_second": values["events"] / elapsed, "cpu_ticks": values["ticks"]}
            for comm, values in threads.items()
            if values["events"] > 0 or values["ticks"] > 0
        ),
        key=lambda item: (item["events_per_second"], item["cpu_ticks"]),
        reverse=True,
    )[:8]
    summaries.append(
        {
            "phase": phase,
            "elapsed_seconds": elapsed,
            "rss_start_kb": first["vm_rss_kb"],
            "rss_end_kb": last["vm_rss_kb"],
            "rss_peak_kb": max(rss_values),
            "rss_average_kb": sum(rss_values) / len(rss_values),
            "rss_file_end_kb": last["rss_file_kb"],
            "rss_anon_end_kb": last["rss_anon_kb"],
            "vm_size_end_kb": last["vm_size_kb"],
            "cpu_percent": cpu_percent,
            "positive_task_cpu_percent": cpu_ticks_positive / clock / elapsed * 100.0,
            "scheduler_events_per_second": events / elapsed,
            "top_threads": top_threads,
        }
    )

summary = {
    "pid": pid,
    "binary_size_bytes": os.environ.get("PF06_BINARY_SIZE", "unknown"),
    "backend": os.environ.get("SLINT_BACKEND", "<default>"),
    "settle_scale": scale,
    "samples": [
        {key: value for key, value in item.items() if key != "tasks"}
        for item in samples
    ],
    "phases": summaries,
    "phase_events": phase_events,
    "evidence": evidence,
}
(out / "memory-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")

with (out / "memory-phases.csv").open("w", encoding="utf-8") as handle:
    handle.write("phase,elapsed_s,rss_start_kib,rss_end_kib,rss_peak_kib,rss_avg_kib,rss_anon_end_kib,rss_file_end_kib,cpu_percent,scheduler_events_per_second\n")
    for item in summaries:
        handle.write(
            f"{item['phase']},{item['elapsed_seconds']:.3f},{item['rss_start_kb']},{item['rss_end_kb']},{item['rss_peak_kb']},{item['rss_average_kb']:.1f},{item['rss_anon_end_kb']},{item['rss_file_end_kb']},{item['cpu_percent']:.3f},{item['scheduler_events_per_second']:.3f}\n"
        )

with (out / "evidence.txt").open("w", encoding="utf-8") as handle:
    handle.write("PF06 GUI memory measurement evidence\n")
    handle.write(f"backend selection: {summary['backend']}\n")
    handle.write(f"binary size: {summary['binary_size_bytes']} bytes\n")
    for line in evidence:
        handle.write(line + "\n")
    handle.write("\nphase summary:\n")
    for item in summaries:
        handle.write(
            f"{item['phase']}: rss {item['rss_start_kb']} -> {item['rss_end_kb']} KiB "
            f"(peak {item['rss_peak_kb']}), anon/file {item['rss_anon_end_kb']}/{item['rss_file_end_kb']} KiB, "
            f"cpu {item['cpu_percent']:.3f}%, sched {item['scheduler_events_per_second']:.3f}/s\n"
        )
        for thread in item["top_threads"][:4]:
            handle.write(
                f"  thread {thread['thread']}: {thread['events_per_second']:.3f} events/s, {thread['cpu_ticks']} ticks\n"
            )

print((out / "evidence.txt").read_text())
print("pf06-memory: driver PASS")
