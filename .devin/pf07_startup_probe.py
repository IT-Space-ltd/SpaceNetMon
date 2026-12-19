#!/usr/bin/env python3
import json
import os
import sqlite3
import sys
import time
from pathlib import Path
from Xlib import X, display

if len(sys.argv) != 4:
    raise SystemExit("usage: pf07_startup_probe.py <tmpdir> <outdir> <pid>")

tmp = Path(sys.argv[1])
out = Path(sys.argv[2])
pid = int(sys.argv[3])
out.mkdir(parents=True, exist_ok=True)
clock = os.sysconf("SC_CLK_TCK")
start_ns = int((tmp / "process-start-ns").read_text().strip())


def elapsed_ms():
    return (time.time_ns() - start_ns) / 1_000_000.0


def alive():
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def cpu_ticks():
    try:
        parts = Path(f"/proc/{pid}/stat").read_text().split()
        return int(parts[13]) + int(parts[14])
    except (OSError, IndexError, ValueError):
        return None


def rss_kb():
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, IndexError, ValueError):
        pass
    return 0


def tasks():
    result = {}
    try:
        entries = list(Path(f"/proc/{pid}/task").iterdir())
    except OSError:
        return result
    for task in entries:
        try:
            stat = (task / "stat").read_text().split()
            sched = int((task / "schedstat").read_text().split()[2])
            result[task.name] = {
                "comm": (task / "comm").read_text().strip() or "unknown",
                "ticks": int(stat[13]) + int(stat[14]),
                "sched": sched,
            }
        except (OSError, IndexError, ValueError):
            continue
    return result


def seed_state(db_path):
    try:
        db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=0.02)
        row = db.execute("select value from settings where key='seeded_default_feeds_version'").fetchone()
        count = db.execute("select count(*) from blacklists").fetchone()[0]
        db.close()
        return (row[0] if row else "0", count)
    except sqlite3.Error:
        return None


disp = display.Display()
root = disp.screen().root


def exact_window():
    try:
        children = root.query_tree().children
    except Exception:
        return None
    for win in children:
        try:
            if (win.get_wm_name() or "") == "Space Net Monitor":
                return win
        except Exception:
            continue
    return None


def painted(win):
    try:
        geom = win.get_geometry()
        x = max(0, geom.width // 2 - 16)
        y = max(0, geom.height // 2 - 16)
        reply = win.get_image(x, y, min(32, geom.width), min(32, geom.height), X.ZPixmap, 0xFFFFFFFF)
        return any(reply.data)
    except Exception:
        return False


samples = []
task_samples = []
first_viewable_ms = None
first_paint_ms = None
first_seed_row_ms = None
seed_finished_ms = None
db_path = tmp / "data" / "spacenetmon.db"
end = time.monotonic() + float(os.environ.get("PF07_STARTUP_SECONDS", "10"))
next_cpu = 0.0
next_task = 0.0
last_seed_count = 0

while time.monotonic() < end:
    now = time.monotonic()
    if not alive():
        break
    elapsed = elapsed_ms()
    win = exact_window()
    if win is not None:
        try:
            viewable = win.get_attributes().map_state == X.IsViewable
        except Exception:
            viewable = False
        if viewable and first_viewable_ms is None:
            first_viewable_ms = elapsed
        if viewable and first_paint_ms is None and painted(win):
            first_paint_ms = elapsed
    if now >= next_cpu:
        ticks = cpu_ticks()
        if ticks is not None:
            samples.append({"ms": elapsed, "cpu_ticks": ticks, "rss_kb": rss_kb()})
        next_cpu = now + 0.02
    if now >= next_task:
        snapshot = tasks()
        task_samples.append({"ms": elapsed, "tasks": snapshot})
        state = seed_state(db_path)
        if state is not None:
            version, count = state
            if count > 0 and first_seed_row_ms is None:
                first_seed_row_ms = elapsed
            if version != "0" and seed_finished_ms is None:
                seed_finished_ms = elapsed
            last_seed_count = count
        next_task = now + 0.1
    time.sleep(0.004)

final_ticks = cpu_ticks()
final_tasks = tasks()
per_thread = {}
if len(task_samples) >= 2:
    first = task_samples[0]["tasks"]
    last = task_samples[-1]["tasks"]
    for tid, endtask in last.items():
        starttask = first.get(tid, {"ticks": 0, "sched": 0})
        comm = endtask["comm"]
        bucket = per_thread.setdefault(comm, {"cpu_ticks": 0, "sched_events": 0, "tids": 0})
        bucket["cpu_ticks"] += max(0, endtask["ticks"] - starttask["ticks"])
        bucket["sched_events"] += max(0, endtask["sched"] - starttask["sched"])
        bucket["tids"] += 1

summary = {
    "pid": pid,
    "seconds": float(os.environ.get("PF07_STARTUP_SECONDS", "10")),
    "process_alive_at_end": alive(),
    "first_viewable_ms": first_viewable_ms,
    "first_paint_ms": first_paint_ms,
    "first_seed_row_ms": first_seed_row_ms,
    "seed_finished_ms": seed_finished_ms,
    "final_seed_rows": last_seed_count,
    "final_cpu_ticks": final_ticks,
    "final_cpu_percent_of_one_thread": None,
    "final_rss_kb": rss_kb(),
    "per_thread": dict(sorted(per_thread.items(), key=lambda item: item[1]["cpu_ticks"], reverse=True)),
}
if final_ticks is not None and samples:
    elapsed_seconds = max(0.001, (samples[-1]["ms"] - samples[0]["ms"]) / 1000.0)
    tick_delta = final_ticks - samples[0]["cpu_ticks"]
    summary["final_cpu_percent_of_one_thread"] = tick_delta * 100.0 / clock / elapsed_seconds

(out / "startup-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
with (out / "startup-cpu.csv").open("w") as handle:
    handle.write("ms,cpu_ticks,rss_kb\n")
    for row in samples:
        handle.write(f"{row['ms']:.3f},{row['cpu_ticks']},{row['rss_kb']}\n")
with (out / "startup-tasks.json").open("w") as handle:
    json.dump(task_samples, handle)

print(json.dumps(summary, indent=2, sort_keys=True))
if first_paint_ms is None:
    raise SystemExit("pf07-startup: no painted exact Space Net Monitor window observed")
if not alive():
    raise SystemExit("pf07-startup: GUI exited during measurement")
