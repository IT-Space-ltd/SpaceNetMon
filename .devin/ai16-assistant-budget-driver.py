#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from PIL import Image, ImageStat
from Xlib import X, XK, display
from Xlib.ext import xtest

PANEL_DARK = (6, 51, 69)
PANEL_LIGHT = (244, 247, 248)
WINDOW_WIDTH = 1280
WINDOW_HEIGHT = 720
CLK_TCK = os.sysconf("SC_CLK_TCK")


def fail(message: str) -> None:
    raise SystemExit(f"ai16-assistant-budget: {message}")


def precreate_settings(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute("INSERT OR REPLACE INTO settings VALUES ('geo_auto_downloaded', '1')")
    conn.execute("INSERT OR REPLACE INTO settings VALUES ('seeded_default_feeds_version', '2')")
    conn.commit()
    conn.close()


def table_exists(path: Path, table: str) -> bool:
    if not path.exists():
        return False
    try:
        conn = sqlite3.connect(f"file:{path}?mode=rw", uri=True, timeout=0.1)
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone()
        conn.close()
        return row is not None
    except sqlite3.Error:
        return False


def terminate_process(proc: subprocess.Popen, label: str) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    if proc.returncode is not None and proc.returncode < 0 and proc.returncode != -signal.SIGTERM:
        print(f"{label}: exited by signal {-proc.returncode}", file=sys.stderr)


def vacuum_copy(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        target.unlink()
    conn = sqlite3.connect(source)
    conn.execute("VACUUM INTO ?", (str(target),))
    conn.close()


def seed_baseline(conn: sqlite3.Connection, now: int) -> dict[str, int]:
    app_count = 8
    destinations_per_app = 200
    hours_per_app = 14 * 24
    first_seen = now - 8 * 86_400
    current_hour = now // 3600
    for app_index in range(app_count):
        app_key = f"ai16-fixture-app-{app_index:02d}"
        conn.execute(
            "INSERT OR REPLACE INTO assistant_baseline_apps "
            "(app_key,first_seen,last_seen,total_connections,exe_path,file_size,file_modified_ns,file_observed) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (
                app_key,
                first_seen,
                now,
                250 + app_index,
                f"/usr/bin/ai16-fixture-{app_index:02d}",
                None,
                None,
                None,
            ),
        )
        conn.executemany(
            "INSERT OR REPLACE INTO assistant_baseline_destinations (app_key,destination,count,last_seen) VALUES (?,?,?,?)",
            [
                (
                    app_key,
                    f"fixture-{app_index:02d}-{dest_index:03d}.example.invalid",
                    1 + ((dest_index + app_index) % 7),
                    now - (dest_index % 10) * 3600,
                )
                for dest_index in range(destinations_per_app)
            ],
        )
        conn.executemany(
            "INSERT OR REPLACE INTO assistant_baseline_hourly (app_key,hour,rx_bytes,tx_bytes,conn_count) VALUES (?,?,?,?,?)",
            [
                (
                    app_key,
                    current_hour - hour_index,
                    2048 + hour_index * 17,
                    1024 + hour_index * 11,
                    1 + (hour_index % 3),
                )
                for hour_index in range(hours_per_app)
            ],
        )
    return {
        "apps": app_count,
        "destinations": app_count * destinations_per_app,
        "hourly_rows": app_count * hours_per_app,
    }


def seed_network_devices(conn: sqlite3.Connection, now: int) -> int:
    count = 20
    rows = []
    for index in range(count):
        mac = f"3c:52:82:00:00:{index:02x}"
        rows.append(
            (
                f"mac:{mac}",
                json.dumps([f"192.168.250.{20 + index}"]),
                "[]",
                mac,
                "AI16 fixture vendor",
                "",
                "",
                "",
                "[]",
                json.dumps([22, 80, 443, 445, 548, 631]),
                "",
                "",
                "fixture0",
                "unknown",
                0,
                "AI16 stored offline-device fixture",
                now,
                now,
                1,
                "",
                "",
                0,
                "fixture:network",
                now,
            )
        )
    conn.executemany(
        "INSERT OR REPLACE INTO network_device ("
        "id,ipv4_addresses,ipv6_addresses,mac,vendor,hostname,mdns_name,mdns_model,mdns_services,"
        "open_ports,ssdp_server,ssdp_type,interface_name,kind,confidence,kind_reason,first_seen,last_seen,"
        "online,user_label,user_kind,gateway,cluster_key,updated_at"
        ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        rows,
    )
    return count


def coverage_rows(path: Path) -> list[tuple[str, int, int]] | None:
    if not table_exists(path, "assistant_coverage"):
        return None
    try:
        conn = sqlite3.connect(f"file:{path}?mode=rw", uri=True, timeout=0.1)
        rows = conn.execute(
            "SELECT finding_kind,count,last_seen FROM assistant_coverage ORDER BY finding_kind"
        ).fetchall()
        conn.close()
        return [(str(kind), int(count), int(last_seen)) for kind, count, last_seen in rows]
    except sqlite3.Error:
        return None


def coverage_advanced(
    before: list[tuple[str, int, int]], after: list[tuple[str, int, int]] | None
) -> bool:
    if after is None:
        return False
    previous = {kind: (count, last_seen) for kind, count, last_seen in before}
    return any(
        count > previous.get(kind, (0, 0))[0] or last_seen > previous.get(kind, (0, 0))[1]
        for kind, count, last_seen in after
    )


def query_one(conn: sqlite3.Connection, sql: str) -> int:
    row = conn.execute(sql).fetchone()
    return int(row[0] or 0)


def assistant_store_summary(path: Path) -> dict:
    conn = sqlite3.connect(f"file:{path}?mode=rw", uri=True, timeout=1)
    counts = {}
    for table in [
        "assistant_dismissals",
        "assistant_app_mutes",
        "assistant_baseline_apps",
        "assistant_baseline_destinations",
        "assistant_baseline_hourly",
        "assistant_cache",
        "assistant_feedback",
        "assistant_coverage",
        "assistant_finding_state",
        "assistant_status_history",
        "assistant_app_seen",
        "assistant_app_port",
        "assistant_country_seen",
        "assistant_device_history",
        "assistant_domain_daily",
        "assistant_threat_daily",
    ]:
        counts[table] = query_one(conn, f"SELECT COUNT(*) FROM {table}")
    nonbaseline = query_one(
        conn,
        "SELECT "
        "COALESCE((SELECT SUM(LENGTH(CAST(finding_key AS BLOB))+LENGTH(CAST(scope AS BLOB))+(CASE WHEN until IS NULL THEN 0 ELSE 8 END)) FROM assistant_dismissals),0) + "
        "COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(display AS BLOB))+8) FROM assistant_app_mutes),0) + "
        "COALESCE((SELECT SUM(LENGTH(CAST(cache_key AS BLOB))+LENGTH(CAST(text AS BLOB))+8) FROM assistant_cache),0) + "
        "COALESCE((SELECT SUM(LENGTH(CAST(finding_key AS BLOB))+LENGTH(CAST(vote AS BLOB))+8) FROM assistant_feedback),0) + "
        "COALESCE((SELECT SUM(LENGTH(CAST(finding_kind AS BLOB))+16) FROM assistant_coverage),0) + "
        "COALESCE((SELECT SUM(LENGTH(CAST(finding_key AS BLOB))+16) FROM assistant_finding_state),0) + "
        "COALESCE((SELECT SUM(16+LENGTH(CAST(source AS BLOB))+LENGTH(CAST(subject AS BLOB))+LENGTH(CAST(state AS BLOB))+LENGTH(CAST(reason_code AS BLOB))+(CASE WHEN detail_int IS NULL THEN 0 ELSE 8 END)) FROM assistant_status_history),0)",
    )
    baseline = query_one(
        conn,
        "SELECT "
        "COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(exe_path AS BLOB))+24+"
        "(CASE WHEN file_size IS NULL THEN 0 ELSE 8 END)+"
        "(CASE WHEN file_modified_ns IS NULL THEN 0 ELSE 8 END)+"
        "(CASE WHEN file_observed IS NULL THEN 0 ELSE 8 END)) FROM assistant_baseline_apps),0) + "
        "COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(destination AS BLOB))+16) FROM assistant_baseline_destinations),0) + "
        "COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+40) FROM assistant_baseline_hourly),0)",
    )
    network_history = query_one(
        conn,
        "SELECT "
        "COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+24+(CASE WHEN exe_mtime_ms IS NULL THEN 0 ELSE 8 END)) FROM assistant_app_seen),0) + "
        "COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(proto AS BLOB))+40) FROM assistant_app_port),0) + "
        "COALESCE((SELECT SUM(LENGTH(CAST(country AS BLOB))+16) FROM assistant_country_seen),0) + "
        "COALESCE((SELECT SUM(LENGTH(CAST(mac AS BLOB))+LENGTH(CAST(first_ip AS BLOB))+LENGTH(CAST(last_ip AS BLOB))+LENGTH(CAST(last_ports AS BLOB))+16) FROM assistant_device_history),0)",
    )
    daily_counters = query_one(
        conn,
        "SELECT "
        "COALESCE((SELECT SUM(32+LENGTH(CAST(domain AS BLOB))) FROM assistant_domain_daily),0) + "
        "COALESCE((SELECT SUM(56+LENGTH(CAST(kind AS BLOB))+LENGTH(CAST(list_name AS BLOB))+LENGTH(CAST(subject AS BLOB))+LENGTH(CAST(target AS BLOB))) FROM assistant_threat_daily),0)",
    )
    mature = query_one(
        conn,
        f"SELECT COUNT(*) FROM assistant_baseline_apps WHERE total_connections>=200 AND {int(time.time())}-first_seen>=604800",
    )
    conn.close()
    physical = 0
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(str(path) + suffix)
        if candidate.exists():
            physical += candidate.stat().st_size
    return {
        "counts": counts,
        "baseline_logical_bytes": baseline,
        "nonbaseline_logical_bytes": nonbaseline,
        "network_history_logical_bytes": network_history,
        "daily_counter_logical_bytes": daily_counters,
        "logical_size_bytes": baseline + nonbaseline + network_history + daily_counters,
        "size_limit_bytes": 10 * 1024 * 1024,
        "physical_sqlite_bytes_including_wal_shm": physical,
        "mature_fixture_apps": mature,
    }


def read_cpu_ticks(pid: int) -> int:
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
        rest = text.rsplit(")", 1)[1].split()
        return int(rest[11]) + int(rest[12])
    except (OSError, IndexError, ValueError):
        return 0


def read_rss_kib(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, IndexError, ValueError):
        pass
    return 0


def snapshot_sched(pid: int) -> dict[int, int]:
    values = {}
    task_root = Path(f"/proc/{pid}/task")
    try:
        tasks = list(task_root.iterdir())
    except OSError:
        return values
    for task in tasks:
        try:
            fields = (task / "schedstat").read_text().split()
            values[int(task.name)] = int(fields[2])
        except (OSError, IndexError, ValueError):
            continue
    return values


def sched_delta_events(before: dict[int, int], after: dict[int, int]) -> int:
    total = 0
    for tid, end in after.items():
        total += max(0, end - before.get(tid, 0))
    return total


def cpu_percent(start_ticks: int, end_ticks: int, elapsed: float) -> float:
    if elapsed <= 0:
        return 0.0
    return (end_ticks - start_ticks) / CLK_TCK / elapsed * 100.0


def median(values: list[float]) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def measure_idle_window(pid: int, seconds: float) -> dict:
    start = time.monotonic()
    start_cpu = read_cpu_ticks(pid)
    start_sched = snapshot_sched(pid)
    start_rss = read_rss_kib(pid)
    rss_samples = []
    deadline = start + seconds
    while time.monotonic() < deadline:
        time.sleep(0.5)
        rss_samples.append(read_rss_kib(pid))
    end = time.monotonic()
    end_cpu = read_cpu_ticks(pid)
    end_sched = snapshot_sched(pid)
    end_rss = read_rss_kib(pid)
    elapsed = end - start
    events = sched_delta_events(start_sched, end_sched)
    return {
        "seconds": elapsed,
        "cpu_percent": cpu_percent(start_cpu, end_cpu, elapsed),
        "rss_start_kib": start_rss,
        "rss_end_kib": end_rss,
        "rss_max_kib": max([start_rss, end_rss] + rss_samples),
        "scheduler_events_per_second": events / elapsed if elapsed else 0.0,
    }


class XProbe:
    def __init__(self):
        self.disp = display.Display()
        self.root = self.disp.screen().root
        self.win = None
        self.geom = None

    def find_window(self, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                children = self.root.query_tree().children
            except Exception:
                children = []
            for win in children:
                try:
                    if (win.get_wm_name() or "") == "Space Net Monitor":
                        self.win = win
                        return win
                except Exception:
                    continue
            time.sleep(0.2)
        fail("could not find the Space Net Monitor X11 window")

    def prepare_window(self):
        win = self.win
        win.configure(x=0, y=0, width=WINDOW_WIDTH, height=WINDOW_HEIGHT)
        self.disp.sync()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            attrs = win.get_attributes()
            if attrs.map_state == X.IsViewable:
                break
            time.sleep(0.1)
        else:
            fail("window did not become viewable")
        self.disp.set_input_focus(win, X.RevertToParent, X.CurrentTime)
        self.disp.sync()
        self.geom = win.get_geometry()
        if self.geom.width != WINDOW_WIDTH or self.geom.height != WINDOW_HEIGHT:
            fail(f"unexpected window geometry {self.geom.width}x{self.geom.height}")

    def visual_for_depth(self, depth, visual_id):
        for depth_info in self.disp.screen().allowed_depths:
            if depth_info.depth != depth:
                continue
            for visual in depth_info.visuals:
                if visual["visual_id"] == visual_id:
                    return visual
        return None

    @staticmethod
    def mask_to_8bit(pixel, mask):
        if not mask:
            return 0
        shift = (mask & -mask).bit_length() - 1
        bits = mask.bit_count()
        maximum = (1 << bits) - 1
        return ((pixel & mask) >> shift) * 255 // maximum

    def crop_image(self, x: int, y: int, width: int, height: int) -> Image.Image:
        reply = self.win.get_image(x, y, width, height, X.ZPixmap, 0xFFFFFFFF)
        visual = self.visual_for_depth(reply.depth, reply.visual)
        pixmap_format = next(
            (item for item in self.disp.display.info.pixmap_formats if item["depth"] == reply.depth),
            None,
        )
        if visual is None or pixmap_format is None:
            fail(f"unsupported X11 visual/depth {reply.visual}/{reply.depth}")
        bpp = pixmap_format["bits_per_pixel"]
        pad = self.disp.display.info.bitmap_format_scanline_pad
        stride_bits = ((width * bpp + pad - 1) // pad) * pad
        stride = stride_bits // 8
        pixel_bytes = (bpp + 7) // 8
        raw = reply.data
        byteorder = "little" if self.disp.display.info.image_byte_order == 0 else "big"
        pixels = bytearray(width * height * 3)
        write = 0
        for row in range(height):
            base = row * stride
            for col in range(width):
                start = base + col * pixel_bytes
                value = int.from_bytes(raw[start:start + pixel_bytes], byteorder)
                pixels[write] = self.mask_to_8bit(value, visual["red_mask"])
                pixels[write + 1] = self.mask_to_8bit(value, visual["green_mask"])
                pixels[write + 2] = self.mask_to_8bit(value, visual["blue_mask"])
                write += 3
        return Image.frombytes("RGB", (width, height), bytes(pixels))

    def full_image(self) -> Image.Image:
        return self.crop_image(0, 0, WINDOW_WIDTH, WINDOW_HEIGHT)

    @staticmethod
    def channel_distance(left, right) -> int:
        return max(abs(int(left[index]) - int(right[index])) for index in range(3))

    def panel_present(self) -> bool:
        crop = self.crop_image(WINDOW_WIDTH - 26, WINDOW_HEIGHT - 46, 10, 10)
        pixels = list(crop.getdata())
        matching = sum(
            1
            for pixel in pixels
            if min(self.channel_distance(pixel, color) for color in (PANEL_DARK, PANEL_LIGHT)) <= 2
        )
        return matching >= 8

    def content_color_count(self) -> int:
        crop = self.crop_image(725, 348, 510, 92)
        small = crop.resize((170, 32))
        return len(set(small.getdata()))

    def review_header_pixels(self) -> bytes:
        return self.crop_image(715, 60, 340, 42).tobytes()

    def badge_present(self) -> bool:
        crop = self.crop_image(745, 5, 55, 32)
        danger = (243, 170, 177)
        return sum(
            1 for pixel in crop.getdata() if self.channel_distance(pixel, danger) <= 4
        ) >= 3

    def click(self, rel_x: int, rel_y: int, settle=0.02):
        xtest.fake_input(self.disp, X.MotionNotify, root=self.root, x=rel_x, y=rel_y)
        self.disp.sync()
        time.sleep(settle)
        xtest.fake_input(self.disp, X.ButtonPress, detail=1, x=rel_x, y=rel_y)
        self.disp.sync()
        time.sleep(settle)
        xtest.fake_input(self.disp, X.ButtonRelease, detail=1, x=rel_x, y=rel_y)
        self.disp.sync()

    def press_escape(self):
        keycode = self.disp.keysym_to_keycode(XK.XK_Escape)
        xtest.fake_input(self.disp, X.KeyPress, keycode)
        self.disp.sync()
        time.sleep(0.04)
        xtest.fake_input(self.disp, X.KeyRelease, keycode)
        self.disp.sync()

    def measure_panel_open(self, content_threshold: int | None = None, timeout=2.0) -> dict:
        if self.panel_present():
            fail("panel was already open before open measurement")
        start_cpu = read_cpu_ticks(os.getpid())
        start = time.monotonic()
        self.click(730, 26)
        click_done = time.monotonic()
        panel_ms = None
        content_ms = None
        while time.monotonic() - click_done < timeout:
            if panel_ms is None and self.panel_present():
                panel_ms = (time.monotonic() - click_done) * 1000
            if (
                content_threshold is not None
                and content_ms is None
                and self.content_color_count() >= content_threshold
            ):
                content_ms = (time.monotonic() - click_done) * 1000
            if panel_ms is not None and (content_threshold is None or content_ms is not None):
                break
            time.sleep(0.004)
        end = time.monotonic()
        if panel_ms is None:
            fail("opaque Assistant panel did not appear within two seconds")
        return {
            "panel_visible_ms": panel_ms,
            "content_threshold_colors": content_threshold,
            "content_visible_ms": content_ms,
            "measurement_wall_ms": (end - start) * 1000,
        }

    def wait_closed(self, timeout=2.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not self.panel_present():
                return
            time.sleep(0.05)
        fail("panel did not close")


def prepare_fixture(tmp: Path, binary: Path) -> tuple[Path, dict[str, int], int]:
    warm = tmp / "warm-data"
    measured = tmp / "data"
    warm.mkdir(parents=True)
    precreate_settings(warm / "spacenetmon.db")
    warm_log = open(tmp / "warmup-gui.log", "wb")
    env = os.environ.copy()
    env.pop("WAYLAND_DISPLAY", None)
    env["SPACENETMON_DATA_DIR"] = str(warm)
    warm_proc = subprocess.Popen([str(binary)], stdout=warm_log, stderr=subprocess.STDOUT, env=env)
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not (
            table_exists(warm / "spacenetmon.db", "assistant_coverage")
            and table_exists(warm / "user.sqlite", "network_device")
        ):
            if warm_proc.poll() is not None:
                fail(f"warm-up GUI exited early with status {warm_proc.returncode}")
            time.sleep(0.2)
        if not (
            table_exists(warm / "spacenetmon.db", "assistant_coverage")
            and table_exists(warm / "user.sqlite", "network_device")
        ):
            fail("warm-up GUI did not create application/user schemas")
    finally:
        terminate_process(warm_proc, "warm-up GUI")
        warm_log.close()

    vacuum_copy(warm / "spacenetmon.db", measured / "spacenetmon.db")
    vacuum_copy(warm / "user.sqlite", measured / "user.sqlite")
    now = int(time.time())
    conn = sqlite3.connect(measured / "spacenetmon.db")
    conn.execute("INSERT OR REPLACE INTO settings VALUES ('geo_auto_downloaded', '1')")
    conn.execute("INSERT OR REPLACE INTO settings VALUES ('seeded_default_feeds_version', '2')")
    baseline_fixture = seed_baseline(conn, now)
    conn.commit()
    conn.close()
    user_conn = sqlite3.connect(measured / "user.sqlite")
    network_count = seed_network_devices(user_conn, now)
    user_conn.commit()
    user_conn.close()
    return measured, baseline_fixture, network_count


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--tmp", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    tmp = args.tmp
    out = args.out
    out.mkdir(parents=True, exist_ok=True)

    measured_data, baseline_fixture, network_fixture_count = prepare_fixture(tmp, args.binary)
    env = os.environ.copy()
    env.pop("WAYLAND_DISPLAY", None)
    env["SPACENETMON_DATA_DIR"] = str(measured_data)
    gui_log = open(tmp / "gui.log", "wb")
    app_started_monotonic = time.monotonic()
    app = subprocess.Popen([str(args.binary)], stdout=gui_log, stderr=subprocess.STDOUT, env=env)
    app_pid = app.pid
    metrics = {
        "schema": 1,
        "binary": str(args.binary),
        "binary_size_bytes": args.binary.stat().st_size,
        "binary_sha256": hashlib.sha256(args.binary.read_bytes()).hexdigest(),
        "host_platform": sys.platform,
        "measurement_scope": "Linux Xvfb GUI with isolated local data; whole-process CPU/RSS is inclusive of normal application work, not isolated assistant-only kernel accounting",
        "fixture": {
            "baseline": baseline_fixture,
            "stored_network_devices": network_fixture_count,
            "geoip_auto_download_premarked": True,
            "bundled_feed_seed_premarked": True,
        },
    }
    evidence = []
    try:
        started_wall = time.time()
        probe = XProbe()
        probe.find_window()
        probe.prepare_window()
        evidence.append(f"window prepared pid={app_pid} at {time.monotonic() - app_started_monotonic:.3f}s after exec")
        initial_target = app_started_monotonic + 20
        if time.monotonic() < initial_target:
            time.sleep(initial_target - time.monotonic())

        rss_before_initial = read_rss_kib(app_pid)
        cpu_before_initial = read_cpu_ticks(app_pid)
        initial_started = time.monotonic()
        initial_open = probe.measure_panel_open()
        initial_cpu_end = read_cpu_ticks(app_pid)
        initial_rss_samples = [read_rss_kib(app_pid)]
        for _ in range(3):
            time.sleep(0.2)
            initial_rss_samples.append(read_rss_kib(app_pid))
        initial_elapsed = time.monotonic() - initial_started
        initial_open["cpu_percent_during_open"] = cpu_percent(
            cpu_before_initial, initial_cpu_end, max(0.001, initial_elapsed)
        )
        initial_open["rss_before_kib"] = rss_before_initial
        initial_open["rss_after_max_kib"] = max(initial_rss_samples)
        initial_open["rss_delta_kib"] = max(initial_rss_samples) - rss_before_initial
        initial_colors = probe.content_color_count()
        evidence.append(f"initial review panel open {initial_open['panel_visible_ms']:.2f} ms; content crop colors {initial_colors}")
        probe.press_escape()
        probe.wait_closed()

        db_path = measured_data / "spacenetmon.db"
        idle_start_target = app_started_monotonic + 40
        if time.monotonic() < idle_start_target:
            time.sleep(idle_start_target - time.monotonic())
        closed_idle_pre_review = measure_idle_window(app_pid, 10)

        rerun_target = app_started_monotonic + 50.5
        if time.monotonic() < rerun_target:
            time.sleep(rerun_target - time.monotonic())
        pre_review_open = probe.measure_panel_open()
        time.sleep(0.3)
        baseline_rows = coverage_rows(db_path)
        if not baseline_rows:
            fail("startup Assistant review coverage was absent before the manual Re-run click")
        startup_coverage_last_seen = max(last_seen for _, _, last_seen in baseline_rows)
        before_review_header = probe.review_header_pixels()
        rerun_requested = time.monotonic()
        rerun_requested_unix = time.time()
        if rerun_requested_unix > startup_coverage_last_seen + 58.5:
            fail("manual Re-run click did not reach the queue safely before the first one-minute throttle boundary")
        rerun_cpu_start = read_cpu_ticks(app_pid)
        rerun_sched_start = snapshot_sched(app_pid)
        probe.click(1110, 77)

        coverage_deadline = time.monotonic() + 35
        rows = None
        coverage_detected_at = None
        result_detected_at = None
        while time.monotonic() < coverage_deadline:
            if app.poll() is not None:
                fail(f"GUI exited while waiting for review coverage: status {app.returncode}")
            if rows is None:
                current_rows = coverage_rows(db_path)
                if coverage_advanced(baseline_rows, current_rows):
                    rows = current_rows
                    coverage_detected_at = time.monotonic()
            if rows and result_detected_at is None and probe.review_header_pixels() != before_review_header:
                result_detected_at = time.monotonic()
                break
            time.sleep(0.05)
        probe.press_escape()
        probe.wait_closed()
        if not rows:
            fail("manual Assistant review produced no new assistant_coverage observation within 35 seconds after the throttled Re-run click")
        if result_detected_at is None:
            fail("manual Assistant review rows advanced, but the visible last-review result did not change within 35 seconds")
        coverage_cpu_end = read_cpu_ticks(app_pid)
        coverage_sched_end = snapshot_sched(app_pid)
        coverage_elapsed = coverage_detected_at - rerun_requested
        result_elapsed = result_detected_at - rerun_requested
        coverage_counts = {kind: count for kind, count, _ in rows}
        evidence.append(
            f"coverage rows after manual review: kinds={len(rows)} observations={sum(coverage_counts.values())} "
            f"database write detected {coverage_elapsed:.2f}s and visible last-review update {result_elapsed:.2f}s after Re-run click"
        )
        time.sleep(8)

        content_threshold = max(8, min(initial_colors + 5, 53))
        rss_before_populated = read_rss_kib(app_pid)
        cpu_before_populated = read_cpu_ticks(app_pid)
        open_started = time.monotonic()
        populated_open = probe.measure_panel_open(content_threshold=content_threshold)
        open_cpu_end = read_cpu_ticks(app_pid)
        rss_samples = [read_rss_kib(app_pid)]
        for _ in range(10):
            time.sleep(0.2)
            rss_samples.append(read_rss_kib(app_pid))
        rss_after_populated = max(rss_samples)
        open_elapsed = time.monotonic() - open_started
        populated_open["cpu_percent_during_open"] = cpu_percent(
            cpu_before_populated, open_cpu_end, max(0.001, open_elapsed)
        )
        populated_open["rss_before_kib"] = rss_before_populated
        populated_open["rss_after_max_kib"] = rss_after_populated
        populated_open["rss_delta_kib"] = rss_after_populated - rss_before_populated

        screenshot = probe.full_image()
        screenshot.save(out / "assistant-populated.png")
        probe_stat = ImageStat.Stat(screenshot.resize((160, 90)))
        evidence.append(
            f"populated panel open {populated_open['panel_visible_ms']:.2f} ms; "
            f"content marker {populated_open.get('content_visible_ms')} ms; "
            f"screenshot mean={tuple(round(v, 2) for v in probe_stat.mean)}"
        )

        probe.press_escape()
        probe.wait_closed()
        probe.click(579, 26)
        time.sleep(1)
        paired_idle_cycles = []
        paired_reopen_measurements = []
        for cycle in range(3):
            closed_window = measure_idle_window(app_pid, 10)
            reopen_measurement = probe.measure_panel_open(content_threshold=content_threshold)
            paired_reopen_measurements.append(reopen_measurement)
            time.sleep(0.7)
            open_window = measure_idle_window(app_pid, 10)
            paired_idle_cycles.append(
                {
                    "cycle": cycle + 1,
                    "closed": closed_window,
                    "open": open_window,
                    "cpu_percentage_point_delta_open_minus_closed": open_window["cpu_percent"]
                    - closed_window["cpu_percent"],
                    "scheduler_events_per_second_delta_open_minus_closed": open_window[
                        "scheduler_events_per_second"
                    ]
                    - closed_window["scheduler_events_per_second"],
                }
            )
            if cycle < 2:
                probe.press_escape()
                probe.wait_closed()
                time.sleep(0.7)
        paused_closed_idle_1 = paired_idle_cycles[0]["closed"]
        paused_open_idle_1 = paired_idle_cycles[0]["open"]
        paused_closed_idle_2 = paired_idle_cycles[1]["closed"]
        paused_open_idle_2 = paired_idle_cycles[1]["open"]
        reopen_for_paused_idle = paired_reopen_measurements[0]
        reopen_for_second_paused_idle = paired_reopen_measurements[1]

        repeat_opens = []
        for cycle in range(2):
            probe.press_escape()
            probe.wait_closed()
            before_rss = read_rss_kib(app_pid)
            measurement = probe.measure_panel_open(content_threshold=content_threshold)
            time.sleep(0.5)
            after_rss = read_rss_kib(app_pid)
            measurement["rss_before_kib"] = before_rss
            measurement["rss_after_kib"] = after_rss
            measurement["rss_delta_kib"] = after_rss - before_rss
            measurement["cycle"] = cycle + 1
            repeat_opens.append(measurement)
        probe.press_escape()
        probe.wait_closed()

        store_summary = assistant_store_summary(db_path)
        review_interval = {
            "seconds_from_rerun_click_to_coverage_write_detection": coverage_elapsed,
            "seconds_from_rerun_click_to_ui_result_detection": result_elapsed,
            "seconds_since_process_start_at_rerun_click": rerun_requested - app_started_monotonic,
            "includes_one_minute_throttle_queue_wait": True,
            "whole_process_cpu_percent_until_ui_result": cpu_percent(
                rerun_cpu_start, coverage_cpu_end, result_elapsed
            ),
            "scheduler_events_per_second_until_ui_result": sched_delta_events(
                rerun_sched_start, coverage_sched_end
            ) / result_elapsed if result_elapsed else 0.0,
        }
        metrics.update(
            {
                "started_unix": started_wall,
                "initial_open": initial_open,
                "initial_content_colors": initial_colors,
                "manual_review": review_interval,
                "coverage": {
                    "kinds": len(rows),
                    "observations": sum(coverage_counts.values()),
                    "counts_by_kind": coverage_counts,
                    "schema_columns": ["finding_kind", "count", "last_seen"],
                    "contains_subject_or_host_or_app_or_device": False,
                },
                "closed_idle_pre_review_10s": closed_idle_pre_review,
                "populated_open": populated_open,
                "paused_closed_idle_first_10s": paused_closed_idle_1,
                "paused_open_idle_first_10s": paused_open_idle_1,
                "paused_closed_idle_second_10s": paused_closed_idle_2,
                "paused_open_idle_second_10s": paused_open_idle_2,
                "pre_review_open": pre_review_open,
                "reopen_for_paused_idle": reopen_for_paused_idle,
                "reopen_for_second_paused_idle": reopen_for_second_paused_idle,
                "repeat_opens": repeat_opens,
                "paired_idle_cycles": paired_idle_cycles,
                "network_isolation": os.environ.get(
                    "SNM_ASSISTANT_BUDGET_NETWORK_ISOLATION", "not-recorded"
                ),
                "assistant_store": store_summary,
            }
        )
        closed_windows = [cycle["closed"] for cycle in paired_idle_cycles]
        open_windows = [cycle["open"] for cycle in paired_idle_cycles]
        cpu_pair_deltas = [
            cycle["cpu_percentage_point_delta_open_minus_closed"] for cycle in paired_idle_cycles
        ]
        wake_pair_deltas = [
            cycle["scheduler_events_per_second_delta_open_minus_closed"]
            for cycle in paired_idle_cycles
        ]
        mean_closed_cpu = sum(window["cpu_percent"] for window in closed_windows) / len(closed_windows)
        mean_open_cpu = sum(window["cpu_percent"] for window in open_windows) / len(open_windows)
        mean_closed_wakeups = sum(window["scheduler_events_per_second"] for window in closed_windows) / len(closed_windows)
        mean_open_wakeups = sum(window["scheduler_events_per_second"] for window in open_windows) / len(open_windows)
        metrics["continuous_work_comparison"] = {
            "comparison_method": "median_open_minus_closed_delta_of_adjacent_pairs",
            "paired_cycle_count": len(paired_idle_cycles),
            "mean_closed_cpu_percent": mean_closed_cpu,
            "mean_open_cpu_percent": mean_open_cpu,
            "cpu_percentage_point_delta_open_minus_closed": median(cpu_pair_deltas),
            "cpu_percentage_point_pair_deltas_open_minus_closed": cpu_pair_deltas,
            "mean_cpu_percentage_point_delta_open_minus_closed": mean_open_cpu - mean_closed_cpu,
            "mean_closed_scheduler_events_per_second": mean_closed_wakeups,
            "mean_open_scheduler_events_per_second": mean_open_wakeups,
            "scheduler_events_per_second_delta_open_minus_closed": median(wake_pair_deltas),
            "scheduler_events_per_second_pair_deltas_open_minus_closed": wake_pair_deltas,
            "mean_scheduler_events_per_second_delta_open_minus_closed": mean_open_wakeups - mean_closed_wakeups,
            "paused_comparison": True,
            "interpretation": "near-zero median paired deltas are consistent with no new continuous Assistant polling; nonzero values include ordinary application/UI noise because Linux cannot attribute these process totals solely to the Assistant",
        }
        metrics["functional_checks"] = {
            "panel_visible": True,
            "coverage_rows_present": True,
            "expected_fixture_new_device_kind_present": coverage_counts.get("PB-N01", 0) > 0,
            "expected_fixture_many_services_kind_present": coverage_counts.get("PB-N02", 0) > 0,
            "gui_process_alive": app.poll() is None,
        }
        if not metrics["functional_checks"]["expected_fixture_new_device_kind_present"]:
            fail("PB-N01 fixture coverage was absent")
        if not metrics["functional_checks"]["expected_fixture_many_services_kind_present"]:
            fail("PB-N02 fixture coverage was absent")
        if app.poll() is not None:
            fail(f"GUI exited during measurement: status {app.returncode}")
    finally:
        terminate_process(app, "measured GUI")
        gui_log.close()

    log_text = (tmp / "gui.log").read_text(errors="replace") if (tmp / "gui.log").exists() else ""
    if any(marker in log_text.lower() for marker in ["panicked", "fatal error"]):
        (tmp / "gui.log").write_text(log_text)
        fail("GUI log contains panic/fatal text")
    (out / "gui.log").write_text(log_text)
    (out / "assistant-budget.json").write_text(json.dumps(metrics, indent=2, sort_keys=True) + "\n")
    (out / "evidence.txt").write_text("\n".join(evidence) + "\n")
    print(json.dumps(metrics, indent=2, sort_keys=True))
    print("ai16-assistant-budget: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
