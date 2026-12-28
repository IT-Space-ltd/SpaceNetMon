#!/usr/bin/env python3
"""Fixture and SQLite size helper for the QL08 scale harness.

The harness uses an isolated throwaway data directory. This script never reads
or writes the user's real application database.
"""

import json
import re
import sqlite3
import sys
import time
from pathlib import Path

MAIN_DB = "spacenetmon.db"
USER_DB = "user.sqlite"
DATABASES = (MAIN_DB, USER_DB)
SCORECARD_FIXTURE_ROWS = 1000
NETWORK_FIXTURE_ROWS = 550


def default_feed_seed_version():
    source = (Path(__file__).resolve().parents[1] / "crates/snm-app/src/main.rs").read_text(
        encoding="utf-8"
    )
    match = re.search(r'const DEFAULT_FEED_SEED_VERSION: &str = "([^"]+)"', source)
    if match is None:
        raise RuntimeError("scale fixture: could not read DEFAULT_FEED_SEED_VERSION")
    return match.group(1)


def network_inventory_capacity():
    source = (Path(__file__).resolve().parents[1] / "crates/snm-core/src/lib.rs").read_text(
        encoding="utf-8"
    )
    match = re.search(
        r"pub const MAX_NETWORK_INVENTORY_DEVICES:\s*usize\s*=\s*(\d+)\s*;",
        source,
    )
    if match is None:
        raise RuntimeError("scale fixture: could not read MAX_NETWORK_INVENTORY_DEVICES")
    return int(match.group(1))


def database_paths(data_dir):
    root = Path(data_dir)
    return {name: root / name for name in DATABASES}


def physical_sizes(data_dir, checkpoint=True):
    result = {}
    for name, path in database_paths(data_dir).items():
        if not path.exists():
            result[name] = {
                "main_bytes": 0,
                "wal_bytes": 0,
                "shm_bytes": 0,
                "physical_bytes": 0,
                "allocated_bytes": 0,
                "freelist_bytes": 0,
            }
            continue
        page_count = 0
        page_size = 0
        freelist = 0
        if checkpoint:
            conn = sqlite3.connect(path, timeout=10)
            try:
                page_size = int(conn.execute("PRAGMA page_size").fetchone()[0])
                page_count = int(conn.execute("PRAGMA page_count").fetchone()[0])
                freelist = int(conn.execute("PRAGMA freelist_count").fetchone()[0])
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            finally:
                conn.close()
        else:
            conn = sqlite3.connect(path, timeout=10)
            try:
                page_size = int(conn.execute("PRAGMA page_size").fetchone()[0])
                page_count = int(conn.execute("PRAGMA page_count").fetchone()[0])
                freelist = int(conn.execute("PRAGMA freelist_count").fetchone()[0])
            finally:
                conn.close()
        wal = path.with_name(path.name + "-wal")
        shm = path.with_name(path.name + "-shm")
        main_bytes = path.stat().st_size
        wal_bytes = wal.stat().st_size if wal.exists() else 0
        shm_bytes = shm.stat().st_size if shm.exists() else 0
        result[name] = {
            "main_bytes": main_bytes,
            "wal_bytes": wal_bytes,
            "shm_bytes": shm_bytes,
            "physical_bytes": main_bytes + wal_bytes + shm_bytes,
            "allocated_bytes": page_count * page_size,
            "freelist_bytes": freelist * page_size,
        }
    result["total"] = {
        key: sum(result[name][key] for name in DATABASES)
        for key in (
            "main_bytes",
            "wal_bytes",
            "shm_bytes",
            "physical_bytes",
            "allocated_bytes",
            "freelist_bytes",
        )
    }
    return result


def signed_growth(later, earlier):
    return {
        name: {
            key: later[name][key] - earlier[name][key]
            for key in ("physical_bytes", "allocated_bytes", "freelist_bytes")
        }
        for name in (*DATABASES, "total")
    }


def initialize(data_dir):
    root = Path(data_dir)
    root.mkdir(parents=True, exist_ok=True)
    path = root / MAIN_DB
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")
        conn.execute(
            "INSERT OR REPLACE INTO settings (key,value) VALUES ('geo_auto_downloaded','1')"
        )
        conn.execute(
            "INSERT OR REPLACE INTO settings (key,value) VALUES ('seeded_default_feeds_version',?)",
            (default_feed_seed_version(),),
        )
        conn.execute(
            "INSERT OR REPLACE INTO settings (key,value) VALUES ('scorecard_learn','1')"
        )
        conn.commit()
    finally:
        conn.close()


def schema_ready(data_dir):
    try:
        main = sqlite3.connect(f"file:{Path(data_dir) / MAIN_DB}?mode=ro", uri=True)
        try:
            main_tables = {
                row[0]
                for row in main.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
        finally:
            main.close()
        user = sqlite3.connect(f"file:{Path(data_dir) / USER_DB}?mode=ro", uri=True)
        try:
            user_tables = {
                row[0]
                for row in user.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
        finally:
            user.close()
    except (OSError, sqlite3.Error):
        return False
    return {"settings", "connection_activity"}.issubset(main_tables) and "network_device" in user_tables


def seed(data_dir, output_json):
    root = Path(data_dir)
    if not schema_ready(root):
        raise SystemExit("scale fixture: application databases are not initialized")
    baseline = physical_sizes(root, checkpoint=True)
    now = int(time.time())
    first_seen = now - 3600

    main_conn = sqlite3.connect(root / MAIN_DB, timeout=10)
    try:
        main_conn.execute("DELETE FROM connection_activity WHERE key LIKE 'ql08-score-%'")
        rows = []
        for index in range(SCORECARD_FIXTURE_ROWS):
            app = f"ql08-fixture-app-{index:04d}"
            host = f"ql08-fixture-host-{index:04d}.example.test"
            port = 80 if index % 10 == 0 else 443
            service = "http" if port == 80 else "https"
            rows.append(
                (
                    f"ql08-score-{index:04d}",
                    first_seen,
                    now,
                    app,
                    f"/tmp/{app}",
                    20000 + index,
                    "tcp",
                    "192.0.2.20",
                    40000 + index,
                    f"198.51.100.{index % 250 + 1}",
                    port,
                    host,
                    "ESTABLISHED",
                    0,
                    service,
                    "web",
                )
            )
        main_conn.executemany(
            "INSERT OR REPLACE INTO connection_activity ("
            "key,first_seen,last_seen,app,exe,pid,proto,local_ip,local_port,"
            "remote_ip,remote_port,remote_host,state,is_local,service,service_category"
            ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )
        main_conn.execute(
            "INSERT OR REPLACE INTO settings (key,value) VALUES ('scorecard_learn','1')"
        )
        main_conn.execute(
            "INSERT OR REPLACE INTO settings (key,value) VALUES ('geo_auto_downloaded','1')"
        )
        main_conn.execute(
            "INSERT OR REPLACE INTO settings (key,value) VALUES ('seeded_default_feeds_version',?)",
            (default_feed_seed_version(),),
        )
        main_conn.commit()
    finally:
        main_conn.close()

    kinds = (
        "laptop",
        "desktop",
        "phone",
        "tablet",
        "printer",
        "nas",
        "camera",
        "smart_home",
        "unknown",
    )
    user_conn = sqlite3.connect(root / USER_DB, timeout=10)
    try:
        user_conn.execute("DELETE FROM network_device WHERE id LIKE 'mac:02:00:5e:%'")
        devices = []
        for index in range(NETWORK_FIXTURE_ROWS):
            mac = "02:00:5e:%02x:%02x:%02x" % (
                (index >> 16) & 0xFF,
                (index >> 8) & 0xFF,
                index & 0xFF,
            )
            address = f"10.248.{index // 250}.{index % 250 + 1}"
            hostname = f"ql08-device-{index:03d}"
            services = ["_http._tcp"] if index % 5 == 0 else []
            open_ports = [80] if index % 5 == 0 else ([22] if index % 7 == 0 else [])
            devices.append(
                (
                    f"mac:{mac}",
                    json.dumps([address], separators=(",", ":")),
                    "[]",
                    mac,
                    "Private address",
                    hostname,
                    hostname,
                    "",
                    json.dumps(services, separators=(",", ":")),
                    json.dumps(open_ports, separators=(",", ":")),
                    "",
                    "",
                    "fixture0",
                    "router" if index == 0 else kinds[index % len(kinds)],
                    80,
                    "QL08 stored scale fixture",
                    now - 86400,
                    now - 1800,
                    0,
                    now - 1800,
                    "",
                    "",
                    1 if index == 0 else 0,
                    f"physical:fixture-{index % 10}",
                    now,
                )
            )
        user_conn.executemany(
            "INSERT OR REPLACE INTO network_device ("
            "id,ipv4_addresses,ipv6_addresses,mac,vendor,hostname,mdns_name,mdns_model,"
            "mdns_services,open_ports,ssdp_server,ssdp_type,interface_name,kind,confidence,"
            "kind_reason,first_seen,last_seen,online,presence_since,user_label,user_kind,"
            "gateway,cluster_key,updated_at"
            ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            devices,
        )
        user_conn.commit()
    finally:
        user_conn.close()

    seeded = physical_sizes(root, checkpoint=True)
    report = {
        "fixture": {
            "scorecard_connection_activity_rows": SCORECARD_FIXTURE_ROWS,
            "network_device_rows": NETWORK_FIXTURE_ROWS,
            "scorecard_learning_enabled": True,
            "geo_auto_download_suppressed_for_offline_harness": True,
            "bundled_threat_feed_seed_suppressed_for_offline_harness": True,
        },
        "sizes": {
            "baseline": baseline,
            "seeded": seeded,
        },
        "growth_bytes": {
            "fixture_input": signed_growth(seeded, baseline),
        },
    }
    Path(output_json).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def table_count(conn, table, where=""):
    try:
        return int(conn.execute(f"SELECT COUNT(*) FROM {table} {where}").fetchone()[0])
    except sqlite3.Error:
        return None


def finalize(data_dir, seed_json, output_json):
    root = Path(data_dir)
    report = json.loads(Path(seed_json).read_text(encoding="utf-8"))
    final = physical_sizes(root, checkpoint=True)
    report["sizes"]["final"] = final
    baseline = report["sizes"]["baseline"]
    seeded = report["sizes"]["seeded"]
    report["growth_bytes"]["application_generated"] = signed_growth(final, seeded)
    report["growth_bytes"]["total"] = signed_growth(final, baseline)

    row_counts = {}
    main_conn = sqlite3.connect(root / MAIN_DB, timeout=10)
    try:
        for table in (
            "connection_activity",
            "scorecard_history",
            "behaviour_daily",
            "behaviour_app_hour",
            "behaviour_starts",
            "score_feedback",
            "scorecard_marks",
            "events",
            "assistant_baseline_apps",
            "assistant_baseline_destinations",
            "assistant_baseline_hourly",
            "assistant_coverage",
            "assistant_finding_state",
        ):
            row_counts[table] = table_count(main_conn, table)
        row_counts["fixture_connection_activity"] = table_count(
            main_conn, "connection_activity", "WHERE key LIKE 'ql08-score-%'"
        )
    finally:
        main_conn.close()
    user_conn = sqlite3.connect(root / USER_DB, timeout=10)
    try:
        row_counts["network_device"] = table_count(user_conn, "network_device")
        row_counts["fixture_network_device"] = table_count(
            user_conn, "network_device", "WHERE id LIKE 'mac:02:00:5e:%'"
        )
    finally:
        user_conn.close()
    report["row_counts"] = row_counts

    capacity = network_inventory_capacity()
    fixture_retained = row_counts.get("fixture_network_device")
    network_total = row_counts.get("network_device")
    if type(fixture_retained) is int and type(network_total) is int:
        nonfixture_rows = network_total - fixture_retained
        fixture_not_retained = NETWORK_FIXTURE_ROWS - fixture_retained
    else:
        nonfixture_rows = None
        fixture_not_retained = None
    report["network_device_retention"] = {
        "seeded_fixture_rows": NETWORK_FIXTURE_ROWS,
        "runtime_inventory_capacity": capacity,
        "cap_saturated": network_total == capacity,
        "final_total_rows": network_total,
        "final_fixture_rows": fixture_retained,
        "final_nonfixture_rows": nonfixture_rows,
        "fixture_rows_not_retained_after_cap": fixture_not_retained,
        "explanation": (
            "The 550-row seed intentionally exceeds the centralized runtime inventory "
            "capacity. Normal inventory persistence includes this computer and can include "
            "ambient host devices, while bounded upsert retention keeps at most the "
            "centralized capacity. Final fixture retention is therefore cap/ambient "
            "dependent rather than expected to equal the seed count."
        ),
    }
    Path(output_json).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv):
    if len(argv) < 3:
        print(
            "usage: scale_fixture.py init|schema-ready|seed|finalize <data-dir> [seed.json] [final.json]",
            file=sys.stderr,
        )
        return 64
    command = argv[1]
    if command == "init" and len(argv) == 3:
        initialize(argv[2])
        return 0
    if command == "schema-ready" and len(argv) == 3:
        return 0 if schema_ready(argv[2]) else 1
    if command == "seed" and len(argv) == 4:
        seed(argv[2], argv[3])
        return 0
    if command == "finalize" and len(argv) == 5:
        finalize(argv[2], argv[3], argv[4])
        return 0
    print("scale_fixture.py: invalid arguments", file=sys.stderr)
    return 64


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
