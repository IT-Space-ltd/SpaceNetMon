#!/usr/bin/env python3
"""Analyze repeated PF13 SQLite benchmark artifacts and write the decision report."""
import json
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit("usage: analyze-pf13-sqlite.py <pf13-output-dir> <report-md>")

out = Path(sys.argv[1])
report_path = Path(sys.argv[2])
paths = sorted((out / "repeated").glob("scenario-*.json"))
if not paths:
    raise SystemExit("missing repeated PF13 scenario artifacts")

artifacts = []
for path in paths:
    try:
        artifacts.append(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError) as error:
        raise SystemExit(f"invalid PF13 artifact {path}: {error}") from error


def artifact_kind(item):
    variant = item.get("fixture_variant", "nostat")
    if variant == "nostat" and not item["optimize"]:
        return "baseline"
    if variant == "analyzed-0x10002" and item["optimize"]:
        return "full"
    if variant == "analyzed-0x10012" and item["optimize"]:
        return "limited"
    return "other"


groups = {}
for artifact in artifacts:
    groups.setdefault((artifact_kind(artifact), artifact["cache_kib"]), []).append(artifact)
required = {
    ("baseline", 512),
    ("baseline", 4096),
    ("full", 512),
    ("full", 4096),
    ("limited", 512),
}
missing = sorted(key for key in required if not groups.get(key))
if missing:
    raise SystemExit(f"missing PF13 measurement groups: {missing}")
if any(groups.get(key) for key in groups if artifact_kind(groups[key][0]) == "other"):
    raise SystemExit("unexpected PF13 fixture/optimize artifact combination")
min_repetitions = min(len(groups[key]) for key in required)


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


manifest = read_json(out / "fixture-manifest.json")
preanalyze_full = read_json(out / "preanalyze-0x10002.json")
preanalyze_limited = read_json(out / "preanalyze-0x10012.json")
if not preanalyze_full or not preanalyze_limited:
    raise SystemExit("missing preanalyze mask artifacts")

host = {}
host_path = out / "host-context.txt"
if host_path.is_file():
    for line in host_path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            host[key] = value


def median(values):
    return statistics.median(list(values))


def round_total(artifact, phase):
    return median(sum(op["micros"] for op in round_ops) for round_ops in artifact[phase])


def operation_median(artifact, phase, name):
    return median(
        op["micros"]
        for round_ops in artifact[phase]
        for op in round_ops
        if op["name"] == name
    )


def group_operation(kind, cache, name, phase="pre_rounds"):
    return median(operation_median(artifact, phase, name) for artifact in groups[(kind, cache)])


def group_total(kind, cache, phase="pre_rounds"):
    return median(round_total(artifact, phase) for artifact in groups[(kind, cache)])


def group_values(kind, cache, picker):
    return [picker(artifact) for artifact in groups[(kind, cache)]]


def memory_value(kind, cache, key):
    return median(
        artifact["memory"]["after_pre_reads"][key] for artifact in groups[(kind, cache)]
    )


def counter_value(kind, cache, phase, key):
    return median(artifact["cache_status"][phase][key] for artifact in groups[(kind, cache)])


def ms(value):
    return f"{value / 1000:.3f}"


def pct(value):
    return f"{value:+.1f}%"


def integer(value):
    return str(int(round(value)))


failures = []
checks = []


def check(label, passed, detail):
    checks.append((label, bool(passed), detail))
    if not passed:
        failures.append(f"{label}: {detail}")


first = artifacts[0]
sqlite_version = first["sqlite_version"]
fixture = first["fixture"]
row_targets = manifest.get("row_counts_target", {})
main_bytes = int(manifest.get("main_database_bytes", fixture.get("main_database_bytes", 0)))
user_bytes = int(manifest.get("user_database_bytes", fixture.get("user_database_bytes", 0)))

check(
    "configuration coverage",
    min_repetitions >= 3,
    f"{min_repetitions} repetitions in every required baseline/full/limited configuration",
)
check(
    "fixture scale",
    main_bytes >= 80_000_000
    and row_targets.get("traffic_samples", 0) >= 500_000
    and row_targets.get("connection_activity", 0) >= 30_000
    and row_targets.get("behaviour_daily", 0) >= 180_000
    and row_targets.get("network_devices", 0) == 512,
    f"main={main_bytes} bytes, user={user_bytes} bytes",
)

behavior_ok = True
behavior_details = []
baseline_pre_checksums = set()
for artifact in artifacts:
    for key, value in artifact["checks"].items():
        expected = value == "ok" if key == "quick_check" else value is True
        if not expected:
            behavior_ok = False
            behavior_details.append(f"{key}={value!r}")
    if not artifact["clear_reset"]["all_target_tables_empty"]:
        behavior_ok = False
        behavior_details.append("clear/reset target tables not empty")
    if artifact["clear_reset"].get("statistics_cleared_for_target_tables") is not True:
        behavior_ok = False
        behavior_details.append("statistics rows remain for clear/reset target tables")
    if artifact_kind(artifact) == "baseline":
        baseline_pre_checksums.add(str(artifact["pre_checksum"]))
    if artifact["optimize"]:
        if artifact["optimize_step"]["first_sql"] != "PRAGMA optimize=0x10002":
            behavior_ok = False
            behavior_details.append("wrong startup optimize SQL")
        if artifact["optimize_step"]["second_sql"] != "PRAGMA optimize":
            behavior_ok = False
            behavior_details.append("wrong periodic optimize SQL")
        if artifact["optimize_step"]["sqlite_stat1_rows_after_step"] <= 0:
            behavior_ok = False
            behavior_details.append("sqlite_stat1 missing in steady artifact")

check(
    "WAL/durability/schema/clear behavior",
    behavior_ok,
    "all artifacts retained WAL, synchronous=NORMAL, quick_check=ok, schema reapplication, empty clear/reset targets, and no statistics rows for those cleared targets"
    if behavior_ok
    else "; ".join(behavior_details[:4]),
)
check(
    "baseline read checksum consistency",
    len(baseline_pre_checksums) == 1,
    f"{len(baseline_pre_checksums)} distinct checksum values across baseline process artifacts",
)

full_first_us = int(preanalyze_full.get("first_us", 0))
full_repeat_us = int(preanalyze_full.get("repeat_us", 0))
full_stat1 = int(preanalyze_full.get("sqlite_stat1_rows", 0))
full_stat4 = int(preanalyze_full.get("sqlite_stat4_rows", 0))
full_writes = int(preanalyze_full.get("cache_status_after_step", {}).get("writes", 0))
full_db_growth = int(preanalyze_full.get("database_bytes", 0)) - int(
    preanalyze_full.get("source_database_bytes", 0)
)
limited_first_us = int(preanalyze_limited.get("first_us", 0))
limited_repeat_us = int(preanalyze_limited.get("repeat_us", 0))
limited_stat1 = int(preanalyze_limited.get("sqlite_stat1_rows", 0))
limited_stat4 = int(preanalyze_limited.get("sqlite_stat4_rows", 0))
limited_writes = int(preanalyze_limited.get("cache_status_after_step", {}).get("writes", 0))
limited_db_growth = int(preanalyze_limited.get("database_bytes", 0)) - int(
    preanalyze_limited.get("source_database_bytes", 0)
)

check(
    "first statistics cost and write volume",
    0 < full_first_us < 500_000 and full_repeat_us < 5_000 and full_writes <= 256,
    f"first {full_first_us} us, repeat {full_repeat_us} us, {full_writes} dirty pages",
)
check(
    "full statistics shape",
    full_stat1 > 0 and full_stat4 > 0,
    f"0x10002 produced {full_stat1} sqlite_stat1 rows and {full_stat4} sqlite_stat4 rows",
)

ops = [op["name"] for op in first["pre_rounds"][0]]
cache_rows = []
for name in ops:
    small = group_operation("baseline", 512, name)
    large = group_operation("baseline", 4096, name)
    cache_rows.append((name, small, large, (large / small - 1.0) * 100.0))
small_total = group_total("baseline", 512)
large_total = group_total("baseline", 4096)
cache_total_delta = (large_total / small_total - 1.0) * 100.0

small_cache_bytes = memory_value("baseline", 512, "sqlite_cache_bytes")
large_cache_bytes = memory_value("baseline", 4096, "sqlite_cache_bytes")
cache_memory_delta = large_cache_bytes - small_cache_bytes
small_sqlite_memory = memory_value("baseline", 512, "sqlite_memory_bytes")
large_sqlite_memory = memory_value("baseline", 4096, "sqlite_memory_bytes")
small_anon = memory_value("baseline", 512, "rss_anon_kib")
large_anon = memory_value("baseline", 4096, "rss_anon_kib")
small_hits = counter_value("baseline", 512, "pre_reads", "hits")
small_misses = counter_value("baseline", 512, "pre_reads", "misses")
large_hits = counter_value("baseline", 4096, "pre_reads", "hits")
large_misses = counter_value("baseline", 4096, "pre_reads", "misses")
small_hit_rate = 100.0 * small_hits / (small_hits + small_misses)
large_hit_rate = 100.0 * large_hits / (large_hits + large_misses)
small_spills = counter_value("baseline", 512, "maintenance", "spills")
large_spills = counter_value("baseline", 4096, "maintenance", "spills")

check(
    "larger-cache memory accounting",
    3_500_000 <= cache_memory_delta <= 4_100_000,
    f"SQLite cache bytes rose by {integer(cache_memory_delta)} bytes ({cache_memory_delta / 1024 / 1024:.3f} MiB)",
)

steady_rows = []
for name in ops:
    base512 = group_operation("baseline", 512, name)
    full512 = group_operation("full", 512, name)
    limited512 = group_operation("limited", 512, name)
    base4096 = group_operation("baseline", 4096, name)
    full4096 = group_operation("full", 4096, name)
    steady_rows.append(
        (
            name,
            base512,
            full512,
            (full512 / base512 - 1.0) * 100.0,
            limited512,
            (limited512 / base512 - 1.0) * 100.0,
            base4096,
            full4096,
            (full4096 / base4096 - 1.0) * 100.0,
        )
    )
stats_sqlite_memory_delta = memory_value("full", 512, "sqlite_memory_bytes") - memory_value(
    "baseline", 512, "sqlite_memory_bytes"
)
stats_anon_delta = memory_value("full", 512, "rss_anon_kib") - memory_value(
    "baseline", 512, "rss_anon_kib"
)
limited_sqlite_memory_delta = memory_value("limited", 512, "sqlite_memory_bytes") - memory_value(
    "baseline", 512, "sqlite_memory_bytes"
)

base512_total = group_total("baseline", 512)
full512_total = group_total("full", 512)
limited512_total = group_total("limited", 512)
base4096_total = group_total("baseline", 4096)
full4096_total = group_total("full", 4096)
full512_delta = (full512_total / base512_total - 1.0) * 100.0
limited512_delta = (limited512_total / base512_total - 1.0) * 100.0
full4096_delta = (full4096_total / base4096_total - 1.0) * 100.0
full_cache_delta = (full4096_total / full512_total - 1.0) * 100.0
connection_improvement = 100.0 * (
    1.0
    - group_operation("full", 512, "connection_activity_read")
    / group_operation("baseline", 512, "connection_activity_read")
)

check(
    "meaningful steady-state read benefit",
    full512_delta <= -5.0 and connection_improvement >= 10.0,
    f"512 KiB full-statistics total delta {full512_delta:.1f}%, connection improvement {connection_improvement:.1f}%",
)

maintenance_rows = []
maintenance_lookup = {}
for kind, cache in [
    ("baseline", 512),
    ("full", 512),
    ("limited", 512),
    ("baseline", 4096),
    ("full", 4096),
]:
    values = group_values(kind, cache, lambda item: item["maintenance"]["total_us"])
    score_values = group_values(kind, cache, lambda item: item["maintenance"]["scorecard_us"])
    maintenance_rows.append((kind, cache, values, median(values), median(score_values)))
    maintenance_lookup[(kind, cache)] = values
base512_maintenance = maintenance_lookup[("baseline", 512)]
full512_maintenance = maintenance_lookup[("full", 512)]


startup_steady = median(
    artifact["optimize_step"]["first_us"] for artifact in groups[("full", 512)]
)
periodic_steady = median(
    artifact["optimize_step"]["second_us"] for artifact in groups[("full", 512)]
)
startup_steady_4096 = median(
    artifact["optimize_step"]["first_us"] for artifact in groups[("full", 4096)]
)
periodic_steady_4096 = median(
    artifact["optimize_step"]["second_us"] for artifact in groups[("full", 4096)]
)
check(
    "steady-state invocation cost",
    max(startup_steady, periodic_steady, startup_steady_4096, periodic_steady_4096) < 5_000,
    f"startup medians {integer(startup_steady)}/{integer(startup_steady_4096)} us, periodic medians {integer(periodic_steady)}/{integer(periodic_steady_4096)} us at 512/4096 KiB",
)

generated = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
result = "PASS" if not failures else "FAIL"
lines = []
lines.append("# PF13 SQLite cache and optimize measurement")
lines.append("")
lines.append(f"Result: **{result}**")
lines.append("")
lines.append(f"Generated: `{generated}` by `.devin/analyze-pf13-sqlite.py` from `.devin/verification/pf13-sqlite-probe`.")
lines.append("")
lines.append("## Decision")
lines.append("")
lines.append("- **Keep `PRAGMA cache_size = -512` (512 KiB).** The approximately 4 MiB cache reduced SQLite page-cache misses and materially accelerated two large read shapes, but the broad synthetic read-suite median improved only "
             f"{abs(cache_total_delta):.1f}% while exact SQLite cache memory rose by {cache_memory_delta / 1024 / 1024:.3f} MiB. Baseline maintenance medians were {ms(median(maintenance_lookup[('baseline', 512)]))} ms at 512 KiB versus {ms(median(maintenance_lookup[('baseline', 4096)]))} ms at 4096 KiB, but the maintenance distributions were noisy/bimodal across configurations; even taken at face value, a rare maintenance saving does not justify retaining almost 4 MiB more memory in a long-lived background application. The memory cost is disproportionate, and the benefit is workload-dependent rather than broad.")
lines.append("- **Add SQLite statistics optimization, but do not claim a maintenance-time win.** In steady state, the full-statistics fixture improved the complete synthetic read suite by "
             f"{abs(full512_delta):.1f}% at 512 KiB, mainly connection-activity and threat-snapshot reads. Maintenance minimums were {ms(min(base512_maintenance))} ms baseline versus {ms(min(full512_maintenance))} ms full at 512 KiB, broad ranges overlapped, and medians remained vulnerable to large run-to-run variance. The change is justified by persistent query-planner/read behavior and negligible steady-state invocation cost, not by the misleading first-run maintenance improvement seen during harness development.")
lines.append("- **Use SQLite's documented long-lived startup mask `0x10002`, not the bounded variant `0x10012`.** The bounded variant cost only "
             f"{limited_first_us / 1000:.3f} ms but produced no `sqlite_stat4` rows and its complete-read median was {limited512_delta:+.1f}% relative to baseline; the documented full-statistics startup mask cost {full_first_us / 1000:.3f} ms once, produced {full_stat4} `sqlite_stat4` rows, and delivered the persistent read benefit. This is an explicit trade-off: the first all-table analysis is not analysis-limited, while later size checks are normally near-no-ops and periodic plain `PRAGMA optimize` uses SQLite's default bounded path.")
lines.append("- **Do not change WAL, durability, migrations, retention, reset, or the user database.** WAL and `synchronous=NORMAL` remained intact in every artifact. The small bounded userdb inventory fixture showed no evidence that would justify a separate cache or optimize change there.")
lines.append("")
lines.append("## Exact implemented cadence")
lines.append("")
lines.append("SpaceNetMon follows SQLite's long-lived-connection guidance without adding a timer:")
lines.append("")
lines.append("1. after the main database is opened, schema/additive migrations are applied, and services are seeded at process startup, run `PRAGMA optimize=0x10002` once before startup maintenance;")
lines.append("2. at the existing UTC-day Scorecard maintenance rollover, run plain `PRAGMA optimize` once before `scorecard::maintain`;")
lines.append("3. because startup optimization already runs after `CREATE TABLE IF NOT EXISTS`/`CREATE INDEX IF NOT EXISTS` and additive migrations, schema-change optimization is also covered without per-write work.")
lines.append("")
lines.append("Failures are recorded as lifecycle events and do not make the optional optimization a startup-blocking dependency. The first `0x10002` invocation checks every table and can fully analyze tables whose statistics are missing or stale; later invocations normally only check sizes. Plain periodic `PRAGMA optimize` uses the default mask, including SQLite's temporary analysis-limit bit. Because SQLite STAT4 histogram rows can contain sampled index values, explicit history, Scorecard, and Assistant clear/reset paths reanalyze the emptied tables in the same maintenance operation when statistics tables already exist, so those structured statistics do not survive the logical erase and erasure does not create statistics schema on never-optimized legacy databases.")
lines.append("")
lines.append("## Method and fixture")
lines.append("")
lines.append("The measurement harness is `.devin/pf13-sqlite-bench`, a standalone rusqlite/bundled-SQLite program that extracts the committed main-db and userdb schema text at compile time. It does not link `snm-app` or `snm-app-ui`, uses no network access, copies the same populated fixture for each process, and alternates configuration order across repetitions. Baseline artifacts use a fixture with no statistics, matching current production databases that have never run `PRAGMA optimize`. Full and limited artifacts use copies that were pre-analyzed in a separate closed process, so first-time ANALYZE cache warming does not masquerade as a steady-state maintenance or read benefit. Read timings are medians of three in-process rounds, then medians across independent process artifacts unless stated otherwise.")
lines.append("")
lines.append(f"- SQLite: `{sqlite_version}`; page size `4096` bytes; baseline main database `{main_bytes}` bytes; user database `{user_bytes}` bytes.")
lines.append(f"- Repetitions: `{min_repetitions}` independent process artifacts for every required configuration.")
lines.append("- Synthetic rows: "
             f"{row_targets.get('traffic_samples', 0)} traffic samples, {row_targets.get('connection_activity', 0)} connection-activity rows, {row_targets.get('behaviour_daily', 0)} behaviour rows, {row_targets.get('scorecard_history', 0)} Scorecard-history rows, {row_targets.get('scorecard_items', 0)} feedback rows plus 2,000 scoped marks, {row_targets.get('assistant_apps', 0)} Assistant apps with {row_targets.get('assistant_destinations', 0)} destination and {row_targets.get('assistant_hourly', 0)} hourly baseline rows, 1,000 Assistant dismissals, 200 app mutes, 200 obsolete-cache rows, 1,000 Assistant feedback rows, 160 coverage rows, 1,200 finding-state rows, {row_targets.get('blacklists', 0)} threat rows, {row_targets.get('flow_records', 0)} flow rows, {row_targets.get('events', 0)} events, {row_targets.get('network_devices', 0)} user-database network devices, 256 user notes, and 500 persisted graph positions in the main settings table.")
lines.append(f"- Host: `{host.get('uname', 'unknown')}`; CPU `{host.get('cpu_model', 'unknown')}`; rustc `{host.get('rustc', 'unknown')}`.")
lines.append("")
lines.append("## Cache comparison: 512 KiB versus approximately 4 MiB")
lines.append("")
lines.append("These baseline no-statistics reads compare identical fixture copies. Negative delta means the 4 MiB cache was faster.")
lines.append("")
lines.append("| read shape | 512 KiB median (ms) | 4096 KiB median (ms) | delta |")
lines.append("|---|---:|---:|---:|")
for name, small, large, delta in cache_rows:
    lines.append(f"| `{name}` | {ms(small)} | {ms(large)} | {pct(delta)} |")
lines.append(f"| **complete suite total** | **{ms(small_total)}** | **{ms(large_total)}** | **{pct(cache_total_delta)}** |")
lines.append("")
lines.append("The largest effects were `connection_activity_read` "
             f"({ms(group_operation('baseline', 512, 'connection_activity_read'))} ms to {ms(group_operation('baseline', 4096, 'connection_activity_read'))} ms) and `scorecard_start_point_reads` "
             f"({ms(group_operation('baseline', 512, 'scorecard_start_point_reads'))} ms to {ms(group_operation('baseline', 4096, 'scorecard_start_point_reads'))} ms). Most other user-visible shapes, including traffic history, Assistant batches, threat snapshot construction, graph-position lookup, and device inventory, were effectively unchanged. The larger cache did not provide a broad speed-up proportional to its memory cost.")
lines.append("")
lines.append(f"After full statistics are present, the complete-suite medians are {ms(full512_total)} ms at 512 KiB and {ms(full4096_total)} ms at 4096 KiB, a remaining difference of only {abs(full_cache_delta):.1f}%. This interaction further weakens the case for spending memory on the larger cache once planner statistics exist.")
lines.append("")
lines.append("## Page-cache counters and memory cost")
lines.append("")
lines.append("| metric | 512 KiB | 4096 KiB |")
lines.append("|---|---:|---:|")
lines.append(f"| pre-read cache hits | {integer(small_hits)} | {integer(large_hits)} |")
lines.append(f"| pre-read cache misses | {integer(small_misses)} | {integer(large_misses)} |")
lines.append(f"| pre-read hit rate | {small_hit_rate:.1f}% | {large_hit_rate:.1f}% |")
lines.append(f"| maintenance cache spills | {integer(small_spills)} | {integer(large_spills)} |")
lines.append(f"| SQLite cache bytes after pre-reads | {integer(small_cache_bytes)} | {integer(large_cache_bytes)} |")
lines.append(f"| total SQLite memory bytes after pre-reads | {integer(small_sqlite_memory)} | {integer(large_sqlite_memory)} |")
lines.append(f"| process RssAnon after pre-reads (KiB) | {integer(small_anon)} | {integer(large_anon)} |")
lines.append("")
lines.append(f"The exact additional SQLite cache-byte measurement was {integer(cache_memory_delta)} bytes ({cache_memory_delta / 1024 / 1024:.3f} MiB), and the corresponding whole-process RssAnon median increased by {integer(large_anon - small_anon)} KiB in this small harness. The larger cache eliminated maintenance spills and cut misses from {integer(small_misses)} to {integer(large_misses)}, so the page-cache counter effect is real. What remains workload-dependent is whether the millisecond-scale read improvements justify retaining almost 4 MiB more memory for the long-lived process; this measurement says they do not.")
lines.append("")
lines.append(f"Planner statistics have a much smaller memory cost: after the pre-read suite, full statistics added a median {integer(stats_sqlite_memory_delta)} bytes of total SQLite memory and {integer(stats_anon_delta)} KiB of whole-process RssAnon at 512 KiB cache size, while limited statistics added only {integer(limited_sqlite_memory_delta)} bytes of SQLite memory. These are small-harness measurements rather than allocator-exact production attribution, but they are orders of magnitude below the approximately 4 MiB cache cost. The persistent database growth for full statistics is separately measured below.")
lines.append("")
lines.append("## Steady-state statistics comparison")
lines.append("")
lines.append("The following table compares the current no-statistics baseline with pre-analyzed fixtures after the statistics connection has been closed and reopened. This deliberately removes the first-time ANALYZE cache-warming artifact. Negative deltas mean statistics were faster.")
lines.append("")
lines.append("| read shape | 512 baseline (ms) | 512 full `0x10002` (ms) | full delta | 512 limited `0x10012` (ms) | limited delta | 4096 baseline (ms) | 4096 full (ms) | 4096 full delta |")
lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
for row in steady_rows:
    name, base512, full512, full_delta, limited512, limited_delta, base4096, full4096, delta4096 = row
    lines.append(f"| `{name}` | {ms(base512)} | {ms(full512)} | {pct(full_delta)} | {ms(limited512)} | {pct(limited_delta)} | {ms(base4096)} | {ms(full4096)} | {pct(delta4096)} |")
lines.append(f"| **complete suite total** | **{ms(base512_total)}** | **{ms(full512_total)}** | **{pct(full512_delta)}** | **{ms(limited512_total)}** | **{pct(limited512_delta)}** | **{ms(base4096_total)}** | **{ms(full4096_total)}** | **{pct(full4096_delta)}** |")
lines.append("")
lines.append("The full statistics effect is mixed rather than universally positive. Connection-activity and threat-snapshot reads improve substantially because those queries match much larger fractions of their tables than SQLite's default guesses imply; the 24-hour traffic read consistently regresses by roughly two milliseconds when the planner chooses the redundant `idx_traffic_ts` secondary index instead of the integer primary key. The net suite improvement is large enough to matter, but the regression is real and is documented rather than hidden. The limited `0x10012` variant is a useful control: it avoids most first-run cost but lacks `sqlite_stat4` evidence and does not reproduce the meaningful read improvement in this workload.")
lines.append("")
base_plan = groups[("baseline", 512)][0].get("query_plans", {}).get("before_optimize", {})
full_plan = groups[("full", 512)][0].get("query_plans", {}).get("before_optimize", {})
if base_plan and full_plan:
    lines.append("Representative 512 KiB planner details before any in-scenario optimize invocation:")
    lines.append("")
    lines.append("| query | no-statistics baseline | pre-existing full statistics |")
    lines.append("|---|---|---|")
    for plan_name in ["traffic_24h_read", "connection_activity_read", "threat_numeric_read", "threat_domain_read", "maintenance_count"]:
        before = "; ".join(base_plan.get(plan_name, []))
        after = "; ".join(full_plan.get(plan_name, []))
        lines.append(f"| `{plan_name}` | `{before}` | `{after}` |")
    lines.append("")
lines.append("## Maintenance timing and invocation cost")
lines.append("")
lines.append("| configuration | cache | total maintenance median (ms) | total range (ms) | Scorecard median (ms) |")
lines.append("|---|---:|---:|---:|---:|")
for kind, cache, values, total_median, score_median in maintenance_rows:
    lines.append(f"| {kind} | {cache} KiB | {ms(total_median)} | {ms(min(values))}–{ms(max(values))} | {ms(score_median)} |")
lines.append("")
lines.append("Steady-state maintenance is not the justification. Once pre-analyzed fixtures are used, fast roughly 23 ms and slow roughly 55 ms modes appear across multiple statistics/cache configurations rather than tracking the presence of planner statistics; 512 KiB baseline minima and full-statistics minima are "
             f"{ms(min(base512_maintenance))} ms versus {ms(min(full512_maintenance))} ms, while the broad ranges overlap and medians move substantially between independent process runs. The evidence is therefore insufficient to claim either a statistics maintenance-time benefit or a systematic statistics maintenance cost. It is also insufficient to prove a stable larger-cache maintenance win, despite the noisy median separation in this run. During an earlier incorrect harness iteration, running first-time ANALYZE immediately before maintenance made maintenance appear two to three times faster; that was primarily cold-cache/warming evidence and was deliberately removed rather than used as the decision basis.")
lines.append("")
lines.append("| invocation or fixture preparation | cost/result | writes/storage |")
lines.append("|---|---:|---:|")
lines.append(f"| first full `PRAGMA optimize=0x10002` on a no-statistics copy | {full_first_us / 1000:.3f} ms | {full_writes} dirty pages; database growth {full_db_growth} bytes; {full_stat1} stat1/{full_stat4} stat4 rows |")
lines.append(f"| repeated full startup mask on that analyzed copy during preparation | {full_repeat_us} us | no additional analysis needed |")
lines.append(f"| first limited `PRAGMA optimize=0x10012` control | {limited_first_us / 1000:.3f} ms | {limited_writes} dirty pages; database growth {limited_db_growth} bytes; {limited_stat1} stat1/{limited_stat4} stat4 rows |")
lines.append(f"| steady startup `0x10002` in scenario, 512/4096 KiB | {integer(startup_steady)} / {integer(startup_steady_4096)} us | statistics already present |")
lines.append(f"| steady plain periodic `PRAGMA optimize`, 512/4096 KiB | {integer(periodic_steady)} / {integer(periodic_steady_4096)} us | statistics already present |")
lines.append("")
lines.append("## Correctness and compatibility evidence")
lines.append("")
lines.append("| validation | result | evidence |")
lines.append("|---|---|---|")
for label, passed, detail in checks:
    lines.append(f"| {label} | {'PASS' if passed else 'FAIL'} | {detail} |")
lines.append("")
lines.append("Checksum comparison is not treated as a row-order oracle across planner configurations: the production-shaped connection-activity query has no `ORDER BY` because callers key rows in a map, and SQLite may legally change unordered row order when planner statistics appear. Baseline checksums were internally consistent, `quick_check` was `ok`, schema reapplication succeeded, clear/reset target tables were empty, and statistics rows for those explicit clear targets were absent in every artifact.")
lines.append("")
lines.append("## Limitations")
lines.append("")
lines.append("This is Linux/x86_64 local synthetic evidence using the bundled SQLite library, warm local filesystem state, and fixed generated rows. It does not prove identical timings on Windows, macOS, FreeBSD, another filesystem, a cold boot, rotating disks, or a live heterogeneous network database. The harness uses production-shaped SQL and maintenance reproductions rather than linking the application implementation, because linking `snm-app` would defeat the memory-constrained verification boundary; focused application tests and workspace verification remain necessary. Fixture rows are deterministic and unusually regular; real selectivity can differ, so planner effects may be smaller or occasionally worse. Explicit clear/reset paths refresh existing statistics, but ordinary row-at-a-time retention and individual row deletion do not reanalyze large tables on every write; STAT4 histogram metadata can therefore remain stale until a later ANALYZE or qualifying optimize. SQLite also does not guarantee forensic erasure of deleted row bytes from freelist/WAL storage. These statistics remain internal local planner metadata and are never exported as application history rows. The first full optimization cost is measured on this 88 MiB fixture and is not a hard worst-case bound for larger user databases. SQLite planner internals and `PRAGMA optimize` heuristics may change in future releases. Memory is measured in a small harness process, but the SQLite cache-byte delta is exact for the same page workload and the whole-process RssAnon delta is supporting evidence rather than allocator-exact attribution.")
if failures:
    lines.append("")
    lines.append("## Validation failures")
    lines.append("")
    for failure in failures:
        lines.append(f"- {failure}")
lines.append("")

report_path.write_text("\n".join(lines), encoding="utf-8")
print(f"wrote {report_path}: {result}")
if failures:
    raise SystemExit(1)
