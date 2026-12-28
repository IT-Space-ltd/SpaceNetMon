#!/usr/bin/env python3
"""Analyze PF11 optimization-profile variant output and select a conservative result."""
import csv
import json
import re
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit("usage: analyze-pf11-optimization.py <pf11-output-dir> <report-md>")

out = Path(sys.argv[1])
report_path = Path(sys.argv[2])
variants_path = out / "variants.txt"
sizes_path = out / "binary-sizes.csv"
host_path = out / "host-context.txt"
if not variants_path.is_file() or not sizes_path.is_file() or not host_path.is_file():
    raise SystemExit("missing PF11 variants, binary-size, or host-context evidence")

variants = [line.strip() for line in variants_path.read_text().splitlines() if line.strip()]
if "baseline" not in variants:
    raise SystemExit("PF11 baseline variant is missing")
ordered_variants = ["baseline"] + [name for name in variants if name != "baseline"]

sizes = {}
with sizes_path.open(newline="", encoding="utf-8") as handle:
    for row in csv.DictReader(handle):
        sizes[row["variant"]] = {
            "spacenetmon_bytes": int(row["spacenetmon_bytes"]),
            "spacenetmond_bytes": int(row["spacenetmond_bytes"]),
            "combined_bytes": int(row["combined_bytes"]),
        }

host = {}
for line in host_path.read_text(encoding="utf-8").splitlines():
    if "=" in line:
        key, value = line.split("=", 1)
        host[key] = value

bench_file_re = re.compile(r"^bench-(adblock|dns|firewall|tls)-run(\d+)\.log$")
kv_re = re.compile(r"([A-Za-z0-9_]+)=([^\s]+)")
def parse_number(value):
    try:
        return float(value)
    except ValueError:
        return None

benchmarks = {}
failures = []
for variant in ordered_variants:
    vdir = out / "variants" / variant
    benches = {}
    for path in sorted(vdir.glob("bench-*.log")):
        match = bench_file_re.match(path.name)
        if not match:
            continue
        label = match.group(1)
        values = None
        for line in path.read_text(errors="replace").splitlines():
            if "pf11-benchmark" not in line:
                continue
            tail = line.split("pf11-benchmark", 1)[1].strip()
            values = {key: parse_number(value) for key, value in kv_re.findall(tail)}
        if values is None:
            failures.append(f"{variant}/{path.name}: missing pf11-benchmark line")
            continue
        benches.setdefault(label, {}).setdefault("runs", []).append(values)
    if set(benches) != {"adblock", "dns", "firewall", "tls"}:
        failures.append(f"{variant}: incomplete benchmark labels {sorted(benches)}")
    summary = {}
    for label, data in benches.items():
        keys = sorted({key for run in data["runs"] for key, value in run.items() if value is not None})
        summary[label] = {
            key: statistics.median(run[key] for run in data["runs"] if run.get(key) is not None)
            for key in keys
        }
        summary[label]["run_count"] = len(data["runs"])
    benchmarks[variant] = summary

def read_seconds(path):
    try:
        return float(path.read_text().strip())
    except (OSError, ValueError):
        return None

def parse_collector(report):
    try:
        text = report.read_text(encoding="utf-8")
    except OSError:
        return {}
    section_match = re.search(
        r"## Collector phase attribution\n(.*?)\nThe collector phase timers",
        text,
        re.S,
    )
    if not section_match:
        return {}
    totals = [float(value) for value in re.findall(r"^\| total \| ([0-9.]+) \|", section_match.group(1), re.M)]
    result = {}
    if len(totals) >= 1:
        result["visible_total_us"] = totals[0]
    if len(totals) >= 2:
        result["hidden_total_us"] = totals[1]
    return result

integrated = {}
builds = {}
for variant in ordered_variants:
    vdir = out / "variants" / variant
    builds[variant] = {
        "clean_seconds": read_seconds(vdir / "build-clean.seconds"),
        "incremental_seconds": read_seconds(vdir / "build-incremental.seconds"),
    }
    if builds[variant]["clean_seconds"] is None or builds[variant]["incremental_seconds"] is None:
        failures.append(f"{variant}: clean or incremental build time missing")
    scale_path = vdir / "scale" / "scale-measurements.json"
    values = {}
    try:
        scale = json.loads(scale_path.read_text(encoding="utf-8"))
        scorecard = scale.get("scorecard", {})
        graph = scale.get("network_graph", {})
        values.update({
            "scorecard_worker_ms": float(scorecard["worker_ms"]),
            "scorecard_table_update_ms": float(scorecard["table_update_ms"]),
            "graph_layout_ms": float(graph["layout_ms"]),
            "graph_update_mean_ms": float(graph["update_mean_ms"]),
        })
    except (OSError, ValueError, KeyError, TypeError) as exc:
        failures.append(f"{variant}: populated scale measurement missing/invalid: {exc}")
    values.update(parse_collector(vdir / "pf09-profile.md"))
    if "visible_total_us" not in values or "hidden_total_us" not in values:
        failures.append(f"{variant}: collector visible/hidden total phase timing missing")
    integrated[variant] = values

for variant in ordered_variants:
    if variant not in sizes:
        failures.append(f"{variant}: binary size row missing")

base = benchmarks.get("baseline", {})
base_integrated = integrated.get("baseline", {})
base_size = sizes.get("baseline", {})

def pct_delta(before, after):
    if before in (None, 0) or after is None:
        return None
    return (after - before) / before * 100.0

def improvement(before, after):
    if before in (None, 0) or after is None:
        return None
    return (before - after) / before * 100.0

primary_metrics = {
    "dns": "normalize_mean_ns",
    "firewall": "mean_us",
    "tls": "mean_ns",
}
primary_names = {
    "dns": "DNS name normalization",
    "firewall": "firewall nftables render",
    "tls": "TLS/HTTP2 metadata",
}
integrated_metrics = {
    "scorecard_worker_ms": "populated Scorecard worker",
    "scorecard_table_update_ms": "Scorecard table update",
    "graph_layout_ms": "Network graph layout",
    "graph_update_mean_ms": "Network graph mean update",
    "visible_total_us": "visible collector tick",
    "hidden_total_us": "hidden collector tick",
}

size_abs_limit = 1024 * 1024
size_rel_limit_pct = 2.0
package_workloads = {
    "snm-dns": ("dns", "normalize_mean_ns"),
    "snm-fw": ("firewall", "mean_us"),
    "snm-daemon": ("tls", "mean_ns"),
}
variant_levels = {"opt-s": "s", "opt-3": "3"}
candidate_results = {}
for variant in ordered_variants:
    if variant == "baseline":
        continue
    result = {
        "usable": True,
        "reasons": [],
        "primary_improvements": {},
        "primary_regressions": {},
        "integrated_deltas": {},
    }
    if variant not in sizes or "combined_bytes" not in base_size:
        result["usable"] = False
        result["reasons"].append("missing binary-size evidence")
    else:
        result["size_delta_bytes"] = sizes[variant]["combined_bytes"] - base_size["combined_bytes"]
        result["size_delta_pct"] = pct_delta(base_size["combined_bytes"], sizes[variant]["combined_bytes"])
        if result["size_delta_bytes"] > size_abs_limit or (result["size_delta_pct"] or 0.0) > size_rel_limit_pct:
            result["usable"] = False
            result["reasons"].append(
                f"combined all-candidate binary growth {result['size_delta_bytes']} bytes ({result['size_delta_pct']:.2f}%) exceeds the conservative 1 MiB/2% decision ceiling"
            )
    for label, metric in primary_metrics.items():
        before = base.get(label, {}).get(metric)
        after = benchmarks.get(variant, {}).get(label, {}).get(metric)
        value = improvement(before, after)
        result["primary_improvements"][label] = value
        if value is None:
            result["usable"] = False
            result["reasons"].append(f"missing primary {label} measurement")
        elif value < -2.0:
            result["primary_regressions"][label] = value
    cache_improvement = improvement(
        base.get("dns", {}).get("cache_mean_us"),
        benchmarks.get(variant, {}).get("dns", {}).get("cache_mean_us"),
    )
    result["dns_cache_improvement_pct"] = cache_improvement
    for metric in integrated_metrics:
        before = base_integrated.get(metric)
        after = integrated.get(variant, {}).get(metric)
        delta = pct_delta(before, after)
        result["integrated_deltas"][metric] = delta
    integrated_regressions = [
        f"{name} +{result['integrated_deltas'][metric]:.2f}%"
        for metric, name in integrated_metrics.items()
        if result["integrated_deltas"].get(metric) is not None and result["integrated_deltas"][metric] > 15.0
    ]
    if integrated_regressions:
        result["usable"] = False
        result["reasons"].append("integrated harness regression beyond 15% noise allowance: " + ", ".join(integrated_regressions))
    noise_parts = []
    noisy = False
    for metric in ("compile_ms", "hit_p99_us", "miss_p99_us"):
        delta = pct_delta(base.get("adblock", {}).get(metric), benchmarks.get(variant, {}).get("adblock", {}).get(metric))
        if delta is not None:
            noise_parts.append(f"{metric} {delta:+.2f}%")
            if abs(delta) > 25.0:
                noisy = True
    result["adblock_control_deltas"] = "; ".join(noise_parts)
    if noisy:
        result["usable"] = False
        result["reasons"].append("unchanged snm-core adblock control moved by more than 25%, so the run is too noisy for a conservative decision")
    result["mean_primary_improvement"] = statistics.mean(
        value for value in result["primary_improvements"].values() if value is not None
    ) if all(value is not None for value in result["primary_improvements"].values()) else None
    candidate_results[variant] = result

selected_levels = {}
package_decisions = {}
for package, (label, _metric) in package_workloads.items():
    options = {}
    notes = []
    for variant, level in variant_levels.items():
        result = candidate_results.get(variant)
        if result is None:
            notes.append(f"level {level}: candidate measurement missing")
            continue
        value = result["primary_improvements"].get(label)
        if not result["usable"]:
            notes.append(f"level {level}: measurement unusable ({'; '.join(result['reasons'])})")
            continue
        if value is None or value < 8.0:
            shown = "missing" if value is None else f"{value:+.2f}%"
            notes.append(f"level {level}: primary benefit {shown} is below the 8% package threshold")
            continue
        if package == "snm-dns":
            cache_value = result.get("dns_cache_improvement_pct")
            if cache_value is not None and cache_value < -3.0:
                notes.append(f"level {level}: DNS answer-cache secondary workload regressed {-cache_value:.2f}%")
                continue
        options[level] = value
    chosen = None
    if "s" in options:
        if "3" in options and options["3"] >= options["s"] + 3.0:
            chosen = "3"
        else:
            chosen = "s"
    elif "3" in options:
        chosen = "3"
    if chosen is not None:
        selected_levels[package] = chosen
        if chosen == "s" and "3" in options:
            rationale = (
                f"level s improved the primary workload by {options['s']:.2f}%; level 3 improved it by "
                f"{options['3']:.2f}% but did not add at least three percentage points, so the smaller candidate is preferred"
            )
        elif chosen == "3" and "s" in options:
            rationale = (
                f"level 3 improved the primary workload by {options['3']:.2f}%, at least three percentage points "
                f"more than level s ({options['s']:.2f}%)"
            )
        else:
            rationale = f"level {chosen} improved the primary workload by {options[chosen]:.2f}% and was the only usable justified candidate"
    else:
        rationale = "; ".join(notes) if notes else "no justified candidate"
    package_decisions[package] = {
        "selected_level": chosen,
        "options": options,
        "rationale": rationale,
        "notes": notes,
    }

selected = "package-subset" if selected_levels else "none"
if selected_levels:
    selection_reason = "; ".join(
        f"{package} uses opt-level {level} ({package_decisions[package]['rationale']})"
        for package, level in selected_levels.items()
    )
else:
    selection_reason = "no package satisfied the conservative per-package runtime/size decision rule"

selection = {
    "selected_variant": selected,
    "selected_levels": selected_levels,
    "packages": sorted(selected_levels),
    "rationale": selection_reason,
    "conservative_size_ceiling": {
        "combined_growth_bytes": size_abs_limit,
        "combined_growth_percent": size_rel_limit_pct,
        "owner_approved_numeric_limit": False,
        "measured_variant_shape": "all three candidate packages together; because compiler/LTO size interactions mean this is not a guaranteed upper bound for subsets, the final selected root build is independently size-validated",
    },
    "candidate_results": candidate_results,
    "package_decisions": package_decisions,
}
(out / "selection.json").write_text(json.dumps(selection, indent=2, sort_keys=True) + "\n", encoding="utf-8")
snippet = ""
for package in ("snm-dns", "snm-fw", "snm-daemon"):
    level = selected_levels.get(package)
    if level is None:
        continue
    literal = '"s"' if level == "s" else "3"
    snippet += f"\n[profile.release.package.{package}]\nopt-level = {literal}\nstrip = true\n"
(out / "selected-profile-snippet.toml").write_text(snippet, encoding="utf-8")

fmt_bytes = lambda value: f"{value:,}"
fmt_delta_bytes = lambda value: f"{value:+,}"
fmt_pct = lambda value: "missing" if value is None else f"{value:+.2f}%"
fmt_num = lambda value, digits=3: "missing" if value is None else f"{value:.{digits}f}"

def fmt_speed(value):
    if value is None:
        return "missing"
    if value >= 0:
        return f"{value:.2f}% faster"
    return f"{-value:.2f}% slower"

section = []
section.extend([
    "## External variant measurement and decision",
    "",
    f"Generated by `.devin/analyze-pf11-optimization.py` at {datetime.now(timezone.utc).isoformat(timespec='seconds')} from `{out}`.",
    "",
    "### Exact host and build context",
    "",
    "```text",
])
for key in sorted(host):
    section.append(f"{key}={host[key]}")
section.extend([
    "```",
    "",
    "All builds and measurements were sequential under `.devin/run-capped.sh` with `CARGO_BUILD_JOBS=1`. Each variant was built in an isolated copied source tree and target directory; the root `Cargo.toml` was not mutated while measuring. The unchanged `snm-core` adblock workload is included as a noise/control measurement because `snm-core` already has the measured `opt-level = 3` plus explicit `strip = true` override.",
    "",
    "### Release binary sizes and build times",
    "",
    "| variant | `spacenetmon` bytes | `spacenetmond` bytes | combined bytes | combined delta vs baseline | clean build s | incremental rebuild s |",
    "|---|---:|---:|---:|---:|---:|---:|",
])
for variant in ordered_variants:
    size = sizes.get(variant, {})
    combined_delta = "—"
    if variant != "baseline" and "combined_bytes" in size and "combined_bytes" in base_size:
        delta = size["combined_bytes"] - base_size["combined_bytes"]
        combined_delta = f"{fmt_delta_bytes(delta)} ({fmt_pct(pct_delta(base_size['combined_bytes'], size['combined_bytes']))})"
    section.append(
        f"| `{variant}` | {fmt_bytes(size.get('spacenetmon_bytes', 0))} | {fmt_bytes(size.get('spacenetmond_bytes', 0))} | {fmt_bytes(size.get('combined_bytes', 0))} | {combined_delta} | {fmt_num(builds.get(variant, {}).get('clean_seconds'))} | {fmt_num(builds.get(variant, {}).get('incremental_seconds'))} |"
    )
section.extend([
    "",
    "The incremental rebuild measurement touches only `crates/snm-dns/src/resolver.rs` after the clean release build and measures the ordinary `cargo build --release` rebuild. Total artifact/package impact is represented by the two shipped executable sizes because the separately shipped catalog/CC-BY-SA payload bytes are unchanged by compiler optimization levels.",
    "",
    "### Focused release workload medians",
    "",
    "Each ignored release benchmark ran repeatedly and the table uses medians. Lower is better. Percentages are candidate change versus baseline; negative values are faster.",
    "",
    "| workload metric | baseline | opt-s | opt-s delta | opt-level 3 | opt-level 3 delta |",
    "|---|---:|---:|---:|---:|---:|",
])

def bench_cell(variant, label, metric):
    return fmt_num(benchmarks.get(variant, {}).get(label, {}).get(metric))

def bench_delta(variant, label, metric):
    return fmt_pct(pct_delta(base.get(label, {}).get(metric), benchmarks.get(variant, {}).get(label, {}).get(metric)))

bench_rows = [
    ("adblock compile ms (unchanged snm-core control)", "adblock", "compile_ms"),
    ("adblock hit p99 µs (control)", "adblock", "hit_p99_us"),
    ("adblock miss p99 µs (control)", "adblock", "miss_p99_us"),
    ("DNS name-normalization mean ns", "dns", "normalize_mean_ns"),
    ("DNS verdict mean ns", "dns", "verdict_mean_ns"),
    ("DNS answer-cache round mean µs", "dns", "cache_mean_us"),
    ("firewall render mean µs", "firewall", "mean_us"),
    ("TLS/HTTP2 metadata mean ns", "tls", "mean_ns"),
]
for title, label, metric in bench_rows:
    section.append(
        f"| {title} | {bench_cell('baseline', label, metric)} | {bench_cell('opt-s', label, metric)} | {bench_delta('opt-s', label, metric)} | {bench_cell('opt-3', label, metric)} | {bench_delta('opt-3', label, metric)} |"
    )
section.extend([
    "",
    "### Existing integrated harness timings",
    "",
    "These are same-host Linux/Xvfb evidence. The Scorecard/graph values come from the populated 1000-row/500-node harness; collector values are mean phase totals from the PF09-mode PF08 instrumentation. They are supporting measurements because one GUI run is noisier than the focused medians and the package overrides do not target the app's own capture/collector/scorecard/layout modules.",
    "",
    "| metric | baseline | opt-s | opt-s delta | opt-level 3 | opt-level 3 delta |",
    "|---|---:|---:|---:|---:|---:|",
])
for metric, title in integrated_metrics.items():
    def ivalue(variant):
        return fmt_num(integrated.get(variant, {}).get(metric))
    def idelta(variant):
        return fmt_pct(pct_delta(base_integrated.get(metric), integrated.get(variant, {}).get(metric)))
    section.append(f"| {title} | {ivalue('baseline')} | {ivalue('opt-s')} | {idelta('opt-s')} | {ivalue('opt-3')} | {idelta('opt-3')} |")
section.extend([
    "",
    "### Conservative acceptance decision",
    "",
    "No owner-approved numeric binary-size limit exists. The autonomous decision therefore used a deliberately conservative ceiling: measured all-candidate combined growth of both release executables must be at most 1 MiB and at most 2%; each package override is kept only when its own primary workload improves by at least 8%; a level with a primary regression is not eligible for that package; the DNS answer-cache secondary workload may not regress by more than 3%; integrated regressions beyond a 15% single-run noise allowance make that candidate unusable; and an unchanged `snm-core` control moving by more than 25% makes the run too noisy to accept a size increase. When both speed candidates justify the same package, `s` is preferred unless level 3 adds at least three percentage points of direct benefit for that package. Because each measured candidate variant enables all three packages together, its size is an all-candidate screening data point rather than a guaranteed upper bound for a selected subset: compiler/LTO size interactions can make subsets slightly larger or smaller. The post-selection root rebuild is therefore independently checked against the same ceiling before verification can pass.",
    "",
    "| candidate | primary improvements (positive is faster) | DNS cache improvement | combined size delta | unchanged-control movement | decision evidence |",
    "|---|---|---:|---:|---|---|",
])
for variant in (name for name in ordered_variants if name != "baseline"):
    result = candidate_results[variant]
    improvements = "; ".join(
        f"{primary_names[label]} {fmt_speed(result['primary_improvements'].get(label))}"
        for label in primary_metrics
    )
    size_text = "missing"
    if "size_delta_bytes" in result:
        size_text = f"{result['size_delta_bytes']:+,} bytes ({result['size_delta_pct']:+.2f}%)"
    decision = "usable for per-package decisions" if result["usable"] else "unusable: " + "; ".join(result["reasons"])
    section.append(
        f"| `{variant}` | {improvements} | {fmt_speed(result.get('dns_cache_improvement_pct'))} | {size_text} | {result.get('adblock_control_deltas', 'missing')} | {decision} |"
    )
section.extend([
    "",
    "| package | `s` primary improvement | level-3 primary improvement | selected level | package decision rationale |",
    "|---|---:|---:|---|---|",
])
for package in ("snm-dns", "snm-fw", "snm-daemon"):
    decision_item = package_decisions[package]
    def package_option(level):
        value = decision_item["options"].get(level)
        return "missing/not justified" if value is None else fmt_speed(value)
    section.append(
        f"| `{package}` | {package_option('s')} | {package_option('3')} | {decision_item['selected_level'] or 'none'} | {decision_item['rationale']} |"
    )
section.extend([
    "",
    f"**Selected result: `{selected}`.** {selection_reason}.",
])
if selected != "none":
    section.extend([
        "",
        "The selected package-level additions are:",
        "",
        "```toml",
        (out / "selected-profile-snippet.toml").read_text(encoding="utf-8").strip(),
        "```",
        "",
        "Every added package override repeats `strip = true`, preserving the PF07 invariant documented in `AGENTS.md`; omitting it can silently downgrade rustc's package strip mode to debuginfo. The pre-existing `snm-core` override is unchanged.",
    ])
else:
    section.extend([
        "",
        "No release-profile override is selected. Every measured package candidate either lacked the required runtime benefit or belonged to a measurement variant rejected by the conservative size/noise rules; no size increase is kept without matching package-level evidence.",
    ])
section.extend([
    "",
    "### Measurement coverage and limitations",
    "",
    "- Covered before/after evidence: populated Scorecard worker/table timing, PF08/PF09 collector visible/hidden tick totals, the existing adblock compile/lookup benchmark, focused DNS runtime/cache, firewall rendering, TLS ClientHello plus HTTP/2 header metadata/re-encode workloads, Network graph layout/update timing, both release executable sizes, clean build time, and one focused incremental rebuild time.",
    "- Capture-specific end-to-end packet timing has no existing committed harness in this repository, so it is explicitly not claimed. The TLS measurement is a focused metadata-path workload rather than a full MITM network integration benchmark.",
    "- Cargo package-level overrides cannot target capture, collector, scorecard, or layout modules inside `snm-app`; those module-level choices remain dependent on architectural separation work such as PF14. No crate split was performed here.",
    "- Results are Linux/x86_64 Xvfb measurements on the exact host above. They do not claim the same runtime or size trade-off on Windows, macOS, FreeBSD, another CPU, or a different linker/toolchain.",
    "- Focused and integrated runtime measurements compare baseline with variants that enable all three candidate packages together. The final selected subset is rebuilt and exactly size-validated but is not separately performance-measured after selection; package attribution relies on the workload locality of the focused benchmarks rather than a full factorial experiment.",
    "- Compiler optimization level changes do not intentionally alter algorithms, scoring weights, firewall behavior, UI behavior, dependency versions, linker configuration, or enforcement semantics.",
])
if failures:
    section.extend(["", "Harness completeness failures:", ""])
    section.extend(f"- FAIL: {failure}" for failure in failures)
else:
    section.extend(["", "Harness completeness: PASS — all required variant artifacts and measurements are present."])

analysis = {
    "variants": ordered_variants,
    "sizes": sizes,
    "builds": builds,
    "benchmarks": benchmarks,
    "integrated": integrated,
    "selection": selection,
    "failures": failures,
}
(out / "analysis.json").write_text(json.dumps(analysis, indent=2, sort_keys=True) + "\n", encoding="utf-8")

report = report_path.read_text(encoding="utf-8")
begin = "<!-- PF11_EXTERNAL_MEASUREMENT_BEGIN -->"
end = "<!-- PF11_EXTERNAL_MEASUREMENT_END -->"
if begin not in report or end not in report:
    raise SystemExit("PF11 report measurement markers are missing")
replacement = begin + "\n" + "\n".join(section) + "\n" + end
updated = report[: report.index(begin)] + replacement + report[report.index(end) + len(end) :]
report_path.write_text(updated, encoding="utf-8")

print("\n".join(section))
if failures:
    raise SystemExit("PF11 analysis failed: " + "; ".join(failures))
print("pf11-analysis: PASS")
