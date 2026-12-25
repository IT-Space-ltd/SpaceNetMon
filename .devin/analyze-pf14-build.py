#!/usr/bin/env python3
"""Generate the committed PF14 build-architecture measurement report."""
import csv
import sys
from pathlib import Path

REQUIRED_OPERATIONS = [
    "check_clean",
    "test_compile_after_check",
    "incremental_check_after_small_source_edit",
    "release_clean",
]
OP_LABELS = {
    "check_clean": "clean targeted debug check",
    "test_compile_after_check": "`spacenetmon` test compile after that check",
    "incremental_check_after_small_source_edit": "incremental check after a one-comment source edit",
    "release_clean": "clean targeted release build",
}


def fail(message: str) -> None:
    print(f"pf14-analyze: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_csv_rows(path: Path):
    if not path.is_file():
        fail(f"missing {path}")
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def read_context(path: Path):
    result = {}
    if not path.is_file():
        return result
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            result[key] = value
    return result


def seconds(row):
    return float(row["seconds"])


def peak(row):
    try:
        return int(row["cgroup_peak_bytes"])
    except (TypeError, ValueError):
        return -1


def max_rss(row):
    try:
        return int(row.get("max_rss_kib", "-1"))
    except (TypeError, ValueError):
        return -1


def mib(value):
    if value < 0:
        return "unavailable"
    return f"{value / 1024 / 1024:.1f} MiB"


def kib_mib(value):
    if value < 0:
        return "unavailable"
    return f"{value / 1024:.1f} MiB"


def delta(before, after):
    diff = after - before
    sign = "+" if diff >= 0 else ""
    return f"{sign}{diff:.3f}s"


def ratio(before, after):
    if before == 0:
        return "n/a"
    return f"{after / before:.3f}x"


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: analyze-pf14-build.py <measurement-dir> <report-md>", file=sys.stderr)
        return 64
    out = Path(sys.argv[1])
    report = Path(sys.argv[2])
    measurements = read_csv_rows(out / "measurements.csv")
    sizes = read_csv_rows(out / "binary-sizes.csv")
    sources = read_csv_rows(out / "source-metrics.csv")
    context = read_context(out / "host-context.txt")

    by_variant = {"before": {}, "after": {}}
    for row in measurements:
        variant = row.get("variant")
        operation = row.get("operation")
        if variant in by_variant:
            by_variant[variant][operation] = row
    for variant in ("before", "after"):
        for operation in REQUIRED_OPERATIONS:
            if operation not in by_variant[variant]:
                fail(f"missing {variant}/{operation} measurement")
            if max_rss(by_variant[variant][operation]) <= 0:
                fail(f"missing GNU time maximum-RSS measurement for {variant}/{operation}")
    size_by_variant = {row["variant"]: row for row in sizes}
    source_by_variant = {row["variant"]: row for row in sources}
    for variant in ("before", "after"):
        if variant not in size_by_variant:
            fail(f"missing {variant} binary-size row")
        if variant not in source_by_variant:
            fail(f"missing {variant} source-metrics row")

    before_source = source_by_variant["before"]
    after_source = source_by_variant["after"]
    if before_source["pf14_module_files"] != "0":
        fail("baseline unexpectedly already has PF14 module files")
    if after_source["pf14_module_files"] != "16":
        fail(f"after source has {after_source['pf14_module_files']} PF14 module files, expected 16")
    if int(after_source["main_lines"]) >= int(before_source["main_lines"]):
        fail("after main.rs is not smaller than before main.rs")

    lines = []
    lines.append("# PF14 build architecture measurement\n\n")
    lines.append("Result: **PASS** — the before/after measurement harness completed every required operation. This is a measurement-completeness result, not a claim that build time or memory necessarily improved.\n\n")
    lines.append("## Scope and method\n\n")
    lines.append("The `before` variant is the exact pre-PF14 `HEAD` source copied with `git archive`; the `after` variant is the uncommitted PF14 working tree copied without `.git`, `target`, or ignored verification artifacts. Each variant was built sequentially in its own target directory with `CARGO_BUILD_JOBS=1`, `CARGO_NET_CONCURRENCY=1`, `MAKEFLAGS=-j1`, and `CARGO_NET_OFFLINE=true` inherited from the capped task environment. The measured commands were:\n\n")
    lines.append("- `cargo check -p snm-app --bin spacenetmon` in a fresh debug target (`check_clean`);\n")
    lines.append("- `cargo test -p snm-app --bin spacenetmon --no-run` in that same debug target, so this is the additional test-compile cost after the clean check rather than an independent from-clean workspace test build;\n")
    lines.append("- a second `cargo check -p snm-app --bin spacenetmon` after appending one no-op comment to `main.rs` in `before` or `details_panel.rs` in `after`; and\n")
    lines.append("- `cargo build --release -p snm-app --bin spacenetmon` in a separate fresh release target.\n\n")
    lines.append("These are targeted application-binary measurements. They are not whole-workspace clean builds and intentionally do not include the unchanged daemon utility targets.\n\n")

    lines.append("## Host context\n\n")
    for key in ["generated_utc", "hostname", "uname", "cpu_model", "logical_cpus", "memory_kib", "rustc", "cargo", "cargo_build_jobs", "cargo_net_concurrency", "makeflags", "cgroup_peak_mode", "cargo_nextest", "sccache", "mold", "ld_lld", "clang", "rust_lld"]:
        if key in context:
            lines.append(f"- `{key}`: `{context[key]}`\n")
    lines.append("\n")

    lines.append("## Source-shape change\n\n")
    lines.append("| variant | main.rs lines | main.rs bytes | PF14 module files | PF14 module lines | PF14 module bytes |\n")
    lines.append("|---|---:|---:|---:|---:|---:|\n")
    for variant in ("before", "after"):
        row = source_by_variant[variant]
        lines.append(f"| {variant} | {row['main_lines']} | {row['main_bytes']} | {row['pf14_module_files']} | {row['pf14_module_lines']} | {row['pf14_module_bytes']} |\n")
    lines.append("\nThe mechanical-move audit (`check-pf14-split.py`) reconstructs all 16 modules byte-for-byte from the exact pre-split baseline after rustfmt and requires `main.rs` to match that reconstruction plus exactly one reviewed, non-behavioral clippy repair to the inherited scorecard publication thread-local (type factoring and a const initializer). The moved payload is 323 free functions; the audit-accepted move differences are only module placement, rustfmt line wrapping/module ordering, and `pub(crate)` visibility needed for cross-module calls. Shared private state/types/constants deliberately remain in the crate root so existing field and method privacy semantics do not have to be widened.\n\n")

    lines.append("## Build timing and memory comparison\n\n")
    lines.append("| operation | before time | after time | delta | ratio | before max RSS | after max RSS | before raw cgroup peak | after raw cgroup peak |\n")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|\n")
    for operation in REQUIRED_OPERATIONS:
        before = by_variant["before"][operation]
        after = by_variant["after"][operation]
        lines.append(
            f"| {OP_LABELS[operation]} | {seconds(before):.3f}s | {seconds(after):.3f}s | {delta(seconds(before), seconds(after))} | {ratio(seconds(before), seconds(after))} | {kib_mib(max_rss(before))} | {kib_mib(max_rss(after))} | {mib(peak(before))} | {mib(peak(after))} |\n"
        )
    lines.append("\n")
    for variant in ("before", "after"):
        modes = sorted({by_variant[variant][operation]["peak_status"] for operation in REQUIRED_OPERATIONS})
        lines.append(f"- {variant} cgroup peak recording mode(s): `{', '.join(modes)}`.\n")
    lines.append("\nGNU `time -v` maximum RSS is the primary per-command memory comparison. With the serialized one-cargo-job setting it represents the largest resident compiler/linker process in the measured child tree rather than a sum of concurrent compilers; it is not allocator-exact and does not include page cache. Raw `memory.peak` values are retained as cgroup evidence. The harness probes whether reset writes actually lower the kernel value before each run; when the host silently ignores reset writes (`cumulative-no-reset`), those raw values are cumulative high-water marks and are **not** valid per-operation before/after comparisons. When reset works, they are whole-cgroup peaks and can include cargo/rustc child processes plus memory charged to the build cgroup. Because the autonomous task loop serializes builds in this same style of cgroup, resettable cgroup peaks are relevant memory-pressure evidence even though they are not precise compiler attribution.\n\n")

    lines.append("## Autonomous-loop memory-pressure summary\n\n")
    for variant in ("before", "after"):
        highest_rss = max(max_rss(by_variant[variant][operation]) for operation in REQUIRED_OPERATIONS)
        highest_op = max(REQUIRED_OPERATIONS, key=lambda operation: max_rss(by_variant[variant][operation]))
        highest_cgroup = max(peak(by_variant[variant][operation]) for operation in REQUIRED_OPERATIONS)
        lines.append(f"- {variant}: largest GNU time max RSS {kib_mib(highest_rss)} during {OP_LABELS[highest_op]}; largest raw cgroup peak {mib(highest_cgroup)}.\n")
    lines.append("\n")

    lines.append("## Release binary size\n\n")
    lines.append("| variant | spacenetmon bytes | sha256 |\n")
    lines.append("|---|---:|---|\n")
    for variant in ("before", "after"):
        row = size_by_variant[variant]
        lines.append(f"| {variant} | {row['spacenetmon_bytes']} | `{row['spacenetmon_sha256']}` |\n")
    before_size = int(size_by_variant["before"]["spacenetmon_bytes"])
    after_size = int(size_by_variant["after"]["spacenetmon_bytes"])
    size_diff = after_size - before_size
    size_sign = "+" if size_diff >= 0 else ""
    significant_size_change = abs(size_diff) >= 1024 * 1024 or abs(size_diff) / before_size >= 0.02
    if significant_size_change and size_diff > 0:
        size_note = (
            "This is a significant size increase, not noise. Changed module paths and "
            "panic-location file strings can explain small differences, but they do not "
            "explain a multi-megabyte delta by themselves. The harness does not attribute "
            "the increase at object/codegen level; changed codegen-unit partitioning, "
            "inlining, or read-only-data duplication are hypotheses for future measurement, "
            "not established causes. Runtime behavior is still covered by the mechanical-move "
            "audit and external tests/smokes."
        )
    elif significant_size_change:
        size_note = (
            "This is a significant size change, not noise; the harness does not attribute "
            "it at object/codegen level."
        )
    else:
        size_note = (
            "Small differences can come from changed module paths and panic-location file "
            "strings even when runtime behavior is unchanged."
        )
    lines.append(f"\nBinary-size delta: **{size_sign}{size_diff} bytes** ({size_sign}{size_diff / before_size * 100:.4f}%). {size_note}\n\n")

    lines.append("## cargo nextest, faster linker, and sccache evaluation\n\n")
    lines.append("These are developer/build-infrastructure choices, not runtime features. None is required by the PF14 implementation and none was added to the repository or user machine setup.\n\n")
    lines.append(f"- **cargo nextest** (`{context.get('cargo_nextest', 'unknown')}` on this host): nextest is Apache-2.0/MIT and supports Linux/macOS/Windows, but it is a test execution runner, not a compiler. Its usefulness is bounded to test process isolation, output management, retries, partitioning, and possible parallel execution; it cannot reduce rustc type-checking/codegen memory and does not make the monolithic UI compile smaller. Default parallel test execution conflicts with this repository's hard sequential/4 GiB autonomous-loop contract, and forcing serial execution removes most wall-time benefit while adding a new tool installation and CI supply-chain surface. It is therefore **not adopted**.\n")
    lines.append(f"- **faster linker** (`mold={context.get('mold', 'unknown')}`, `ld.lld={context.get('ld_lld', 'unknown')}`, `rust_lld={context.get('rust_lld', 'unknown')}`): linker choice affects only final link time, not cargo-check type checking, rustc IR/memory pressure, or test compilation before the link step. `rust-lld` is already present in the rustup toolchain on this host, so a future focused experiment would not need a new runtime dependency; system `mold`/`ld.lld` are absent here and installing system software is outside the task boundary. LLVM lld has a permissive LLVM/Apache-style license, while mold has stronger copyleft/distribution considerations and would need separate review. Because the measured bottleneck scope is dominated before the final link and CI/debug/release link behavior differs by platform, no linker flag is **adopted** without a dedicated measured link-time row.\n")
    lines.append(f"- **sccache** (`{context.get('sccache', 'unknown')}` on this host): sccache is Apache-2.0 and supports local or shared caches. Its usefulness is bounded to cache hits for unchanged dependency/compiler invocations; it does not reduce peak memory of a first compile and can mask clean-build regressions. It adds a long-lived disk cache, cache-invalidation/security considerations, a daemon/setup requirement, CI cache-size cost, and another supply-chain dependency. The copied-tree before/after measurements here intentionally avoid relying on such a cache. It is therefore **not adopted**.\n\n")

    lines.append("## Remaining build bottlenecks and caveats\n\n")
    lines.append("- This row performs a same-crate mechanical split. It does not create independent Cargo packages, so Cargo still type-checks the application binary crate as one crate and package-level release optimization overrides still cannot target individual modules inside `snm-app`.\n")
    lines.append("- The startup/callback/event-dispatch `main` function remains the largest single function even though most helper logic now lives in cohesive modules. If the table shows little memory improvement, that function and the separately compiled Slint UI expansion are the remaining dominant bottlenecks to investigate rather than evidence of behavioral changes in this row.\n")
    lines.append("- `snm-app-ui` remains the separate Slint compile crate; no generated UI expansion was folded back into `snm-app` or the binary test target.\n")
    lines.append("- Measurements are Linux/x86_64 evidence on the exact host above with warm Cargo registry sources and no network access. They do not prove the same build-time or memory ratio on Windows, macOS, FreeBSD, another CPU, a cold dependency cache, or a different linker/toolchain.\n")
    lines.append("- The test measurement is targeted to `--bin spacenetmon --no-run` after a clean check; full workspace test time is covered by standard external verification but is not duplicated in this already expensive copied-tree before/after harness.\n")
    lines.append("- One repetition per operation is reported. It is useful for large architectural differences but not a statistically tight performance benchmark for small percentage changes.\n")

    report.write_text("".join(lines), encoding="utf-8")
    print(f"pf14-analyze: wrote {report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
