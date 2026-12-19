# PF07 release-profile and startup-work evidence

Measurement host: Linux 7.0.0-44-generic x86_64, 12th Gen Intel Core i5-12500T, 16,051,284 KiB memory, rustc 1.99.0. Runtime measurements are Linux/Xvfb measurements only; no Windows/macOS runtime improvement or validation is claimed. Xvfb uses llvmpipe, so renderer CPU/RSS is not representative of a real GPU driver.

This file combines the implementation-phase evidence snapshot with the final external-verification results. Small baseline evidence files are preserved in `.devin/pf07-baseline/`, while `.devin/pf07/` is an ephemeral measurement output directory. External verification generated the post-change release binary sizes, benchmark output, CPU gate output, and fresh/warm startup comparison in `.devin/verification/PF07.log` and `.devin/pf07/startup-after-*`; the exact results are recorded in the final section below.

## Measurements and commands

Benchmark command used for the repeatable one-million-domain measurements:

```sh
./.devin/run-capped.sh cargo run --release -p snm-core --example filter_benchmark -- 1000000 50000 mapped
```

The deterministic fixture contains 1,000,000 synthetic domains (19,471,200 input bytes), no downloaded or restricted feed data. The pre/post pairs were run alternately to reduce host drift; rounds two and three are the repeated comparison preserved in `.devin/pf07-baseline/repeated-benchmarks.txt`.

CPU-gate baseline command:

```sh
./.devin/run-capped.sh ./.devin/check-cpu.sh
```

Startup baseline commands:

```sh
./.devin/run-capped.sh ./.devin/measure-pf07-startup.sh target/release/spacenetmon .devin/pf07/startup-baseline 10 fresh
./.devin/run-capped.sh ./.devin/measure-pf07-startup.sh target/release/spacenetmon .devin/pf07/startup-baseline-warm 10 warm
```

`fresh` uses a new isolated `SPACENETMON_DATA_DIR`; `warm` first completes bundled-feed seeding in that isolated database, stops that warm-up process, and then measures a second process. The harness records exact-window first viewable/painted time with python-xlib, database seed row/version timing, `/proc` CPU/RSS, and per-thread schedstat. It does not use or alter the user's real database.

Startup component cost probe (linking the already-built release `snm_app` rlib, not compiling `snm-app`/`snm-app-ui`) measured synchronous startup inputs on this host:

```text
catalog_load_ms=78.063 status=ready
catalog_load_ms=65.769 status=ready
catalog_load_ms=67.944 status=ready
geo_load_ms=6.047 country=true asn=true
geo_load_ms=5.259 country=true asn=true
geo_load_ms=2.114 country=true asn=true
```

The catalog cost is the full schema plus content-checksum validation of the bundled 14 MiB catalog databases. GeoIP database opening is single-digit milliseconds warm in this probe and remains synchronous because the startup auto-download decision needs to know whether the country/ASN databases exist. The isolated startup harness does not include downloaded GeoIP databases, so GeoIP cost is probe evidence rather than Xvfb first-paint evidence.

## Cargo profile experiment: snm-core opt-level 3

Cargo per-package release-profile override semantics were verified empirically rather than merely inferred from TOML parsing. With `[profile.release.package.snm-core] opt-level = 3`, verbose rustc invocations in `.devin/pf07-baseline/build-core-opt3-strip.log` contain `-C opt-level=3` for both the `snm_core` library target and its `filter_benchmark` example target, while the baseline log contains `-C opt-level=z`. Thus the override applies to the workspace member package targets in this build.

The experiment also exposed a strip semantics trap: adding the package override without a package-local strip setting changed those targets from baseline `-C strip=symbols` to `-C strip=debuginfo`, inflating the example artifact to 888,688 bytes. `strip = true` is therefore repeated inside the package override; the final verbose log again shows `-C strip=symbols`. This is configuration evidence, not a runtime behavior difference.

### Repeated one-million-domain benchmark results

Mean of repeated rounds 2 and 3:

| metric | opt-level z | opt-level 3 | change |
|---|---:|---:|---:|
| fixture generation | 124.981 ms | 102.198 ms | 18.2% less time |
| parse | 412.086 ms | 203.270 ms | 50.7% less time / 2.03x |
| mapped compile | 1.545 s | 1.338 s | 13.4% less time |
| cache reopen | 8.709 µs | 8.796 µs | unchanged within noise |
| hit lookup throughput | 665,207/s | 1,076,768/s | +61.9% |
| hit lookup p99 | 1.762 µs | 1.143 µs | 35.1% lower |
| miss lookup throughput | 1,238,620/s | 2,171,404/s | +75.3% |
| reload/swap concurrent lookups | 686,412/s | 1,156,686/s | +68.5% |
| compile artifact bytes | 15,327,867 | 15,327,867 | unchanged format/data size |
| post-compile RSS/high water | about 132 MiB / 192.7 MiB | about 132 MiB / 192.6 MiB | unchanged within noise |

The first single baseline/opt3 pair showed the same direction: parse 409.059 ms to 205.317 ms, compile 1.551 s to 1.340 s, hit throughput 672,287/s to 1,044,073/s, miss throughput 990,516/s to 2,173,389/s. The large miss max in the baseline single run (748.094 µs) was an outlier, so the repeated means above are the decision evidence.

### Build cost and artifact size

The measured focused package rebuild scope was `snm-core` plus its `filter_benchmark` example after touching the crate, with all dependencies fresh. Exact wall/memory artifacts are `.devin/pf07-baseline/build-core-optz.meta` and `.devin/pf07-baseline/build-core-opt3.meta`:

| metric | opt-level z | opt-level 3 | delta |
|---|---:|---:|---:|
| focused build wall time | 7,251 ms | 7,264 ms | +13 ms |
| cgroup peak memory | 649,789,440 bytes (619.7 MiB) | 704,229,376 bytes (671.6 MiB) | +54,439,936 bytes (+51.9 MiB) |
| `filter_benchmark` artifact | 664,640 bytes | 687,320 bytes | +22,680 bytes (+3.41%) |
| current `snm-core` rlib | 4,968,460 bytes | 6,015,468 bytes | +1,047,008 bytes |

The pre-PF07 full release GUI binary was **47,903,608 bytes** and daemon was **6,565,720 bytes**. The implementation agent is prohibited from compiling `snm-app`/the full release binary, so exact post-change full binary sizes are intentionally measured by external verification (`stat` output in the PF07 verification log) rather than guessed here. The rlib growth is intermediate artifact size, not proof of equal final executable growth after thin LTO.

Decision: **keep** `opt-level = 3` only for `snm-core`. The measured lookup/parse benefit is large and repeated, while focused build wall time is unchanged and peak memory remains far below the 4 GiB cap. The 22.7 KiB final example-artifact increase is small; final application/daemon executable size is checked externally.

Decision on `codegen-units = 1` and fat LTO: **not attempted and explicitly deferred/no-change**. Current thin-LTO/16-codegen-unit workspace release verification already peaks close to the 4 GiB cgroup boundary (PF06 verification peak 3,895 MiB), so a fat-LTO or single-codegen-unit experiment has no measured safe headroom. The row requires proof of the boundary before such a switch; no unproven memory-increasing global profile change was made.

## Startup first-paint findings

Pre-change startup baselines, both with 393,142 seeded blacklist rows at process end:

| mode | first paint/viewable | first seed row | seed finished | 10 s CPU | final RSS |
|---|---:|---:|---:|---:|---:|
| fresh isolated database | 801.8 ms | 523.5 ms | 1751.7 ms | 38.06% of one thread | 335,684 KiB |
| warm seeded database | 1879.1 ms | 167.4 ms | 167.4 ms | 30.76% of one thread | 336,140 KiB |

The fresh first-paint number is not representative of a seeded installation because the blacklist table is still empty/partially seeded when the window first renders. The warm number is the important regression case: seeding is already complete at 167 ms, yet first paint takes 1,879 ms. Before this row, `AppState::blacklist_data` synchronously scanned all blacklist rows, compiled the matcher, built source attribution, and produced feed statistics inside the first render whenever the blacklist revision changed. With about 393k rows this was the dominant measured non-critical first-paint workload.

Other startup initialization dispositions:

- Linux desktop-icon/theme indexing was already asynchronous (`snm-icon-index`); GUI rows refresh when `background_icons_ready` changes. No first-paint rewrite was needed.
- Scorecard scoring is worker-based and tab/event driven; no scorecard prefetch was found on the first-paint path.
- Catalog schema/content-checksum validation was synchronous and measured at about 66-78 ms warm. It is non-critical for painting the window, but the result is needed for correct catalog labels, so it is now validated in a named background worker with explicit loading state rather than being used before validation.
- GeoIP database opening measured about 2-6 ms warm and remains synchronous. It also controls whether the default GeoIP download is needed; moving it would add ordering complexity disproportionate to the measured cost.

## Implemented startup ordering changes

- A named blacklist snapshot worker now owns the full blacklist scan/matcher compile/feed-stat/source-index construction. UI requests carry only a revision and are coalesced; the worker rescans current database state and retries if the revision changes or seeding resumes during a scan.
- During initial bundled-feed seeding the worker waits for the seed thread to finish before compiling. Seed inserts use a deferred revision path and publish one revision at the end instead of causing repeated partial compiles. If seeding panics, the flag is still cleared and the failure is logged without claiming seeded feeds.
- Normal manual imports and ordinary additions still bump the blacklist revision atomically in the same transaction as row insertion. This removes the previous ordering hole where rows could be visible before the revision update.
- The UI keeps the prior complete snapshot while a new one is compiling. Security counts display `loading`, and the security status explicitly says threat indicators are being prepared/updated rather than falsely claiming “All clear”.
- Connection alert classification and kernel threat-hit attribution that arrive while the index is loading are stored in bounded queues (256 connections, 4096 hit records) and replayed after the compiled snapshot installs. Overflow is explicit in security events; enforcement itself is daemon/kernel-side and is not deferred by this GUI indexing work.
- The shared scorecard matcher cache remains revision-aware. Both snapshot compilation paths now recheck the database revision after scanning/compiling and avoid overwriting a newer cached matcher with an older one; a scorecard can still compile in its own worker if it needs a revision before the UI snapshot worker publishes it. Correctness outranks avoiding a transient duplicate background compile.
- Bundled catalog validation/loading now runs in a named `snm-catalog` worker. Until it finishes, the catalog object is explicitly unavailable with status `validating offline catalog in the background`, catalog lookup cache entries created before validation are discarded, and the status line includes `offline catalog validating`. When installed, lookup caches are cleared and rows are re-rendered. A manual catalog import validates synchronously and wins the race with the one-shot startup worker.
- The firewall catalog-service picker uses shared mutable UI-thread catalog-service entries refreshed when the deferred startup catalog installs and after manual catalog import. This finalize repair prevents the picker from permanently retaining the initially empty loading catalog.
- GeoIP loading, scorecard scoring, icon indexing, collector startup, firewall/DNS/adblock reconciliation, and enforcement startup ordering were not otherwise rewritten.

## Focused regression coverage added

- `blacklist_snapshot_compile_produces_matcher_stats_and_hit_index` covers revision consistency, matcher behavior, preview/feed statistics, and canonical hit-index construction.
- `blacklist_snapshot_worker_waits_for_seed_completion_before_compiling` covers the key startup-order race: no snapshot is emitted while seeding is active, rows inserted before seed completion are included, and the worker completes afterwards.
- `add_blacklist_entries_bumps_revision_in_same_transactional_write` covers the atomic row/revision publication contract.
- `loading_catalog_is_explicitly_unavailable_until_validation_finishes` covers the honest deferred-catalog state.

These tests are written but intentionally not executed in the implementation phase because compiling `snm-app` test targets is forbidden inside the agent cgroup. External verification owns their first execution.

## CPU/resource baseline and budget decision

Pre-change `./.devin/check-cpu.sh` result on this host:

- 30 s average CPU **7.57%** of one hardware thread (limit 8.00%);
- first-half average **11.93%**, second-half average **3.20%**;
- peak RSS **204,604 KiB**;
- RSS growth **0.34%**;
- scheduler events **34.50/s** whole window, steady-state **31.80/s** (limit 48/s);
- result PASS.

The CPU budget was **not tightened toward 3%** in this row. The requirement permits that only with repeated measurements showing margin; the available pre-change whole-window average is dominated by variable startup/feed work and is far above 3%, while the 3.20% second-half number is only one post-PF06 baseline sample rather than repeated evidence. Tightening on that basis would make the gate host/startup-variance flaky.

## External verification wiring

PF07 verification now sequentially runs, after ordinary fmt/check/test/release-build verification:

1. release artifact size `stat` for GUI, daemon, and `filter_benchmark`;
2. the ignored release scorecard benchmark;
3. the ignored compiled-index release acceptance test;
4. the one-million-domain `filter_benchmark`;
5. the existing CPU/RSS/schedstat gate;
6. fresh startup measurement;
7. warm startup measurement;
8. the exact before/after startup comparison printer.

The implementation agent did not execute those heavyweight commands. The sections above this paragraph are implementation-phase measurements; the external PASS and exact post-change results are recorded in the following final section.

## External verification and finalize results

External verification passed at **2026-12-19T11:40:41+01:00**; final cgroup memory peak was exactly **4096 MiB**. The verified pre-finalize-repair tree passed:

- `cargo fmt --check` PASS;
- `cargo check --workspace` PASS in **34.60 s**;
- `cargo test --workspace --no-fail-fast` PASS with aggregate **784 passed / 0 failed / 8 ignored / 95 filtered** across **24** test-result summaries, including the new blacklist snapshot/seed-order, atomic revision publication, and honest catalog-loading tests;
- Windows `snm-fw` cross-check correctly skipped because no firewall/core/daemon source file changed;
- `cargo build --release` PASS in **6 m 43 s**;
- all PF07 artifact, benchmark, CPU-gate, fresh-startup, warm-startup, and comparison steps PASS.

Finalize then found and repaired one narrow deferred-catalog integration defect without rerunning heavyweight verification: the firewall catalog-service picker previously captured the initially empty deferred catalog in an immutable `Rc<Vec<_>>`, so validated catalog-service entries might never become selectable. The picker storage is now shared mutable UI-thread state refreshed when the startup catalog install completes and again after a synchronous manual catalog import. This finalize-only repair is small and ordering-preserving, but it was **not** part of the compiled external verification artifact. Lightweight finalize validation was `cargo fmt --check` PASS, `git diff --check` PASS, and textual consistency assertions PASS; compiling `snm-app` remains forbidden in the agent cgroup.

### Exact post-change artifact sizes

| artifact | before PF07 | after external build | delta |
|---|---:|---:|---:|
| `target/release/spacenetmon` | 47,903,608 bytes | 47,990,136 bytes | +86,528 bytes |
| `target/release/spacenetmond` | 6,565,720 bytes | 6,618,152 bytes | +52,432 bytes |
| `target/release/examples/filter_benchmark` | 664,640 bytes | 687,320 bytes | +22,680 bytes |

The GUI/daemon deltas combine the `snm-core` release-profile change with PF07 application code and thin-LTO outcomes; they are not isolated profile-only size measurements. The focused profile-only example/rlib measurements in the implementation section remain the cleaner artifact-size evidence.

### Exact external benchmark results

Scorecard release benchmark: **10,000 items in 18.811 ms**; implementation-phase baseline evidence was 23.786 ms.

300k-domain compiled-index acceptance test: parse **486.949315 ms**, compile **416.861689 ms**, 300,000 active rules, zero redundant rules, RSS delta 18,312 KiB, retained FST estimate 4,121,550 bytes, lookup p99 hit **1.089 µs** and miss **499 ns**. Baseline evidence was parse 500.298360 ms, compile 371.923660 ms, hit p99 1.663 µs, miss p99 796 ns. Thus lookup latency improved clearly while this particular compile measurement regressed; compile timing evidence is mixed across fixtures and runs rather than a uniform win.

One-million-domain external `filter_benchmark` run: fixture generation **109.110412 ms**, parse **246.711443 ms**, mapped compile **1.602544818 s**, artifact **15,327,867 bytes**, cache reopen **9.484 µs**, hit throughput **872,936 lookups/s** with p50 877 ns/p90 1.096 µs/p99 **1.499 µs**/max 34.468 µs, miss throughput **1,896,009 lookups/s** with p50 459 ns/p90 507 ns/p99 **527 ns**/max 2.88 µs, replacement compile **1.455747386 s**, critical swap **301 ns**, concurrent reload lookups **1,118,150/s**, post-compile RSS about 132 MiB and high water 192,688 KiB. This single external run remains much faster than the repeated baseline means for parse/lookups/reload concurrency, but its 1.603 s mapped-compile measurement is slower than the repeated post-change mean of 1.338 s and slightly slower than the repeated baseline mean of 1.545 s; compile-time benefit is therefore not claimed as uniform. The kept-experiment decision rests on the repeated alternating implementation measurements plus the consistent lookup/parse direction.

### Exact CPU/RSS gate result

Post-change 30 s CPU gate PASS:

- average CPU **3.40%** of one hardware thread (limit 8.00%);
- first-half average **3.33%**, second-half average **3.47%**, growth **+0.13 percentage points**;
- peak RSS **191,872 KiB**;
- RSS growth **0.05%**;
- scheduler events **36.87/s** whole window and **36.73/s** steady state (limit 48/s);
- peak one-second scheduler events **100**.

The pre-change row baseline was average CPU 7.57%, first-half 11.93%, second-half 3.20%, peak RSS 204,604 KiB, RSS growth 0.34%, and steady-state scheduling 31.80/s. The CPU budget remains 8% whole-window/48 scheduler-events-per-second steady-state; it was not tightened toward 3% because repeated low-variance evidence still does not exist and the second-half post-change sample itself is 3.47%.

### Exact startup comparison

Both modes ended with **393,142** seeded blacklist rows before and after.

| mode | metric | before | after | delta |
|---|---|---:|---:|---:|
| fresh | first paint/viewable | 801.8 ms | 659.5 ms | -142.3 ms |
| fresh | first seed row | 523.5 ms | 428.7 ms | -94.8 ms |
| fresh | seed finished | 1751.7 ms | 2063.8 ms | +312.2 ms |
| fresh | 10 s CPU | 38.06% | 44.80% | +6.74 points |
| fresh | final RSS | 335,684 KiB | 332,812 KiB | -2,872 KiB |
| warm | first paint/viewable | 1879.1 ms | 584.4 ms | -1294.8 ms |
| warm | seed already finished | 167.4 ms | 87.0 ms | -80.5 ms |
| warm | 10 s CPU | 30.76% | 34.21% | +3.45 points |
| warm | final RSS | 336,140 KiB | 332,868 KiB | -3,272 KiB |

The warm first-paint improvement is the principal startup result: deferring the 393k-row matcher/feed-index scan removed about **1.29 s** from seeded-database first paint in this Xvfb measurement. Fresh databases also painted earlier even though seed insertion continued afterwards. The cost is honest work shifted into the first seconds after paint: 10 s CPU ticks increased by 76 fresh and 36 warm, and fresh seed completion moved 312 ms later in this single paired measurement. This is a deliberate latency/throughput trade-off, not a claim that total startup work disappeared.

Linux/Xvfb-only caveats continue to apply. No Windows/macOS startup, CPU, RSS, renderer, or runtime improvement is claimed. Xvfb uses llvmpipe and is not representative of real GPU driver behavior.
