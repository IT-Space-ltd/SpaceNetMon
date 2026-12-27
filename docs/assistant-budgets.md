# Assistant deterministic budget evidence

This page records the AI16 closeout budget measurements, the DT19 Store A confirmation measurement, the DT20 Store B measurement, the DT21 rolling-window measurement, the DT22 Store C measurement, the DT23 fact-plumbing measurement, the DT24 duplicate-retirement measurement, the DT26a/DT27a/DT28a pure-helper measurements, the DT26b DNS-behaviour wiring measurement, the DT27b network/device wiring measurement, DT29 Protection-checklist architecture and later external measurement evidence, the DT25 batch-3 embedding measurement, and the meaning of their numbers. It is evidence for the deterministic Assistant only; it is not a general application performance report and not Windows, macOS, or FreeBSD runtime evidence.

## Reproduction

Run the measurement harness against an already built release binary:

```sh
.devin/run-capped.sh .devin/gui-assistant-budget.sh .devin/verification/ai16-budget
```

The harness uses Xvfb, XTEST input, pixel evidence, isolated `SPACENETMON_DATA_DIR` data, a copied release executable, and the prebuilt binary only. It requires the host `xvfb-run`, `unshare`, and `ip` commands plus Python `Xlib` and PIL modules; those are measurement tools, not application dependencies. It does not compile the application inside the implementation-agent memory cgroup. Raw ignored output is written under `.devin/verification/`; only aggregate numbers are committed here because raw screenshots can contain local network identity.

The current harness runs Xvfb and the measured GUI in an unprivileged Linux user/network namespace with only loopback connectivity so host LAN and multicast bursts cannot fall arbitrarily into one side of the open/closed comparison. Its manual Re-run click is deliberately queued before the first one-minute throttle boundary; the click-to-result intervals therefore include that deterministic queue wait, and the harness requires both a new coverage observation and a changed visible last-review timestamp instead of accepting rows left by the startup review. The continuous-work gate compares three adjacent closed/open ten-second pairs and uses the median paired open-minus-closed delta as the persistent-rise estimate; the JSON retains every pair plus the ordinary closed/open means for auditability.

The original recorded run started at 2026-12-22 13:52:27 UTC on Linux with release binary size 50,572,920 bytes and SHA-256 `bc6e6c5d5fdcf509b41f60f7297f7d0ae4da828673f55a5acd606055ad2d7efe`. The binary was the existing DT18-era release artifact; AI16 documentation/help string edits do not change the Assistant worker, evaluator, persistence, or review scheduling code being measured. External verification then reran the same harness against the final rebuilt release binary.

## External verification confirmation run

The final external verification run started at 2026-12-22 14:22:58 UTC against the just-built release binary (SHA-256 `8551be40d7276d52e5da4676ba21a84421fa4163e3690b4699f5a9e131e62955`, size 50,573,048 bytes) and passed its functional checks. It measured:

| Confirmation measurement | Recorded value |
|---|---:|
| First populated panel visible | 62.053 ms |
| First populated content marker | 57.620 ms |
| Final repeated-open visible measurements | 59.594 ms, 62.103 ms |
| Final repeated-open content measurements | 54.877 ms, 57.585 ms |
| Re-run click to coverage-database write detection | 0.288 s |
| Re-run click to visible UI result badge detection | 0.299 s |
| Whole-process CPU until UI result | 511.6% of one CPU for 0.299 s (about 1.53 CPU seconds) |
| Scheduler events until UI result | 10,935.1/s over that very short interval |
| Paused closed-window means | 0.399% CPU, 7.94 scheduler events/s |
| Paused open-window means | 0.349% CPU, 6.74 scheduler events/s |
| Paused open-minus-closed delta | -0.050 percentage point, -1.20 scheduler events/s |
| Repeated populated-open RSS deltas | +308 KiB, +704 KiB |
| Coverage kinds/observations | 14 kinds, 178 observations |
| Baseline logical content | 264,427 bytes |
| Total assistant logical content | 275,817 bytes |
| Physical SQLite including WAL/SHM | 1,849,920 bytes |

The negative paused open/closed delta is noise-compatible evidence of no visible new continuous Assistant work, not proof of a zero-cost counterfactual. The original implementation-run tables below remain useful because they include additional empty-panel and memory-range context; both runs are Linux/Xvfb whole-process measurements with the same attribution and quantization limits.

## DT19 Store A external verification run

The DT19 verification row reran the same harness at 2026-12-25 11:18:18 UTC against the just-built release binary (SHA-256 `2387e904305f93dea7c06084aacf077426b33f88c245d93aa28c36e6ffa38953`, size 56,007,544 bytes). It passed the harness functional checks and `.devin/check-dt19-budget.py`. It measured:

| DT19 measurement | Recorded value |
|---|---:|
| First populated panel visible | 47.511 ms |
| First populated content marker | 42.827 ms |
| Final repeated-open visible measurements | 60.955 ms, 48.890 ms |
| Final repeated-open content measurements | 56.264 ms, 44.366 ms |
| Re-run click to coverage-database write detection | 0.323 s |
| Re-run click to visible UI result badge detection | 0.336 s |
| Whole-process CPU until UI result | 74.5% of one CPU for 0.336 s (about 0.25 CPU seconds) |
| Scheduler events until UI result | 169.9/s over that short interval |
| Paused closed-window means | 0.350% CPU, 7.64 scheduler events/s |
| Paused open-window means | 0.300% CPU, 6.44 scheduler events/s |
| Paused open-minus-closed delta | -0.050 percentage point, -1.197 scheduler events/s |
| Repeated populated-open RSS deltas | 0 KiB, 0 KiB |
| Coverage kinds/observations | 15 kinds, 180 observations |
| Store A status-history rows | 4 |
| Baseline logical content | 264,794 bytes |
| Total assistant logical content | 276,576 bytes |
| Physical SQLite including WAL/SHM | 2,010,336 bytes |

The DT19 paused open-minus-closed deltas satisfy the row budget because they do not exceed +0.3 CPU percentage points or +2 scheduler events/s. As with the AI16 measurements, the negative delta is noise-compatible evidence of no visible new continuous Assistant work rather than proof of a zero-cost counterfactual. The four Store A rows are the small isolated-fixture transitions observed by the harness, not a prescribed row count for real installations.

## DT20 Store B external verification run

The DT20 verification row reran the same harness at 2026-12-25 18:30:19 UTC against the just-built release binary (SHA-256 `eff01c45ed7108609a3e954eb89cb44b283e9555dca4da947bee8d519fb27849`, size 55,889,912 bytes). It passed the harness functional checks and `.devin/check-dt20-budget.py`. It measured:

| DT20 measurement | Recorded value |
|---|---:|
| First populated panel visible | 58.774 ms |
| First populated content marker | 54.191 ms |
| Final repeated-open visible measurements | 56.040 ms, 44.659 ms |
| Final repeated-open content measurements | 51.539 ms, 39.936 ms |
| Re-run click to coverage-database write detection | 0.289 s |
| Re-run click to visible UI result badge detection | 0.292 s |
| Whole-process CPU until UI result | 27.4% of one CPU for 0.292 s (about 0.08 CPU seconds) |
| Scheduler events until UI result | 181.2/s over that short interval |
| Paused closed-window means | 0.200% CPU, 6.49 scheduler events/s |
| Paused open-window means | 0.300% CPU, 5.89 scheduler events/s |
| Paused open-minus-closed delta | +0.100 percentage point, -0.598 scheduler events/s |
| Repeated populated-open RSS deltas | 0 KiB, 0 KiB |
| Coverage kinds/observations | 14 kinds, 180 observations |
| Store B app/port/country/device rows | 8, 9, 0, 4 |
| Store B network-history logical content | 1,076 bytes |
| Baseline logical content | 264,853 bytes |
| Total assistant logical content | 277,599 bytes |
| Physical SQLite including WAL/SHM | 2,121,264 bytes |

The DT20 paused open-minus-closed deltas satisfy the row budget because they do not exceed +0.3 CPU percentage points or +2 scheduler events/s. As with the earlier measurements, the small positive CPU delta is whole-process noise-compatible evidence rather than assistant-only kernel attribution, and the negative scheduler-event delta is not proof of a zero-cost counterfactual. The Store B row counts are the small isolated-fixture observations made by the harness, not prescribed row counts for real installations.

The connection-ingest hot path release evidence passed with exact output `DT20_HOT_PATH existing_avg_ns=267 existing_allocations=0 post_flush_avg_ns=346 post_flush_allocations=12000 post_flush_rounds=2000 churn_avg_ns=1052 churn_allocations=38400 churn_events=12800`. All three averages are below 5 µs per event. The enduring already-ingested socket allocated zero times; the post-flush and churn phases allocate only while recreating bounded pending/active map entries, with churn held to at most four allocations per event by the test. This is Linux release-build timing evidence on the verification host, not a cross-hardware guarantee.

DT20 network history intentionally uses the same harness rather than a new performance thread or compile-time claim. The harness store summary counts `assistant_app_seen`, `assistant_app_port`, `assistant_country_seen`, and `assistant_device_history` and includes their logical bytes in `network_history_logical_bytes` plus total `logical_size_bytes`. `.devin/check-dt20-budget.py` applies the owner-required paused open-minus-closed limits. The focused library-only release test runs with `--no-default-features` so Cargo does not pull the generated `snm-app-ui` crate into a Store B measurement that never uses it; no `cfg(feature)` code exists in `snm-app`, so the measured network-history implementation is the same production code used by the normal default-feature application build.

## DT21 rolling-window external verification run

The DT21 verification row reran the same harness at 2026-12-25 20:45:46 UTC against the just-built release binary (SHA-256 `b51a32e4ff12e05dbf5d019d61f33426a18d79d076795ef53cd9c35bf843a926`, size 55,939,448 bytes). It passed the harness functional checks and `.devin/check-dt21-budget.py`. It measured:

| DT21 measurement | Recorded value |
|---|---:|
| First populated panel visible | 62.566 ms |
| First populated content marker | 58.048 ms |
| Final repeated-open visible measurements | 57.734 ms, 65.219 ms |
| Final repeated-open content measurements | 53.041 ms, 60.549 ms |
| Re-run click to coverage-database write detection | 0.287 s |
| Re-run click to visible UI result badge detection | 0.297 s |
| Whole-process CPU until UI result | 70.8% of one CPU for 0.297 s (about 0.21 CPU seconds) |
| Scheduler events until UI result | 128.1/s over that short interval |
| Paused closed-window means | 0.449% CPU, 7.49 scheduler events/s |
| Paused open-window means | 0.300% CPU, 5.04 scheduler events/s |
| Paused open-minus-closed delta | -0.150 percentage point, -2.447 scheduler events/s |
| Repeated populated-open RSS deltas | 0 KiB, 0 KiB |
| Coverage kinds/observations | 14 kinds, 180 observations |
| Rolling-window SQLite rows | 0 (memory-only by design) |
| Store B app/port/country/device rows | 9, 11, 0, 4 |
| Store B network-history logical content | 1,229 bytes |
| Baseline logical content | 265,067 bytes |
| Total assistant logical content | 277,966 bytes |
| Physical SQLite including WAL/SHM | 2,100,664 bytes |

The DT21 paused open-minus-closed deltas satisfy the row budget because they do not exceed +0.3 CPU percentage points or +2 scheduler events/s. The negative deltas are noise-compatible evidence of no visible new continuous Assistant work, not proof of a zero-cost counterfactual. The fixture review did not need to fire PB-T07 for the budget measurement; evaluator behavior is covered by the focused deterministic tests, while this harness measures continuous-work and local-store shape. Rolling windows contribute no SQLite logical bytes because they are never persisted.

The rolling hot-path release evidence passed with exact output `DT21_HOT_PATH existing_avg_ns=74 existing_allocations=0 churn_avg_ns=455 churn_allocations=51200 churn_events=12800 blocked_avg_ns=175 blocked_allocations=0`. All three averages are below 5 µs per event. Re-observing an already ingested socket and incrementing an existing blocked-minute bucket allocated zero times; bounded new-connection churn allocated exactly four times per event while recreating bounded map/ring entry storage and associated key/destination strings in the test shape. This is Linux release-build timing evidence on the verification host, not a cross-hardware guarantee.

DT21 rolling windows intentionally use the same harness rather than a new performance thread or compile-time claim. `.devin/check-dt21-budget.py` applies the owner-required paused open-minus-closed limits. The focused library-only release test runs with `--no-default-features` so Cargo does not pull the generated `snm-app-ui` crate into a rolling-window measurement that never uses it; no `cfg(feature)` code exists in `snm-app`, so the measured rolling-window implementation is the same production code used by the normal default-feature application build.

## DT22 Store C external verification run

The DT22 verification row reran the same harness at 2026-12-25 23:40:04 UTC against the just-built release binary (SHA-256 `c0aed99ca2d434265b5f1124b6abb06a4fd3b695df2fa3b566b164e4242a1de4`, size 60,609,144 bytes). It passed the harness functional checks and `.devin/check-dt22-budget.py`. It measured:

| DT22 measurement | Recorded value |
|---|---:|
| First populated panel visible | 56.415 ms |
| First populated content marker | 51.621 ms |
| Final repeated-open visible measurements | 66.998 ms, 47.493 ms |
| Final repeated-open content measurements | 62.312 ms, 42.815 ms |
| Re-run click to coverage-database write detection | 0.288 s |
| Re-run click to visible UI result badge detection | 0.292 s |
| Whole-process CPU until UI result | 27.4% of one CPU for 0.292 s (about 0.08 CPU seconds) |
| Scheduler events until UI result | 219.3/s over that short interval |
| Paused closed-window means | 0.250% CPU, 5.69 scheduler events/s |
| Paused open-window means | 0.200% CPU, 4.39 scheduler events/s |
| Paused open-minus-closed delta | -0.050 percentage point, -1.298 scheduler events/s |
| Repeated populated-open RSS deltas | 0 KiB, 0 KiB |
| Coverage kinds/observations | 14 kinds, 178 observations |
| Store C domain/threat rows | 0, 0 |
| Store C daily-counter logical content | 0 bytes |
| Store B app/port/country/device rows | 8, 8, 0, 4 |
| Store B network-history logical content | 1,018 bytes |
| Baseline logical content | 264,870 bytes |
| Total assistant logical content | 277,464 bytes |
| Physical SQLite including WAL/SHM | 2,158,176 bytes |

The DT22 paused open-minus-closed deltas satisfy the row budget because they do not exceed +0.3 CPU percentage points or +2 scheduler events/s. The negative deltas are noise-compatible evidence of no visible new continuous Assistant work, not proof of a zero-cost counterfactual. The harness fixture did not synthesize DNS-query or threat-hit events, so both Store C tables were empty in this runtime store-shape measurement; their row accounting, ingestion, retention, eviction, persistence, clear/reset, and evaluator behavior are covered by the focused deterministic tests rather than claimed from this empty fixture.

The Store C hot-path release evidence passed with exact output `DT22_HOT_PATH existing_avg_ns=291 allocations=0 threat_avg_ns=771 threat_allocations=0`. Both averages are below 5 µs per event and repeated observation of already inserted fixed-shape keys allocated zero times. This is Linux release-build timing evidence on the verification host, not a cross-hardware guarantee.

DT22 daily counters intentionally use the same harness rather than a new performance thread or compile-time claim. The harness store summary counts `assistant_domain_daily` and `assistant_threat_daily` and includes their logical bytes in `daily_counter_logical_bytes` plus total `logical_size_bytes`. `.devin/check-dt22-budget.py` applies the owner-required paused open-minus-closed limits and fails if Store C accounting is absent. The focused library-only release test runs with `--no-default-features` so Cargo does not pull the generated `snm-app-ui` crate into a Store C measurement that never uses it; no `cfg(feature)` code exists in `snm-app`, so the measured daily-counter implementation is the same production code used by the normal default-feature application build.


## DT23 fact-plumbing external verification run

The DT23 verification row reran the same harness at 2026-12-26 02:28:02 UTC against the just-built release binary (SHA-256 `3498629fddab0cb3bef2617c39bd9b48641943ee54f8b1d4ad9e53a3234c9b92`, size 60,671,608 bytes). It passed the harness functional checks and `.devin/check-dt23-budget.py`. It measured:

| DT23 measurement | Recorded value |
|---|---:|
| First populated panel visible | 59.304 ms |
| First populated content marker | 54.646 ms |
| Final repeated-open visible measurements | 54.366 ms, 58.944 ms |
| Final repeated-open content measurements | 49.429 ms, 54.392 ms |
| Re-run click to coverage-database write detection | 0.288 s |
| Re-run click to visible UI result badge detection | 0.299 s |
| Whole-process CPU until UI result | 63.6% of one CPU for 0.299 s (about 0.19 CPU seconds) |
| Scheduler events until UI result | 107.1/s over that short interval |
| Paused closed-window means | 0.300% CPU, 5.44 scheduler events/s |
| Paused open-window means | 0.250% CPU, 5.04 scheduler events/s |
| Paused open-minus-closed delta | -0.050 percentage point, -0.400 scheduler events/s |
| Repeated populated-open RSS deltas | 0 KiB, 0 KiB |
| Coverage kinds/observations | 14 kinds, 178 observations |
| Store A status-history rows | 4 |
| Store B app/port/country/device rows | 7, 8, 0, 4 |
| Store B network-history logical content | 961 bytes |
| Store C domain/threat rows | 0, 0 |
| Store C daily-counter logical content | 0 bytes |
| Baseline logical content | 264,650 bytes |
| Total assistant logical content | 277,187 bytes (2.64% of the 10 MiB cap) |
| Physical SQLite including WAL/SHM | 2,133,456 bytes |

The DT23 paused open-minus-closed deltas satisfy the row budget because they do not exceed +0.3 CPU percentage points or +2 scheduler events/s. The negative deltas are noise-compatible evidence of no visible new continuous Assistant work, not proof of a zero-cost counterfactual. As with earlier rows, whole-process CPU/RSS includes ordinary UI and application work and cannot isolate Assistant-only kernel cost. The fixture did not synthesize PB-R14/PB-T09/PB-T12 findings, so this harness measures continuous-work/store shape rather than claiming runtime positive coverage for those evaluators; their positive and negative behavior is covered by the focused deterministic tests.

DT23 uses the existing review worker and review request rather than adding a thread, polling timer, daemon/IPC interface, network access, or continuous filesystem scan. Catalog port metadata is copied only for ports already present in the bounded firewall/scorecard review batch; SX02 history is already batched on scored items; exact feedback/scoped-mark rows are loaded with key-filtered SQLite queries during the same review; and PB-R14 starts metadata-only checks for at most 200 unique program paths under a two-second work-start budget on the review worker. The two-second budget cannot preempt one already-blocking filesystem syscall. `.devin/check-dt23-budget.py` applies the same paused open-minus-closed limits and requires the harness accounting to remain present.

## DT24 duplicate-retirement external verification run

The DT24 verification row reran the same harness at 2026-12-26 03:18:30 UTC against the just-built release binary (SHA-256 `8094e221c8ce3c1b6a887050ff456d19aae6d574c510bc9f4eda4e9a92de97dd`, size 60,673,016 bytes). It passed the harness functional checks and `.devin/check-dt24-budget.py`. It measured:

| DT24 measurement | Recorded value |
|---|---:|
| First populated panel visible | 43.902 ms |
| First populated content marker | 39.024 ms |
| Final repeated-open visible measurements | 55.948 ms, 55.573 ms |
| Final repeated-open content measurements | 51.283 ms, 50.911 ms |
| Re-run click to coverage-database write detection | 0.288 s |
| Re-run click to visible UI result badge detection | 0.292 s |
| Whole-process CPU until UI result | 24.0% of one CPU for 0.292 s (about 0.07 CPU seconds) |
| Scheduler events until UI result | 198.8/s over that short interval |
| Paused closed-window means | 0.250% CPU, 5.74 scheduler events/s |
| Paused open-window means | 0.300% CPU, 5.99 scheduler events/s |
| Paused open-minus-closed delta | +0.050 percentage point, +0.249 scheduler events/s |
| Repeated populated-open RSS deltas | -6,092 KiB, 0 KiB |
| Coverage kinds/observations | 14 kinds, 178 observations |
| Store A status-history rows | 4 |
| Store B app/port/country/device rows | 8, 10, 0, 4 |
| Store B network-history logical content | 1,124 bytes |
| Store C domain/threat rows | 0, 0 |
| Store C daily-counter logical content | 0 bytes |
| Baseline logical content | 265,040 bytes |
| Total assistant logical content | 277,740 bytes (2.65% of the 10 MiB cap) |
| Physical SQLite including WAL/SHM | 2,149,936 bytes |

The DT24 paused open-minus-closed deltas satisfy the row budget because they do not exceed +0.3 CPU percentage points or +2 scheduler events/s. The small positive deltas are whole-process noise-compatible measurements, not proof of new continuous Assistant work: DT24 adds only constant retired-duplicate metadata plus a central finding-construction guard and no event ingestion, database write, thread, polling timer, daemon/IPC call, network access, or review trigger. The harness did not synthesize retired-card findings; retirement and replacement behavior are covered by the focused deterministic tests, while this harness measures continuous-work and local-store shape.


## DT26a pure-helper external verification run

The DT26a verification row reran the same harness before the final PASS at 2026-12-26T05:21:23+01:00 against the just-built release binary (SHA-256 `7f33e6aa7e249250b260609472e3bcea9a95dbb89c90d8dd96dabd28b40bda4c`, size 60,670,456 bytes). It passed the harness functional checks and `.devin/check-dt26a-budget.py`. It measured:

| DT26a measurement | Recorded value |
|---|---:|
| First populated panel visible | 55.094 ms |
| First populated content marker | 50.160 ms |
| Final repeated-open visible measurements | 56.126 ms, 55.954 ms |
| Final repeated-open content measurements | 51.262 ms, 51.151 ms |
| Re-run click to coverage-database write detection | 0.288 s |
| Re-run click to visible UI result badge detection | 0.291 s |
| Whole-process CPU until UI result | 20.6% of one CPU for 0.291 s (about 0.06 CPU seconds) |
| Scheduler events until UI result | 195.9/s over that short interval |
| Paused closed-window means | 0.250% CPU, 6.39 scheduler events/s |
| Paused open-window means | 0.250% CPU, 5.09 scheduler events/s |
| Paused open-minus-closed delta | -0.000001 percentage point, -1.298 scheduler events/s |
| Repeated populated-open RSS deltas | 0 KiB, 0 KiB |
| Coverage kinds/observations | 14 kinds, 178 observations |
| Store A status-history rows | 4 |
| Store B app/port/country/device rows | 7, 9, 0, 4 |
| Store B network-history logical content | 1,005 bytes |
| Store C domain/threat rows | 0, 0 |
| Store C daily-counter logical content | 0 bytes |
| Baseline logical content | 264,847 bytes |
| Total assistant logical content | 277,428 bytes (2.65% of the 10 MiB cap) |
| Physical SQLite including WAL/SHM | 2,145,816 bytes |

The DT26a paused open-minus-closed deltas satisfy the row budget because they do not exceed +0.3 CPU percentage points or +2 scheduler events/s. The near-zero and negative deltas are noise-compatible evidence of no visible new continuous Assistant work, not proof of a zero-cost counterfactual. DT26a adds only pure helper functions plus tests and documentation; they have no production caller, event ingestion path, database write, thread, polling timer, daemon/IPC call, network access, review trigger, or hot-path invocation in this slice. The harness therefore provides regression evidence that the surrounding Assistant runtime shape did not acquire continuous work while these helpers were added.

## Fixture and coverage evidence

The isolated fixture preseeded eight mature synthetic baseline applications with 1,600 destination rows and 2,688 hourly rows, plus twenty stored local-network devices with six open service ports each. GeoIP automatic download and bundled-feed seeding were pre-marked only in the throwaway database so unrelated one-time network/seed work did not contaminate the measurement. The real host's ordinary socket/inventory data was still visible to the copied application, so host applications/devices could legitimately add rows.

The manual review completed functionally:

| Measurement | Recorded value |
|---|---:|
| Coverage kinds written | 14 |
| Coverage observations | 180 |
| Fixture PB-N01 observations | 27 |
| Fixture PB-N02 observations | 20 |
| Time from Re-run click to coverage-database write detection | 0.290 s |
| Time from Re-run click to visible UI result badge detection | 0.301 s |
| Whole-process CPU until UI result | 501.7% of one CPU for 0.301 s (about 1.51 CPU seconds) |
| Scheduler events until UI result | 9,804.5/s over that very short interval |

The review workload included evaluation and persistence of 180 finding occurrences. CPU is whole-process Linux jiffies accounting and includes the UI and ordinary application threads; it cannot be attributed solely to the Assistant worker. The interval is also so short that 10 ms scheduler-clock quantization is significant. schedstat deltas count threads present in the final snapshot, so a very short-lived thread can be undercounted if it exits before that snapshot. These numbers therefore demonstrate the measured event cost and ordering, not an assistant-only or cross-hardware CPU budget.

`assistant_coverage` contained only `finding_kind`, `count`, and `last_seen`. No subject, host, application, device, destination, rule, or free-form finding text is present in that table. Coverage is an occurrence counter, not a unique-subject inventory.

## Panel-open time

Pixel-first timings are measured from completion of the XTEST click to the first matching opaque-panel/content pixel. They include input delivery, Slint state update, layout, and software rendering in Xvfb. Content and panel-corner samples are independent approximations, so their ordering can differ by a few milliseconds.

| Measurement | Recorded value |
|---|---:|
| Initial empty/no-issue panel, first open | 43.439 ms |
| Empty panel reopen before the manual review | 34.343 ms |
| First populated panel visible after the review | 57.087 ms |
| First populated content marker | 52.258 ms |
| Warm populated panel visible range in this run | 49.779–57.087 ms |
| Warm populated content-marker range in this run | 45.202–52.258 ms |
| Final repeated-open visible measurements | 51.546 ms, 50.946 ms |
| Final repeated-open content measurements | 47.034 ms, 46.358 ms |

The harness considers the panel open only after the opaque panel color is visible; these are not callback-only timings. Xvfb software rendering is not a Windows/macOS performance measurement.

## Memory change

RSS is whole-process RSS, not an allocator-retained Assistant-only measurement. Review result rows are prepared before the panel opens, and the allocator can reuse or retain memory asynchronously, so small negative deltas are noise rather than memory being created or destroyed exactly at the click.

| Measurement | Recorded value |
|---|---:|
| RSS around first empty open | 309,100 KiB before; 303,064 KiB max after (−6,036 KiB noisy delta) |
| RSS around first populated open | 311,904 KiB before; 311,504 KiB max after (−400 KiB noisy delta) |
| Repeated populated open RSS deltas | 0 KiB, then +1,100 KiB |
| RSS range near the end of the paused idle comparison | about 307–312 MiB |

The important bounded-repeat signal is that repeated populated opens did not continue accumulating memory: the final two cycles were 0 KiB and +1,100 KiB, with no monotonic growth pattern. This is not a leak-gate result; the dedicated leak gate remains the authoritative long-running check.

## CPU behavior and continuous work

For a sensitive comparison the harness paused normal connection collection after the review, then alternated ten-second closed/open windows. Pausing removes most ordinary traffic-chart and collector noise; it does not remove the application's pre-existing ten-second housekeeping timer, X11/event-loop work, or host scheduling noise.

| Paused ten-second windows | Mean CPU | Mean scheduler events |
|---|---:|---:|
| Two closed-panel windows | 0.250% | 8.54/s |
| Two open-panel windows | 0.699% | 19.08/s |
| Open minus closed delta | +0.450 percentage point | +10.54/s |

The open/closed delta is small but not zero, and this documentation does not claim otherwise. The result is consistent with ordinary event/render noise and the larger visible scene rather than a new Assistant polling loop: review scheduling source is trigger-driven, at most one review per minute, on a worker thread; the only periodic timer involved is the application's pre-existing ten-second housekeeping path, which exists whether or not the panel is open. Because Linux process totals cannot isolate Assistant-only CPU, this measurement cannot prove a zero-cost counterfactual.

For scale, the unpaused pre-review closed window in the same run measured 7.59% CPU and 125.19 scheduler events/s because the normal application was actively collecting and rendering network state. That ordinary application workload is outside the Assistant budget but explains why unpaused open/closed comparisons are noisy.

## Baseline and local-store size

The final isolated database summary was:

| Store measurement | Recorded value |
|---|---:|
| Baseline logical content | 264,529 bytes |
| Non-baseline assistant logical content | 11,482 bytes |
| Total assistant logical content | 276,011 bytes |
| Logical assistant-content cap | 10,485,760 bytes (10 MiB) |
| Physical `spacenetmon.db` plus WAL/SHM at measurement instant | 1,915,840 bytes |
| Baseline app rows | 14 (8 synthetic mature fixture apps plus host-learned rows) |
| Baseline destination rows | 1,611 |
| Baseline hourly rows | 2,694 |
| Coverage rows | 14 |
| Finding-state rows | 180 |

Physical SQLite size includes free pages, indexes, WAL, and shared-memory files and is therefore not the logical-content budget. The logical formula is the same bounded byte accounting used by retention/eviction. The store remained far below the 10 MiB cap in this run.

## Retention and eviction contract

The measured run validates a live bounded store but does not artificially destroy user data to demonstrate deletion. Retention/eviction behavior is instead fixed by deterministic maintenance code and focused in-memory tests:

- feedback rows expire after 365 days;
- baseline destinations expire 30 days after their last observation;
- baseline hourly rows retain the current slot plus the preceding 335 slots (14 days total);
- DT19 status-history rows expire after 90 days and are capped at 2,000 rows oldest-first;
- DT20 application/port network-history rows expire 90 days after their last observation; device rows expire after 180 days; caps are 5,000 applications, 50 ports per application, 300 countries, and 500 devices;
- DT21 rolling windows are memory-only: at most 300 applications with 600 destination events each and at most 2,000 blocked-attempt pairs with 60 one-minute buckets each; they have no SQLite retention because they are never persisted;
- DT27b active-connection and device-transition evidence is memory-only process state: at most 8,192 active connection keys and 500 device identities in the Store B ingestor, with bounded review projections of 2,048 live/current rows, 2,048 active rows, and 500 transition rows; neither runtime evidence kind has SQLite retention because neither is persisted;
- DT22 daily-counter rows retain exactly the current UTC day plus the preceding six UTC days; caps are 20,000 domain rows per day (lowest `total` evicted) and 5,000 threat rows per day with deterministic count/key ordering;
- each application retains at most 200 destination rows;
- baseline findings require at least seven days and 200 connections;
- residual legacy cache rows are evicted first when the logical cap is reached, then oldest baseline rows, oldest network-history rows, oldest Store C daily-counter rows, oldest status-history rows, oldest feedback, derived coverage/first-seen state, least-persistent dismissals, and finally oldest app mutes;
- deleting a baseline application row also removes child destination/hour rows.

The focused test coverage includes exact 30-day/14-day boundary retention, size eviction of oldest cache rows before baseline rows, baseline rows before status-history rows and feedback rows, clear/reset table boundaries, maturity thresholds, the AI16 full eviction-order regression test, and the DT19 transition/batching/restart/90-day-retention/2,000-row-cap/clear-gating tests. DT20 adds focused ingestion, flush transaction, retention/cap eviction, clear/reset, restart-persistence, metadata-only-mtime, evaluator-matrix, upgrade empty-store, dismissal/mute/group, and firewall-unavailable tests. DT21 adds focused window-arithmetic, ring/app/pair-cap eviction, learning-off/restart honesty, missing-fact, sensitivity, catalog-exclusion, dismissal/mute/group, and release hot-path tests. DT22 adds focused schema/count-integrity, duplicate-event, bounded-log-gap, UTC-rollover, restart-persistence, deterministic cap-eviction, learning-off/clear, inbound baseline/delta/midnight, evaluator boundary/sensitivity/missing-fact/allowlist, dismissal/mute/group, fixed-key allocation, and release hot-path tests. External verification executes those tests; this document does not claim the implementation agent ran the app test binary locally.

## Continuous-work architecture

The Assistant has no model idle thread, inference helper, download task, chat session, cloud client, or Assistant-specific polling timer. Reviews are queued only by startup, explicit Re-run, and firewall/adblock/Scorecard state changes, coalesced by the one-minute throttle. Normal-behaviour baseline ingestion runs inside existing connection-ingest batches when applications are observed and flushes through the existing maintenance path; executable metadata uses a bounded per-file refresh cache rather than an independent filesystem scan or hashing. Opening the panel only displays already prepared state and does not queue a new review by itself.

DT19 Store A preserves that architecture. Firewall/daemon/timed-rule observations are recorded inside the already existing firewall-status worker immediately after its existing status poll; remote list-update outcomes are recorded inside already existing update worker paths. Neither path adds a thread, IPC call, polling timer, or review trigger. Ordinary ticks compare small in-memory state and perform no SQLite write when unchanged; pending changes flush at most once per 60 seconds in one transaction, with a shutdown flush. The DT19 verification row reran the same Linux Xvfb budget harness as `.devin/gui-assistant-budget.sh .devin/verification/dt19-budget`; that harness counts `assistant_status_history` rows and includes their logical bytes in `assistant-budget.json`. Its paused open/closed CPU and scheduler-event rates are the row-specific idle CPU/wake-up evidence, and `.devin/check-dt19-budget.py` fails the row if the open-minus-closed rise exceeds 0.3 CPU percentage points or 2 scheduler events/s. The final external DT19 measurements are recorded above and passed that checker.

DT20 Store B preserves the same architecture. Connection rows are observed only inside the existing scorecard/history ingest batch and inventory rows only inside the existing inventory refresh; there is no new scan, collector timer, review trigger, daemon/IPC call, or filesystem-content read. Metadata-only executable modification time is read once for a newly created application row. Observations are bounded in memory and flush at most once per 60 seconds in one transaction, with a shutdown flush. Learning-off discards pending rows immediately, while existing rows age out normally. The DT20 verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/dt20-budget`; because the shared harness now counts Store B rows and logical bytes, `.devin/check-dt20-budget.py` can fail the row on missing accounting or excessive idle CPU/wake-up deltas.

DT21 rolling windows preserve the same architecture. Destination events are observed only inside the existing collector snapshot path while learning is enabled; no SQLite write, flush, thread, polling timer, daemon/IPC call, network scan, or review trigger is added. The review request carries one bounded snapshot to the existing review worker and PB-T07 evaluates that snapshot once per review. The T04 minute-counter primitive is memory-only and deliberately not wired to aggregate blocked-history rows, so DT21 adds no database write path at all. The DT21 verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/dt21-budget`; `.devin/check-dt21-budget.py` applies the same paused open-minus-closed 0.3 CPU percentage point and 2 scheduler-events/s limits. The focused library-only release test prints `DT21_HOT_PATH` timing/allocation evidence for repeated rolling-window observation, bounded new-connection churn, and repeated blocked-minute increments; implementation documentation must not substitute numbers for that external evidence.

DT22 Store C preserves the same architecture. DNS rows are observed only inside the existing adblock-status path and outbound rows only inside the existing bounded connection-alert classification path; inbound rows use existing firewall blocked-history status rows already received by the firewall worker. No daemon/IPC interface, thread, polling timer, network scan, or review trigger is added. Pending fixed-key rows flush at most once per 60 seconds in one SQLite transaction, with a shutdown flush; learning-off discards pending rows immediately while existing rows age out normally. The DT22 verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/dt22-budget`; `.devin/check-dt22-budget.py` applies the same paused open-minus-closed 0.3 CPU percentage point and 2 scheduler-events/s limits. The focused library-only release test prints `DT22_HOT_PATH` timing/allocation evidence for repeated query and threat-counter observation; implementation documentation must not substitute numbers for that external evidence.

DT23 fact plumbing preserves the same architecture. It adds no background scan or periodic filesystem pass: catalog metadata is batch-filtered from the already loaded offline catalog, score history is reused from the existing scored-item batch, feedback/scoped-mark timestamps are loaded only for keys in the current review, and program-path metadata checks run once per review on the existing worker under explicit path-count/time bounds. Unsupported platforms, removable/UNC/non-fixed paths, permission errors, cap overflow, and budget exhaustion are explicit unknown/excluded evidence rather than positive findings.

DT24 duplicate retirement preserves the same architecture. It adds two constant metadata pairs and a central lookup guard in the existing finding-construction path; the byte-locked retired cards remain embedded data but are not evaluatable finding kinds. It adds no SQLite table or write, event ingestion, thread, polling timer, daemon/IPC interface, network scan, or review trigger. The DT24 verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/dt24-budget`; `.devin/check-dt24-budget.py` applies the same paused open-minus-closed 0.3 CPU percentage point and 2 scheduler-events/s limits. No separate hot-path microbenchmark is meaningful for this row because no network-event hot path changed.

DT26a pure DNS query-analysis helpers preserve the same architecture. They are not wired into collection, review evaluation, finding emission, SQLite storage, or any network-event hot path. The row therefore adds no thread, polling timer, daemon/IPC interface, network access, write batch, or continuous work. Its verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/dt26a-budget`; `.devin/check-dt26a-budget.py` applies the same paused open-minus-closed 0.3 CPU percentage point and 2 scheduler-events/s limits. No separate hot-path microbenchmark is meaningful for this row because the helpers have no production caller in this slice.

DT27a pure network/device-analysis helpers preserve the same architecture. They are not wired into collection, review evaluation, finding emission, SQLite storage, or any network-event hot path. The row therefore adds no thread, polling timer, daemon/IPC interface, network access, write batch, or continuous work. Its verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/dt27a-budget`; `.devin/check-dt27a-budget.py` applies the same paused open-minus-closed 0.3 CPU percentage point and 2 scheduler-events/s limits. No separate hot-path microbenchmark is meaningful for this row because the helpers have no production caller in this slice.

DT27a final verification measured the populated panel visible in 55.190 ms with content in 50.589 ms; repeat populated opens were 56.073/56.284 ms visible and 51.312/51.640 ms content with RSS deltas of -6,164 KiB and 0 KiB. Manual re-run detection wrote coverage in 0.287 s and produced the visible UI result in 0.295 s. Paused means were 0.300% CPU/6.640 scheduler events/s closed versus 0.250%/5.092/s open, an open-minus-closed delta of -0.050 CPU percentage point and -1.548 events/s, within the +0.3 point/+2 events/s limits. Total assistant logical content was 277,361 bytes of the 10,485,760-byte cap, physical SQLite including WAL/SHM was 2,137,576 bytes, Store B rows were 7/9/0/4, Store C rows were 0/0, Store A rows were 4, and coverage held 180 kind-only observations across 14 kinds. Release binary SHA-256 was `5852fbea976cdaf379cb971668905907917f60a43e871e3c13cbb17e1c3095a4` (60,670,968 bytes). These are Linux/Xvfb whole-process measurements, not assistant-only kernel attribution or non-Linux runtime evidence. Verification cgroup peak was 4,096 MiB.

DT28a pure app-health analysis helpers preserve the same architecture. They are not wired into collection, review evaluation, finding emission, SQLite storage, integrity-check execution, or any continuous path. The row therefore adds no thread, polling timer, daemon/IPC interface, network access, filesystem scan, write batch, or continuous work. Its verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/dt28a-budget`; `.devin/check-dt28a-budget.py` applies the same paused open-minus-closed 0.3 CPU percentage point and 2 scheduler-events/s limits. No separate hot-path microbenchmark is meaningful for this row because the helpers have no production caller in this slice.

DT28a final verification measured the populated panel visible in 49.381 ms with content in 44.851 ms; repeat populated opens were 64.589/56.043 ms visible and 59.760/51.384 ms content with RSS deltas of -6,096 KiB and -64 KiB. Manual re-run detection wrote coverage in 0.288 s and produced the visible UI result in 0.301 s. Paused means were 0.300% CPU/6.793 scheduler events/s closed versus 0.400%/6.742/s open, an open-minus-closed delta of +0.100 CPU percentage point and -0.052 events/s, within the +0.3 point/+2 events/s limits. Total assistant logical content was 277,829 bytes of the 10,485,760-byte cap, physical SQLite including WAL/SHM was 2,191,136 bytes, Store B rows were 8/8/0/5, Store C rows were 0/0, Store A rows were 4, and coverage held 178 kind-only observations across 15 kinds. Release binary SHA-256 was `29a6bc71a2c80d1d4b1e9916d20671f95d5b7b86e1c3d0e0c27167dbed4aac16` (60,670,968 bytes). These are Linux/Xvfb whole-process measurements, not assistant-only kernel attribution or non-Linux runtime evidence. Verification cgroup peak was 4,049 MiB.

DT29 Protection-checklist rendering preserves the same architecture in a different way: unlike the pure detector slices, it is user-visible UI, but it only reclassifies firewall/adblock/TLS status objects already received by existing status workers. It adds no fact collection, finding evaluation, SQLite table or write, thread, polling timer, daemon/IPC interface, network access, or review trigger. The six-row model is rebuilt only when an already received status event changes the deterministic projection, and the normal panel refresh path leaves the finding rows untouched. Its verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/dt29-budget`; `.devin/check-dt29-budget.py` applies the same paused open-minus-closed 0.3 CPU percentage point and 2 scheduler-events/s limits.

DT29 final verification measured the populated panel visible in 44.599 ms with content in 39.750 ms; repeat populated opens were 54.916/43.498 ms visible and 50.277/38.632 ms content with RSS deltas of 0 KiB and 0 KiB. Manual re-run detection wrote coverage in 0.289 s and produced the visible UI result in 0.297 s. Paused means were 0.300% CPU/6.141 scheduler events/s closed versus 0.250%/5.292/s open, an open-minus-closed delta of -0.050 CPU percentage point and -0.849 events/s, within the +0.3 point/+2 events/s limits. Total assistant logical content was 277,275 bytes of the 10,485,760-byte cap, physical SQLite including WAL/SHM was 2,133,456 bytes, Store B rows were 7/7/0/4, Store C rows were 0/0, Store A rows were 4, and coverage held 180 kind-only observations across 14 kinds. Release binary SHA-256 was `d76fbd6388c52c7bee385aef7dd19aae9b45b7113a15ecd3c74c82aceb51c256` (60,700,152 bytes). These are Linux/Xvfb whole-process measurements, not assistant-only kernel attribution or non-Linux runtime evidence. Verification cgroup peak was 4,096 MiB.

SX08 Scorecard context/explanation rendering preserves the same architecture. It adds no Assistant fact, evaluator, finding, SQLite table or write, thread, polling timer, daemon/IPC interface, network access, collector work, or review trigger. Sharing counts, days-seen reads, capture-minute filtering, score-contribution lines, and application roll-up summary data are derived inside the already existing Scorecard scoring worker or at detail-render time from already held state. The connection-open-duration line is absent because exact connection-start evidence does not exist, and exact capture-window traffic is hidden whenever minute-boundary evidence cannot be split. Its verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/sx08-budget`; `.devin/check-sx08-budget.py` applies the same paused open-minus-closed 0.3 CPU percentage point and 2 scheduler-events/s limits.

SX08 final verification measured the populated panel visible in 56.046 ms with content in 51.376 ms; repeat populated opens were 54.618/42.429 ms visible and 49.983/37.745 ms content with RSS deltas of 0 KiB and 0 KiB. Manual re-run detection wrote coverage in 0.288 s and produced the visible UI result in 0.291 s. Paused means were 0.300% CPU/6.241 scheduler events/s closed versus 0.250%/4.644/s open, an open-minus-closed delta of -0.050 CPU percentage point and -1.597 events/s, within the +0.3 point/+2 events/s limits. Total assistant logical content was 277,971 bytes of the 10,485,760-byte cap, physical SQLite including WAL/SHM was 2,129,336 bytes, Store B rows were 8/11/0/4, Store C rows were 0/0, Store A rows were 4, and coverage held 180 kind-only observations across 15 kinds. Release binary SHA-256 was `bf09a30288e0fc31bdb52710c14b9b0034a50c595898b4a08212bd1251694f01` (60,740,600 bytes). These are Linux/Xvfb whole-process measurements, not assistant-only kernel attribution or non-Linux runtime evidence. Verification cgroup peak was 4,096 MiB.


DT25 batch-3 embedding preserves the same architecture. The 19 owner-approved cards and golden renders are embedded deterministic data plus adjust-target metadata only; DT25 registers no evaluator and produces no batch-3 finding. The new Assistant-settings navigation path runs only after an explicit click, and the application-mute write runs only after the separate confirmation click. The row therefore adds no fact collection, finding evaluation, SQLite table, background write batch, thread, polling timer, daemon/IPC interface, network access, collector work, or review trigger. Its verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/dt25-batch3-budget`; `.devin/check-dt25-batch3-budget.py` applies the same paused open-minus-closed 0.3 CPU percentage point and 2 scheduler-events/s limits.

DT25 final verification measured the populated panel visible in 54.797 ms with content in 49.983 ms; repeat populated opens were 43.194/54.962 ms visible and 38.379/50.035 ms content with RSS deltas of 0 KiB and 0 KiB. Manual re-run detection wrote coverage in 0.289 s and produced the visible UI result in 0.292 s. Paused means were 0.250% CPU/5.991 scheduler events/s closed versus 0.200%/4.443/s open, an open-minus-closed delta of -0.050 CPU percentage point and -1.548 events/s, within the +0.3 point/+2 events/s limits. Total assistant logical content was 276,913 bytes of the 10,485,760-byte cap, physical SQLite including WAL/SHM was 2,133,456 bytes, Store B rows were 6/6/0/4, Store C rows were 0/0, Store A rows were 4, and coverage held 178 kind-only observations across 15 kinds. Release binary SHA-256 was `e8f1415e3d00fe2eb670be7f4ca9f2f7a59d33daa5e61d94cad2d028baa7de1a` (60,855,672 bytes). These are Linux/Xvfb whole-process measurements, not assistant-only kernel attribution or non-Linux runtime evidence. Verification cgroup peak was 4,096 MiB.

DT26b DNS-behaviour wiring changes evaluator work but preserves the continuous-work architecture. It adds no resolver hook, daemon/IPC interface, SQLite table or write batch, thread, polling timer, network access, collector work, or review trigger. Review-time fact projection is bounded by the existing 500-row visible query tail and at most 128 attributed applications/64 catalog expected-domain suffixes per application; the catalog look-alike suffix index is built once from the already loaded catalog and shared by reference. Positive-ratio evidence is disabled outside exact `Full` query logging, and missing process/negative-answer/catalog facts suppress findings rather than guessing. Its verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/dt26b-budget`; `.devin/check-dt26b-budget.py` applies the same paused open-minus-closed 0.3 CPU percentage point and 2 scheduler-events/s limits.

DT26b final verification measured the populated panel visible in 44.012 ms with content in 39.226 ms; repeat populated opens were 43.272/45.278 ms visible and 38.627/40.592 ms content with RSS deltas of -5,992 KiB and 0 KiB. Manual re-run detection wrote coverage in 0.287 s and produced the visible UI result in 0.290 s. Paused means were 0.349% CPU/5.792 scheduler events/s closed versus 0.250%/4.842/s open, an open-minus-closed delta of -0.100 CPU percentage point and -0.949 events/s, within the +0.3 point/+2 events/s limits. Total assistant logical content was 277,440 bytes of the 10,485,760-byte cap, physical SQLite including WAL/SHM was 2,166,416 bytes, Store B rows were 7/7/0/4, Store C rows were 0/0, Store A rows were 4, and coverage held 178 kind-only observations across 13 kinds. Release binary SHA-256 was `fa3e2f9ea3adeb09416ac838c8144fc3e76534b80d5538416e042582021b05c8` (60,994,424 bytes). These are Linux/Xvfb whole-process measurements, not assistant-only kernel attribution or non-Linux runtime evidence. Verification cgroup peak was 4,096 MiB.

DT27b network/device wiring changes review-time fact projection and Store B process-local ingest evidence but preserves the continuous-work architecture. It adds no daemon/IPC interface, SQLite table or write batch, thread, polling timer, network access, network scan, collector hot-path hook, or review trigger. The existing socket-ingest path now stores a bounded fixed-size remote-IP representation and port in memory for connections it already observes; inventory refresh compares the prior pending/persisted device shape before the ordinary overwrite and stores bounded transition evidence in process memory. Review input copies at most 2,048 live non-listening rows, projects at most 2,048 active rows and 500 device transitions, and preloads at most 5,001 reverse-DNS-cache keys read-only as a truncation sentinel, projecting at most 5,000 presence keys without carrying hostnames. Exact socket start time remains unavailable in production for PB-K01, truncated inputs suppress exact-count conclusions, and MAC-matched forwarded-device rules are not treated as stale address evidence. Its verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/dt27b-budget`; `.devin/check-dt27b-budget.py` applies the same paused open-minus-closed 0.3 CPU percentage point and 2 scheduler-events/s limits.

DT27b final verification measured the populated panel visible in 55.469 ms with content in 50.472 ms; repeat populated opens were 55.701/55.101 ms visible and 51.056/50.380 ms content with RSS deltas of -6,144 KiB and 0 KiB. Manual re-run detection wrote coverage in 0.288 s and produced the visible UI result in 0.291 s. Paused means were 0.250% CPU/5.342 scheduler events/s closed versus 0.200%/4.942/s open, an open-minus-closed delta of -0.050 CPU percentage point and -0.400 events/s, within the +0.3 point/+2 events/s limits. Total assistant logical content was 276,901 bytes of the 10,485,760-byte cap, physical SQLite including WAL/SHM was 2,129,336 bytes, Store B rows were 6/6/0/4, Store C rows were 0/0, Store A rows were 4, and coverage held 178 kind-only observations across 14 kinds. The externally verified release binary SHA-256 was `105f02d7fff4964777bf623f3344d1840b8f7c5a3370ee7d59012f9fcd306a70` (56,769,016 bytes). After that pass, finalize removed two never-read fields from the internal collected active-connection representation so the warnings-denied static gate is not defeated by dead-code warnings and regenerated only the coverage source digest; that cleanup does not alter fact contents, evaluator outputs, persistence, or UI behavior, but no post-cleanup binary hash is claimed because heavyweight rebuilds are outside finalize. These are Linux/Xvfb whole-process measurements, not assistant-only kernel attribution or non-Linux runtime evidence. Verification cgroup peak was 3,547 MiB.

DT28b app-health wiring changes review-time evaluator work but preserves the continuous-work architecture. It adds no daemon/IPC interface, SQLite table, thread, polling timer, network access, scan, capture hot-path hook, collector work, catalog rebuild, or review trigger. Capture availability/counters are copied from already-maintained capture state; GeoIP/catalog metadata, logical Assistant size, and filesystem free space are read only inside an existing review event. The weekly integrity check is opportunity-driven inside that same worker, suppressed at startup and while scan/scorecard work is active, and force-flushed at most once for a seven-day observation. Its verification block reruns the same harness as `.devin/gui-assistant-budget.sh .devin/verification/dt28b-budget`; `.devin/check-dt28b-budget.py` applies the same paused open-minus-closed 0.3 CPU percentage point and 2 scheduler-events/s limits to the median adjacent-pair deltas.

DT28b final verification measured the populated panel visible in 55.467 ms with content in 50.788 ms; repeat populated opens were 55.572/54.355 ms visible and 50.695/49.584 ms content with RSS deltas of 0 KiB and 0 KiB. Manual re-run detection wrote a new coverage observation in 9.420 s and produced the visible last-review update in 9.625 s after the click; both deliberately include the pre-existing one-minute throttle queue because the harness clicks before that boundary. Median paired open-minus-closed idle deltas were +0.000045 CPU percentage point and +0.300 scheduler events/s, within the +0.3 point/+2 events/s limits. For auditability, the mean paired deltas were +0.067 CPU point/+0.566 events/s and the three CPU/wake-up pair deltas were +0.000018/+0.300, +0.000045/+0.001, and +0.199694/+1.398; the GUI ran in the isolated Linux user/network namespace so host LAN noise did not enter either side arbitrarily. Total assistant logical content was 273,862 bytes of the 10,485,760-byte cap, physical SQLite including WAL/SHM was 1,882,136 bytes, Store A rows were 5, and coverage held 167 kind-only observations across 11 kinds including three each for PB-H01/PB-H02. Release binary SHA-256 was `bdc9768fd7773ee98fb2d59ee91d3b6ca260dcd7cffd25541ff573d242161174` (56,784,888 bytes). These are Linux/Xvfb whole-process measurements, not assistant-only kernel attribution or non-Linux runtime evidence. Verification cgroup peak was 1,009 MiB.

## Interpretation limits

- Linux/Xvfb evidence only; no Windows, macOS, or FreeBSD runtime claim.
- Whole-process CPU/RSS measurements include normal application code and cannot isolate the Assistant worker.
- The short review CPU measurement is sensitive to scheduler-clock quantization and host load.
- The fixture uses stored synthetic network devices and preseeded baseline rows in an isolated database. It is a reproducible budget fixture, not a claim about a particular user network.
- The copied release binary had daemon/firewall evidence unavailable in the unprivileged Xvfb environment. Missing evidence remained explicit rather than being treated as safe.
