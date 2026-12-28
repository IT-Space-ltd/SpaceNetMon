# PF13 SQLite cache and optimize measurement

Result: **PASS**

Generated: `2026-12-25T02:54:22Z` by `.devin/analyze-pf13-sqlite.py` from `.devin/verification/pf13-sqlite-probe`.

## Decision

- **Keep `PRAGMA cache_size = -512` (512 KiB).** The approximately 4 MiB cache reduced SQLite page-cache misses and materially accelerated two large read shapes, but the broad synthetic read-suite median improved only 6.0% while exact SQLite cache memory rose by 3.603 MiB. Baseline maintenance medians were 58.053 ms at 512 KiB versus 52.894 ms at 4096 KiB, but the maintenance distributions were noisy/bimodal across configurations; even taken at face value, a rare maintenance saving does not justify retaining almost 4 MiB more memory in a long-lived background application. The memory cost is disproportionate, and the benefit is workload-dependent rather than broad.
- **Add SQLite statistics optimization, but do not claim a maintenance-time win.** In steady state, the full-statistics fixture improved the complete synthetic read suite by 13.7% at 512 KiB, mainly connection-activity and threat-snapshot reads. Maintenance minimums were 53.760 ms baseline versus 25.773 ms full at 512 KiB, broad ranges overlapped, and medians remained vulnerable to large run-to-run variance. The change is justified by persistent query-planner/read behavior and negligible steady-state invocation cost, not by the misleading first-run maintenance improvement seen during harness development.
- **Use SQLite's documented long-lived startup mask `0x10002`, not the bounded variant `0x10012`.** The bounded variant cost only 9.901 ms but produced no `sqlite_stat4` rows and its complete-read median was -1.1% relative to baseline; the documented full-statistics startup mask cost 128.036 ms once, produced 734 `sqlite_stat4` rows, and delivered the persistent read benefit. This is an explicit trade-off: the first all-table analysis is not analysis-limited, while later size checks are normally near-no-ops and periodic plain `PRAGMA optimize` uses SQLite's default bounded path.
- **Do not change WAL, durability, migrations, retention, reset, or the user database.** WAL and `synchronous=NORMAL` remained intact in every artifact. The small bounded userdb inventory fixture showed no evidence that would justify a separate cache or optimize change there.

## Exact implemented cadence

SpaceNetMon follows SQLite's long-lived-connection guidance without adding a timer:

1. after the main database is opened, schema/additive migrations are applied, and services are seeded at process startup, run `PRAGMA optimize=0x10002` once before startup maintenance;
2. at the existing UTC-day Scorecard maintenance rollover, run plain `PRAGMA optimize` once before `scorecard::maintain`;
3. because startup optimization already runs after `CREATE TABLE IF NOT EXISTS`/`CREATE INDEX IF NOT EXISTS` and additive migrations, schema-change optimization is also covered without per-write work.

Failures are recorded as lifecycle events and do not make the optional optimization a startup-blocking dependency. The first `0x10002` invocation checks every table and can fully analyze tables whose statistics are missing or stale; later invocations normally only check sizes. Plain periodic `PRAGMA optimize` uses the default mask, including SQLite's temporary analysis-limit bit. Because SQLite STAT4 histogram rows can contain sampled index values, explicit history, Scorecard, and Assistant clear/reset paths reanalyze the emptied tables in the same maintenance operation when statistics tables already exist, so those structured statistics do not survive the logical erase and erasure does not create statistics schema on never-optimized legacy databases.

## Method and fixture

The measurement harness is `.devin/pf13-sqlite-bench`, a standalone rusqlite/bundled-SQLite program that extracts the committed main-db and userdb schema text at compile time. It does not link `snm-app` or `snm-app-ui`, uses no network access, copies the same populated fixture for each process, and alternates configuration order across repetitions. Baseline artifacts use a fixture with no statistics, matching current production databases that have never run `PRAGMA optimize`. Full and limited artifacts use copies that were pre-analyzed in a separate closed process, so first-time ANALYZE cache warming does not masquerade as a steady-state maintenance or read benefit. Read timings are medians of three in-process rounds, then medians across independent process artifacts unless stated otherwise.

- SQLite: `3.55.0`; page size `4096` bytes; baseline main database `88260608` bytes; user database `204800` bytes.
- Repetitions: `5` independent process artifacts for every required configuration.
- Synthetic rows: 518400 traffic samples, 30000 connection-activity rows, 180000 behaviour rows, 35000 Scorecard-history rows, 1000 feedback rows plus 2,000 scoped marks, 256 Assistant apps with 30720 destination and 43008 hourly baseline rows, 1,000 Assistant dismissals, 200 app mutes, 200 obsolete-cache rows, 1,000 Assistant feedback rows, 160 coverage rows, 1,200 finding-state rows, 100000 threat rows, 50000 flow rows, 10000 events, 512 user-database network devices, 256 user notes, and 500 persisted graph positions in the main settings table.
- Host: `Linux 7.0.0-44-generic x86_64 GNU/Linux`; CPU `12th Gen Intel(R) Core(TM) i5-12500T`; rustc `rustc 1.99.0 (b940084d7 2026-09-28)`.

## Cache comparison: 512 KiB versus approximately 4 MiB

These baseline no-statistics reads compare identical fixture copies. Negative delta means the 4 MiB cache was faster.

| read shape | 512 KiB median (ms) | 4096 KiB median (ms) | delta |
|---|---:|---:|---:|
| `scorecard_baseline_scan` | 54.114 | 53.880 | -0.4% |
| `scorecard_history_batches` | 30.729 | 30.854 | +0.4% |
| `scorecard_start_point_reads` | 2.054 | 1.680 | -18.2% |
| `scorecard_feedback_marks_scan` | 0.567 | 0.569 | +0.4% |
| `traffic_24h_read` | 1.460 | 1.464 | +0.3% |
| `traffic_30d_read` | 43.683 | 43.586 | -0.2% |
| `connection_activity_read` | 31.828 | 21.720 | -31.8% |
| `assistant_batch_reads` | 11.270 | 11.265 | -0.0% |
| `assistant_logical_size_scan` | 3.405 | 3.175 | -6.8% |
| `threat_firewall_snapshot` | 36.595 | 35.502 | -3.0% |
| `graph_positions_setting_read` | 0.018 | 0.019 | +5.6% |
| `network_inventory_read` | 0.852 | 0.843 | -1.1% |
| **complete suite total** | **217.510** | **204.558** | **-6.0%** |

The largest effects were `connection_activity_read` (31.828 ms to 21.720 ms) and `scorecard_start_point_reads` (2.054 ms to 1.680 ms). Most other user-visible shapes, including traffic history, Assistant batches, threat snapshot construction, graph-position lookup, and device inventory, were effectively unchanged. The larger cache did not provide a broad speed-up proportional to its memory cost.

After full statistics are present, the complete-suite medians are 187.677 ms at 512 KiB and 185.542 ms at 4096 KiB, a remaining difference of only 1.1%. This interaction further weakens the case for spending memory on the larger cache once planner statistics exist.

## Page-cache counters and memory cost

| metric | 512 KiB | 4096 KiB |
|---|---:|---:|
| pre-read cache hits | 530784 | 614571 |
| pre-read cache misses | 126963 | 43176 |
| pre-read hit rate | 80.7% | 93.4% |
| maintenance cache spills | 435 | 0 |
| SQLite cache bytes after pre-reads | 536160 | 4313696 |
| total SQLite memory bytes after pre-reads | 829456 | 4627024 |
| process RssAnon after pre-reads (KiB) | 1364 | 5088 |

The exact additional SQLite cache-byte measurement was 3777536 bytes (3.603 MiB), and the corresponding whole-process RssAnon median increased by 3724 KiB in this small harness. The larger cache eliminated maintenance spills and cut misses from 126963 to 43176, so the page-cache counter effect is real. What remains workload-dependent is whether the millisecond-scale read improvements justify retaining almost 4 MiB more memory for the long-lived process; this measurement says they do not.

Planner statistics have a much smaller memory cost: after the pre-read suite, full statistics added a median 99440 bytes of total SQLite memory and 204 KiB of whole-process RssAnon at 512 KiB cache size, while limited statistics added only 1336 bytes of SQLite memory. These are small-harness measurements rather than allocator-exact production attribution, but they are orders of magnitude below the approximately 4 MiB cache cost. The persistent database growth for full statistics is separately measured below.

## Steady-state statistics comparison

The following table compares the current no-statistics baseline with pre-analyzed fixtures after the statistics connection has been closed and reopened. This deliberately removes the first-time ANALYZE cache-warming artifact. Negative deltas mean statistics were faster.

| read shape | 512 baseline (ms) | 512 full `0x10002` (ms) | full delta | 512 limited `0x10012` (ms) | limited delta | 4096 baseline (ms) | 4096 full (ms) | 4096 full delta |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `scorecard_baseline_scan` | 54.114 | 53.630 | -0.9% | 53.749 | -0.7% | 53.880 | 54.053 | +0.3% |
| `scorecard_history_batches` | 30.729 | 31.046 | +1.0% | 30.780 | +0.2% | 30.854 | 31.109 | +0.8% |
| `scorecard_start_point_reads` | 2.054 | 2.147 | +4.5% | 2.067 | +0.6% | 1.680 | 1.671 | -0.5% |
| `scorecard_feedback_marks_scan` | 0.567 | 0.564 | -0.5% | 0.565 | -0.4% | 0.569 | 0.569 | +0.0% |
| `traffic_24h_read` | 1.460 | 3.293 | +125.5% | 1.461 | +0.1% | 1.464 | 3.296 | +125.1% |
| `traffic_30d_read` | 43.683 | 43.675 | -0.0% | 43.390 | -0.7% | 43.586 | 43.519 | -0.2% |
| `connection_activity_read` | 31.828 | 16.146 | -49.3% | 31.020 | -2.5% | 21.720 | 16.217 | -25.3% |
| `assistant_batch_reads` | 11.270 | 11.550 | +2.5% | 11.262 | -0.1% | 11.265 | 11.629 | +3.2% |
| `assistant_logical_size_scan` | 3.405 | 3.469 | +1.9% | 3.406 | +0.0% | 3.175 | 3.231 | +1.8% |
| `threat_firewall_snapshot` | 36.595 | 20.905 | -42.9% | 36.555 | -0.1% | 35.502 | 19.611 | -44.8% |
| `graph_positions_setting_read` | 0.018 | 0.013 | -27.8% | 0.017 | -5.6% | 0.019 | 0.014 | -26.3% |
| `network_inventory_read` | 0.852 | 0.842 | -1.2% | 0.843 | -1.1% | 0.843 | 0.846 | +0.4% |
| **complete suite total** | **217.510** | **187.677** | **-13.7%** | **215.224** | **-1.1%** | **204.558** | **185.542** | **-9.3%** |

The full statistics effect is mixed rather than universally positive. Connection-activity and threat-snapshot reads improve substantially because those queries match much larger fractions of their tables than SQLite's default guesses imply; the 24-hour traffic read consistently regresses by roughly two milliseconds when the planner chooses the redundant `idx_traffic_ts` secondary index instead of the integer primary key. The net suite improvement is large enough to matter, but the regression is real and is documented rather than hidden. The limited `0x10012` variant is a useful control: it avoids most first-run cost but lacks `sqlite_stat4` evidence and does not reproduce the meaningful read improvement in this workload.

Representative 512 KiB planner details before any in-scenario optimize invocation:

| query | no-statistics baseline | pre-existing full statistics |
|---|---|---|
| `traffic_24h_read` | `SEARCH traffic_samples USING INTEGER PRIMARY KEY (rowid>?)` | `SEARCH traffic_samples USING INDEX idx_traffic_ts (ts>?)` |
| `connection_activity_read` | `SEARCH connection_activity USING INDEX idx_connection_activity_seen (last_seen>?)` | `SCAN connection_activity` |
| `threat_numeric_read` | `SEARCH blacklists USING INDEX sqlite_autoindex_blacklists_1 (kind=?); USE TEMP B-TREE FOR ORDER BY` | `SEARCH blacklists USING INDEX sqlite_autoindex_blacklists_1 (kind=?); USE TEMP B-TREE FOR ORDER BY` |
| `threat_domain_read` | `SEARCH blacklists USING INDEX sqlite_autoindex_blacklists_1 (kind=?); USE TEMP B-TREE FOR ORDER BY` | `SCAN blacklists` |
| `maintenance_count` | `SCAN behaviour_daily USING COVERING INDEX idx_behaviour_app` | `SCAN behaviour_daily USING COVERING INDEX idx_behaviour_app` |

## Maintenance timing and invocation cost

| configuration | cache | total maintenance median (ms) | total range (ms) | Scorecard median (ms) |
|---|---:|---:|---:|---:|
| baseline | 512 KiB | 58.053 | 53.760–62.080 | 50.404 |
| full | 512 KiB | 58.307 | 25.773–61.618 | 50.535 |
| limited | 512 KiB | 54.339 | 25.124–58.870 | 46.714 |
| baseline | 4096 KiB | 52.894 | 22.054–56.292 | 46.326 |
| full | 4096 KiB | 54.792 | 23.084–65.285 | 47.691 |

Steady-state maintenance is not the justification. Once pre-analyzed fixtures are used, fast roughly 23 ms and slow roughly 55 ms modes appear across multiple statistics/cache configurations rather than tracking the presence of planner statistics; 512 KiB baseline minima and full-statistics minima are 53.760 ms versus 25.773 ms, while the broad ranges overlap and medians move substantially between independent process runs. The evidence is therefore insufficient to claim either a statistics maintenance-time benefit or a systematic statistics maintenance cost. It is also insufficient to prove a stable larger-cache maintenance win, despite the noisy median separation in this run. During an earlier incorrect harness iteration, running first-time ANALYZE immediately before maintenance made maintenance appear two to three times faster; that was primarily cold-cache/warming evidence and was deliberately removed rather than used as the decision basis.

| invocation or fixture preparation | cost/result | writes/storage |
|---|---:|---:|
| first full `PRAGMA optimize=0x10002` on a no-statistics copy | 128.036 ms | 24 dirty pages; database growth 90112 bytes; 34 stat1/734 stat4 rows |
| repeated full startup mask on that analyzed copy during preparation | 207 us | no additional analysis needed |
| first limited `PRAGMA optimize=0x10012` control | 9.901 ms | 4 dirty pages; database growth 8192 bytes; 34 stat1/0 stat4 rows |
| steady startup `0x10002` in scenario, 512/4096 KiB | 52 / 56 us | statistics already present |
| steady plain periodic `PRAGMA optimize`, 512/4096 KiB | 6 / 6 us | statistics already present |

## Correctness and compatibility evidence

| validation | result | evidence |
|---|---|---|
| configuration coverage | PASS | 5 repetitions in every required baseline/full/limited configuration |
| fixture scale | PASS | main=88260608 bytes, user=204800 bytes |
| WAL/durability/schema/clear behavior | PASS | all artifacts retained WAL, synchronous=NORMAL, quick_check=ok, schema reapplication, empty clear/reset targets, and no statistics rows for those cleared targets |
| baseline read checksum consistency | PASS | 1 distinct checksum values across baseline process artifacts |
| first statistics cost and write volume | PASS | first 128036 us, repeat 207 us, 24 dirty pages |
| full statistics shape | PASS | 0x10002 produced 34 sqlite_stat1 rows and 734 sqlite_stat4 rows |
| larger-cache memory accounting | PASS | SQLite cache bytes rose by 3777536 bytes (3.603 MiB) |
| meaningful steady-state read benefit | PASS | 512 KiB full-statistics total delta -13.7%, connection improvement 49.3% |
| steady-state invocation cost | PASS | startup medians 52/56 us, periodic medians 6/6 us at 512/4096 KiB |

Checksum comparison is not treated as a row-order oracle across planner configurations: the production-shaped connection-activity query has no `ORDER BY` because callers key rows in a map, and SQLite may legally change unordered row order when planner statistics appear. Baseline checksums were internally consistent, `quick_check` was `ok`, schema reapplication succeeded, clear/reset target tables were empty, and statistics rows for those explicit clear targets were absent in every artifact.

## Limitations

This is Linux/x86_64 local synthetic evidence using the bundled SQLite library, warm local filesystem state, and fixed generated rows. It does not prove identical timings on Windows, macOS, FreeBSD, another filesystem, a cold boot, rotating disks, or a live heterogeneous network database. The harness uses production-shaped SQL and maintenance reproductions rather than linking the application implementation, because linking `snm-app` would defeat the memory-constrained verification boundary; focused application tests and workspace verification remain necessary. Fixture rows are deterministic and unusually regular; real selectivity can differ, so planner effects may be smaller or occasionally worse. Explicit clear/reset paths refresh existing statistics, but ordinary row-at-a-time retention and individual row deletion do not reanalyze large tables on every write; STAT4 histogram metadata can therefore remain stale until a later ANALYZE or qualifying optimize. SQLite also does not guarantee forensic erasure of deleted row bytes from freelist/WAL storage. These statistics remain internal local planner metadata and are never exported as application history rows. The first full optimization cost is measured on this 88 MiB fixture and is not a hard worst-case bound for larger user databases. SQLite planner internals and `PRAGMA optimize` heuristics may change in future releases. Memory is measured in a small harness process, but the SQLite cache-byte delta is exact for the same page workload and the whole-process RssAnon delta is supporting evidence rather than allocator-exact attribution.
